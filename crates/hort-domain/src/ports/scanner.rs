use crate::error::DomainResult;
use crate::oci::{ImageLayout, ImageLayoutLayer};
use crate::types::{
    ArtifactCoords, ArtifactKind, CompositionRole, ContentHash, Finding, PayloadLayout, RowShape,
    Sbom,
};

use super::BoxFuture;

/// Stable marker substring embedded in a scanner adapter's
/// [`DomainError::Invariant`](crate::error::DomainError::Invariant)
/// message when a scan is failed because the child's report drain hit
/// the `HORT_SCANNER_MAX_REPORT_SIZE` cap.
/// The orchestrator (`ScanOrchestrationUseCase::run_scan`)
/// matches this marker on a per-backend scan error to attribute the
/// `hort_scan_record_outcome_failures_total{result="report_too_large"}`
/// metric, then routes the backend failure through the normal
/// fail-closed `ScanIndeterminate` path. Centralised here (in the only
/// crate both the scanner adapters and `hort-app` depend on) so the
/// producer and the consumer cannot drift on the literal.
pub const SCAN_REPORT_TOO_LARGE_MARKER: &str = "scan report exceeded cap";

// ---------------------------------------------------------------------------
// ComposedImage
// ---------------------------------------------------------------------------

/// A composed OCI image, resolved from an image manifest's own bytes and
/// handed to a backend as **one** scan unit (ADR 0064 D1).
///
/// The package set of a composed image is not a function of its layers'
/// individually assessed package sets — a later layer adds packages the
/// earlier one cannot be read for, and removes packages the earlier one
/// carries — so the composition has to be assembled and assessed as a
/// whole. This type is what the adapter needs in order to write that
/// composition out as an OCI image layout **without parsing anything**:
/// the manifest's own hash and declared media type, the config's hash,
/// and every layer's hash and container in the order they are applied.
///
/// Resolving the constituent set is the **application layer's** job, not
/// the adapter's: deciding what to scan reads the manifest bytes and the
/// config bytes and arbitrates between them, which is a decision, while
/// materialising a resolved description is mechanism.
///
/// **A malformed composite is unrepresentable**, which is the point of
/// the private fields: the only constructor is [`Self::new`], it takes an
/// [`ImageLayout`], and an `ImageLayout` is only ever produced by
/// completing a
/// [`ManifestNomination`](crate::oci::ManifestNomination) against its
/// config bytes — a nomination that only
/// [`strict_manifest_nomination`](crate::oci::strict_manifest_nomination)
/// produces, and which has no other producer. There is one door into a
/// composition and it is that pair. By the time
/// a layout exists, *every* declared descriptor has been accounted for, a
/// layer container the materialisation cannot describe has been refused,
/// an index has been refused, and a config that disagrees with the layer
/// list has been refused. There is therefore no composite with no layers,
/// no composite missing its config, and no composite carrying a layer
/// nobody vetted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedImage {
    /// CAS content hash of the image manifest — the composition's own
    /// identity and the artifact row that carries its verdict (D4).
    manifest: ContentHash,
    /// The config and ordered layers the manifest's bytes resolved to.
    layout: ImageLayout,
}

impl ComposedImage {
    /// Build the scan unit of the manifest at `manifest` from the
    /// `layout` its bytes resolved to.
    #[must_use]
    pub fn new(manifest: ContentHash, layout: ImageLayout) -> Self {
        Self { manifest, layout }
    }

    /// CAS content hash of the image manifest blob.
    #[must_use]
    pub fn manifest(&self) -> &ContentHash {
        &self.manifest
    }

    /// The manifest's `mediaType`, for the layout's `index.json`
    /// descriptor — see [`ImageLayout::manifest_media_type`].
    #[must_use]
    pub fn manifest_media_type(&self) -> &str {
        &self.layout.manifest_media_type
    }

    /// CAS content hash of the image config blob.
    #[must_use]
    pub fn config(&self) -> &ContentHash {
        &self.layout.config
    }

    /// Every layer, in the order they are applied. Never empty and never
    /// a subset of what the manifest declared.
    #[must_use]
    pub fn layers(&self) -> &[ImageLayoutLayer] {
        &self.layout.layers
    }

    /// How many CAS objects the composition is made of: the manifest, the
    /// config and every layer. What a whole-image budget counts, since
    /// each one costs a storage read, a file and an inode.
    #[must_use]
    pub fn constituent_count(&self) -> usize {
        2 + self.layout.layers.len()
    }
}

// ---------------------------------------------------------------------------
// ScanUnit
// ---------------------------------------------------------------------------

/// What a backend is pointed at: one stored object, or a composition of
/// several.
///
/// An enum rather than a hash plus an optional composition beside it,
/// because the two shapes have **different** identities and a target
/// carrying both could disagree with itself about which bytes the scan is
/// of. Here a blob target holds exactly one hash, a composed image holds
/// exactly one [`ComposedImage`], and the dispatch an adapter writes over
/// them is exhaustive — so a third shape has to state its own
/// materialisation rather than inheriting the blob one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanUnit<'a> {
    /// One CAS object: the artifact's own bytes, materialised by
    /// [`ScanTarget::kind`].
    Blob(&'a ContentHash),
    /// A composed OCI image — an image manifest together with the config
    /// and ordered layers its bytes name (ADR 0064 D1).
    Image(&'a ComposedImage),
}

impl ScanUnit<'_> {
    /// The CAS address of the artifact row this unit is **about**: the
    /// blob's own hash, or the composed image's manifest hash.
    ///
    /// For diagnostics and attribution, so a log or metric site does not
    /// have to match on the shape to say which artifact it is talking
    /// about. It is deliberately not "the bytes to materialise" — for a
    /// composition that is more than one object, and an adapter that
    /// treated this as the whole input would scan the manifest alone.
    #[must_use]
    pub fn subject_hash(&self) -> &ContentHash {
        match self {
            Self::Blob(hash) => hash,
            Self::Image(image) => image.manifest(),
        }
    }
}

// ---------------------------------------------------------------------------
// LayerRole
// ---------------------------------------------------------------------------

/// What the manifests **hort itself holds** say about whether a stored
/// blob is a layer of a composed image.
///
/// The fact that decides whether presenting those bytes as a root
/// filesystem is a statement about anything (ADR 0064 D6). A package
/// finding is a statement about an installed package tree that runs: an
/// image layer is one step in building such a tree, so an isolated scan
/// of it is evidence about a real composition's constituent (D2). A blob
/// that is *not* part of an image has no such tree, so a finding read out
/// of it is, in D6's words, "a statement about nothing" — and hort
/// produced one only because every tar-shaped blob was materialised as a
/// root filesystem, "correct for an image layer, a coincidence for
/// anything else".
///
/// **The role is not a property of the bytes and no handler can answer
/// it.** `FormatHandler::scan_kind` classifies every OCI blob as
/// [`ArtifactKind::OciBlob`] on purpose: a layer and a config are stored
/// at the same path prefix with the same `content_type`, and the role
/// lives in the *manifest's* descriptor. So this travels beside the kind
/// rather than inside it — the kind says what the bytes are, this says
/// what hort's own manifests declare them to be.
///
/// **Three values and two answers**, and which pair shares an answer is
/// the whole decision: see [`Self::permits_rootfs_materialisation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerRole {
    /// A manifest hort holds composes as an image — its config describes
    /// a layered root filesystem — and names these bytes among its
    /// layers.
    ///
    /// Positive evidence from the only place the role exists. A root
    /// filesystem is what these bytes are, so the isolated scan of them
    /// keeps running and keeps recording what it sees (ADR 0064 D2); what
    /// D2 changed is that its filesystem findings no longer carry release
    /// authority for the layer, not that the scan stops.
    ImageLayer,
    /// Every manifest that names these bytes was resolved, and none of
    /// them is an image that names them as a layer — an OCI *artifact*
    /// manifest's payload layer (a Helm chart, an SBOM attachment, a
    /// signature), or a blob named only as an image **config**.
    ///
    /// Also positive evidence, and it is the one value that changes what
    /// happens: these bytes are not a root filesystem, so materialising
    /// them as one would read a package inventory out of a tree nothing
    /// runs and spend an extraction doing it.
    NotAnImageLayer,
    /// Hort holds no statement either way: no manifest names these bytes
    /// at all, or one does and could not be resolved.
    ///
    /// **An absent parent is not evidence**, and this value exists so
    /// that nothing can mistake it for some. A blob is ingested and
    /// scanned *before* its manifest exists on a hosted push — blobs
    /// first, manifest last, which is the push order the distribution
    /// spec requires — so "no manifest names this blob yet" is the
    /// ordinary state of every layer of every pushed image at the moment
    /// its own scan runs. Reading it as "not a layer" would withdraw the
    /// layer evidence scan from the whole push population,
    /// non-deterministically by job ordering, which is the shape
    /// ADR 0064 D6 rejects a per-constituent parent walk for.
    Unknown,
}

impl LayerRole {
    /// Whether these bytes may be presented to a scanner **as a root
    /// filesystem**.
    ///
    /// The single definition of the decision, so a materialiser cannot
    /// spell it a second way. [`Self::NotAnImageLayer`] is the only
    /// refusal, and that asymmetry is the rule rather than a default:
    /// removing the materialisation needs positive evidence that these
    /// bytes are not a layer, while
    /// [`Self::Unknown`] — no statement, or a statement hort could not
    /// read — leaves the behaviour exactly as it was.
    ///
    /// Exhaustive with no wildcard arm, so a future value has to state
    /// which side it is on.
    #[must_use]
    pub const fn permits_rootfs_materialisation(&self) -> bool {
        match self {
            Self::ImageLayer | Self::Unknown => true,
            Self::NotAnImageLayer => false,
        }
    }

    /// Stable lowercase identifier for logs and metric labels.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ImageLayer => "image_layer",
            Self::NotAnImageLayer => "not_an_image_layer",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for LayerRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// ScanTarget
// ---------------------------------------------------------------------------

/// Everything a scanner adapter needs to know about *what* it is
/// scanning, beyond the bytes themselves.
///
/// A content scanner does not read bytes in the abstract. Trivy picks its
/// analyzers from file names, extensions and directory layout, so an
/// adapter has to materialise the CAS bytes under a name — or as a tree —
/// its analyzers recognise. The bare content hash cannot answer "under
/// what name?", which is why this struct carries the format's own answer
/// to it, the [`PayloadLayout`], alongside the format identity.
///
/// A backend that adjudicates something other than the payload (the OSV
/// adapter scans the supplied SBOM) reads only the fields it needs and
/// ignores the rest; the struct is a description of the target, not a
/// contract that every field is consumed. That is what lets a composed
/// image reach every backend without each one having to understand it.
#[derive(Debug, Clone, Copy)]
pub struct ScanTarget<'a> {
    /// What is to be scanned: one stored object, or a composition of
    /// them.
    pub unit: ScanUnit<'a>,
    /// Format-handler key the artifact's repository is configured with
    /// (`"oci"`, `"npm"`, `"cargo"`, `"pypi"`, `"maven"`). Used for
    /// diagnostics and for the format × backend attribution an operator
    /// needs when a pairing turns out to analyse nothing.
    pub format: &'a str,
    /// The artifact's coordinates — what the row is called. No backend in
    /// this workspace reads them: the names a materialisation writes are
    /// [`Self::layout`]'s, already derived from them by the format that
    /// owns the naming rule.
    pub coords: &'a ArtifactCoords,
    /// The shape the format handler gave the row
    /// ([`FormatHandler::scan_kind`](crate::ports::format_handler::FormatHandler::scan_kind)),
    /// **for attribution only**: it is what an operator reads on a log
    /// line to know which kind of row a backend was handed.
    ///
    /// It is not a materialisation input. How the bytes are put on disk
    /// is [`Self::layout`], which the format declares for this shape; an
    /// adapter that chose a layout from the kind would be holding a second
    /// copy of every format's declaration, which is the copy this field
    /// stopped being.
    pub kind: ArtifactKind,
    /// How the row's bytes are materialised, as its own format declares it
    /// ([`payload_layout_of`](crate::ports::format_handler::payload_layout_of))
    /// — `None` when nothing about them is a scanner's to read: a
    /// descriptor document, a row no format classifies, a format that
    /// declares no materialisation.
    ///
    /// The layout of the artifact *row* — for a composed image that is the
    /// manifest, which has none. The materialisation of a composition
    /// comes from [`ScanUnit::Image`], never from this field.
    pub layout: Option<&'a PayloadLayout>,
    /// What hort's own manifests declare about this row's place in a
    /// composed image (ADR 0064 D6) — see [`LayerRole`].
    ///
    /// Meaningful for a row whose
    /// [`CompositionRole`](crate::types::CompositionRole) is a constituent,
    /// which today is the OCI blob and nothing else. Every other
    /// row carries [`LayerRole::Unknown`], which is not a placeholder but
    /// the literal answer: hort's manifests say nothing about the layer
    /// role of a Java archive, and no materialisation asks.
    ///
    /// It sits beside [`Self::kind`] rather than inside it because the
    /// two are different facts about the same row — the kind is what the
    /// bytes are and never changes, while the role is what the registry's
    /// other artifacts say about them and becomes known when a manifest
    /// naming them arrives. A format handler can answer the first and
    /// provably not the second.
    pub layer_role: LayerRole,
}

impl ScanTarget<'_> {
    /// The CAS address of the artifact row this target is about — see
    /// [`ScanUnit::subject_hash`].
    #[must_use]
    pub fn subject_hash(&self) -> &ContentHash {
        self.unit.subject_hash()
    }
}

// ---------------------------------------------------------------------------
// ScanAnalysis
// ---------------------------------------------------------------------------

/// Origin of a missing analyzer verdict.
///
/// The cause is part of the existing abstention reason, so event trails and
/// job summaries retain it without a second field to reconcile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnalyzerCause {
    /// The effective backend and format pairing cannot produce an analysis.
    InertPairing,
    /// A root filesystem archive contained links that were skipped for containment.
    RootfsLinksSkipped,
    /// A filesystem scan returned no analysed targets.
    FsEmptyReport,
    /// A root filesystem walk over a tree materialised whole returned no
    /// analysed targets.
    ///
    /// Not "the tree has no package surface": a root filesystem target
    /// runs the post-build analyzers, and a pre-build declaration beside
    /// them is read only under the filesystem target, so the same bytes
    /// can carry findings this walk could not see. Nor does the OS-package
    /// analyzer run over a package database with no OS marker beside it.
    RootfsEmptyReport,
    /// Every target of a layout read under several targets returned no
    /// analysed targets. Kept apart from one target's own cause because
    /// it is a different statement: when only some targets abstain, the
    /// others' verdict is the backend's, and no abstention is reported.
    AllTargetsAbstained,
    /// No backend abstention was available after a composition was assembled.
    EmptyCompositionAbstentions,
}

/// Why a backend produced no verdict.
///
/// Each value tells an operational story, with unmatched analyzer causes
/// kept apart. Every one of them is the absence of a verdict — but
/// they do **not** all gate the artifact, and they are not all
/// statements about the same thing, which is the whole reason the enum
/// exists:
///
/// - [`Self::NotApplicable`] — **does not gate.** The artifact has no
///   package surface by construction, so no scanner could ever find a
///   threat level in it and there is nothing for a hold to be waiting
///   on. When it is the reason *every* configured backend abstained, the
///   orchestrator records a completed assessment of
///   [`ScanAssessment::NotApplicable`](crate::events::ScanAssessment::NotApplicable)
///   — scan authority exists, the release gate opens, and the trail says
///   "not applicable" rather than "analysed, clean". Holding here would
///   be a category error, not caution.
/// - [`Self::UnusableArchive`] and [`Self::IncompleteComposition`]
///   — **gate.** A surface was expected and could not be assessed, so
///   they fail closed to
///   [`QuarantineStatus::ScanIndeterminate`](crate::entities::artifact::QuarantineStatus::ScanIndeterminate)
///   (ADR 0007). One of these among the abstentions is enough to hold
///   the artifact even when the rest are `NotApplicable`.
/// - [`Self::UnsupportedContainer`] and [`Self::NoAnalyzerMatched`]
///   — **gate, except for the one row
///   whose filesystem is not its own to assess.** See below.
///
/// # Two kinds of refusal, and only one of them is about the artifact
///
/// [`Self::UnusableArchive`] and [`Self::UnsupportedContainer`] are
/// separate values because they are statements about different things.
/// "This archive tripped an extraction bound" or "an entry tried to
/// escape the workspace" is about the payload's own bytes. "I have no
/// decoder for this container" is about this adapter's decoder
/// inventory — the bytes inside may be perfectly ordinary, and a
/// composition that *does* decode them reads them without difficulty
/// (ADR 0064 D2, whose measured case is `tar+zstd`).
///
/// Collapsing the two is what made a compression format and a zip bomb
/// the same log line and the same metric label. Keeping them apart is
/// what lets the second one stop gating a constituent whose filesystem
/// verdict belongs to its composition, while the first keeps gating
/// everywhere — the pair that [`Self::gates_release`] decides.
///
/// [`Self::NoAnalyzerMatched`] sits on the same side of that line as
/// the missing decoder, and [`Self::IncompleteComposition`] on the same
/// side as the hostile archive. D2's criterion is about *the bytes
/// versus the resulting filesystem*, not about which of the four
/// reasons a reader finds more alarming: "no analyzer claimed anything
/// in this tree" is an absence of analysis of the filesystem, while "I
/// could not build the image" is the composition's own absent
/// assessment and has nothing above it to hand the obligation to. Four
/// abstention families and two gate answers, each stated at its own arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnalysable {
    /// The artifact carries no package surface for this backend to look
    /// at — an OCI manifest or image config, or a payload no format
    /// handler claims. No scanner invocation was attempted.
    ///
    /// "No package surface" has to be a positive finding about the
    /// bytes, never the residue of a sniffer that failed to place them.
    /// And it is never what one target's empty report says about a tree
    /// that target walked: a target runs only its own analyzer set, so
    /// its empty report is an absence of analysis, which is
    /// [`Self::NoAnalyzerMatched`] — a `rootfs` walk over a source
    /// distribution reads none of the declarations an `fs` walk finds
    /// advisories in.
    ///
    /// An `image`-mode invocation that reported an empty result is the
    /// same statement about the composition, and its second half costs
    /// the adapter nothing to establish because the materialisation
    /// already guarantees it: a composed image layout is returned whole
    /// or not at all, so the tree the analyzers walked is every
    /// constituent the manifest declared. A composition that could not
    /// be assembled never produces this value — it produces
    /// [`Self::IncompleteComposition`], or an error — so "the analyzers
    /// found no package surface in the composed filesystem" is the only
    /// reading an empty `image`-mode report has. A from-scratch image is
    /// the population it describes.
    ///
    /// Does not gate: see the type-level docs.
    NotApplicable,
    /// The payload is an archive the adapter refused to materialise for
    /// a reason **about the payload's own bytes**: an extraction bound
    /// tripped, an entry tried to escape the workspace, an entry name
    /// could not be decoded well enough to put to the containment rule,
    /// or the archive could not be read at all. Refusing is the point —
    /// a partially-extracted tree would be scanned as if it were the
    /// whole artifact.
    ///
    /// "The archive could not be read" lands here rather than on
    /// [`Self::UnsupportedContainer`] deliberately: a reader that fails
    /// to open its input cannot tell a container it has no decoder for
    /// from a corrupt archive of a container it does decode, and
    /// fail-closed is which way an undecidable case goes.
    ///
    /// A **scanner adapter** is the usual producer, and not the only
    /// one. The application layer reaches the same value for a backend
    /// whose entire input is the supplied BOM
    /// ([`EvidenceBasis::SuppliedSbom`]) when the artifact's dependency
    /// declaration was expected and could not be read out of the
    /// payload: that is the identical statement — a surface in the
    /// payload's own bytes went unassessed — reached one layer up,
    /// because the backend is handed an `Option` and cannot tell a
    /// format that declares no dependencies from a declaration it was
    /// denied.
    ///
    /// Gates (fail-closed): a surface was expected and went unassessed.
    UnusableArchive,
    /// The payload is a container this adapter has **no decoder for**,
    /// positively identified as such — not a broken archive, and not an
    /// absence of package surface. The bytes inside were never reached,
    /// so nothing here is a claim about them.
    ///
    /// Distinct from [`Self::UnusableArchive`] because the two are
    /// statements about different things, and only this one is a
    /// statement about hort rather than about the artifact. The measured
    /// case is an OCI `tar+zstd` layer: the per-blob materialiser
    /// decodes gzip and plain tar itself and has no zstd, xz or bzip2
    /// decoder, while the scanner composes `tar+zstd` identically to the
    /// other two — so the same bytes that are terminal standing alone
    /// are read without difficulty as part of a composition.
    ///
    /// **Gates, except on a constituent whose composition carries the
    /// filesystem verdict** (ADR 0064 D2) — the one arm whose answer
    /// [`Self::gates_release`] takes from its caller's context rather
    /// than from the variant alone. ADR 0064 D2 places this statement
    /// with the composition: it is not a statement that the layer's
    /// bytes are dangerous, so it must not gate the constituent once
    /// something above it is assessing the filesystem. The obligation
    /// **moves**, it is never dropped: the composition carries the
    /// filesystem verdict for every constituent.
    UnsupportedContainer,
    /// An expected surface went unassessed. The cause distinguishes an
    /// inert effective backend/format pairing, an incomplete root
    /// filesystem walk, an empty filesystem report, an empty root
    /// filesystem report over a tree walked whole, every target of a
    /// several-target layout reporting nothing, and an assembled
    /// composition with no backend abstention to explain its absence.
    /// None is an analysed and clean verdict.
    ///
    /// The scanner adapter's **composed image** mode
    /// ([`ScanUnit::Image`]) does not produce it. An empty report over an
    /// assembled composition is the analyzers agreeing the composed
    /// filesystem carries no package surface, and
    /// that is a completed fact about the image — [`Self::NotApplicable`]
    /// — because a composition is returned whole or not at all, so there
    /// is no unread constituent the empty report could be about. An
    /// image that could not be assembled is
    /// [`Self::IncompleteComposition`].
    ///
    /// **Gates, except on a constituent whose composition carries the
    /// filesystem verdict** (ADR 0064 D2) — the same conditional answer
    /// [`Self::UnsupportedContainer`] gets, and for the same reason. D2
    /// governs the *absence* of an assessment exactly as it governs a
    /// finding, and "no analyzer claimed anything here" is an absence of
    /// analysis rather than a claim that the layer's bytes are
    /// dangerous. On a layer whose composition is the unit of filesystem
    /// assessment, that absence belongs to the composition; the
    /// obligation moves rather than being dropped.
    ///
    /// On every other row it gates as before: a manifest is not a
    /// constituent ([`CompositionRole::is_constituent`]), so
    /// where a manifest row does reach this value — including the
    /// orchestrator's inert-pairing record and the composite empty-set
    /// fallback — there is nothing above it for the obligation to move
    /// to and it fails closed.
    NoAnalyzerMatched(NoAnalyzerCause),
    /// No report about a composed image exists. In every case this value
    /// reaches today, that is because the composition itself was not
    /// produced: a constituent was missing from storage, unreadable, the
    /// repository has no upstream to acquire it from, or the composition
    /// tripped the whole-image budget.
    ///
    /// Deliberately **not** the same value as the one an assembled
    /// composition that reported nothing produces ([`Self::NotApplicable`]):
    /// "I could not build the image" and "I built the image and nothing
    /// claimed anything in it" are facts about different things, and only
    /// the second says anything at all about the image. Collapsing them
    /// would make an incomplete composition indistinguishable from an
    /// assembled one — the partial-layout hazard the whole composition
    /// path exists to refuse, one level up (ADR 0064 D1: never a partial
    /// layout, never a clean verdict over a subset) — and it would put a
    /// false statement in the record of a manifest the gate is holding:
    /// a complete composition that every backend abstained on is none of
    /// the three causes above.
    ///
    /// The separation is now also what makes that second reading safe to
    /// release on: because every unassembled composition lands here and
    /// nowhere else, an empty `image`-mode report is necessarily about a
    /// layout that was written whole.
    ///
    /// One arm is not strictly either: a backend that **errored** on an
    /// assembled composition, with its retry request declined. No report
    /// exists, which is what this value says, but the composition was
    /// built — the composite path's own
    /// `CompositeScan::verdict_of` keeps it here because `NotAnalysable`
    /// has no word for "a backend malfunctioned on an assembled image",
    /// and inventing one is a decision about the vocabulary rather than
    /// about this artifact.
    ///
    /// Gates (fail-closed): the composition is the unit of filesystem
    /// assessment, so an image that was never assembled is an image whose
    /// filesystem went unassessed.
    IncompleteComposition,
}

impl NotAnalysable {
    /// Whether this abstention holds the artifact it is about.
    ///
    /// Three arms answer without consulting anything: [`Self::NotApplicable`]
    /// is not an unassessed surface but the absence of a surface, so there
    /// is nothing for a hold to wait on; [`Self::UnusableArchive`] and
    /// [`Self::IncompleteComposition`] are an expected surface that went
    /// unassessed, and the fail-closed reading of that is a hold
    /// (ADR 0007).
    ///
    /// [`Self::UnsupportedContainer`] and [`Self::NoAnalyzerMatched`] are
    /// the arms whose answer depends on the artifact rather than only on
    /// the refusal, and `role` is what that depends on (ADR 0064 D2).
    /// What puts them together is the criterion D2 states: whether what
    /// the scan says is about *the bytes* or about *the resulting
    /// filesystem*, which governs the **absence** of an assessment
    /// exactly as it governs a finding. "I have no decoder for this
    /// container" is a statement about hort's decoder inventory; "no
    /// analyzer claimed anything here" is an absence of analysis. Neither
    /// says the bytes are dangerous — so on a row that is a *constituent*
    /// of a composition hort assesses as one unit, the statement belongs
    /// to the composition and must not hold the constituent. On every
    /// other row both hold exactly as they did before.
    ///
    /// The two that stay unconditional are on the other side of the same
    /// line. `UnusableArchive` is about the bytes — an extraction bound
    /// tripped, an entry tried to escape the workspace — and
    /// `IncompleteComposition` is the composition's *own* absent
    /// assessment, so it has nothing above it to hand the obligation to.
    ///
    /// **The composite verdict is the only verdict** (ADR 0064 D2), so
    /// `role` is the whole input: the obligation moves to the composition
    /// for every constituent, not only where an operator had granted the
    /// composed verdict authority. This arm used to take a second input —
    /// the resolved per-policy posture — and an absence of that grant left
    /// an unanalysable layer holding its manifest with no deadline and
    /// nothing that could ever supply one, which is the hold ADR 0062
    /// exists to prevent reached through the one case it does not
    /// propagate.
    ///
    /// "Does this row hand its filesystem to a composition?" is
    /// [`CompositionRole::is_constituent`]'s answer rather than a match
    /// here, so an absent assessment and a
    /// [`Finding`](crate::types::Finding) over the same surface cannot
    /// disagree about whether the row is a constituent. And a row can only
    /// *be* one where its format's composite capability also supplies the
    /// composition ([`CompositionRole::of`]): a format without that
    /// capability has no constituents, so on every row of it these two
    /// arms hold, and the obligation never moves to a composition that
    /// does not exist.
    ///
    /// Exhaustive over the variants with no wildcard arm, so a future one
    /// has to state its answer rather than inheriting one.
    #[must_use]
    pub fn gates_release(&self, role: CompositionRole) -> bool {
        match self {
            Self::NotApplicable => false,
            Self::UnsupportedContainer | Self::NoAnalyzerMatched(_) => !role.is_constituent(),
            Self::UnusableArchive | Self::IncompleteComposition => true,
        }
    }
}

impl NotAnalysable {
    /// Stable lowercase identifier for logs and metric labels.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::UnusableArchive => "unusable_archive",
            Self::UnsupportedContainer => "unsupported_container",
            Self::NoAnalyzerMatched(NoAnalyzerCause::InertPairing) => {
                "no_analyzer_matched_inert_pairing"
            }
            Self::NoAnalyzerMatched(NoAnalyzerCause::RootfsLinksSkipped) => {
                "no_analyzer_matched_rootfs_links_skipped"
            }
            Self::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport) => {
                "no_analyzer_matched_fs_empty_report"
            }
            Self::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport) => {
                "no_analyzer_matched_rootfs_empty_report"
            }
            Self::NoAnalyzerMatched(NoAnalyzerCause::AllTargetsAbstained) => {
                "no_analyzer_matched_all_targets_abstained"
            }
            Self::NoAnalyzerMatched(NoAnalyzerCause::EmptyCompositionAbstentions) => {
                "no_analyzer_matched_empty_composition_abstentions"
            }
            Self::IncompleteComposition => "incomplete_composition",
        }
    }
}

impl std::fmt::Display for NotAnalysable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one scanner backend produced for one [`ScanTarget`].
///
/// The distinction this type exists to make: **an empty finding list is
/// only a clean verdict when something was actually analysed.** A
/// `Vec<Finding>` return type cannot express that difference, so "the
/// scanner examined this artifact and found nothing wrong" and "the
/// scanner found nothing it could examine" both arrive as `vec![]` and
/// the second silently earns the release authority of the first. An enum
/// makes the second unrepresentable as a verdict: there is no finding
/// list to read off a [`Self::NothingAnalysable`].
///
/// The consumer (`ScanOrchestrationUseCase`) maps a target that no
/// backend could analyse to the existing fail-closed
/// [`QuarantineStatus::ScanIndeterminate`](crate::entities::artifact::QuarantineStatus::ScanIndeterminate)
/// (ADR 0007) — the same hold an absent verdict already receives — never
/// to a clean `ScanCompleted`. The exception is an artifact none of whose
/// abstentions gate: always [`NotAnalysable::NotApplicable`], since there
/// is no surface to assess, and on a constituent under a promoted
/// composite verdict also the two abstentions whose absent assessment
/// belongs to the composition (ADR 0064 D2). Those record a completed
/// [`ScanAssessment::NotApplicable`](crate::events::ScanAssessment::NotApplicable)
/// instead of a hold — still never a clean verdict. Which abstentions
/// those are is [`NotAnalysable::gates_release`]'s answer and not a list
/// here.
#[derive(Debug, Clone, PartialEq)]
pub enum ScanAnalysis {
    /// The backend analysed the target. An empty vector here **is** a
    /// clean verdict and carries release authority.
    Analysed(Vec<Finding>),
    /// The backend produced no verdict at all. Carries no findings by
    /// construction.
    NothingAnalysable(NotAnalysable),
}

impl ScanAnalysis {
    /// Convenience constructor for a clean verdict — an analysis that
    /// ran and found nothing.
    #[must_use]
    pub fn clean() -> Self {
        Self::Analysed(Vec::new())
    }
}

// ---------------------------------------------------------------------------
// EvidenceBasis
// ---------------------------------------------------------------------------

/// What a scanner backend looked at in order to produce its findings.
///
/// This is the backend's own, permanent property — not a per-scan outcome
/// — and the consumer needs it for one question it cannot answer any other
/// way: **what does it mean when a finding's `purl` matches nothing in the
/// artifact's SBOM?**
///
/// - [`Self::MaterialisedPayload`] — the backend pulled the artifact's
///   bytes out of storage and reported what it unpacked. A package it
///   names that the BOM never listed is a normal outcome, because the BOM
///   and the materialised tree are derived differently; the package was in
///   the artifact either way.
/// - [`Self::SuppliedSbom`] — the BOM *is* the backend's whole input. A
///   purl matching nothing in it cannot be a package discovered elsewhere,
///   so it is a join that failed, and the consumer records that it could
///   not establish the relation rather than inventing one.
///
/// Deriving the distinction from the backend's evidence, rather than from
/// a list of backend names held by the consumer, is what keeps it correct
/// when a backend is added: "did this come from the payload or from the
/// BOM?" has an answer for any scanner, while a name list silently omits
/// the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceBasis {
    /// The backend materialises the artifact's stored bytes and scans what
    /// it unpacked (Trivy).
    MaterialisedPayload,
    /// The backend consumes the supplied SBOM and never reads the payload
    /// (OSV-scanner). The same basis as the advisory-enrichment path,
    /// which the orchestrator feeds with the component list directly.
    SuppliedSbom,
}

/// A scanner backend's statement of its own reach, made without its
/// adapter: the backend's name, what it reads, and which rows it produces a
/// verdict for — the three answers its [`ScannerPort`] gives, as values.
///
/// It exists because "which backends cover this repository format?" is
/// asked where no adapter is constructed — the apply path runs in the
/// server, which links no scanner adapter — and where one is constructed
/// only if an operator enabled it, while coverage is a property of the
/// build. So each backend states its claim in a leaf crate that depends on
/// this one alone, and its adapter **returns that same claim** from
/// [`ScannerPort::name`], [`ScannerPort::evidence_basis`] and
/// [`ScannerPort::produces_verdict_for`]: one statement with two readers,
/// which therefore cannot disagree about what the backend reads.
///
/// Compile-time values only — a name, a basis and a function — so a
/// consumer reading one opens no connection and waits on no process: what
/// a backend *can* read is knowable before any worker is running.
#[derive(Debug, Clone, Copy)]
pub struct ScanBackendClaim {
    /// The backend's name — a `ScanPolicy.scanBackends` entry, and its
    /// adapter's [`ScannerPort::name`].
    pub name: &'static str,
    /// What the backend reads — its adapter's
    /// [`ScannerPort::evidence_basis`].
    pub evidence_basis: EvidenceBasis,
    /// Which rows the backend produces a verdict for — its adapter's
    /// [`ScannerPort::produces_verdict_for`].
    pub produces_verdict_for: fn(&RowShape) -> bool,
}

// ---------------------------------------------------------------------------
// ScannerPort
// ---------------------------------------------------------------------------

/// Outbound port for vulnerability scanners (Trivy, OSV-scanner, etc.).
///
/// Scanner adapters live in their own per-backend crates
/// (`hort-adapters-scanner-<name>`) and depend only on `hort-domain`.
/// Implementations are responsible for any temporary workspace setup
/// and teardown — pulling content bytes from `StoragePort`, materialising
/// them into a temp dir under the names the backend's analyzers expect,
/// invoking the scanner, parsing output. The orchestrator
/// (`ScanOrchestrationUseCase`) treats scanners as opaque
/// target-in, analysis-out functions.
///
/// `sbom` is the format-handler-extracted component list. Many scanners
/// (OSV-scanner) consume it directly; others (Trivy fs) ignore it and
/// re-discover from the payload.
///
/// A target names **one** scan unit, and that unit is either a stored
/// object or a composition of them ([`ScanUnit`]). An adapter that
/// materialises the payload has to answer for both: a backend that read
/// only the blob arm would scan a composed image's manifest document and
/// report a clean verdict about a document, which is the wrong subject.
/// A backend that adjudicates something else entirely (the OSV adapter
/// scans the supplied SBOM) ignores the unit, as it already ignores every
/// other payload fact.
pub trait ScannerPort: Send + Sync {
    /// Stable identifier used in `ScanPolicy.scan_backends` (`"trivy"`,
    /// `"osv"`). Must match the registry name registered at startup.
    fn name(&self) -> &str;

    /// Whether this backend produces a verdict for rows of `shape` — the
    /// row's [`CompositionRole`] and its name-free layout ([`RowShape`]).
    ///
    /// The question is **"do you produce a verdict for rows like this?"**,
    /// never "do you materialise them". The two come apart at the
    /// composition row: an OCI image manifest declares no layout and is
    /// verdicted by assembling the image, not by reading the manifest's own
    /// bytes (ADR 0064 D4). A materialisation-shaped answer is `false`
    /// there, the composite scan is skipped, and every image is held
    /// fail-closed with nothing able to clear it. So a backend whose
    /// composition path produces the composite verdict answers `true` for
    /// `RowShape { role: Composition, layout: None }` — by role, before
    /// and independently of any layout a format ships.
    ///
    /// **Who asks, and who does not.** The composite path asks it for the
    /// composition, by role, before spending an invocation there. Which
    /// backends cover a repository *format* — read by the apply path and
    /// by the scan run's pairing, neither of which holds an adapter — is
    /// built from the same claim, stated as the backend's
    /// [`ScanBackendClaim`]: a format is covered when a row its handler
    /// stores is one the backend claims and, for a supplied-BOM backend,
    /// the handler exposes a BOM. The scan run's per-row gate does **not** ask it: a
    /// row of a covered format is the backend's to answer in
    /// [`scan`](Self::scan). The split is not a convenience. A
    /// supplied-BOM backend's capability is "this format's handler exposes
    /// a BOM", a fact about the format that no row shape carries; asked per
    /// row, a covered format's row with no layout would read as "this
    /// backend cannot, another can" and hold as an inert pairing where it
    /// is released as not applicable.
    ///
    /// A claim is what the backend can read, stated over shapes rather
    /// than artifacts, so it is not by itself evidence that any format's
    /// rows yield findings. That evidence is owed per format: a handler
    /// that declares a row of a claimed shape makes its format covered by
    /// the join, so it ships a test proving a known-vulnerable fixture of
    /// that format yields at least one finding through this backend. A
    /// cell claimed without that evidence is the false release authority
    /// the split between a verdict and an abstention exists to prevent.
    ///
    /// Required, with no default: a defaulted answer would let a new
    /// adapter inherit a blanket claim about every row it never checked.
    fn produces_verdict_for(&self, shape: &RowShape) -> bool;

    /// What this backend looked at to produce its findings — see
    /// [`EvidenceBasis`].
    ///
    /// Required, with no default, for the same reason
    /// [`produces_verdict_for`](Self::produces_verdict_for) is: a
    /// defaulted answer would let a new adapter inherit a claim about its
    /// own evidence that nobody checked. The two readings differ in what
    /// the consumer records for a finding the SBOM does not list, so an
    /// inherited wrong answer is silent — it produces a plausible relation
    /// on every such finding.
    fn evidence_basis(&self) -> EvidenceBasis;

    /// Run the scanner against the target and return what came of it.
    ///
    /// `Ok(ScanAnalysis::Analysed(_))` is a verdict — including an empty
    /// one. `Ok(ScanAnalysis::NothingAnalysable(_))` is the explicit
    /// absence of a verdict and must never be collapsed into an empty
    /// finding list by an implementation; `Err` is reserved for a backend
    /// that failed to run (missing binary, timeout, unparseable report).
    fn scan<'a>(
        &'a self,
        target: &'a ScanTarget<'a>,
        sbom: Option<&'a Sbom>,
    ) -> BoxFuture<'a, DomainResult<ScanAnalysis>>;

    /// Health check invoked at worker startup. Failure means the backend
    /// is not deployable; the worker logs and exits non-zero.
    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::entities::repository::RepositoryFormat;

    /// Compile-time assertion that `ScannerPort` is dyn-compatible.
    /// Runtime: `size_of` executes in the test body for coverage.
    #[test]
    fn scanner_port_is_dyn_compatible() {
        let _ = size_of::<&dyn ScannerPort>();
    }

    /// `produces_verdict_for` is a required method with no default, so a
    /// new adapter cannot inherit a blanket "yes" (or "no") for every row:
    /// it has to state its own claim. This stub proves the method is
    /// dispatchable through the trait object the orchestrator holds, and
    /// that a claim can tell the composition apart from an unlaid-out row
    /// by role alone.
    #[test]
    fn produces_verdict_for_is_answered_per_shape_through_the_trait_object() {
        struct CompositionsOnly;
        impl ScannerPort for CompositionsOnly {
            fn name(&self) -> &str {
                "compositions-only"
            }
            fn produces_verdict_for(&self, shape: &RowShape) -> bool {
                shape.role == CompositionRole::Composition
            }
            fn evidence_basis(&self) -> EvidenceBasis {
                EvidenceBasis::MaterialisedPayload
            }
            fn scan<'a>(
                &'a self,
                _target: &'a ScanTarget<'a>,
                _sbom: Option<&'a Sbom>,
            ) -> BoxFuture<'a, DomainResult<ScanAnalysis>> {
                Box::pin(async { Ok(ScanAnalysis::clean()) })
            }
            fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
                Box::pin(async { Ok(()) })
            }
        }
        let port: &dyn ScannerPort = &CompositionsOnly;
        assert!(port.produces_verdict_for(&RowShape::new(CompositionRole::Composition, None)));
        assert!(!port.produces_verdict_for(&RowShape::new(CompositionRole::Neither, None)));
        assert!(!port.produces_verdict_for(&RowShape::new(CompositionRole::Constituent, None)));
        // Same shape, same reason: `evidence_basis` is required, so the
        // stub had to state it, and it is dispatchable through the trait
        // object the orchestrator holds.
        assert_eq!(port.evidence_basis(), EvidenceBasis::MaterialisedPayload);
        assert_eq!(port.name(), "compositions-only");
    }

    /// The two bases are distinct values and both are constructible —
    /// the consumer branches on them and would read a collapsed enum as
    /// "every backend scanned the payload".
    #[test]
    fn evidence_basis_variants_are_distinct_and_debug_printable() {
        assert_ne!(
            EvidenceBasis::MaterialisedPayload,
            EvidenceBasis::SuppliedSbom
        );
        let copied = EvidenceBasis::SuppliedSbom;
        assert_eq!(copied, EvidenceBasis::SuppliedSbom);
        assert!(format!("{:?}", EvidenceBasis::MaterialisedPayload).contains("MaterialisedPayload"));
        assert!(format!("{:?}", EvidenceBasis::SuppliedSbom).contains("SuppliedSbom"));
    }

    /// `Box<dyn ScannerPort>` resolves — proves the trait can be
    /// type-erased into an owned trait object the way adapter
    /// composition roots will store it.
    #[test]
    fn scanner_port_can_be_boxed() {
        let _: Option<Box<dyn ScannerPort>> = None;
    }

    fn coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "org.apache.logging.log4j:log4j-core".to_string(),
            name_as_published: "org.apache.logging.log4j:log4j-core".to_string(),
            version: Some("2.14.1".to_string()),
            path: "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar".to_string(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::Value::Null,
        }
    }

    fn hash() -> ContentHash {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap()
    }

    /// The target is `Copy` so an adapter can pass it by value into a
    /// helper without the orchestrator having to clone coords.
    #[test]
    fn scan_target_carries_identity_kind_and_layout_and_is_copy() {
        use crate::types::{EvidenceClass, EvidenceClasses, PathSegment, PayloadShape};

        let h = hash();
        let c = coords();
        let layout = PayloadLayout::new(
            PayloadShape::SingleFile {
                leaf: PathSegment::literal("log4j-core-2.14.1.jar"),
            },
            EvidenceClasses::only(EvidenceClass::Installed),
        );
        let target = ScanTarget {
            unit: ScanUnit::Blob(&h),
            format: "maven",
            coords: &c,
            kind: ArtifactKind::MavenJar,
            layout: Some(&layout),
            layer_role: LayerRole::Unknown,
        };
        let copied = target;
        assert_eq!(copied.format, "maven");
        assert_eq!(copied.kind, ArtifactKind::MavenJar);
        assert_eq!(copied.layout, Some(&layout));
        assert_eq!(copied.subject_hash(), &h);
        assert!(copied.coords.path.ends_with(".jar"));
        // Both bindings remain usable — that is what `Copy` buys.
        assert_eq!(target.kind, copied.kind);
        assert_eq!(target.layout, copied.layout);
    }

    /// The layer digests and media types the strict parse resolved, in
    /// manifest order, reach the adapter untouched — that list *is* what
    /// the layout writer walks, so an order or a container lost here is a
    /// different filesystem scanned.
    #[test]
    fn a_composed_image_carries_the_manifest_config_and_ordered_layers() {
        let manifest: ContentHash = "11".repeat(32).parse().unwrap();
        let config: ContentHash = "22".repeat(32).parse().unwrap();
        let lower: ContentHash = "33".repeat(32).parse().unwrap();
        let upper: ContentHash = "44".repeat(32).parse().unwrap();
        let image = ComposedImage::new(
            manifest.clone(),
            ImageLayout {
                config: config.clone(),
                layers: vec![
                    ImageLayoutLayer {
                        hash: lower.clone(),
                        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                    },
                    ImageLayoutLayer {
                        hash: upper.clone(),
                        media_type: "application/vnd.oci.image.layer.v1.tar+zstd".to_string(),
                    },
                ],
                manifest_media_type: crate::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            },
        );
        assert_eq!(image.manifest(), &manifest);
        assert_eq!(image.config(), &config);
        assert_eq!(
            image.manifest_media_type(),
            crate::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE
        );
        let hashes: Vec<&ContentHash> = image.layers().iter().map(|l| &l.hash).collect();
        assert_eq!(hashes, vec![&lower, &upper]);
        assert!(image.layers()[1].media_type.ends_with("tar+zstd"));
        // The manifest and the config count alongside the layers: each is
        // a storage read and a file in the layout.
        assert_eq!(image.constituent_count(), 4);

        // And the unit says which artifact row it is about without a
        // caller having to match on the shape.
        let unit = ScanUnit::Image(&image);
        assert_eq!(unit.subject_hash(), &manifest);
        let blob = ScanUnit::Blob(&config);
        assert_eq!(blob.subject_hash(), &config);
        assert_ne!(unit, blob);
    }

    /// Every arm, so a new one has to be added here before the
    /// assertions below can be read as covering the enum.
    const EVERY_CAUSE: [NoAnalyzerCause; 6] = [
        NoAnalyzerCause::InertPairing,
        NoAnalyzerCause::RootfsLinksSkipped,
        NoAnalyzerCause::FsEmptyReport,
        NoAnalyzerCause::RootfsEmptyReport,
        NoAnalyzerCause::AllTargetsAbstained,
        NoAnalyzerCause::EmptyCompositionAbstentions,
    ];

    #[test]
    fn no_analyzer_cause_identifiers_are_stable() {
        assert_eq!(
            EVERY_CAUSE.map(|cause| NotAnalysable::NoAnalyzerMatched(cause).as_str()),
            [
                "no_analyzer_matched_inert_pairing",
                "no_analyzer_matched_rootfs_links_skipped",
                "no_analyzer_matched_fs_empty_report",
                "no_analyzer_matched_rootfs_empty_report",
                "no_analyzer_matched_all_targets_abstained",
                "no_analyzer_matched_empty_composition_abstentions",
            ]
        );
    }

    #[test]
    fn abstention_gate_table_is_independent_of_no_analyzer_cause() {
        for (role, constituent) in [
            (CompositionRole::Constituent, true),
            (CompositionRole::Composition, false),
            (CompositionRole::Neither, false),
        ] {
            assert!(!NotAnalysable::NotApplicable.gates_release(role));
            assert_eq!(
                NotAnalysable::UnsupportedContainer.gates_release(role),
                !constituent
            );
            for cause in EVERY_CAUSE {
                assert_eq!(
                    NotAnalysable::NoAnalyzerMatched(cause).gates_release(role),
                    !constituent,
                    "{role:?} {cause:?}"
                );
            }
            assert!(NotAnalysable::UnusableArchive.gates_release(role));
            assert!(NotAnalysable::IncompleteComposition.gates_release(role));
        }
    }

    const EVERY_ABSTENTION: [NotAnalysable; 10] = [
        NotAnalysable::NotApplicable,
        NotAnalysable::UnusableArchive,
        NotAnalysable::UnsupportedContainer,
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::InertPairing),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsLinksSkipped),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::AllTargetsAbstained),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::EmptyCompositionAbstentions),
        NotAnalysable::IncompleteComposition,
    ];

    #[test]
    fn not_analysable_labels_are_distinct_and_snake_case() {
        let all = EVERY_ABSTENTION;
        let mut labels: Vec<&str> = all.iter().map(NotAnalysable::as_str).collect();
        let total = labels.len();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), total, "labels must be distinct: {labels:?}");
        for label in labels {
            assert!(
                label.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{label} must be lowercase snake_case"
            );
        }
    }

    /// Every role for which nothing has moved — which is every role but
    /// a constituent. Over all five abstentions, so "a non-constituent
    /// row is byte-for-byte unchanged" is asserted rather than reasoned
    /// about.
    const UNMOVED: [CompositionRole; 2] = [
        // The composition itself, which carries its own verdict and so
        // has nothing above it for the obligation to move to.
        CompositionRole::Composition,
        // Every row of a format without the composite capability.
        CompositionRole::Neither,
    ];

    /// The split the release gate rests on: only the absence of a
    /// surface is releasable; an unassessed surface still holds.
    ///
    /// Asserted on every role for which nothing has moved, because the
    /// answers below are what every non-constituent row must keep
    /// getting.
    #[test]
    fn only_not_applicable_does_not_gate_release() {
        for role in UNMOVED {
            assert!(!NotAnalysable::NotApplicable.gates_release(role));
            assert!(NotAnalysable::UnusableArchive.gates_release(role));
            assert!(
                NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport)
                    .gates_release(role)
            );
            // An image that was never assembled is an image whose
            // filesystem went unassessed — the one answer that must not
            // be the non-gating one.
            assert!(NotAnalysable::IncompleteComposition.gates_release(role));
            // Asserted again below as a pair with `UnusableArchive`,
            // which is the form that makes the day one of them stops a
            // deliberate edit rather than a line disappearing unnoticed.
            assert!(
                NotAnalysable::UnsupportedContainer.gates_release(role),
                "{role:?}: nothing has moved for this row"
            );
        }
    }

    /// **The pair ADR 0064 D2 splits, asserted together.** On a
    /// constituent, "I have no decoder for this container" does not hold
    /// the layer — the composition decodes it, and the measured case is
    /// `tar+zstd` — while "this archive tripped an extraction bound"
    /// keeps holding it, because that is a statement about the bytes.
    ///
    /// One test over the pair, because either assertion alone is
    /// satisfied by a wrong rule: dropping both would disarm the zip-bomb
    /// refusal, and dropping neither would leave the `tar+zstd` layer
    /// terminal with ADR 0062 withholding every image that binds it — the
    /// defect this moves.
    #[test]
    fn a_constituent_does_not_gate_on_a_missing_decoder_but_does_on_a_hostile_archive() {
        let role = CompositionRole::Constituent;
        assert!(
            !NotAnalysable::UnsupportedContainer.gates_release(role),
            "a missing decoder is a statement about hort, not about the layer; \
             the composition that reads these bytes carries the verdict"
        );
        assert!(
            NotAnalysable::UnusableArchive.gates_release(role),
            "an extraction bound tripped, or an entry that tried to escape the \
             workspace, is about these bytes and holds them wherever their \
             filesystem verdict lives"
        );
    }

    /// **The second pair ADR 0064 D2 splits, asserted the same way.**
    /// "No analyzer claimed anything in this layer" is an *absence* of
    /// analysis, and D2 governs the absence of an assessment exactly as
    /// it governs a finding: nothing here says the layer's bytes are
    /// dangerous, so on a constituent whose composition carries the
    /// filesystem verdict the statement belongs to the composition.
    ///
    /// Paired with the two refusals that must keep holding the same row,
    /// for the same reason the decoder test is a pair: the loosening is
    /// only correct if it is this narrow. `IncompleteComposition` is a
    /// statement about the composition itself — the thing that would
    /// have to inherit the obligation — so moving it would hand the
    /// obligation to the very assessment that did not happen, and
    /// `UnusableArchive` is about the bytes.
    #[test]
    fn a_constituent_does_not_gate_on_an_unmatched_analyzer_but_does_on_the_composition() {
        let role = CompositionRole::Constituent;
        assert!(
            !NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport).gates_release(role),
            "no analyzer claiming this layer is an absence of analysis, not a claim \
             about the bytes; the composition that is assessed carries it"
        );
        assert!(
            NotAnalysable::IncompleteComposition.gates_release(role),
            "an image that was never assembled is the composition's own absent \
             assessment — there is nothing above it for the obligation to move to"
        );
        assert!(
            NotAnalysable::UnusableArchive.gates_release(role),
            "an extraction bound tripped is about these bytes and keeps holding them"
        );
    }

    /// And the cells that moved are the only ones: every variant over
    /// every role.
    ///
    /// Two refusal families state an absence of analysis rather than a
    /// fact about the bytes — a container with no decoder and a tree no
    /// analyzer claimed — and both only stop gating a constituent. Every
    /// cause of the second family has the same answer.
    ///
    /// The exhaustive form is what scopes the loosening. Only a format's
    /// composite capability makes a row a constituent, and ADR 0064 says
    /// of every format without it "not decided here"; the composition or a
    /// non-composing row drifting onto the moved side would hand it a
    /// decision nobody took, and it would do so silently — the refusal
    /// would simply stop holding. The same is true one axis over: a third
    /// abstention joining `MOVED_REFUSALS` would release a layer on a
    /// statement that is about its bytes.
    #[test]
    fn only_absent_analysis_refusals_stop_gating_a_constituent() {
        const EVERY_ROLE: [CompositionRole; 3] = [
            CompositionRole::Constituent,
            CompositionRole::Composition,
            CompositionRole::Neither,
        ];
        /// The abstentions ADR 0064 D2 places with the composition: each
        /// says an assessment is *absent*, neither says anything about the
        /// layer's bytes.
        const MOVED_REFUSALS: [NotAnalysable; 7] = [
            NotAnalysable::UnsupportedContainer,
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::InertPairing),
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsLinksSkipped),
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::AllTargetsAbstained),
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::EmptyCompositionAbstentions),
        ];
        let mut moved = 0usize;
        for refusal in EVERY_ABSTENTION {
            for role in EVERY_ROLE {
                let gates = refusal.gates_release(role);
                let is_moved_cell =
                    MOVED_REFUSALS.contains(&refusal) && role == CompositionRole::Constituent;
                if is_moved_cell {
                    moved += 1;
                    assert!(!gates, "{refusal}: a moved cell must not gate");
                } else if refusal == NotAnalysable::NotApplicable {
                    assert!(!gates, "{refusal} is the absence of a surface everywhere");
                } else {
                    assert!(
                        gates,
                        "{refusal} on {role:?} must gate exactly as it did before \
                         ADR 0064 D2's loosening"
                    );
                }
            }
        }
        assert_eq!(
            moved,
            MOVED_REFUSALS.len(),
            "one cell moved per refusal that states an absence of analysis, and no other"
        );
    }

    /// The two are **distinguishable by value**, which is what makes
    /// them distinguishable in the log line and in the metric label:
    /// both read their text off [`NotAnalysable::as_str`].
    ///
    /// "An archive tripped an extraction bound" and "I have no decoder
    /// for this container" were one value, so an operator could not tell
    /// a zip bomb from a compression format. The pair being unequal is
    /// the whole deliverable; `gates_release` agreeing on both is what
    /// says this unit changed no outcome.
    #[test]
    fn an_undecodable_container_is_not_the_same_value_as_an_unusable_archive() {
        assert_ne!(
            NotAnalysable::UnusableArchive,
            NotAnalysable::UnsupportedContainer
        );
        assert_ne!(
            NotAnalysable::UnusableArchive.as_str(),
            NotAnalysable::UnsupportedContainer.as_str()
        );
        assert_eq!(
            NotAnalysable::UnsupportedContainer.as_str(),
            "unsupported_container"
        );
        assert_eq!(
            NotAnalysable::UnsupportedContainer.to_string(),
            NotAnalysable::UnsupportedContainer.as_str(),
            "the log line and the metric label are the same string"
        );
        assert_eq!(
            NotAnalysable::UnusableArchive.gates_release(CompositionRole::Composition),
            NotAnalysable::UnsupportedContainer.gates_release(CompositionRole::Composition),
            "splitting the reason changed no outcome on its own; what separates \
             the two is the constituent asserted above"
        );
    }

    /// Every [`LayerRole`], for the exhaustive assertions below.
    const EVERY_LAYER_ROLE: [LayerRole; 3] = [
        LayerRole::ImageLayer,
        LayerRole::NotAnImageLayer,
        LayerRole::Unknown,
    ];

    /// **Exactly one** role withholds the root-filesystem
    /// materialisation, and it is the one carrying positive evidence that
    /// these bytes are not a layer.
    ///
    /// Asserted over every value rather than over the interesting one,
    /// because the asymmetry *is* the decision. A role drifting onto the
    /// refusing side takes the layer evidence scan ADR 0064 D2 keeps away
    /// from whatever reaches it — and `LayerRole::Unknown` is the state
    /// every layer of every hosted push is in at the moment its own scan
    /// runs, so that drift would silently withdraw the evidence from the
    /// whole push population.
    #[test]
    fn only_a_positively_declared_non_layer_withholds_the_rootfs_materialisation() {
        let refusing: Vec<LayerRole> = EVERY_LAYER_ROLE
            .into_iter()
            .filter(|role| !role.permits_rootfs_materialisation())
            .collect();
        assert_eq!(
            refusing,
            vec![LayerRole::NotAnImageLayer],
            "an absent or unreadable declaration is not evidence that these bytes \
             are not a layer; only a resolved manifest set that says so is"
        );
    }

    /// Each role labels itself distinctly — a collision would make two
    /// different materialisation decisions indistinguishable in the log
    /// line that explains why a blob got no verdict.
    #[test]
    fn every_layer_role_has_a_distinct_label() {
        let mut labels: Vec<&str> = EVERY_LAYER_ROLE.iter().map(LayerRole::as_str).collect();
        let total = labels.len();
        for label in &labels {
            assert!(
                label.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{label} must be lowercase snake_case"
            );
        }
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), total, "labels must be unique: {labels:?}");
        assert_eq!(
            LayerRole::ImageLayer.to_string(),
            LayerRole::ImageLayer.as_str(),
            "the log line and the label are the same string"
        );
        // `Debug` is what a failing `assert_eq!` over a role prints and
        // what a `ScanTarget`'s own `Debug` carries into a span, so each
        // variant has to render as itself. Asserted rather than assumed
        // because a passing assertion never formats its operands.
        for (role, rendered) in [
            (LayerRole::ImageLayer, "ImageLayer"),
            (LayerRole::NotAnImageLayer, "NotAnImageLayer"),
            (LayerRole::Unknown, "Unknown"),
        ] {
            assert_eq!(format!("{role:?}"), rendered);
        }
    }

    /// Every arm answers `gates_release` and labels itself, with no arm
    /// silently inheriting either. Named separately from the two tests
    /// above because those are about one pair and this is about the
    /// enum: a sixth variant added without an answer fails here.
    #[test]
    fn every_abstention_answers_both_questions() {
        for refusal in EVERY_ABSTENTION {
            let label = refusal.as_str();
            assert!(!label.is_empty(), "{refusal:?} has no label");
            // `gates_release` is an exhaustive match, so this call is
            // what proves the arm was given an answer rather than
            // falling through a wildcard.
            let _ = refusal.gates_release(CompositionRole::Neither);
        }
        assert_eq!(
            EVERY_ABSTENTION
                .iter()
                .filter(|r| !r.gates_release(CompositionRole::Neither))
                .count(),
            1,
            "exactly one arm is the absence of a surface rather than an unassessed one"
        );
    }

    /// **One target's empty report is an absence of analysis, not the
    /// absence of a surface** — and neither is every target of a layout
    /// reporting nothing. A target runs only its own analyzers: a source
    /// distribution's `rootfs` walk reads none of the declarations its
    /// `fs` walk finds advisories in. So both hold a row of its own and
    /// the composition, and move off a constituent exactly as every other
    /// absent analysis does — never the unconditional release
    /// [`NotAnalysable::NotApplicable`] answers.
    #[test]
    fn an_empty_target_report_holds_every_row_but_a_constituent() {
        for cause in [
            NoAnalyzerCause::RootfsEmptyReport,
            NoAnalyzerCause::AllTargetsAbstained,
        ] {
            let why = NotAnalysable::NoAnalyzerMatched(cause);
            assert_ne!(why, NotAnalysable::NotApplicable);
            assert!(why.gates_release(CompositionRole::Neither), "{why}");
            assert!(why.gates_release(CompositionRole::Composition), "{why}");
            assert!(!why.gates_release(CompositionRole::Constituent), "{why}");
        }
    }

    /// The two composite outcomes are distinct values. An assembled
    /// composition that reported nothing and a composition that could not
    /// be assembled are different facts, and a consumer that saw one
    /// value could not tell them apart.
    #[test]
    fn an_unassembled_composition_is_not_the_same_value_as_an_empty_one() {
        assert_ne!(
            NotAnalysable::IncompleteComposition,
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport)
        );
        assert_ne!(
            NotAnalysable::IncompleteComposition,
            NotAnalysable::NotApplicable
        );
    }

    #[test]
    fn not_analysable_display_matches_as_str() {
        assert_eq!(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport).to_string(),
            "no_analyzer_matched_fs_empty_report"
        );
        assert_eq!(NotAnalysable::NotApplicable.to_string(), "not_applicable");
        assert_eq!(
            NotAnalysable::UnusableArchive.to_string(),
            "unusable_archive"
        );
        assert_eq!(
            NotAnalysable::IncompleteComposition.to_string(),
            "incomplete_composition"
        );
    }

    /// The whole point of the enum: a clean verdict and an absent
    /// verdict are different values, not the same empty vector.
    #[test]
    fn clean_verdict_is_not_the_same_value_as_nothing_analysable() {
        let clean = ScanAnalysis::clean();
        assert_eq!(clean, ScanAnalysis::Analysed(Vec::new()));
        assert_ne!(
            clean,
            ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::FsEmptyReport
            ))
        );
        // And there is no finding list to read off the absent verdict.
        match ScanAnalysis::NothingAnalysable(NotAnalysable::UnusableArchive) {
            ScanAnalysis::Analysed(f) => panic!("must not be a verdict: {f:?}"),
            ScanAnalysis::NothingAnalysable(reason) => {
                assert_eq!(reason, NotAnalysable::UnusableArchive);
            }
        }
    }

    #[test]
    fn analysis_debug_is_available_for_diagnostics() {
        let rendered = format!(
            "{:?}",
            ScanAnalysis::NothingAnalysable(NotAnalysable::NotApplicable)
        );
        assert!(rendered.contains("NotApplicable"), "{rendered}");
    }
}
