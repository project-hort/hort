//! Scan-workspace materialisation: putting an artifact's bytes on disk in
//! the shape Trivy's analyzers actually look for.
//!
//! Trivy selects analyzers by **file name, extension and directory
//! layout**, and against a directory target it does not open archives. So
//! handing it a directory containing one opaque blob is handing it
//! nothing: no analyzer claims the file, the report comes back with no
//! `Results`, and an empty finding list is indistinguishable from a clean
//! scan. The layout is only half of it — the **subcommand** decides which
//! analyzers are eligible in the first place, so the two are chosen
//! together below. The materialisation is therefore not a detail of this
//! module — it *is* the scan's evidence.
//!
//! # Materialisation by declared layout
//!
//! How a row's bytes go on disk is **not decided here**. Each format
//! declares it for its own rows as a [`PayloadLayout`]
//! ([`FormatHandler::payload_materialisation`](hort_domain::ports::format_handler::FormatHandler::payload_materialisation)),
//! and the layout travels to this adapter on [`ScanTarget::layout`]. It
//! carries two of the format's facts — the **shape** (one file under a
//! name, an archive unpacked into a tree, or bytes whose container the
//! format cannot name) and the **evidence classes** the bytes are read for
//! — and this module adds the one fact that is Trivy's: which target reads
//! which class.
//!
//! That map is not a free choice. Trivy's coverage matrix
//! (<https://trivy.dev/docs/latest/coverage/language/>) states, per
//! analyzer, which of its four **targets** — Container Image, Filesystem,
//! Rootfs, Repository — runs it, and the split falls almost exactly along
//! the pre-build / post-build line: a **built artifact** (`JAR`/`WAR`/
//! `EAR`/`PAR`, a Python `egg`/`wheel`, a `package.json` under
//! `node_modules`, a cargo-auditable or Go binary) is analysed by **Image
//! and Rootfs only**, while a **pre-build declaration** (`pom.xml`,
//! `package-lock.json`, `requirements.txt`, `poetry.lock`, `uv.lock`,
//! `gradle.lockfile`) is analysed by **Filesystem and Repository only**.
//! Picking the wrong one means the analyzer never runs: the report comes
//! back with no analysed target and the artifact can never get a verdict.
//! So:
//!
//! | evidence class | Trivy target | why |
//! |----------------|--------------|-----|
//! | `Declaration`  | `fs`         | a pre-build declaration is read by the Filesystem and Repository targets only |
//! | `Installed`    | `rootfs`     | built-package metadata is read by the Image and Rootfs targets only |
//!
//! A layout's targets are the union over its classes ([`targets_of`]).
//! `Cargo.lock` is read by all four targets, so a layout declaring only
//! `Installed` would still have it read under `rootfs` — but that is a
//! cover this adapter *may* exploit, never a statement a format makes, and
//! it is not applied: a declaration is read where declarations are read.
//!
//! The shape decides what lands on disk:
//!
//! | shape | on disk |
//! |-------|---------|
//! | `SingleFile { leaf }` | the bytes, unopened, as one file named `leaf` |
//! | `Tree { container, placement: AtRoot }` | the archive extracted into the scan directory |
//! | `Tree { container, placement: Under(dest) }` | the archive extracted, its single root directory stripped, planted at `dest` |
//! | `Opaque` | the container recognised from the leading bytes ([`sniff_container`]); a tar becomes the tree, anything else is not scanned or is refused |
//! | no layout | nothing — no CAS read, no scanner invocation |
//!
//! The compiled-in formats' declarations, and the targets each therefore
//! gets:
//!
//! | row shape (format) | declared layout | evidence | targets |
//! |--------------------|-----------------|----------|---------|
//! | `MavenJar` (maven) | one file keeping its `.jar`/`.war`/`.ear`/`.par` name | `Installed` | `rootfs` |
//! | `MavenPom` (maven) | one file named `pom.xml` | `Declaration` | `fs` |
//! | `NpmTarball` (npm) | gzip-tar under `node_modules/<name>/`, root stripped | `Installed` | `rootfs` |
//! | `CargoCrate` (cargo) | gzip-tar at the root | `Declaration` | `fs` |
//! | `PySdist` (pypi) | gzip-tar at the root | `Declaration`, `Installed` | `fs`, then `rootfs` |
//! | `PyWheel` (pypi) | ZIP at the root | `Installed` | `rootfs` |
//! | `OciBlob` (oci) | opaque | `Installed` | `rootfs`, unless the role says it is not a layer |
//! | `OciManifest` (oci), `Other` | none | — | — |
//!
//! There is a third mode, and it is not in either table because no layout
//! chooses it: an image manifest together with the config and layers its
//! bytes name is materialised as an OCI image layout and scanned with
//! `trivy image --input` (ADR 0064 D1, [`crate::oci_layout`]). That the
//! Container Image target was once written off here — "hort has no
//! container image to scan" — was a derivation, not a decision: hort holds
//! the manifest, the config and every layer, and the manifest bytes name
//! them in order. The material was always present; it was never
//! assembled.
//!
//! Why the compiled-in layouts are what they are is each format's to say,
//! beside its handler. What this module answers for is that the layout it
//! was handed is the one it executes: it adds no name, no directory and no
//! extraction a format did not declare, and when a declaration is one it
//! cannot execute it refuses rather than substituting one it can. Two
//! notes on what the resulting trees offer, which bound what any verdict
//! over them can say:
//!
//! - A **`.crate` file** exposes `<dir>/Cargo.toml` once extracted, plus
//!   `Cargo.lock` when the crate ships one. A manifest declares
//!   dependency *ranges*, not a resolved set, so a library crate yields
//!   package identity and licences but no lockfile to match advisories
//!   against. That is the honest ceiling for the format, not a gap here.
//! - An **OCI layer** is a root filesystem, and its package evidence is
//!   the distro package database (`var/lib/dpkg/status`,
//!   `lib/apk/db/installed`, `var/lib/rpm/*`) plus any language
//!   lockfiles it ships. `trivy rootfs` is the subcommand documented for
//!   exactly that shape
//!   (<https://trivy.dev/latest/docs/target/rootfs/>).
//!
//! **Rows with no layout** — manifests and unclaimed payloads — have no
//! package surface at all. They are not materialised and no scanner is
//! spawned: spawning one would produce an empty report that the caller
//! could only read as "nothing analysed" anyway, at the cost of a process
//! and a CAS read. An image config does have a layout — it is an opaque
//! blob like a layer — and for it that reading has to be *earned*: the
//! blob is recognised as a JSON document or as empty, never inferred from
//! "it did not look like an archive" ([`sniff_container`]).
//!
//! # Several targets, one materialisation
//!
//! A layout whose classes need more than one target is materialised
//! **once**, and every target reads that one tree. The targets run
//! different analyzer sets over identical bytes, so a second extraction
//! would double the CAS read and the disk for nothing — and would let two
//! reports disagree about bytes that are identical by construction. How
//! the targets' reports become the backend's one answer is the adapter's
//! fold (`fold_targets` in the crate root): a verdict from any target is
//! the verdict, with every verdict's findings, and only every target
//! abstaining is no verdict.
//!
//! # A plan this adapter cannot execute is refused, as an error
//!
//! One declaration is representable and not executable here, and it ends
//! in an `Err` — the outcome the orchestrator retries under the scan
//! job's attempt budget and, once that is spent, records as a fail-closed
//! hold — never in a substitute plan:
//!
//! - **A path the containment guard refuses** ([`contained_plan_path`]).
//!   A plan's leaf and placement are joined onto the scan directory, and
//!   only the guard's *return value* is ever joined — never the segment a
//!   format supplied — at both join sites: the single file's
//!   `target_dir.join`, and the relocation's. The domain type a format
//!   builds its paths from already cannot hold an absolute path, a parent
//!   reference or an embedded separator, so the guard is reached only by a
//!   value that broke that type's invariant: a **programming error**, and
//!   reported as one. It is not a fallback name, because a name this
//!   adapter invented would drop exactly what the format's name was for —
//!   a Java archive renamed without its extension reaches no analyzer, and
//!   the empty report that follows reads as an absence of analysis in the
//!   artifact rather than the defect in this adapter it is. And it is not
//!   [`NotAnalysable::UnusableArchive`], because the bytes are not at
//!   fault: that value tells an operator to distrust a payload nothing is
//!   wrong with.
//!
//! # Only a layer is a filesystem
//!
//! The opaque layout's `rootfs` target is scoped by the **declared role**
//! ([`LayerRole`]) and not by the container shape, and that is ADR 0064
//! D6 rather than an optimisation. A package-vulnerability finding is a
//! statement about an installed package tree that runs; a blob no image
//! is composed from has none, so a finding read out of one is "a
//! statement about nothing", and hort produced one only because every
//! tar-shaped blob was materialised as a root filesystem — *"correct for
//! an image layer, a coincidence for anything else"*. An OCI artifact's
//! payload layer (a Helm chart, an SBOM attachment) is the measured case:
//! a gzip-tar, indistinguishable here from a layer, and not a filesystem.
//!
//! The role arrives resolved. Deciding it reads the registry's manifests
//! and their own bytes, which is the application layer's job (the same
//! division ADR 0064 D1 draws for the composition itself: the decision
//! there, the mechanism here), and this adapter has no catalog to ask.
//! What it does with the answer is the whole of this module's part:
//! [`LayerRole::NotAnImageLayer`] stops before the CAS read, and
//! **nothing else does** — [`LayerRole::Unknown`] takes the
//! container-decides path exactly as before, because an absent manifest
//! is not evidence about these bytes and a layer is routinely scanned
//! before the manifest naming it exists.
//!
//! The role is read on an **opaque** layout and on no other. A format that
//! names its container has made a statement about its own bytes, which no
//! other artifact's manifest can revise; the role is the composition's
//! statement about bytes whose row could not say what they are, and the
//! opaque shape is exactly that row.
//!
//! # Fail-closed, not best-effort
//!
//! Nothing here degrades. A payload whose entries trip a bound in
//! [`crate::extract`] yields [`NotAnalysable::UnusableArchive`], and a
//! payload in a container this adapter has no decoder for yields
//! [`NotAnalysable::UnsupportedContainer`] ([`refusal_of`] is the one
//! definition of which is which). Either way no scan runs — never a
//! partially extracted tree. A half-unpacked archive scanned as if it
//! were whole is precisely the false-clean this module exists to
//! eliminate.
//!
//! Cleanup is RAII: the returned [`TempDir`] removes the whole tree on
//! `Drop`, which fires whether the scan succeeded, failed, or panicked.
//! The downloaded archive is written *outside* the directory Trivy is
//! pointed at (and removed once extracted), so the raw payload is never
//! itself a scan target.
//!
//! Bytes are streamed from `StoragePort::get` to disk in fixed-size chunks
//! with a running byte count — no full-artifact RAM buffer — bounded by
//! `max_artifact_size` from [`TrivyConfig`](crate::TrivyConfig).

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use hort_domain::error::{DomainError, DomainResult};
use hort_domain::oci::ImageBudget;
use hort_domain::ports::scanner::{ComposedImage, LayerRole, NotAnalysable, ScanTarget, ScanUnit};
use hort_domain::ports::storage::StoragePort;
use hort_domain::types::{
    ArchiveContainer, ContentHash, PathSegment, PayloadLayout, PayloadShape, Placement,
};
pub(crate) use hort_scanner_claim_trivy::ScanMode;
use hort_scanner_claim_trivy::{targets_of, COMPOSITION_TARGET};
use tempfile::{Builder, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::extract::{extract_tar, extract_zip, ExtractBounds, ExtractError, ExtractStats};
use crate::oci_layout::write_image_layout;

/// Chunk size for the streaming CAS→tempfile copy. 64 KiB is the
/// usual sweet spot for `read`/`write` syscall amortisation without
/// holding a meaningful amount of artifact bytes resident.
const COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Name of the directory inside the workspace that Trivy is pointed at.
/// Kept distinct from the temp-dir root so the downloaded archive can sit
/// beside it without becoming a scan target.
const TARGET_SUBDIR: &str = "target";

/// Name the downloaded archive is written under, beside (never inside)
/// [`TARGET_SUBDIR`].
const DOWNLOAD_FILENAME: &str = "payload.download";

/// Directory an archive that needs relocating is unpacked into first,
/// beside (never inside) [`TARGET_SUBDIR`]. Extracting straight into the
/// scan tree and moving afterwards would leave the pre-move layout
/// visible if the move failed; staging outside it means the scan
/// directory only ever holds the finished shape.
const STAGING_SUBDIR: &str = "staging";

/// Relative file names listed in the "no analysed target" diagnostic.
/// Enough to recognise the shape of a tree (a `package.json` at the
/// wrong depth, an archive that unpacked to one stray file) without
/// turning one log line into a directory dump.
const MAX_LISTED_FILES: usize = 20;

/// Ceiling on directory entries walked while building that listing. A
/// diagnostic must not cost more than the scan it explains, and a
/// refused-but-extracted tree can hold hundreds of thousands of entries.
const MAX_WALKED_ENTRIES: usize = 4096;

/// A materialised scan workspace. Holds the `TempDir` so the caller keeps
/// the tree alive across the Trivy invocation; drop removes it.
#[derive(Debug)]
pub(crate) struct ScanWorkspace {
    /// RAII handle. Drop → directory tree removed.
    #[allow(dead_code)] // held solely for its Drop
    tmp: TempDir,
    /// The directory Trivy is pointed at.
    target_dir: PathBuf,
    /// Symlink and hardlink entries skipped while materialising this
    /// workspace. Zero for a `SingleFile` plan, which extracts nothing.
    skipped_links: usize,
}

impl ScanWorkspace {
    /// The path the Trivy CLI gets pointed at.
    pub(crate) fn dir(&self) -> &Path {
        &self.target_dir
    }

    /// Symlink and hardlink entries skipped while materialising this
    /// workspace — never a refusal, but worth surfacing when the report
    /// comes back with nothing analysed.
    pub(crate) fn skipped_links(&self) -> usize {
        self.skipped_links
    }

    /// The workspace's file names, relative to [`Self::dir`], for the
    /// diagnostic emitted when Trivy reports no analysed target.
    ///
    /// That warning is otherwise unactionable: "no analyzer claimed
    /// anything" and "the tree does not look like what I expected" are
    /// the same log line, and only the second is a bug in this adapter.
    /// The listing is what tells them apart, so it names files (the
    /// things analyzers key on) and is sorted for a stable read.
    ///
    /// Bounded twice — at most [`MAX_LISTED_FILES`] names from at most
    /// [`MAX_WALKED_ENTRIES`] directory entries — because the tree is
    /// attacker-influenced and this is a diagnostic, not evidence. A
    /// truncated listing is marked with a trailing `…`; an unreadable
    /// directory yields whatever was collected before it, since failing
    /// the scan over a failed diagnostic would be backwards.
    pub(crate) async fn listing(&self) -> String {
        let mut names: Vec<String> = Vec::new();
        let mut queue: Vec<PathBuf> = vec![self.target_dir.clone()];
        let mut walked = 0usize;
        let mut truncated = false;

        while let Some(dir) = queue.pop() {
            let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                walked += 1;
                if walked > MAX_WALKED_ENTRIES {
                    truncated = true;
                    break;
                }
                let path = entry.path();
                match entry.file_type().await {
                    Ok(ft) if ft.is_dir() => queue.push(path),
                    // Symlinks are never materialised by the extractor,
                    // so anything that is not a directory here is a
                    // regular file the scanner could have claimed.
                    Ok(_) => {
                        if names.len() >= MAX_LISTED_FILES {
                            truncated = true;
                            break;
                        }
                        let rel = path.strip_prefix(&self.target_dir).unwrap_or(&path);
                        names.push(rel.to_string_lossy().into_owned());
                    }
                    Err(_) => {}
                }
            }
            if truncated {
                break;
            }
        }

        names.sort();
        if truncated {
            names.push("…".to_string());
        }
        names.join(", ")
    }
}

/// Outcome of materialising one [`ScanTarget`].
#[derive(Debug)]
pub(crate) enum Materialised {
    /// The workspace is ready; invoke Trivy once per target in
    /// `targets`, in order, every time against the one `ws.dir()`.
    /// Never empty: a layout declares at least one evidence class, and a
    /// composition has its one target.
    Ready {
        ws: ScanWorkspace,
        targets: Vec<ScanMode>,
    },
    /// No scanner invocation applies. Carries the reason the caller
    /// surfaces as `ScanAnalysis::NothingAnalysable`.
    Nothing(NotAnalysable),
}

/// How one row's bytes are put on disk, paired with the Trivy targets
/// that read that layout — one materialisation, however many targets.
///
/// Derived purely from the declared [`PayloadLayout`] and the layer role
/// ([`plan_for`]), so the whole derivation is unit-testable without
/// storage — and every path a plan carries has already been through the
/// containment guard, so the executor below has nothing left to check
/// and nothing unchecked to join.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    /// Write the bytes, unopened, as one file at `leaf`.
    SingleFile {
        leaf: ContainedPath,
        targets: Vec<ScanMode>,
    },
    /// Extract `container` into the target directory — or, when `under`
    /// is set, into a staging directory first and then into `under`,
    /// stripping the archive's own single root directory on the way.
    Tree {
        container: ArchiveContainer,
        under: Option<ContainedPath>,
        targets: Vec<ScanMode>,
    },
    /// Bytes whose container the format could not name, and which no
    /// manifest declares not to be an image layer: the container decides.
    /// A tar (plain or gzip) becomes the tree `targets` read; anything
    /// else is not layer content, or is refused.
    Sniffed { targets: Vec<ScanMode> },
    /// Opaque bytes hort's own manifests positively declare **not** to be
    /// an image layer — an artifact manifest's payload layer, or a blob
    /// named only as an image config.
    ///
    /// A separate arm from [`Self::NotApplicable`] even though both end
    /// the materialisation the same way, because the two are different
    /// statements and the log line has to be able to tell them apart: a
    /// row with no layout has no package surface *by construction*, while
    /// these bytes may be an archive full of files and simply are not a
    /// root filesystem (ADR 0064 D6 — a package finding read out of one
    /// is "a statement about nothing").
    NotAnImageLayer,
    /// The format declares no layout: nothing a scanner can analyse.
    NotApplicable,
}

impl Plan {
    /// Whether this plan spawns no scanner at all — so the caller skips
    /// the CAS read as well as the invocation.
    ///
    /// The two no-invocation arms are deliberately not one value (see
    /// [`Self::NotAnImageLayer`]), and this is the predicate that keeps
    /// every site reading "is there anything to do?" off one answer
    /// rather than matching the pair by hand.
    fn spawns_nothing(&self) -> bool {
        matches!(self, Self::NotApplicable | Self::NotAnImageLayer)
    }
}

/// A relative path this adapter has checked stays inside whatever
/// directory it is joined onto — the containment guard's **return value**.
///
/// Constructible only through [`contained_plan_path`], and the only path
/// type [`Plan`] holds, so a join in this module can be handed nothing a
/// format supplied directly: what reaches `target_dir.join` is what the
/// guard returned, never what it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContainedPath(PathBuf);

impl ContainedPath {
    fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Why a declared layout cannot be executed by this adapter. Every value
/// is a defect in the declaration rather than a fact about the payload,
/// and surfaces as an `Err` — see the module docs for why neither a
/// fallback nor a payload refusal is the honest answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PlanRefusal {
    /// A path segment the containment guard refused. Reachable only by a
    /// value that broke the domain path type's own invariant.
    UncontainedPath { segment: String },
}

impl std::fmt::Display for PlanRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UncontainedPath { segment } => write!(
                f,
                "the declared layout names a path segment that does not stay inside the scan \
                 workspace: {segment:?}"
            ),
        }
    }
}

/// The containment guard for a path a plan names: every segment must be
/// exactly one plain name — no root, no prefix, no `.` or `..`, no
/// embedded separator of either kind, no NUL — and there must be at least
/// one.
///
/// It **refuses** rather than normalises. `extract.rs`'s guard for archive
/// entry names drops a leading `/` because an absolute member name is the
/// normal shape of an image layer, but a plan path is a statement a format
/// made about where its bytes belong, and re-rooting it would execute a
/// different statement from the one made. Applying a normaliser and then
/// joining the *raw* value is the escape this guard exists to close:
/// `Path::join("/etc/x")` replaces the base. So the caller joins this
/// function's return value and nothing else.
fn contained_plan_path<'s>(
    segments: impl IntoIterator<Item = &'s str>,
) -> Result<ContainedPath, PlanRefusal> {
    let mut path = PathBuf::new();
    for segment in segments {
        let refused = || PlanRefusal::UncontainedPath {
            segment: segment.to_owned(),
        };
        if segment.contains(['\\', '\0']) {
            return Err(refused());
        }
        let mut components = Path::new(segment).components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(name)), None) if name == OsStr::new(segment) => {
                path.push(name);
            }
            _ => return Err(refused()),
        }
    }
    if path.as_os_str().is_empty() {
        return Err(PlanRefusal::UncontainedPath {
            segment: String::new(),
        });
    }
    Ok(ContainedPath(path))
}

/// Decide the materialisation for a single stored object from the layout
/// its format declared and the role hort's manifests give it.
///
/// Takes the layout and the role rather than the whole
/// [`ScanTarget`](hort_domain::ports::scanner::ScanTarget) because the
/// plan is about one blob: a composed image is materialised from its own
/// resolved description (see [`crate::oci_layout`]) and never reaches
/// here.
///
/// `role` is read on an opaque layout and on nothing else, and that is
/// the kind axis of ADR 0064 D6 restated over layouts: an OCI blob is the
/// only row whose format cannot name its container and whose filesystem
/// belongs to a composition, so it is the only row where "is presenting
/// these bytes as a root filesystem a statement about anything?" is a
/// question at all. A layout that names its container is a statement about
/// its own bytes, and the role every other row carries is `Unknown` by
/// construction.
fn plan_for(layout: Option<&PayloadLayout>, role: LayerRole) -> Result<Plan, PlanRefusal> {
    let Some(layout) = layout else {
        return Ok(Plan::NotApplicable);
    };
    // Every target the declared classes need, over the one tree the shape
    // materialises: the classes are read by different analyzer sets, so a
    // target dropped here is a declared surface nothing reads.
    let targets = targets_of(layout.evidence());
    Ok(match layout.shape() {
        PayloadShape::SingleFile { leaf } => Plan::SingleFile {
            leaf: contained_plan_path([leaf.as_str()])?,
            targets,
        },
        PayloadShape::Tree {
            container,
            placement,
        } => Plan::Tree {
            container: *container,
            under: match placement {
                Placement::AtRoot => None,
                Placement::Under(dest) => Some(contained_plan_path(
                    dest.segments().iter().map(PathSegment::as_str),
                )?),
            },
            targets,
        },
        // A layer *is* a root filesystem and only the `rootfs` target
        // reads its OS package database — but that is true of a layer,
        // not of every tar-shaped blob. The role is what separates the
        // two, and it is the manifests' statement rather than the bytes'
        // shape (ADR 0064 D6). A positively-declared non-layer stops
        // here, before the CAS read; an undeclared blob keeps the
        // container-decides path, because an absent manifest is not
        // evidence about these bytes.
        PayloadShape::Opaque => {
            if role.permits_rootfs_materialisation() {
                Plan::Sniffed { targets }
            } else {
                Plan::NotAnImageLayer
            }
        }
    })
}

/// What a blob's leading bytes say its container is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    /// gzip stream — an OCI `tar+gzip` layer.
    Gzip,
    /// Uncompressed tar, identified by the POSIX `ustar` magic.
    Tar,
    /// A compression container this adapter has no decoder for (zstd,
    /// xz, bzip2). Distinguished from "not an archive" because refusing
    /// a layer it *could* have scanned is a gap worth naming in the log,
    /// whereas an image config is simply not layer content.
    UnsupportedCompression(&'static str),
    /// Positively identified as carrying no package surface: an OCI
    /// blob that is a JSON document (the image config, and every
    /// JSON-media-type OCI artifact blob), or a blob with no bytes at
    /// all. Carries the shape for the log line.
    ///
    /// Distinct from [`Self::Unidentified`] because only this arm is a
    /// *completed fact about the artifact*. A JSON document and a blob
    /// of no bytes both exclude a package surface by construction —
    /// there is no tar header, no archive, nothing an analyzer could
    /// have claimed — so there is nothing for a hold to wait on.
    NoPackageSurface(&'static str),
    /// The leading bytes match no container this adapter decodes and no
    /// shape it recognises as carrying nothing. What is inside is
    /// unknown, which is the one answer that must not be read as "no
    /// package surface": a tar without the POSIX magic (a pre-POSIX v7
    /// archive, or one whose header was truncated) is a filesystem this
    /// blob would have been scanned as.
    ///
    /// A statement about the payload's own bytes, not about this
    /// adapter's decoder inventory — the inventory can only be named
    /// for a container that was positively identified, which this one
    /// was not (ADR 0064 D2 draws the line there). So it fails closed
    /// through [`ExtractError::Malformed`] →
    /// [`NotAnalysable::UnusableArchive`].
    Unidentified,
}

/// Classify a blob's container from its leading bytes.
///
/// Sniffing rather than trusting a declared media type is not a shortcut
/// here: an OCI blob row carries `application/octet-stream` whatever role
/// the manifest assigns it, so there is no media type to trust. The
/// `ustar` magic at offset 257 is the POSIX tar identifier.
///
/// **Every arm but the last is a positive identification, and the last
/// one fails closed.** A sniffer's residue is "I do not know what these
/// bytes are", and for an OCI blob the two candidate readings of that —
/// "this is the image config, there is nothing to scan" and "this is a
/// layer in a shape I did not recognise" — have opposite consequences
/// for the release gate. So the non-archive shapes are recognised
/// *positively* (a JSON document, an empty blob) and everything left
/// over is [`Container::Unidentified`]: a pre-POSIX v7 tar carries no
/// magic, and reading it as "no package surface" would release an
/// unassessed root filesystem.
fn sniff_container(head: &[u8]) -> Container {
    const TAR_MAGIC_OFFSET: usize = 257;
    if head.starts_with(&[0x1f, 0x8b]) {
        return Container::Gzip;
    }
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Container::UnsupportedCompression("zstd");
    }
    if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Container::UnsupportedCompression("xz");
    }
    if head.starts_with(b"BZh") {
        return Container::UnsupportedCompression("bzip2");
    }
    if head.len() >= TAR_MAGIC_OFFSET + 5
        && &head[TAR_MAGIC_OFFSET..TAR_MAGIC_OFFSET + 5] == b"ustar"
    {
        return Container::Tar;
    }
    // Zero bytes hold no package surface, and that is provable rather
    // than assumed: there is nothing in them for any analyzer to claim.
    if head.is_empty() {
        return Container::NoPackageSurface("empty");
    }
    // A JSON document — the OCI image config, and the shape every
    // JSON-media-type OCI artifact blob (attestations, SBOM
    // attachments, signature payloads) takes. Leading ASCII whitespace
    // is skipped because JSON permits it; a document behind a byte-order
    // mark is left unidentified, which is the fail-closed side.
    if head
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{' || *b == b'[')
    {
        return Container::NoPackageSurface("json");
    }
    Container::Unidentified
}

/// Materialise `target`'s bytes into a fresh workspace.
///
/// Errors (`DomainError`) are reserved for failures that are **not** a
/// property of the payload: an unreadable CAS stream, a temp-dir the
/// worker cannot create, or an artifact over `max_artifact_size`. A
/// payload the adapter can read but cannot safely open is not an error —
/// it is [`Materialised::Nothing`] with a reason, because the scan axis
/// has a state for "no verdict" and the job queue should not retry a
/// deterministic refusal.
pub(crate) async fn materialise(
    storage: &Arc<dyn StoragePort>,
    target: &ScanTarget<'_>,
    max_artifact_size: u64,
) -> DomainResult<Materialised> {
    match target.unit {
        // A composition is materialised from its own resolved
        // description and from nothing else. Note what the per-blob
        // path below would make of the same row: an image manifest has no
        // declared layout, so its plan is `NotApplicable`, because the
        // manifest's *own* bytes carry no package surface. The
        // composition it names does, and it is a different input.
        ScanUnit::Image(image) => materialise_image(storage, target, image).await,
        ScanUnit::Blob(hash) => materialise_blob(storage, target, hash, max_artifact_size).await,
    }
}

/// Materialise a composed OCI image as an image layout and point
/// `trivy image --input` at it (ADR 0064 D1).
///
/// A refusal takes one of two shapes, and which one it takes is the
/// refusal's own answer to "would running this again help"
/// ([`LayoutRefusal::is_transient`]):
///
/// - **Deterministic** — the image declares more constituents or more
///   bytes than hort will assemble, or a constituent is simply not in
///   CAS. [`Materialised::Nothing`] carrying
///   [`NotAnalysable::IncompleteComposition`], which no assembled
///   composition can produce, so "I could not build the image" never
///   arrives looking like "I built it and it reported nothing". The scan
///   axis has a state for "no verdict" that the job queue will not spin
///   on, and re-running an over-budget image is pure delay.
/// - **Transient** — a stalled storage stream, a failed read, a full
///   scratch disk. An `Err`, because that is the answer the orchestrator
///   already reschedules: a backend that errored may succeed on the next
///   attempt, so it earns the scan job's existing attempt budget. Folding
///   it into the deterministic value instead would turn a momentary
///   infrastructure condition into a permanent-looking absence of
///   assessment.
async fn materialise_image(
    storage: &Arc<dyn StoragePort>,
    target: &ScanTarget<'_>,
    image: &ComposedImage,
) -> DomainResult<Materialised> {
    let tmp = Builder::new()
        .prefix("hort-scan-trivy-image-")
        .tempdir()
        .map_err(|e| {
            DomainError::Invariant(format!(
                "trivy adapter: failed to create temp workspace: {e}"
            ))
        })?;
    let layout_dir = tmp.path().join(TARGET_SUBDIR);
    tokio::fs::create_dir(&layout_dir).await.map_err(|e| {
        DomainError::Invariant(format!(
            "trivy adapter: failed to create image layout directory: {e}"
        ))
    })?;

    let budget = ImageBudget::default_for_composite_scan();
    match write_image_layout(storage, image, &layout_dir, budget).await {
        Ok(stats) => {
            tracing::debug!(
                scanner = "trivy",
                manifest = %image.manifest(),
                layers = image.layers().len(),
                blobs = stats.blobs,
                bytes = stats.bytes,
                "trivy adapter: materialised a composed image layout"
            );
            Ok(Materialised::Ready {
                ws: ScanWorkspace {
                    tmp,
                    target_dir: layout_dir,
                    // Nothing is unpacked on this path, so there is no
                    // archive entry to have skipped.
                    skipped_links: 0,
                },
                targets: vec![COMPOSITION_TARGET],
            })
        }
        Err(refusal) if refusal.is_transient() => {
            // `warn!` and an `Err`: the composition did not fail to
            // exist, the machine failed to produce it, and the two must
            // not land on the same outcome. The orchestrator's
            // backend-error path reschedules under the job's own attempt
            // budget; exhausting it lands back on the deterministic
            // no-verdict below.
            tracing::warn!(
                scanner = "trivy",
                manifest = %image.manifest(),
                format = target.format,
                layers = image.layers().len(),
                reason = %refusal,
                "trivy adapter: could not assemble the composed image for a transient \
                 reason; no composite verdict this attempt"
            );
            Err(DomainError::Invariant(format!(
                "trivy adapter: composing image sha256:{} did not complete: {refusal}",
                image.manifest()
            )))
        }
        Err(refusal) => {
            // `warn!`, not `error!`: the worker is healthy and the
            // composition is held, which is the designed outcome. The
            // refusal names the constituent, which is the actionable
            // part; the artifact id stays on the span.
            tracing::warn!(
                scanner = "trivy",
                manifest = %image.manifest(),
                format = target.format,
                layers = image.layers().len(),
                reason = %refusal,
                "trivy adapter: refusing to assemble the composed image; no composite verdict"
            );
            Ok(Materialised::Nothing(NotAnalysable::IncompleteComposition))
        }
    }
}

/// Materialise one stored object as its format's declared layout — the
/// per-blob path, bounded per artifact by `max_artifact_size`.
async fn materialise_blob(
    storage: &Arc<dyn StoragePort>,
    target: &ScanTarget<'_>,
    content_hash: &ContentHash,
    max_artifact_size: u64,
) -> DomainResult<Materialised> {
    let plan = match plan_for(target.layout, target.layer_role) {
        Ok(plan) => plan,
        Err(refusal) => {
            // `error!`: nothing about the payload or the worker is wrong —
            // a format declared a layout this adapter cannot execute, and
            // only a code change resolves it. Refused before the CAS read,
            // and as an `Err` rather than a substitute plan or a payload
            // refusal (see the module docs): the job's attempt budget
            // bounds the retries and its exhaustion is a fail-closed hold.
            tracing::error!(
                scanner = "trivy",
                kind = target.kind.as_str(),
                format = target.format,
                refusal = %refusal,
                "trivy adapter: the declared layout cannot be executed; no scan will run"
            );
            return Err(DomainError::Invariant(format!("trivy adapter: {refusal}")));
        }
    };
    if plan.spawns_nothing() {
        // No CAS read at all: nothing here will be materialised, so
        // paying a storage round-trip — and, for a non-layer archive, an
        // extraction — to build a tree nothing will analyse is pure cost.
        //
        // `reason` is why the two arms are separate values. "A manifest
        // carries no package surface" and "these bytes are not the root
        // filesystem a package finding would be about" are different
        // facts, and an operator triaging a blob that got no verdict
        // needs to know which one they are looking at.
        let reason = if plan == Plan::NotAnImageLayer {
            "no manifest this registry holds composes an image from these bytes"
        } else {
            "artifact kind carries no analysable surface"
        };
        let layer_role = target.layer_role.as_str();
        tracing::debug!(
            scanner = "trivy",
            kind = target.kind.as_str(),
            layer_role,
            format = target.format,
            reason,
            "trivy adapter: skipping invocation"
        );
        return Ok(Materialised::Nothing(NotAnalysable::NotApplicable));
    }

    let tmp = Builder::new()
        .prefix("hort-scan-trivy-")
        .tempdir()
        .map_err(|e| {
            DomainError::Invariant(format!(
                "trivy adapter: failed to create temp workspace: {e}"
            ))
        })?;
    let target_dir = tmp.path().join(TARGET_SUBDIR);
    tokio::fs::create_dir(&target_dir).await.map_err(|e| {
        DomainError::Invariant(format!(
            "trivy adapter: failed to create scan target directory: {e}"
        ))
    })?;

    match plan {
        Plan::NotApplicable | Plan::NotAnImageLayer => unreachable!("handled above"),
        Plan::SingleFile { leaf, targets } => {
            // The guard's return value, never the format's segment.
            let path = target_dir.join(leaf.as_path());
            stream_to_file(storage, content_hash, &path, max_artifact_size).await?;
            Ok(Materialised::Ready {
                ws: ScanWorkspace {
                    tmp,
                    target_dir,
                    skipped_links: 0,
                },
                targets,
            })
        }
        Plan::Tree { .. } | Plan::Sniffed { .. } => {
            let download = tmp.path().join(DOWNLOAD_FILENAME);
            let size = stream_to_file(storage, content_hash, &download, max_artifact_size).await?;
            let bounds = ExtractBounds::default_for_scan_materialisation();
            let extract_dir = target_dir.clone();
            let staging_dir = tmp.path().join(STAGING_SUBDIR);
            let kind = target.kind;
            let joined = tokio::task::spawn_blocking(move || {
                extract_blocking(&plan, &download, size, &extract_dir, &staging_dir, bounds)
            })
            .await;

            let outcome = match joined {
                Ok(outcome) => outcome,
                // A panicked extraction task is the same fact to an
                // operator as a refused archive: no tree was produced.
                Err(join) => Err(ExtractError::Malformed(format!(
                    "extraction task did not complete: {join}"
                ))),
            };

            match outcome {
                Ok(Some((targets, stats))) => {
                    tracing::debug!(
                        scanner = "trivy",
                        kind = kind.as_str(),
                        entries = stats.entries,
                        bytes = stats.bytes,
                        skipped_links = stats.skipped_links,
                        "trivy adapter: materialised scan workspace"
                    );
                    Ok(Materialised::Ready {
                        ws: ScanWorkspace {
                            tmp,
                            target_dir,
                            skipped_links: stats.skipped_links,
                        },
                        targets,
                    })
                }
                Ok(None) => {
                    tracing::debug!(
                        scanner = "trivy",
                        kind = kind.as_str(),
                        "trivy adapter: blob is not layer content; skipping invocation"
                    );
                    Ok(Materialised::Nothing(NotAnalysable::NotApplicable))
                }
                Err(e) => {
                    let why = refusal_of(&e);
                    // `warn!`, not `error!`: the worker is healthy and the
                    // artifact is held, which is the designed outcome. The
                    // guard that fired is the actionable part; the
                    // artifact id stays on the span.
                    //
                    // `abstention` is on the line because the two
                    // refusals are different facts about different
                    // things and an operator triaging a held artifact
                    // needs to know which one happened — a compression
                    // format hort has no decoder for reads nothing like
                    // a zip bomb, and before the split they were the
                    // same line.
                    tracing::warn!(
                        scanner = "trivy",
                        kind = kind.as_str(),
                        format = target.format,
                        reason = %e,
                        abstention = why.as_str(),
                        "trivy adapter: refusing to materialise archive; no scan will run"
                    );
                    Ok(Materialised::Nothing(why))
                }
            }
        }
    }
}

/// Which abstention one extraction refusal is.
///
/// The **one** definition of the mapping, so the log line's label and
/// the value handed to the orchestrator cannot describe the refusal
/// differently. An exhaustive match rather than a wildcard: a future
/// `ExtractError` variant has to state which side it is on instead of
/// inheriting an answer.
///
/// Both answers gate the artifact today
/// ([`NotAnalysable::gates_release`]). The split says *what the refusal
/// is a statement about*, which is the thing ADR 0064 D2 turns on:
///
/// - [`NotAnalysable::UnsupportedContainer`] — "I have no decoder for
///   this container". The container was positively identified from its
///   own leading bytes and nothing inside it was reached, so this is a
///   fact about this adapter's decoder inventory, not about the
///   payload. The composition decodes `tar+zstd` without difficulty.
/// - [`NotAnalysable::UnusableArchive`] — everything else: a bound the
///   archive tripped, an entry that tried to escape the workspace, an
///   entry name that could not be put to the containment rule, or an
///   archive that could not be read. All statements about the payload's
///   own bytes.
///
/// [`ExtractError::Malformed`] is on the second side even though it
/// covers "could not be read", and that is the deliberate fail-closed
/// choice: the readers behind it (`tar::Archive::entries`,
/// `zip::ZipArchive::new`, a `GzDecoder` handed non-gzip bytes) report
/// a container they have no decoder for and a corrupt archive of a
/// container they do decode with the same error, so the distinction is
/// not available at this point. Guessing would move a real refusal off
/// the gating side.
fn refusal_of(error: &ExtractError) -> NotAnalysable {
    match error {
        ExtractError::UnsupportedContainer { .. } => NotAnalysable::UnsupportedContainer,
        ExtractError::ExtractedBytesCap { .. }
        | ExtractError::CompressionRatioCap { .. }
        | ExtractError::EntryCap { .. }
        | ExtractError::UncontainedPath { .. }
        | ExtractError::UndecodableEntryName { .. }
        | ExtractError::Malformed(_) => NotAnalysable::UnusableArchive,
    }
}

/// The blocking half of extraction.
///
/// `Ok(Some((targets, stats)))` — a tree was produced, scan it under
/// each of `targets`.
/// `Ok(None)` — the payload was positively identified as holding no
/// package surface (an OCI config, an empty blob); no scan applies.
/// `Err` — the archive was refused, which an unidentifiable blob is one
/// case of.
fn extract_blocking(
    plan: &Plan,
    download: &Path,
    size: u64,
    target_dir: &Path,
    staging_dir: &Path,
    bounds: ExtractBounds,
) -> Result<Option<(Vec<ScanMode>, ExtractStats)>, ExtractError> {
    let open = || {
        std::fs::File::open(download)
            .map_err(|e| ExtractError::Malformed(format!("downloaded payload unreadable: {e}")))
    };
    let result = match plan {
        Plan::Tree {
            container,
            under: None,
            targets,
        } => extract_container(*container, open()?, size, target_dir, bounds)
            .map(|stats| Some((targets.clone(), stats))),
        Plan::Tree {
            container,
            under: Some(dest),
            targets,
        } => {
            let file = open()?;
            std::fs::create_dir_all(staging_dir)
                .map_err(|e| ExtractError::Malformed(format!("staging directory: {e}")))?;
            let stats = extract_container(*container, file, size, staging_dir, bounds)?;
            relocate_extracted(staging_dir, target_dir, dest)
                .map(|()| Some((targets.clone(), stats)))
        }
        Plan::Sniffed { targets } => {
            let mut file = open()?;
            let mut head = vec![0u8; 512];
            let read = read_head(&mut file, &mut head)?;
            head.truncate(read);
            match sniff_container(&head) {
                Container::Gzip => {
                    let file = open()?;
                    extract_tar(flate2::read::GzDecoder::new(file), size, target_dir, bounds)
                        .map(|stats| Some((targets.clone(), stats)))
                }
                Container::Tar => {
                    let file = open()?;
                    extract_tar(file, size, target_dir, bounds)
                        .map(|stats| Some((targets.clone(), stats)))
                }
                // A layer this adapter could scan if it could decompress
                // it. Refusing names the gap instead of silently
                // reporting the layer clean — and it names it as a
                // missing decoder rather than as a complaint about the
                // bytes, which is a different fact (ADR 0064 D2).
                Container::UnsupportedCompression(container) => {
                    Err(ExtractError::UnsupportedContainer { container })
                }
                // A shape that was positively identified as holding no
                // package surface — the image config JSON, or a blob
                // with no bytes. Genuinely nothing to assess, not a
                // refusal. The shape is on the line because it is what
                // distinguishes this from the refusal below for whoever
                // is triaging a blob that got no verdict.
                Container::NoPackageSurface(shape) => {
                    tracing::debug!(
                        scanner = "trivy",
                        shape,
                        "trivy adapter: blob carries no package surface by construction"
                    );
                    Ok(None)
                }
                // Bytes this adapter could not identify at all. The one
                // reading that is NOT available here is "no package
                // surface": these bytes may be a root filesystem whose
                // tar header carried no magic, and a scan that never ran
                // over one must not read as a completed fact about the
                // artifact. Refused as a statement about the payload's
                // own bytes, which is the gating side of ADR 0064 D2's
                // line.
                Container::Unidentified => Err(ExtractError::Malformed(
                    "unrecognised blob container: the leading bytes match no archive this \
                     adapter decodes and no shape that excludes a package surface"
                        .to_string(),
                )),
            }
        }
        Plan::SingleFile { .. } | Plan::NotApplicable | Plan::NotAnImageLayer => {
            unreachable!("extraction is only reached for archive plans")
        }
    };
    // The raw payload lives beside the scan directory, never inside it,
    // so Trivy would not have seen it either way — removing it once the
    // tree exists just halves the workspace's peak disk use.
    let _ = std::fs::remove_file(download);
    result
}

/// Extract `file`, packed in `container`, into `dir` through the bounded
/// extractor — the one route either container takes onto disk.
fn extract_container(
    container: ArchiveContainer,
    file: std::fs::File,
    size: u64,
    dir: &Path,
    bounds: ExtractBounds,
) -> Result<ExtractStats, ExtractError> {
    match container {
        ArchiveContainer::GzipTar => {
            extract_tar(flate2::read::GzDecoder::new(file), size, dir, bounds)
        }
        ArchiveContainer::Zip => extract_zip(file, size, dir, bounds),
    }
}

/// Move a staged tree into `target_dir/dest`, stripping the archive's own
/// single root directory.
///
/// A registry tarball wraps its content in one root directory —
/// conventionally `package/` for npm — that is not part of the installed
/// path: `npm install` strips it, and a [`Placement::Under`] declaration
/// states the installed path, `node_modules/<name>/package.json`. Leaving
/// the wrapper in place would put the manifest one level too deep.
///
/// The wrapper is identified structurally (exactly one entry in the
/// staged root, and it is a directory) rather than by name, because the
/// name is archive data. An archive of any other shape is planted whole:
/// guessing which of several roots was meant would be inventing evidence.
///
/// The move is a `rename` within the one temp directory, so it is a
/// single metadata operation rather than a second copy of the tree.
///
/// `dest` is the containment guard's return value — the second of this
/// module's two joins, and like the first it is handed nothing else.
fn relocate_extracted(
    staging_dir: &Path,
    target_dir: &Path,
    dest: &ContainedPath,
) -> Result<(), ExtractError> {
    let source = single_child_directory(staging_dir).unwrap_or_else(|| staging_dir.to_path_buf());
    let full = target_dir.join(dest.as_path());
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ExtractError::Malformed(format!("could not create the package directory: {e}"))
        })?;
    }
    std::fs::rename(&source, &full)
        .map_err(|e| ExtractError::Malformed(format!("could not move the extracted package: {e}")))
}

/// The one child of `dir`, when `dir` holds exactly one entry and that
/// entry is a directory.
fn single_child_directory(dir: &Path) -> Option<PathBuf> {
    let mut entries = std::fs::read_dir(dir).ok()?;
    let first = entries.next()?.ok()?;
    if entries.next().is_some() {
        return None;
    }
    if first.file_type().ok()?.is_dir() {
        Some(first.path())
    } else {
        None
    }
}

/// Read up to `buf.len()` bytes, tolerating a short file.
fn read_head(file: &mut std::fs::File, buf: &mut [u8]) -> Result<usize, ExtractError> {
    use std::io::Read as _;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => {
                return Err(ExtractError::Malformed(format!(
                    "downloaded payload unreadable: {e}"
                )))
            }
        }
    }
    Ok(filled)
}

/// What a bounded CAS→file copy did.
///
/// Two outcomes rather than one `Result`, because over-cap is not an
/// error of the copy: it is a fact about the object, and the two callers
/// turn it into different refusals — a per-artifact
/// `max-artifact-size` rejection on the single-blob path, a whole-image
/// budget refusal on the composition path. Centralising the loop and
/// leaving the verdict to the caller is what keeps one copy of the
/// chunking and the off-by-one and no copies of the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundedCopy {
    /// The whole object was written, in this many bytes.
    Written(u64),
    /// The stream produced more than `cap` bytes. Whatever was written
    /// before the cap tripped is still on disk — the caller owns the
    /// cleanup, and both of them discard the whole workspace rather than
    /// handing a truncated file to a scanner.
    OverCap,
}

/// Streaming, size-capped CAS→file copy.
///
/// Reads the storage stream in [`COPY_CHUNK_BYTES`] chunks with a running
/// `written` total — no full-artifact RAM buffer, so resident memory is
/// `O(COPY_CHUNK_BYTES)` rather than `O(object size)`. The cap check is
/// `written + chunk_len > cap` *before* the chunk is written, so a stream
/// whose length is *exactly* the cap succeeds (the next `read` yields
/// EOF, not an over-cap chunk) while a stream that produces even one byte
/// beyond the cap is refused — this is what distinguishes "hit the cap"
/// from a legitimate at-cap EOF.
///
/// **The read verifies.** `StoragePort::get` is the verified read path
/// (ADR 0003): every adapter wraps its backend stream in a reader that
/// recomputes the SHA-256 and fails at EOF on a mismatch. So a corrupt
/// object surfaces here as an `Err` from `read`, never as a short file
/// the caller cannot tell from a complete one.
pub(crate) async fn copy_capped(
    storage: &Arc<dyn StoragePort>,
    content_hash: &ContentHash,
    path: &Path,
    cap: u64,
) -> DomainResult<BoundedCopy> {
    let mut reader = storage.get(content_hash).await?;
    let mut file = tokio::fs::File::create(path).await.map_err(|e| {
        DomainError::Invariant(format!(
            "trivy adapter: failed to create artifact file: {e}"
        ))
    })?;

    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut written: u64 = 0;
    loop {
        let n = reader.read(&mut buf).await.map_err(|e| {
            DomainError::Invariant(format!("trivy adapter: failed to read storage stream: {e}"))
        })?;
        if n == 0 {
            // EOF — the at-cap object lands here without ever tripping
            // the over-cap branch below.
            break;
        }
        // Cap check *before* writing this chunk. `written + n` cannot
        // wrap: `written <= cap` holds on entry and `n` fits in
        // `usize`/`u64`.
        if written + (n as u64) > cap {
            return Ok(BoundedCopy::OverCap);
        }
        file.write_all(&buf[..n]).await.map_err(|e| {
            DomainError::Invariant(format!(
                "trivy adapter: failed to write artifact bytes: {e}"
            ))
        })?;
        written += n as u64;
    }

    file.flush().await.map_err(|e| {
        DomainError::Invariant(format!("trivy adapter: failed to flush artifact file: {e}"))
    })?;

    Ok(BoundedCopy::Written(written))
}

/// [`copy_capped`] with the single-blob path's verdict on an over-cap
/// object: reject the artifact pre-scan. Returns the number of bytes
/// written, which the ratio cap downstream is measured against.
async fn stream_to_file(
    storage: &Arc<dyn StoragePort>,
    content_hash: &ContentHash,
    path: &Path,
    max_artifact_size: u64,
) -> DomainResult<u64> {
    match copy_capped(storage, content_hash, path, max_artifact_size).await? {
        BoundedCopy::Written(written) => Ok(written),
        BoundedCopy::OverCap => {
            // RAII: the caller's `TempDir` (and the partial file inside
            // it) is removed when it drops on this error path.
            tracing::warn!(
                scanner = "trivy",
                content_hash = %content_hash,
                max_artifact_size,
                "trivy adapter: artifact exceeds max-artifact-size cap; rejecting pre-scan"
            );
            Err(DomainError::Invariant(format!(
                "trivy adapter: artifact exceeds max-artifact-size cap \
                 ({max_artifact_size} bytes); rejected pre-scan to protect the worker"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::extract::UncontainedComponent;

    use std::io::Cursor;
    use std::io::Write as _;

    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::storage::{PutResult, StoragePort};
    use hort_domain::ports::BoxFuture;
    use hort_domain::types::{
        ArtifactCoords, ArtifactKind, ByteRange, CompositionRole, EvidenceClass, EvidenceClasses,
        RelativePath, RowShape,
    };
    use tokio::io::AsyncRead;

    /// What the one test storage stub does when the materialiser calls
    /// `get`. Every other `StoragePort` method is unreachable on this
    /// path, so one impl with a behaviour selector replaces what would
    /// otherwise be three near-identical stubs.
    enum Get {
        /// Yield these bytes.
        Bytes(Vec<u8>),
        /// Fail the read, to assert the error propagates as an error
        /// rather than as a missing verdict.
        NotFound,
        /// Panic — asserts a kind must not cost a CAS read at all.
        Forbidden,
        /// Fail the read with a **backend** error rather than an
        /// absence — the two must not reach the same outcome, since only
        /// one of them can change on a later attempt.
        Broken,
        /// Yield the bytes for every hash **but one**, whose read fails
        /// as an absence; and the same with a **backend** failure.
        ///
        /// One withheld constituent rather than a storage that fails
        /// every read: a composition none of whose constituents is
        /// readable cannot tell "a partial layout was refused" from
        /// "there was nothing to assemble at all", so a change that let
        /// a partial layout out as assembled would leave such a test
        /// passing.
        AllButAbsent(Vec<u8>, ContentHash),
        /// See [`Get::AllButAbsent`].
        AllButBroken(Vec<u8>, ContentHash),
    }

    struct StubStorage(Get);

    impl StoragePort for StubStorage {
        fn put(
            &self,
            _stream: Box<dyn AsyncRead + Send + Unpin>,
        ) -> BoxFuture<'_, DomainResult<PutResult>> {
            Box::pin(async { unreachable!("test stub") })
        }
        fn get(
            &self,
            hash: &ContentHash,
        ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
            enum Served {
                Bytes(Vec<u8>),
                Absent,
                Broken,
            }
            let served = match &self.0 {
                Get::Bytes(b) => Served::Bytes(b.clone()),
                Get::NotFound => Served::Absent,
                Get::Broken => Served::Broken,
                Get::Forbidden => panic!("this artifact kind must not cost a CAS read"),
                Get::AllButAbsent(b, withheld) => {
                    if hash == withheld {
                        Served::Absent
                    } else {
                        Served::Bytes(b.clone())
                    }
                }
                Get::AllButBroken(b, withheld) => {
                    if hash == withheld {
                        Served::Broken
                    } else {
                        Served::Bytes(b.clone())
                    }
                }
            };
            Box::pin(async move {
                match served {
                    Served::Bytes(b) => {
                        let r: Box<dyn AsyncRead + Send + Unpin> = Box::new(Cursor::new(b));
                        Ok(r)
                    }
                    Served::Absent => Err(DomainError::NotFound {
                        entity: "content",
                        id: "x".into(),
                    }),
                    Served::Broken => Err(DomainError::Invariant(
                        "object store returned 503".to_string(),
                    )),
                }
            })
        }
        fn get_range(
            &self,
            _hash: &ContentHash,
            _range: ByteRange,
        ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
            Box::pin(async { unreachable!("test stub") })
        }
        fn exists(&self, _hash: &ContentHash) -> BoxFuture<'_, DomainResult<bool>> {
            Box::pin(async { unreachable!("test stub") })
        }
        fn size_of(&self, _hash: &ContentHash) -> BoxFuture<'_, DomainResult<u64>> {
            Box::pin(async { unreachable!("test stub") })
        }
    }

    fn sample_hash() -> ContentHash {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap()
    }

    fn coords(name: &str, version: Option<&str>, path: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.to_string(),
            name_as_published: name.to_string(),
            version: version.map(str::to_string),
            path: path.to_string(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::Value::Null,
        }
    }

    /// A one-layer composition, for the refusal tests — the digests are
    /// synthetic because no read ever succeeds in them.
    fn sample_composed_image() -> ComposedImage {
        use hort_domain::oci::{ImageLayout, ImageLayoutLayer, OCI_IMAGE_MANIFEST_MEDIA_TYPE};
        ComposedImage::new(
            sample_hash(),
            ImageLayout {
                config: sample_hash(),
                layers: vec![ImageLayoutLayer {
                    hash: sample_hash(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                }],
                manifest_media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            },
        )
    }

    /// A two-layer composition whose four constituents have **distinct**
    /// digests, so a storage stub can withhold exactly one of them.
    /// [`sample_composed_image`] deliberately reuses one hash throughout,
    /// which is what makes it useless for that.
    fn distinct_composed_image() -> ComposedImage {
        use hort_domain::oci::{ImageLayout, ImageLayoutLayer, OCI_IMAGE_MANIFEST_MEDIA_TYPE};
        let digest = |seed: char| -> ContentHash {
            std::iter::repeat_n(seed, 64)
                .collect::<String>()
                .parse()
                .expect("synthetic sha256")
        };
        ComposedImage::new(
            digest('a'),
            ImageLayout {
                config: digest('c'),
                layers: vec![
                    ImageLayoutLayer {
                        hash: digest('1'),
                        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                    },
                    ImageLayoutLayer {
                        hash: digest('2'),
                        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                    },
                ],
                manifest_media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            },
        )
    }

    /// [`distinct_composed_image`]'s last layer — the one constituent the
    /// composition-refusal pins withhold, so what is refused is a layout
    /// that was already most of the way written.
    fn last_layer_of_distinct_image() -> ContentHash {
        std::iter::repeat_n('2', 64)
            .collect::<String>()
            .parse()
            .expect("synthetic sha256")
    }

    fn storage_of(bytes: Vec<u8>) -> Arc<dyn StoragePort> {
        Arc::new(StubStorage(Get::Bytes(bytes)))
    }

    /// Build a gzip-tar from `(name, body)` pairs.
    ///
    /// The entry name is written straight into the header field rather
    /// than through `Header::set_path`, which refuses `..` — sensible for
    /// an archive writer, and exactly why it cannot build the hostile
    /// fixture the containment guard exists to refuse.
    fn gzip_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            let bytes = name.as_bytes();
            let field = &mut header.as_old_mut().name;
            field.fill(0);
            field[..bytes.len()].copy_from_slice(bytes);
            header.set_cksum();
            builder.append(&header, *body).expect("append");
        }
        let tar = builder.into_inner().expect("finish tar");
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar).expect("gz write");
        enc.finish().expect("gz finish")
    }

    /// Build a gzip-tar from `(path, entry_type, body_or_link_target)`
    /// triples. A link entry carries its target in the third element and
    /// no body, mirroring `extract`'s own test builder.
    fn gzip_tar_typed(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, body) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(*kind);
            header.set_mode(0o644);
            let is_link = *kind == tar::EntryType::Symlink || *kind == tar::EntryType::Link;
            let payload: &[u8] = if is_link { &[] } else { body };
            header.set_size(payload.len() as u64);
            if is_link {
                header
                    .set_link_name(std::str::from_utf8(body).expect("link name is utf-8"))
                    .expect("set_link_name");
            }
            header.set_path(path).expect("set_path");
            header.set_cksum();
            builder.append(&header, payload).expect("append");
        }
        let tar = builder.into_inner().expect("finish tar");
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar).expect("gz write");
        enc.finish().expect("gz finish")
    }

    /// Build a plain (uncompressed) tar from `(name, body)` pairs.
    fn plain_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_path(name).expect("set_path");
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, *body).expect("append");
        }
        builder.into_inner().expect("finish tar")
    }

    /// Build a **pre-POSIX v7** tar: a well-formed tar whose header
    /// carries no `ustar` magic, which is what a v7 archive looks like
    /// and what GNU tar still emits under `--format=v7`. The `tar` crate
    /// has no v7 writer, so the magic/version field (offset 257, 8
    /// bytes) is zeroed and the header checksum recomputed over the
    /// result — the archive stays readable by any tar reader.
    fn v7_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = plain_tar(entries);
        let mut offset = 0usize;
        while offset + 512 <= out.len() {
            // A header block whose name field is all-NUL is the
            // end-of-archive padding, not a header.
            if out[offset..offset + 100].iter().all(|b| *b == 0) {
                break;
            }
            out[offset + 257..offset + 265].fill(0);
            // The checksum field (offset 148, 8 bytes) is the octal sum
            // of every header byte with the field itself read as spaces.
            out[offset + 148..offset + 156].fill(b' ');
            let sum: u32 = out[offset..offset + 512]
                .iter()
                .map(|b| u32::from(*b))
                .sum();
            let encoded = format!("{sum:06o}\0 ");
            out[offset + 148..offset + 156].copy_from_slice(encoded.as_bytes());
            let size = entries
                .iter()
                .find(|(name, _)| out[offset..offset + 100].starts_with(name.as_bytes()))
                .map_or(0, |(_, body)| body.len());
            offset += 512 + size.div_ceil(512) * 512;
        }
        out
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let cursor = Cursor::new(&mut buf);
            let mut zw = zip::ZipWriter::new(cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, body) in entries {
                zw.start_file(*name, opts).expect("start_file");
                zw.write_all(body).expect("write_all");
            }
            zw.finish().expect("finish");
        }
        buf
    }

    /// The compiled-in format whose handler gives a row the shape `kind`.
    ///
    /// Exhaustive with no wildcard arm, so a new shape has to name the
    /// format that produces it before these tests compile. `Other` is
    /// produced by every format; Maven's sidecars stand for it.
    fn format_of(kind: ArtifactKind) -> &'static str {
        match kind {
            ArtifactKind::MavenJar | ArtifactKind::MavenPom | ArtifactKind::Other => "maven",
            ArtifactKind::NpmTarball => "npm",
            ArtifactKind::CargoCrate => "cargo",
            ArtifactKind::PyWheel | ArtifactKind::PySdist => "pypi",
            ArtifactKind::OciBlob | ArtifactKind::OciManifest => "oci",
        }
    }

    /// The layout the **registered handler** declares for a row of shape
    /// `kind` at `coords` — never one written down here, so every test
    /// below exercises the declaration production executes.
    fn declared_layout(kind: ArtifactKind, coords: &ArtifactCoords) -> Option<PayloadLayout> {
        let handlers = hort_formats::compiled_in_format_handlers();
        let handler = handlers
            .get(format_of(kind))
            .expect("every shape's format is compiled in");
        let mut row = hort_formats::test_support::artifact_row_at(&coords.path);
        row.name.clone_from(&coords.name);
        row.name_as_published.clone_from(&coords.name_as_published);
        row.version.clone_from(&coords.version);
        hort_domain::ports::format_handler::payload_layout_of(handler.as_ref(), kind, &row)
    }

    /// Materialise `bytes` as `layout` under `role` and return the
    /// outcome. `kind` rides along for attribution only, as it does in
    /// production.
    async fn materialise_layout_as(
        kind: ArtifactKind,
        layout: Option<&PayloadLayout>,
        bytes: Vec<u8>,
        role: LayerRole,
    ) -> DomainResult<Materialised> {
        let storage = storage_of(bytes);
        let hash = sample_hash();
        let c = coords("attribution", None, "attribution");
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: format_of(kind),
            coords: &c,
            kind,
            layout,
            layer_role: role,
        };
        materialise(&storage, &target, u64::MAX).await
    }

    /// Materialise `bytes` for a row of shape `kind` at `coords`, as its
    /// format declares it, under `role`.
    async fn materialise_kind_as(
        kind: ArtifactKind,
        coords: &ArtifactCoords,
        bytes: Vec<u8>,
        role: LayerRole,
    ) -> DomainResult<Materialised> {
        let layout = declared_layout(kind, coords);
        materialise_layout_as(kind, layout.as_ref(), bytes, role).await
    }

    /// Materialise `bytes` for `kind` and return the outcome.
    ///
    /// [`LayerRole::Unknown`] is the role every non-OCI kind carries and
    /// the role a freshly-pushed OCI layer carries, so it is the right
    /// default for every test whose subject is not the role itself.
    async fn materialise_kind(
        kind: ArtifactKind,
        coords: &ArtifactCoords,
        bytes: Vec<u8>,
    ) -> DomainResult<Materialised> {
        materialise_kind_as(kind, coords, bytes, LayerRole::Unknown).await
    }

    fn expect_ready(m: Materialised) -> (ScanWorkspace, Vec<ScanMode>) {
        match m {
            Materialised::Ready { ws, targets } => (ws, targets),
            Materialised::Nothing(reason) => {
                panic!("expected a materialised workspace, got Nothing({reason})")
            }
        }
    }

    fn expect_nothing(m: &Materialised) -> NotAnalysable {
        match m {
            Materialised::Nothing(reason) => *reason,
            Materialised::Ready { .. } => panic!("expected Nothing, got a workspace"),
        }
    }

    // -- plan derivation (pure) ----------------------------------------

    /// A plan path, as the guard would return it.
    fn contained(path: &str) -> ContainedPath {
        contained_plan_path(path.split('/')).expect("a contained test path")
    }

    /// The plan the registered handler's declaration yields for a row of
    /// shape `kind` at `c` under `role`.
    fn declared_plan(kind: ArtifactKind, c: &ArtifactCoords, role: LayerRole) -> Plan {
        plan_for(declared_layout(kind, c).as_ref(), role).expect("an executable declaration")
    }

    /// **Behaviour preservation, per row shape.** Every compiled-in
    /// format's declaration, taken from its registered handler, yields
    /// exactly the plan this adapter used to choose for that shape itself:
    /// the same file name, the same extraction, the same placement and the
    /// same subcommand. The `Tree` arms are what the old per-container
    /// arms were (`GzipTar`, `Zip`, and the relocated gzip-tar), and the
    /// sniffed arm is what the old OCI-blob arm was. The one row whose
    /// targets grew is the sdist, whose format now declares both of the
    /// classes it is read for.
    #[test]
    fn each_compiled_in_declaration_plans_what_this_adapter_used_to_choose() {
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        let pom = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.pom");
        let unknown = LayerRole::Unknown;
        assert_eq!(
            declared_plan(ArtifactKind::MavenJar, &c, unknown),
            Plan::SingleFile {
                leaf: contained("a-1.0.jar"),
                targets: vec![ScanMode::Rootfs],
            }
        );
        assert_eq!(
            declared_plan(ArtifactKind::MavenPom, &pom, unknown),
            Plan::SingleFile {
                leaf: contained("pom.xml"),
                targets: vec![ScanMode::Fs],
            }
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::NpmTarball,
                &coords("lodash", Some("4.17.21"), "lodash/-/lodash-4.17.21.tgz"),
                unknown
            ),
            Plan::Tree {
                container: ArchiveContainer::GzipTar,
                under: Some(contained("node_modules/lodash")),
                targets: vec![ScanMode::Rootfs],
            }
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::CargoCrate,
                &coords(
                    "tokio",
                    Some("1.35.1"),
                    "crates/tokio/1.35.1/tokio-1.35.1.crate"
                ),
                unknown
            ),
            Plan::Tree {
                container: ArchiveContainer::GzipTar,
                under: None,
                targets: vec![ScanMode::Fs],
            }
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::PySdist,
                &coords(
                    "urllib3",
                    Some("1.26.4"),
                    "simple/urllib3/urllib3-1.26.4.tar.gz"
                ),
                unknown
            ),
            Plan::Tree {
                container: ArchiveContainer::GzipTar,
                under: None,
                targets: vec![ScanMode::Fs, ScanMode::Rootfs],
            },
            "a source distribution is read for its declarations and for its built \
             metadata, over the one extracted tree"
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::PyWheel,
                &coords(
                    "urllib3",
                    Some("1.26.4"),
                    "simple/urllib3/urllib3-1.26.4-py2.py3-none-any.whl"
                ),
                unknown
            ),
            Plan::Tree {
                container: ArchiveContainer::Zip,
                under: None,
                targets: vec![ScanMode::Rootfs],
            }
        );
        // The OCI blob is the one row whose plan reads the role as well
        // as the layout (ADR 0064 D6): a declared image layer and a blob
        // nothing has spoken about both take the container-decides path,
        // and only a positively-declared non-layer stops.
        let blob = coords("library/nginx", None, "blobs/sha256:aa");
        for role in [LayerRole::ImageLayer, LayerRole::Unknown] {
            assert_eq!(
                declared_plan(ArtifactKind::OciBlob, &blob, role),
                Plan::Sniffed {
                    targets: vec![ScanMode::Rootfs]
                },
                "{role}: an absent declaration is not evidence that these bytes are \
                 not a layer"
            );
        }
        assert_eq!(
            declared_plan(ArtifactKind::OciBlob, &blob, LayerRole::NotAnImageLayer),
            Plan::NotAnImageLayer
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::OciManifest,
                &coords("library/nginx", None, "manifests/sha256:aa"),
                unknown
            ),
            Plan::NotApplicable
        );
        assert_eq!(
            declared_plan(
                ArtifactKind::Other,
                &coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar.sha1"),
                unknown
            ),
            Plan::NotApplicable
        );
    }

    /// **Each compiled-in layout's targets are the ones the coverage
    /// matrix assigns what its row is read for** — post-build artifacts to
    /// `rootfs`, pre-build declarations to `fs`, and a source distribution,
    /// which carries both, to both. Taken under the role that asks nothing
    /// of the registry, because the targets are a property of what the
    /// bytes are read for and the role decides only whether the scan
    /// happens at all.
    #[test]
    fn every_compiled_in_layout_needs_the_targets_its_evidence_names() {
        let rootfs: &[ScanMode] = &[ScanMode::Rootfs];
        let fs: &[ScanMode] = &[ScanMode::Fs];
        for (kind, c, expected) in [
            // Post-build artifacts: Image and Rootfs targets only.
            (
                ArtifactKind::MavenJar,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar"),
                rootfs,
            ),
            (
                ArtifactKind::PyWheel,
                coords("p", Some("1.0"), "simple/p/p-1.0-py3-none-any.whl"),
                rootfs,
            ),
            (
                ArtifactKind::NpmTarball,
                coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz"),
                rootfs,
            ),
            (
                ArtifactKind::OciBlob,
                coords("library/nginx", None, "blobs/sha256:aa"),
                rootfs,
            ),
            // Pre-build declarations: Filesystem and Repository targets.
            (
                ArtifactKind::MavenPom,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.pom"),
                fs,
            ),
            (
                ArtifactKind::CargoCrate,
                coords("c", Some("1.0.0"), "crates/c/1.0.0/c-1.0.0.crate"),
                fs,
            ),
            // Both: the declarations a source tree keeps, and the egg
            // metadata a setuptools build writes beside them.
            (
                ArtifactKind::PySdist,
                coords("p", Some("1.0"), "simple/p/p-1.0.tar.gz"),
                &[ScanMode::Fs, ScanMode::Rootfs],
            ),
        ] {
            let layout = declared_layout(kind, &c).expect("each of the seven declares a layout");
            assert_eq!(targets_of(layout.evidence()), expected, "{kind}");
        }
        // And the two shapes with no surface declare no layout at all.
        for (kind, c) in [
            (
                ArtifactKind::OciManifest,
                coords("library/nginx", None, "manifests/sha256:aa"),
            ),
            (
                ArtifactKind::Other,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar.sha1"),
            ),
        ] {
            assert_eq!(declared_layout(kind, &c), None, "{kind}");
        }
    }

    /// **Criterion 9, at the plan** — the role is read on an opaque layout
    /// and on nothing else.
    ///
    /// Asserted over every compiled-in layout under every role rather than
    /// over the interesting pair, because the scoping is the claim: ADR
    /// 0064 decides the OCI image and says of every other format "not
    /// decided here", so a layout that started reading the role would take
    /// a decision nobody took — and it would do so silently, since the
    /// materialisation would simply stop happening.
    #[test]
    fn only_an_opaque_layout_depends_on_the_layer_role() {
        for (kind, c) in [
            (
                ArtifactKind::MavenJar,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar"),
            ),
            (
                ArtifactKind::MavenPom,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.pom"),
            ),
            (
                ArtifactKind::NpmTarball,
                coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz"),
            ),
            (
                ArtifactKind::CargoCrate,
                coords("c", Some("1.0.0"), "crates/c/1.0.0/c-1.0.0.crate"),
            ),
            (
                ArtifactKind::PySdist,
                coords("p", Some("1.0"), "simple/p/p-1.0.tar.gz"),
            ),
            (
                ArtifactKind::PyWheel,
                coords("p", Some("1.0"), "simple/p/p-1.0-py3-none-any.whl"),
            ),
            (
                ArtifactKind::OciManifest,
                coords("library/nginx", None, "manifests/sha256:aa"),
            ),
            (
                ArtifactKind::Other,
                coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar.sha1"),
            ),
        ] {
            let baseline = declared_plan(kind, &c, LayerRole::Unknown);
            for role in [LayerRole::ImageLayer, LayerRole::NotAnImageLayer] {
                assert_eq!(
                    declared_plan(kind, &c, role),
                    baseline,
                    "{kind} must not read the layer role: ADR 0064 scopes the \
                     composition to the OCI image"
                );
            }
        }
        let blob = coords("library/nginx", None, "blobs/sha256:aa");
        assert_ne!(
            declared_plan(ArtifactKind::OciBlob, &blob, LayerRole::NotAnImageLayer),
            declared_plan(ArtifactKind::OciBlob, &blob, LayerRole::Unknown),
            "the opaque layout is the one the role decides, so the two must differ \
             here or the sweep above is vacuous"
        );
    }

    /// A layout whose classes need two targets plans **both**, over one
    /// materialisation, rather than being narrowed to one of them: picking
    /// a target would drop the other class's evidence without a word, and
    /// the two read different halves of the same bytes.
    #[test]
    fn a_layout_needing_several_targets_plans_all_of_them_over_one_tree() {
        let both = EvidenceClasses::only(EvidenceClass::Installed).with(EvidenceClass::Declaration);
        let layout = PayloadLayout::new(
            PayloadShape::Tree {
                container: ArchiveContainer::GzipTar,
                placement: Placement::AtRoot,
            },
            both,
        );
        for role in [
            LayerRole::Unknown,
            LayerRole::ImageLayer,
            LayerRole::NotAnImageLayer,
        ] {
            assert_eq!(
                plan_for(Some(&layout), role),
                Ok(Plan::Tree {
                    container: ArchiveContainer::GzipTar,
                    under: None,
                    targets: vec![ScanMode::Fs, ScanMode::Rootfs],
                })
            );
        }
    }

    /// **The claim and the plan are one answer.** Every layout a row can
    /// carry — every shape, under every evidence set — is claimed by this
    /// adapter's leaf exactly when this module has a plan for it that
    /// spawns a scanner. So the orchestrator, which asks the claim before
    /// spending an invocation, neither skips a row this adapter would have
    /// verdicted nor invokes it on one whose plan it refuses.
    ///
    /// Taken under the layer role that asks nothing of the registry: a
    /// declared non-layer is a fact about one blob that no shape carries,
    /// and it ends in an abstention from a real run.
    #[test]
    fn a_shape_is_claimed_exactly_when_it_has_a_plan_that_scans() {
        let dest =
            RelativePath::new(vec![PathSegment::literal("node_modules")]).expect("one segment");
        let mut shapes = vec![
            PayloadShape::SingleFile {
                leaf: PathSegment::literal("a-1.0.jar"),
            },
            PayloadShape::Opaque,
        ];
        for container in [ArchiveContainer::GzipTar, ArchiveContainer::Zip] {
            for placement in [Placement::AtRoot, Placement::Under(dest.clone())] {
                shapes.push(PayloadShape::Tree {
                    container,
                    placement,
                });
            }
        }
        let declaration = EvidenceClasses::only(EvidenceClass::Declaration);
        let installed = EvidenceClasses::only(EvidenceClass::Installed);
        for shape in shapes {
            for evidence in [
                declaration,
                installed,
                installed.with(EvidenceClass::Declaration),
            ] {
                let layout = PayloadLayout::new(shape.clone(), evidence);
                let scans = plan_for(Some(&layout), LayerRole::Unknown)
                    .is_ok_and(|plan| !plan.spawns_nothing());
                for role in [CompositionRole::Constituent, CompositionRole::Neither] {
                    assert_eq!(
                        hort_scanner_claim_trivy::produces_verdict_for(&RowShape::new(
                            role,
                            Some(&layout)
                        )),
                        scans,
                        "{role:?} {layout:?}"
                    );
                }
            }
        }
        // And a row with no layout: no plan scans it, nothing claims it.
        assert!(plan_for(None, LayerRole::Unknown)
            .expect("no layout is a plan")
            .spawns_nothing());
        for role in [CompositionRole::Constituent, CompositionRole::Neither] {
            assert!(!hort_scanner_claim_trivy::produces_verdict_for(
                &RowShape::new(role, None)
            ));
        }
    }

    /// **A layout needing several targets is executed, not refused** —
    /// once. The opaque shape, whose container the bytes decide, is the
    /// one no compiled-in format pairs with two classes, so it is the one
    /// asserted here: one CAS read, one extracted tree, both targets.
    #[tokio::test]
    async fn an_opaque_layout_needing_two_targets_is_materialised_once_for_both() {
        let layout = PayloadLayout::new(
            PayloadShape::Opaque,
            EvidenceClasses::only(EvidenceClass::Declaration).with(EvidenceClass::Installed),
        );
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::Bytes(gzip_tar(&[(
            "srv/requirements.txt",
            b"jinja2==2.10\n",
        )]))));
        let hash = sample_hash();
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: "oci",
            coords: &c,
            kind: ArtifactKind::OciBlob,
            layout: Some(&layout),
            layer_role: LayerRole::Unknown,
        };
        let m = materialise(&storage, &target, u64::MAX)
            .await
            .expect("a two-target layout is a plan this adapter executes");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Fs, ScanMode::Rootfs]);
        assert!(ws.dir().join("srv/requirements.txt").exists());
    }

    /// **The containment guard refuses — never normalises — every segment
    /// that would not stay where it is joined.** This is the refusal F5
    /// is about, reached at the guard's own entry: the domain path type a
    /// format builds from cannot hold any of these values, so a plan can
    /// carry one only through a broken invariant, which is why the
    /// caller reports it as a programming error rather than a fallback.
    #[test]
    fn the_containment_guard_refuses_every_segment_that_would_escape() {
        for segments in [
            vec!["/etc", "x"], // `Path::join` replaces the base
            vec!["/etc/x"],    // the measured escape, as one segment
            vec![".."],        // the parent
            vec!["a", ".."],   // the parent, after a name
            vec!["."],         // the directory itself
            vec![""],          // likewise
            vec!["a/b"],       // two components spelled as one
            vec!["a/"],        // a name with a separator on it
            vec!["./a"],       // a relative-path token in front of one
            vec!["a\\b"],      // a separator on another platform
            vec!["a\0b"],      // truncates at the system call
            vec![],            // no path at all
        ] {
            let refused = contained_plan_path(segments.iter().copied());
            assert!(
                matches!(refused, Err(PlanRefusal::UncontainedPath { .. })),
                "{segments:?} must be refused, got {refused:?}"
            );
        }
        assert_eq!(
            contained_plan_path(["..", "x"]),
            Err(PlanRefusal::UncontainedPath {
                segment: "..".to_string()
            }),
            "the refusal names the segment that failed"
        );
    }

    /// What the guard returns is the path both join sites join, and it is
    /// the plan's own names, in order, below the root.
    #[test]
    fn the_containment_guard_returns_the_path_both_joins_use() {
        let path = contained_plan_path(["node_modules", "@types", "node"]).expect("contained");
        assert_eq!(path.as_path(), Path::new("node_modules/@types/node"));
        let root = Path::new("/workspace/target");
        assert_eq!(
            root.join(path.as_path()),
            Path::new("/workspace/target/node_modules/@types/node")
        );
        assert_eq!(
            contained_plan_path(["log4j-core-2.14.1.jar"])
                .expect("contained")
                .as_path(),
            Path::new("log4j-core-2.14.1.jar")
        );
    }

    #[test]
    fn a_plan_refusal_says_what_was_refused() {
        let path = PlanRefusal::UncontainedPath {
            segment: "../x".to_string(),
        }
        .to_string();
        assert!(path.contains("\"../x\""), "{path}");
    }

    #[test]
    fn scan_mode_maps_to_the_documented_subcommands() {
        assert_eq!(ScanMode::Fs.subcommand(), "fs");
        assert_eq!(ScanMode::Rootfs.subcommand(), "rootfs");
    }

    // -- container sniffing (pure) -------------------------------------

    #[test]
    fn sniff_recognises_gzip_and_the_unsupported_compressors() {
        assert_eq!(sniff_container(&[0x1f, 0x8b, 0x08]), Container::Gzip);
        assert_eq!(
            sniff_container(&[0x28, 0xb5, 0x2f, 0xfd, 0x00]),
            Container::UnsupportedCompression("zstd")
        );
        assert_eq!(
            sniff_container(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]),
            Container::UnsupportedCompression("xz")
        );
        assert_eq!(
            sniff_container(b"BZh9something"),
            Container::UnsupportedCompression("bzip2")
        );
    }

    #[test]
    fn sniff_recognises_a_posix_tar_by_its_magic() {
        let tar = plain_tar(&[("etc/hostname", b"host")]);
        assert_eq!(sniff_container(&tar), Container::Tar);
    }

    /// The two shapes a blob may be read as holding no package surface,
    /// and the fact that both are *positive* identifications.
    #[test]
    fn sniff_recognises_the_no_package_surface_shapes_positively() {
        assert_eq!(
            sniff_container(br#"{"architecture":"amd64"}"#),
            Container::NoPackageSurface("json")
        );
        assert_eq!(
            sniff_container(b"  \n[{\"mediaType\":\"x\"}]"),
            Container::NoPackageSurface("json"),
            "JSON permits leading whitespace, and an array is a JSON document too"
        );
        assert_eq!(sniff_container(&[]), Container::NoPackageSurface("empty"));
    }

    /// **The S9b-1 regression.** Anything the sniffer cannot place is
    /// `Unidentified`, never "no package surface": a truncated gzip
    /// header and a tar whose POSIX magic is absent are both bytes that
    /// may be a root filesystem, and reading them as an absence of
    /// surface hands an unassessed filesystem a release-authorizing
    /// scan.
    #[test]
    fn sniff_leaves_unplaceable_bytes_unidentified() {
        // A one-byte truncated gzip magic.
        assert_eq!(sniff_container(&[0x1f]), Container::Unidentified);
        // A pre-POSIX v7 tar: a well-formed tar header with the `ustar`
        // magic field zeroed, which is how v7 archives are written.
        assert_eq!(
            sniff_container(&v7_tar(&[("etc/hostname", b"host")])),
            Container::Unidentified
        );
        // Arbitrary binary.
        assert_eq!(
            sniff_container(&[0x00, 0x61, 0x73, 0x6d]),
            Container::Unidentified
        );
    }

    // -- materialisation: single file ----------------------------------

    #[tokio::test]
    async fn maven_jar_is_written_under_its_own_name_in_rootfs_mode() {
        let c = coords(
            "org.apache.logging.log4j:log4j-core",
            Some("2.14.1"),
            "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar",
        );
        let m = materialise_kind(ArtifactKind::MavenJar, &c, b"PK\x03\x04fake jar".to_vec())
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(
            targets,
            [ScanMode::Rootfs],
            "a Java archive is post-build; only the Image and Rootfs targets run its analyzer"
        );
        let written =
            std::fs::read(ws.dir().join("log4j-core-2.14.1.jar")).expect("jar must be written");
        assert_eq!(written, b"PK\x03\x04fake jar");
    }

    #[tokio::test]
    async fn maven_pom_is_written_as_pom_xml() {
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.pom");
        let m = materialise_kind(ArtifactKind::MavenPom, &c, b"<project/>".to_vec())
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Fs]);
        assert_eq!(
            std::fs::read(ws.dir().join("pom.xml")).expect("pom.xml must be written"),
            b"<project/>"
        );
        assert!(
            !ws.dir().join("a-1.0.pom").exists(),
            "the artifact's own name matches no analyzer and must not be used"
        );
    }

    // -- materialisation: extraction -----------------------------------

    /// Trivy claims a `package.json` only when its path lies under
    /// `node_modules`, and the tarball's own `package/` root is not part
    /// of the installed path — so the manifest has to end up at
    /// `node_modules/<name>/package.json`, exactly where `npm install`
    /// would put it. One level too deep and the analyzer never runs.
    #[tokio::test]
    async fn npm_tarball_is_extracted_into_node_modules_under_its_package_name() {
        let c = coords("lodash", Some("4.17.21"), "lodash/-/lodash-4.17.21.tgz");
        let bytes = gzip_tar(&[
            ("package/package.json", br#"{"name":"lodash"}"#),
            ("package/index.js", b"module.exports = {};"),
        ]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert_eq!(
            std::fs::read(ws.dir().join("node_modules/lodash/package.json")).expect("read"),
            br#"{"name":"lodash"}"#
        );
        assert!(
            ws.dir().join("node_modules/lodash/index.js").exists(),
            "the rest of the package travels with the manifest"
        );
        assert!(
            !ws.dir().join("node_modules/lodash/package").exists(),
            "the tarball's own root directory is not part of the installed path"
        );
    }

    /// A scoped package keeps its `@scope/` directory — that is the
    /// installed layout, and the scope is part of the name Trivy reads
    /// back out of the path.
    #[tokio::test]
    async fn a_scoped_npm_tarball_keeps_its_scope_directory() {
        let c = coords(
            "@types/node",
            Some("20.1.0"),
            "@types/node/-/node-20.1.0.tgz",
        );
        let bytes = gzip_tar(&[("package/package.json", br#"{"name":"@types/node"}"#)]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert_eq!(
            std::fs::read(ws.dir().join("node_modules/@types/node/package.json")).expect("read"),
            br#"{"name":"@types/node"}"#
        );
    }

    /// An archive that is not wrapped in a single root directory is
    /// planted whole rather than guessed at: there is no wrapper to
    /// strip, and stripping one of several roots would invent evidence.
    #[tokio::test]
    async fn an_npm_tarball_without_a_single_root_directory_is_planted_whole() {
        let c = coords("flat", Some("1.0.0"), "flat/-/flat-1.0.0.tgz");
        let bytes = gzip_tar(&[
            ("package.json", br#"{"name":"flat"}"#),
            ("index.js", b"module.exports = {};"),
        ]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, _) = expect_ready(m);
        assert_eq!(
            std::fs::read(ws.dir().join("node_modules/flat/package.json")).expect("read"),
            br#"{"name":"flat"}"#
        );
    }

    #[tokio::test]
    async fn wheel_is_extracted_so_the_dist_info_metadata_is_a_real_path() {
        let c = coords(
            "urllib3",
            Some("1.26.4"),
            "simple/urllib3/urllib3-1.26.4-py2.py3-none-any.whl",
        );
        let bytes = zip_of(&[(
            "urllib3-1.26.4.dist-info/METADATA",
            b"Metadata-Version: 2.1\nName: urllib3\nVersion: 1.26.4\n",
        )]);
        let m = materialise_kind(ArtifactKind::PyWheel, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(
            targets,
            [ScanMode::Rootfs],
            "a wheel's dist-info is post-build metadata; only Image and Rootfs read it"
        );
        assert!(ws.dir().join("urllib3-1.26.4.dist-info/METADATA").exists());
    }

    /// An sdist is extracted **once**, and that one tree is handed to both
    /// targets: `fs` for the declarations beside the source, `rootfs` for
    /// the egg metadata a setuptools build leaves.
    #[tokio::test]
    async fn an_sdist_is_extracted_once_for_both_targets() {
        let c = coords(
            "evidence",
            Some("1.0.0"),
            "simple/evidence/evidence-1.0.0.tar.gz",
        );
        let bytes = gzip_tar(&[(
            "evidence-1.0.0/evidence.egg-info/PKG-INFO",
            b"Metadata-Version: 2.1\nName: evidence\nVersion: 1.0.0\n",
        )]);
        let m = materialise_kind(ArtifactKind::PySdist, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Fs, ScanMode::Rootfs]);
        assert!(ws
            .dir()
            .join("evidence-1.0.0/evidence.egg-info/PKG-INFO")
            .exists());
    }

    #[tokio::test]
    async fn a_cargo_crate_is_extracted_in_fs_mode() {
        let c = coords(
            "evidence",
            Some("1.0.0"),
            "crates/evidence/1.0.0/evidence-1.0.0.crate",
        );
        let bytes = gzip_tar(&[
            (
                "evidence-1.0.0/Cargo.toml",
                b"[package]\nname = \"evidence\"\n",
            ),
            ("evidence-1.0.0/Cargo.lock", b"version = 3\n"),
        ]);
        let m = materialise_kind(ArtifactKind::CargoCrate, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(
            targets,
            [ScanMode::Fs],
            "Cargo.lock is read by every target, and fs also reads the pre-build side"
        );
        assert!(ws.dir().join("evidence-1.0.0/Cargo.lock").exists());
    }

    #[tokio::test]
    async fn oci_gzip_layer_is_extracted_as_a_rootfs() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let bytes = gzip_tar(&[("var/lib/dpkg/status", b"Package: zlib1g\n")]);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(
            targets,
            [ScanMode::Rootfs],
            "a layer's package database is only read by the rootfs target"
        );
        assert!(ws.dir().join("var/lib/dpkg/status").exists());
    }

    #[tokio::test]
    async fn oci_uncompressed_tar_layer_is_extracted_as_a_rootfs() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let bytes = plain_tar(&[("lib/apk/db/installed", b"P:musl\n")]);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert!(ws.dir().join("lib/apk/db/installed").exists());
    }

    /// The regression this change exists for: a real root filesystem
    /// layer's absolute symlink (`/bin/sh -> /bin/busybox`) must not
    /// refuse the archive. Before this fix the layer's regular files
    /// released fine but the layer itself held forever on
    /// `UnusableArchive`, because the extractor treated the ordinary
    /// shape of a root filesystem as an escape attempt.
    #[tokio::test]
    async fn oci_layer_with_an_absolute_symlink_extracts_and_skips_the_link() {
        let c = coords("library/alpine", None, "blobs/sha256:aa");
        let bytes = gzip_tar_typed(&[
            ("bin/busybox", tar::EntryType::Regular, b"binary"),
            ("bin/sh", tar::EntryType::Symlink, b"/bin/busybox"),
            ("lib/apk/db/installed", tar::EntryType::Regular, b"P:musl\n"),
        ]);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("an absolute symlink target must not refuse the archive");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert!(ws.dir().join("bin/busybox").exists());
        assert!(ws.dir().join("lib/apk/db/installed").exists());
        assert!(
            !ws.dir().join("bin/sh").exists(),
            "a symlink entry must not be materialised"
        );
        assert_eq!(
            ws.skipped_links(),
            1,
            "the absolute symlink target must be skipped and counted, not refused"
        );
    }

    /// At the adapter boundary: an OCI layer whose member names are
    /// absolute — the pax-header member `/PaxHeaders.0`, the root member
    /// `/`, then an ordinary package database. This shape used to answer
    /// `UnusableArchive`, which holds the layer and every image binding
    /// it without anything ever having been examined, so what the test
    /// pins is that the layer reaches a scan at all.
    ///
    /// `gzip_tar` writes the header's name field directly, which is the
    /// only way to build this fixture: `Header::set_path` refuses an
    /// absolute name, and a real archiver handed an absolute path writes
    /// one anyway.
    #[tokio::test]
    async fn oci_layer_with_absolute_member_names_extracts_instead_of_holding() {
        let c = coords("library/alpine", None, "blobs/sha256:aa");
        let bytes = gzip_tar(&[
            ("/PaxHeaders.0", b""),
            ("/", b""),
            ("/lib/apk/db/installed", b"P:musl\n"),
        ]);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("absolute member names must not refuse the archive");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert_eq!(
            std::fs::read(ws.dir().join("lib/apk/db/installed")).expect("read the package db"),
            b"P:musl\n",
            "the absolute member lands under the scan root, not at the path it spells"
        );
    }

    /// At the adapter boundary: the layer a `useradd` step produces, whose
    /// zero-filled accounting files put its compression ratio far past the
    /// ratio cap while its whole expansion is a few hundred kilobytes. Such
    /// a layer used to answer `UnusableArchive`, which gates whatever the
    /// row's role, so it and every image binding it were held with nothing
    /// ever examined; what the test pins is that it reaches a scan.
    #[tokio::test]
    async fn a_small_oci_layer_of_zero_filled_files_extracts_instead_of_holding() {
        let c = coords("library/app", None, "blobs/sha256:aa");
        let bytes = crate::extract::fixtures::useradd_layer_gzip_tar(1000);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("materialise");
        let (ws, targets) = expect_ready(m);
        assert_eq!(targets, [ScanMode::Rootfs]);
        assert!(ws.dir().join("etc/passwd").is_file());
        assert!(ws.dir().join("var/log/lastlog").is_file());
    }

    /// The raw payload is never a scan target: it is written beside the
    /// directory Trivy is pointed at, and removed once extracted.
    #[tokio::test]
    async fn the_downloaded_archive_is_not_left_inside_the_scan_directory() {
        let c = coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz");
        let bytes = gzip_tar(&[("package/package.json", b"{}")]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, _) = expect_ready(m);
        assert!(!ws.dir().join(DOWNLOAD_FILENAME).exists());
        let entries: Vec<String> = std::fs::read_dir(ws.dir())
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["node_modules".to_string()]);
    }

    /// The staging directory an npm tarball is unpacked into before the
    /// move lives *outside* the tree Trivy is pointed at, so the
    /// pre-strip layout is never a scan target.
    #[tokio::test]
    async fn the_relocation_staging_directory_is_not_a_scan_target() {
        let c = coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz");
        let bytes = gzip_tar(&[("package/package.json", b"{}")]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, _) = expect_ready(m);
        assert!(!ws.dir().join(STAGING_SUBDIR).exists());
    }

    // -- workspace listing (the empty-report diagnostic) ----------------

    /// The listing is the half of the "no analysed target" warning that
    /// says what the scanner was actually pointed at. Names are relative
    /// to the scan directory and sorted, so two runs read the same.
    #[tokio::test]
    async fn the_workspace_listing_names_files_relative_to_the_scan_directory() {
        let c = coords("lodash", Some("4.17.21"), "lodash/-/lodash-4.17.21.tgz");
        let bytes = gzip_tar(&[
            ("package/package.json", br#"{"name":"lodash"}"#),
            ("package/index.js", b"module.exports = {};"),
        ]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        let (ws, _) = expect_ready(m);
        assert_eq!(
            ws.listing().await,
            "node_modules/lodash/index.js, node_modules/lodash/package.json"
        );
    }

    /// A tree with more files than the cap is truncated rather than
    /// dumped: this is a diagnostic on an already-failed scan, not
    /// evidence, and the tree is attacker-influenced.
    #[tokio::test]
    async fn the_workspace_listing_is_capped_and_marks_the_truncation() {
        let entries: Vec<(String, Vec<u8>)> = (0..MAX_LISTED_FILES + 5)
            .map(|i| (format!("evidence-1.0.0/f{i:03}.py"), b"x".to_vec()))
            .collect();
        let borrowed: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let c = coords("evidence", Some("1.0.0"), "simple/evidence/e-1.0.0.tar.gz");
        let m = materialise_kind(ArtifactKind::PySdist, &c, gzip_tar(&borrowed))
            .await
            .expect("materialise");
        let (ws, _) = expect_ready(m);
        let listing = ws.listing().await;
        assert_eq!(
            listing.split(", ").count(),
            MAX_LISTED_FILES + 1,
            "{MAX_LISTED_FILES} names plus the truncation marker: {listing}"
        );
        assert!(listing.ends_with('…'), "{listing}");
    }

    // -- materialisation: nothing to analyse ---------------------------

    #[tokio::test]
    async fn manifest_and_unclaimed_kinds_are_not_applicable_without_a_cas_read() {
        // A `get` must not even be attempted; `Get::Forbidden` panics if
        // one is, which is what makes the "no CAS read" claim assertable.
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::Forbidden));
        let hash = sample_hash();
        let c = coords("library/nginx", None, "manifests/sha256:aa");
        for kind in [ArtifactKind::OciManifest, ArtifactKind::Other] {
            let target = ScanTarget {
                unit: ScanUnit::Blob(&hash),
                format: "oci",
                coords: &c,
                kind,
                layout: None,
                layer_role: LayerRole::Unknown,
            };
            let m = materialise(&storage, &target, u64::MAX)
                .await
                .expect("materialise");
            assert_eq!(expect_nothing(&m), NotAnalysable::NotApplicable, "{kind}");
        }
    }

    // -- a composition that could not be assembled --------------------

    /// A composed image whose constituents are **absent** from CAS: a
    /// deterministic refusal, reported as the no-verdict value the job
    /// queue will not spin on. By the time the adapter sees this, the
    /// application layer has already decided whether the absence could be
    /// acquired — so re-running reads the same absence.
    #[tokio::test]
    async fn an_absent_constituent_is_a_deterministic_no_verdict() {
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::NotFound));
        let image = sample_composed_image();
        let c = coords("library/nginx", None, "manifests/sha256:aa");
        let target = ScanTarget {
            unit: ScanUnit::Image(&image),
            format: "oci",
            coords: &c,
            kind: ArtifactKind::OciManifest,
            layout: None,
            layer_role: LayerRole::Unknown,
        };
        let m = materialise(&storage, &target, u64::MAX)
            .await
            .expect("a deterministic refusal is not an error");
        assert_eq!(expect_nothing(&m), NotAnalysable::IncompleteComposition);
    }

    /// The same shape of refusal with a **failed** read instead of an
    /// absence: an `Err`, which is the answer the orchestrator already
    /// reschedules. Folding it into the deterministic value would turn a
    /// storage hiccup into a permanent-looking absence of assessment.
    #[tokio::test]
    async fn a_failed_constituent_read_is_a_retryable_error_not_a_no_verdict() {
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::Broken));
        let image = sample_composed_image();
        let c = coords("library/nginx", None, "manifests/sha256:aa");
        let target = ScanTarget {
            unit: ScanUnit::Image(&image),
            format: "oci",
            coords: &c,
            kind: ArtifactKind::OciManifest,
            layout: None,
            layer_role: LayerRole::Unknown,
        };
        let r = materialise(&storage, &target, u64::MAX).await;
        let Err(e) = r else {
            panic!("a transient refusal must not arrive as a no-verdict: {r:?}");
        };
        let rendered = e.to_string();
        assert!(rendered.contains("did not complete"), "{rendered}");
        assert!(
            rendered.contains("object store returned 503"),
            "the backend's own words survive: {rendered}"
        );
    }

    /// **The structural half of the guarantee the `image`-mode
    /// empty-report reading rests on.** The adapter reads an empty Trivy
    /// report over a composed image as a completed fact about the image,
    /// and that is only available because a composition is handed to the
    /// scanner **whole or not at all**. This is the "not at all" half,
    /// over both refusal classes, in the one form a partial layout
    /// cannot satisfy: `Ready` is never reached, so there is no workspace
    /// for the scanner to report nothing over.
    ///
    /// Beside the two tests above rather than folded into them. Each of
    /// those asserts *which* outcome a refusal becomes, and either would
    /// still pass if a refusal were produced **and** a tree handed over
    /// as well; this is what makes that unrepresentable.
    #[tokio::test]
    async fn a_refused_composition_never_hands_over_a_workspace() {
        let image = distinct_composed_image();
        let c = coords("library/nginx", None, "manifests/sha256:aa");
        let target = ScanTarget {
            unit: ScanUnit::Image(&image),
            format: "oci",
            coords: &c,
            kind: ArtifactKind::OciManifest,
            layout: None,
            layer_role: LayerRole::Unknown,
        };
        let bytes = b"constituent bytes".to_vec();
        for (label, get) in [
            (
                "an absent constituent",
                Get::AllButAbsent(bytes.clone(), last_layer_of_distinct_image()),
            ),
            (
                "a failed constituent read",
                Get::AllButBroken(bytes.clone(), last_layer_of_distinct_image()),
            ),
        ] {
            let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(get));
            match materialise(&storage, &target, u64::MAX).await {
                Ok(Materialised::Ready { targets, .. }) => panic!(
                    "{label} handed the scanner a {targets:?} workspace; an empty report over \
                     one of those reads as a completed fact about the image"
                ),
                // Which refusal it is, and that it gates, is the two
                // tests above; here it only has to be an abstention
                // rather than a materialised tree.
                Ok(Materialised::Nothing(why)) => assert!(
                    why.gates_release(CompositionRole::Composition),
                    "{label}: a composition that was never assembled is a filesystem that \
                     went unassessed, so its abstention holds the manifest"
                ),
                Err(_) => {}
            }
        }
    }

    /// An OCI config blob is JSON, not a layer: no package surface, and
    /// that is a clean "not applicable", not a refusal.
    #[tokio::test]
    async fn oci_config_blob_is_not_applicable() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let m = materialise_kind(
            ArtifactKind::OciBlob,
            &c,
            br#"{"architecture":"amd64","os":"linux"}"#.to_vec(),
        )
        .await
        .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::NotApplicable);
    }

    /// **Criterion 9, direction one.** A tar-shaped blob hort's own
    /// manifests say is *not* an image layer is no longer materialised as
    /// a root filesystem — and the bytes are not even fetched.
    ///
    /// The payload here is the shape that made the old behaviour wrong: a
    /// gzip-tar carrying an OS package database, which is exactly what a
    /// Helm chart layer or any other OCI artifact's payload looks like to
    /// a container sniffer. Under the old table it became a `rootfs` and
    /// a package inventory was read out of a tree nothing runs —
    /// ADR 0064 D6's "statement about nothing".
    ///
    /// `Get::Forbidden` is what makes the second half assertable: it
    /// panics on a `get`, so the test proves the extraction was not
    /// merely discarded after the download. That is the "work spent
    /// producing it" half of the defect.
    #[tokio::test]
    async fn a_tar_blob_that_is_not_an_image_layer_is_not_materialised_as_a_rootfs() {
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::Forbidden));
        let hash = sample_hash();
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let layout = declared_layout(ArtifactKind::OciBlob, &c);
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: "oci",
            coords: &c,
            kind: ArtifactKind::OciBlob,
            layout: layout.as_ref(),
            layer_role: LayerRole::NotAnImageLayer,
        };
        let m = materialise(&storage, &target, u64::MAX)
            .await
            .expect("a declared non-layer is a no-verdict, not an error");
        assert_eq!(
            expect_nothing(&m),
            NotAnalysable::NotApplicable,
            "a blob no image is composed from carries no installed package tree, so \
             the absence is of a surface and not of an assessment"
        );
        assert!(
            !expect_nothing(&m).gates_release(CompositionRole::Constituent),
            "and it must not hold the blob: there is nothing for a hold to wait on"
        );
    }

    /// **Criterion 9, direction two.** An image layer still is
    /// materialised as a root filesystem — same payload, same bytes, only
    /// the manifests' declaration differs.
    ///
    /// Run as a table over the two roles that permit it, because
    /// `LayerRole::Unknown` is the role every layer of every hosted push
    /// carries at the moment its own scan runs (blobs first, manifest
    /// last). If that row stopped extracting, ADR 0064 D2's layer
    /// evidence scan would quietly disappear for the whole push
    /// population.
    #[tokio::test]
    async fn an_image_layer_is_still_materialised_as_a_rootfs() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let layer = gzip_tar(&[("var/lib/dpkg/status", b"Package: zlib1g\n")]);
        for role in [LayerRole::ImageLayer, LayerRole::Unknown] {
            let m = materialise_kind_as(ArtifactKind::OciBlob, &c, layer.clone(), role)
                .await
                .expect("materialise");
            let (ws, targets) = expect_ready(m);
            assert_eq!(
                targets,
                [ScanMode::Rootfs],
                "{role}: a layer is a root filesystem and only that target reads \
                 its OS package database"
            );
            assert_eq!(
                std::fs::read(ws.dir().join("var/lib/dpkg/status")).expect("read"),
                b"Package: zlib1g\n",
                "{role}: the package database has to be where the analyzer looks"
            );
        }
    }

    /// An empty blob holds no package surface, and that is provable
    /// rather than assumed — there is nothing in zero bytes for an
    /// analyzer to claim.
    #[tokio::test]
    async fn an_empty_oci_blob_is_not_applicable() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let m = materialise_kind(ArtifactKind::OciBlob, &c, Vec::new())
            .await
            .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::NotApplicable);
    }

    /// **The S9b-1 regression, end to end.** An OCI blob whose bytes are
    /// a pre-POSIX v7 tar — a real root filesystem with no `ustar`
    /// magic — must not produce a release-authorizing scan. It used to
    /// reach `NotApplicable`, which does not gate, so a layer nothing
    /// ever looked at recorded `ScanCompleted(0, not_applicable)` and
    /// released under `ScanSucceeded`.
    #[tokio::test]
    async fn an_oci_blob_whose_tar_carries_no_posix_magic_is_refused_not_waved_through() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        let bytes = v7_tar(&[("var/lib/dpkg/status", b"Package: zlib1g\n")]);
        // The fixture really is a readable tar — otherwise the test
        // would pass for the wrong reason (unreadable bytes rather than
        // an unrecognised container).
        assert!(
            tar::Archive::new(Cursor::new(&bytes))
                .entries()
                .expect("v7 entries")
                .next()
                .expect("one entry")
                .is_ok(),
            "the v7 fixture must be a tar a reader accepts"
        );
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("an unidentifiable blob is a no-verdict, not an error");
        assert_eq!(
            expect_nothing(&m),
            NotAnalysable::UnusableArchive,
            "an unidentifiable blob is a statement about the payload's own bytes, so it gates \
             (ADR 0064 D2) — `NotApplicable` would release an unassessed root filesystem"
        );
        assert!(
            expect_nothing(&m).gates_release(CompositionRole::Constituent),
            "and it gates even on a constituent, whose composition carries the \
             filesystem verdict: the decoder-inventory exemption needs a container \
             that was positively identified"
        );
    }

    /// **A non-filesystem payload on the constituent path carries no
    /// package surface, and that is read off its own bytes.** A cosign
    /// `simplesigning` signature payload, an in-toto statement, a
    /// Sigstore bundle and an SPDX or CycloneDX document are — by the
    /// specification each of their media types names — JSON documents,
    /// and a JSON document is one of the shapes [`sniff_container`]
    /// identifies *positively* as excluding a package surface. So none
    /// of them is ever materialised as an archive, with or without a
    /// manifest naming it: no hold, no extraction, no refusal about
    /// bytes that were never an archive.
    ///
    /// Taken under [`LayerRole::Unknown`], which is the role every such
    /// blob carries at its own first scan — on a hosted push the blobs
    /// are ingested, and their scans enqueued, before the manifest that
    /// names them exists — so this is the answer with nothing declared
    /// about the bytes at all. Where a manifest *is* readable the
    /// resolver reaches the same outcome one stage earlier and for a
    /// different reason (`hort_app`'s layer-role resolution: a manifest
    /// declaring a non-filesystem payload layer is not an image, so
    /// nothing it names is an image layer).
    #[tokio::test]
    async fn a_non_filesystem_payload_blob_carries_no_package_surface() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        for (shape, payload) in [
            (
                "cosign simplesigning",
                br#"{"critical":{"identity":{"docker-reference":"library/nginx"},"image":{"docker-manifest-digest":"sha256:aa"},"type":"cosign container image signature"},"optional":null}"#
                    .to_vec(),
            ),
            (
                "in-toto statement",
                br#"{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://slsa.dev/provenance/v1"}"#
                    .to_vec(),
            ),
            (
                "sigstore bundle",
                br#"{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{}}"#
                    .to_vec(),
            ),
            (
                "spdx json",
                br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[]}"#.to_vec(),
            ),
            (
                "cyclonedx json",
                br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#.to_vec(),
            ),
        ] {
            let m = materialise_kind(ArtifactKind::OciBlob, &c, payload)
                .await
                .expect("a document is not a refusal");
            assert_eq!(
                expect_nothing(&m),
                NotAnalysable::NotApplicable,
                "a {shape} payload is a document, not an archive: there is no filesystem in \
                 it for an analyzer to have claimed"
            );
            assert!(
                !expect_nothing(&m).gates_release(CompositionRole::Constituent),
                "{shape}: nothing for a hold to wait on"
            );
        }
    }

    /// **The mapping table, by value.** Every `ExtractError` variant
    /// reaches the side [`refusal_of`] assigns it, asserted on the
    /// classifier itself so the table is pinned independently of which
    /// payload happens to reach which variant.
    ///
    /// The exhaustive `match` inside `refusal_of` is what makes a new
    /// variant a compile error there; this is what makes the *answers*
    /// a test failure here.
    #[test]
    fn every_extraction_refusal_reaches_the_side_the_mapping_assigns_it() {
        // Statements about the payload's own bytes.
        for about_the_bytes in [
            ExtractError::ExtractedBytesCap { cap: 1 },
            ExtractError::CompressionRatioCap {
                limit: 100,
                compressed: 7,
                floor: 4096,
            },
            ExtractError::EntryCap { cap: 1 },
            ExtractError::UncontainedPath {
                index: 2,
                component: UncontainedComponent::ParentDir,
            },
            ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::Prefix,
            },
            ExtractError::UndecodableEntryName { index: 0 },
            // The undecidable case, deliberately on this side: the
            // readers behind it report "no decoder for this" and "a
            // corrupt archive of a container I do decode" identically,
            // so there is nothing to tell them apart with and
            // fail-closed is which way that goes.
            ExtractError::Malformed("expected a tar archive: invalid gzip header".to_string()),
        ] {
            assert_eq!(
                refusal_of(&about_the_bytes),
                NotAnalysable::UnusableArchive,
                "{about_the_bytes} is a statement about the payload's bytes"
            );
        }

        // The one statement about this adapter's decoder inventory.
        assert_eq!(
            refusal_of(&ExtractError::UnsupportedContainer { container: "zstd" }),
            NotAnalysable::UnsupportedContainer,
        );

        // And what the two now do, asserted here as a pair as well,
        // because the mapping is what an operator sees: on a constituent
        // the composition carries the filesystem verdict, so the missing
        // decoder does not hold the layer, while the hostile archive — a
        // statement about these bytes — holds it either way
        // (ADR 0064 D2). This adapter decides the *reason*; where each
        // reason lands is `NotAnalysable::gates_release`'s.
        let role = CompositionRole::Constituent;
        assert!(
            refusal_of(&ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::ParentDir,
            })
            .gates_release(role),
            "an entry that tried to escape the workspace is about these bytes"
        );
        assert!(
            !refusal_of(&ExtractError::UnsupportedContainer { container: "zstd" })
                .gates_release(role),
            "a container this adapter cannot decode is a statement about hort; the \
             composition that reads these bytes carries the verdict"
        );
    }

    /// A container this adapter has no decoder for, reached end to end
    /// through `materialise` without invoking Trivy — the magic bytes
    /// are all `sniff_container` reads, so a seven-byte payload is a
    /// sufficient fixture and no real zstd/xz/bzip2 stream is needed.
    ///
    /// `tar+zstd` is ADR 0064 D2's measured case: the scanner composes
    /// it identically to `tar+gzip`, so these are bytes hort refuses and
    /// a composition reads without difficulty. It is still refused here
    /// rather than reported clean — the gap stays visible — but it is
    /// now refused under its own name.
    #[tokio::test]
    async fn a_layer_in_a_container_with_no_decoder_is_named_as_such() {
        for (container, magic) in [
            ("zstd", vec![0x28u8, 0xb5, 0x2f, 0xfd, 0x01, 0x02, 0x03]),
            ("xz", vec![0xfd, b'7', b'z', b'X', b'Z', 0x00, 0x00]),
            ("bzip2", vec![b'B', b'Z', b'h', b'9', 0x01, 0x02, 0x03]),
        ] {
            let c = coords("library/nginx", None, "blobs/sha256:aa");
            let m = materialise_kind(ArtifactKind::OciBlob, &c, magic)
                .await
                .expect("a missing decoder is a no-verdict, not an error");
            assert_eq!(
                expect_nothing(&m),
                NotAnalysable::UnsupportedContainer,
                "a {container} layer is a container with no decoder, not a complaint about its \
                 bytes"
            );
        }
    }

    /// The other half of the split, at the same layer: a payload whose
    /// container *is* decoded and whose bytes are the problem keeps
    /// reaching `UnusableArchive`.
    ///
    /// Asserted beside the test above rather than inferred from it,
    /// because the two together are the claim — the statements are
    /// different and both still gate.
    #[tokio::test]
    async fn a_layer_whose_bytes_are_the_problem_is_still_an_unusable_archive() {
        let c = coords("library/nginx", None, "blobs/sha256:aa");
        // A real gzip stream (so the container is decoded) wrapping a
        // tar entry that tries to escape the workspace.
        let bytes = gzip_tar(&[("../escaped", b"payload")]);
        let m = materialise_kind(ArtifactKind::OciBlob, &c, bytes)
            .await
            .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::UnusableArchive);
    }

    #[tokio::test]
    async fn a_payload_that_is_not_the_declared_container_is_an_unusable_archive() {
        let c = coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz");
        let m = materialise_kind(
            ArtifactKind::NpmTarball,
            &c,
            b"this is not a gzip-tar".to_vec(),
        )
        .await
        .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::UnusableArchive);
    }

    #[tokio::test]
    async fn an_archive_whose_entry_escapes_the_workspace_is_refused() {
        let c = coords("lodash", Some("1.0.0"), "lodash/-/lodash-1.0.0.tgz");
        let bytes = gzip_tar(&[("../escaped.js", b"payload")]);
        let m = materialise_kind(ArtifactKind::NpmTarball, &c, bytes)
            .await
            .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::UnusableArchive);
    }

    #[tokio::test]
    async fn a_wheel_that_is_not_a_zip_is_refused() {
        let c = coords("pkg", Some("1.0"), "simple/pkg/pkg-1.0-py3-none-any.whl");
        let m = materialise_kind(ArtifactKind::PyWheel, &c, b"not a zip".to_vec())
            .await
            .expect("materialise");
        assert_eq!(expect_nothing(&m), NotAnalysable::UnusableArchive);
    }

    // -- input cap and cleanup -----------------------------------------

    #[tokio::test]
    async fn oversize_artifact_is_rejected_pre_scan() {
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        let storage = storage_of(vec![0xAB; 64]);
        let hash = sample_hash();
        let layout = declared_layout(ArtifactKind::MavenJar, &c);
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: "maven",
            coords: &c,
            kind: ArtifactKind::MavenJar,
            layout: layout.as_ref(),
            layer_role: LayerRole::Unknown,
        };
        match materialise(&storage, &target, 16).await {
            Err(DomainError::Invariant(msg)) => {
                assert!(msg.contains("trivy adapter"), "{msg}");
                assert!(
                    msg.contains("16") && msg.to_lowercase().contains("exceed"),
                    "error must name the cap and that it was exceeded: {msg}"
                );
            }
            Err(other) => panic!("expected Invariant error, got {other:?}"),
            Ok(_) => panic!("oversize artifact must be rejected"),
        }
    }

    #[tokio::test]
    async fn artifact_exactly_at_the_cap_is_accepted_and_roundtrips() {
        let payload = b"exactly-thirty-two-bytes-here!!!".to_vec();
        assert_eq!(payload.len(), 32);
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        let storage = storage_of(payload.clone());
        let hash = sample_hash();
        let layout = declared_layout(ArtifactKind::MavenJar, &c);
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: "maven",
            coords: &c,
            kind: ArtifactKind::MavenJar,
            layout: layout.as_ref(),
            layer_role: LayerRole::Unknown,
        };
        let m = materialise(&storage, &target, 32)
            .await
            .expect("at-cap artifact must be accepted");
        let (ws, _) = expect_ready(m);
        assert_eq!(
            std::fs::read(ws.dir().join("a-1.0.jar")).expect("read"),
            payload
        );
    }

    #[tokio::test]
    async fn storage_failures_propagate_as_errors_not_as_a_missing_verdict() {
        let storage: Arc<dyn StoragePort> = Arc::new(StubStorage(Get::NotFound));
        let hash = sample_hash();
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        let layout = declared_layout(ArtifactKind::MavenJar, &c);
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: "maven",
            coords: &c,
            kind: ArtifactKind::MavenJar,
            layout: layout.as_ref(),
            layer_role: LayerRole::Unknown,
        };
        let r = materialise(&storage, &target, u64::MAX).await;
        assert!(matches!(r, Err(DomainError::NotFound { .. })), "{r:?}");
    }

    #[tokio::test]
    async fn workspace_drop_removes_the_whole_tree() {
        let c = coords("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        let dir_path: PathBuf;
        {
            let m = materialise_kind(ArtifactKind::MavenJar, &c, vec![1, 2, 3])
                .await
                .expect("materialise");
            let (ws, _) = expect_ready(m);
            dir_path = ws.dir().to_path_buf();
            assert!(dir_path.exists());
        }
        assert!(
            !dir_path.exists(),
            "TempDir drop should remove the workspace at {}",
            dir_path.display()
        );
    }
}
