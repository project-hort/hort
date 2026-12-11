use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::entities::condemnations::CondemnationsInForce;
use crate::entities::quarantine_transitions::{self, QuarantineEvent};
use crate::entities::repository::RepositoryFormat;
use crate::error::{DomainError, DomainResult};
use crate::events::{
    ArtifactCorrupted, ArtifactDeleted, ArtifactQuarantined, ArtifactRejected, ArtifactReleased,
    DomainEvent, ProvenanceRejected, ProvenanceVerified, RejectionReason, ReleaseReason,
    ScanIndeterminate,
};
use crate::policy::{DerivedAnchor, ScanOutcome};
use crate::ports::provenance::{
    ProvenanceOutcome, ProvenanceRejectReason, ProvenanceVerdict, SignerIdentity,
};
use crate::types::ContentHash;

// ---------------------------------------------------------------------------
// QuarantineStatus
// ---------------------------------------------------------------------------

/// Quarantine lifecycle state for an artifact.
///
/// Models a hold-and-release workflow:
/// - [`None`](Self::None) — not quarantined (no quarantine configured or not applicable)
/// - [`Quarantined`](Self::Quarantined) — held for review, downloads blocked
/// - [`Released`](Self::Released) — review complete, scan clean, downloads allowed
/// - [`Rejected`](Self::Rejected) — scan found blocking findings, permanently blocked
/// - [`ScanIndeterminate`](Self::ScanIndeterminate) — terminal scan failure
///   (every backend errored and the job exhausted its retry budget); the
///   scanner could not decide. Fail-closed (ADR 0007): non-downloadable
///   and non-promotable, releasable only by admin override or a later
///   successful re-scan.
///
/// This is distinct from scan state — scan results *feed into* quarantine
/// decisions but are tracked separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuarantineStatus {
    None,
    Quarantined,
    Released,
    Rejected,
    /// Terminal scan failure: the scanner could not
    /// decide. Fail-closed (ADR 0007); recovery is admin override or a
    /// later successful re-scan. Distinct from
    /// [`Rejected`](Self::Rejected) (provably bad content).
    ScanIndeterminate,
}

impl fmt::Display for QuarantineStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Quarantined => f.write_str("quarantined"),
            Self::Released => f.write_str("released"),
            Self::Rejected => f.write_str("rejected"),
            Self::ScanIndeterminate => f.write_str("scan_indeterminate"),
        }
    }
}

impl FromStr for QuarantineStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "none" => Ok(Self::None),
            "quarantined" => Ok(Self::Quarantined),
            "released" => Ok(Self::Released),
            "rejected" => Ok(Self::Rejected),
            "scan_indeterminate" => Ok(Self::ScanIndeterminate),
            _ => Err(DomainError::Validation(format!(
                "unknown quarantine status: {s}"
            ))),
        }
    }
}

impl QuarantineStatus {
    /// The more restrictive of two statuses — **the** rule for reducing
    /// a set of per-file statuses to the one status a version reports.
    ///
    /// Several formats map one version to many stored files (a PyPI
    /// version's sdist plus its wheels, a Maven A-level version's POM
    /// plus its jar). The index pipeline decides per *version*, so the
    /// per-file statuses have to collapse, and the operator contract is
    /// "a version is in or out as a whole": a version with any
    /// non-servable file is non-servable, so that
    /// `NonServableStatusFilter` drops it rather than advertising a
    /// version whose download would `503`.
    ///
    /// Taking *a* file's status instead — whichever row the query
    /// happened to return first — makes a version's advertised
    /// visibility depend on row order, which no `ORDER BY` in the
    /// artifact reads makes deterministic for files sharing a version.
    /// This fold is order-independent by construction (it is
    /// commutative and associative), which is why it is the fix rather
    /// than a tiebreak.
    ///
    /// Ordering, most → least restrictive: `Rejected` > `Quarantined` >
    /// `ScanIndeterminate` > `Released` > `None`. Only the servable /
    /// non-servable split is load-bearing — `is_downloadable` and the
    /// index filters admit exactly `{Released, None}` — so the ordering
    /// *within* each side decides which of two equally-filtered
    /// statuses a mixed version reports, and nothing else. It is
    /// reproduced from the Maven A-level fold this method replaced so
    /// that hoisting the rule changed no format's behaviour.
    ///
    /// Exhaustive with no wildcard arm, so a sixth
    /// [`QuarantineStatus`] variant is a compile error here rather than
    /// silently ranking as least restrictive.
    #[must_use]
    pub fn worst_of(self, other: Self) -> Self {
        fn rank(s: QuarantineStatus) -> u8 {
            match s {
                QuarantineStatus::Rejected => 4,
                QuarantineStatus::Quarantined => 3,
                QuarantineStatus::ScanIndeterminate => 2,
                QuarantineStatus::Released => 1,
                QuarantineStatus::None => 0,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }

    /// Is this state **terminal** — has the artifact's lifecycle concluded
    /// against delivery, with nothing outstanding that the passage of time
    /// resolves?
    ///
    /// True for exactly [`Rejected`](Self::Rejected) (a verdict was
    /// rendered against the bytes) and
    /// [`ScanIndeterminate`](Self::ScanIndeterminate) (ADR 0007's
    /// fail-closed terminal scan failure). "Terminal is terminal" for
    /// exactly these two is this codebase's own phrase — see
    /// [`Artifact::cascade_provenance_clearance`] and
    /// [`ScanIndeterminate`](Self::ScanIndeterminate)'s own doc — and the
    /// index pipeline states the same line in prose for its filters
    /// (`hort_app::use_cases::index_filters` module docs). This is that
    /// statement's domain-level form; the exit from either state is a
    /// deliberate act (admin override, a policy loosen that re-judges the
    /// stored findings, a re-scan), never elapsed time.
    ///
    /// Exhaustive with no wildcard arm, so a sixth [`QuarantineStatus`]
    /// variant is a compile error here rather than a silent "not
    /// terminal".
    ///
    /// Distinct from the similarly-named
    /// [`has_terminal_rejection_event`], which asks about an event set
    /// rather than a status: that is D6's structural pairing ("a
    /// `Rejected` status must have an `ArtifactRejected` behind it"),
    /// whereas this is the projected status alone.
    ///
    /// # `Quarantined` is not terminal, and an indefinite hold does not
    /// change that
    ///
    /// The predicate is **status-only**: it does not consult
    /// [`Artifact::provenance_hold_indefinite`] or
    /// [`Artifact::quarantine_deadline`], and widening it to do so would
    /// invert a decision rather than tighten one. Under
    /// `provenance_mode: required` a subject is held `Quarantined` until
    /// its signature arrives, and ADR 0039 §10 exists precisely so that
    /// held subject can be read and signed — a hold with no
    /// self-resolving deadline is an evaluation still outstanding
    /// (ADR 0039 D2: fail-closed is not the same as terminal), not a
    /// concluded one.
    ///
    /// # Absent is not terminal
    ///
    /// This answers about a status, which means a **catalog row exists**.
    /// Content with no row at all is "not local yet" — the ordinary state
    /// of every cold pull-through reference — and is a different answer
    /// from any state here. A caller that folds absence into this
    /// predicate's `true` arm breaks every cold pull-through; absence is
    /// the caller's own case to handle.
    ///
    /// # Where the status comes from
    ///
    /// Read it from the **content's own catalog row** — the artifact the
    /// caller already holds — never from the `content_references` edge
    /// projection. ADR 0039 already settles that: edges *nominate* and the
    /// bytes decide, and the projection is repairable rather than
    /// guaranteed (`oci_membership_edge_backfill` exists for rows minted
    /// before the write path carried their edges).
    ///
    /// Read correctness outranks read cost here by an explicit human
    /// decision (2026-10-10): technically correct, stable and unambiguous
    /// before read performance. A later change that reintroduces a
    /// projection read as an optimisation is arguing against that written
    /// decision, not filling a gap in it.
    pub fn is_terminal(self) -> bool {
        match self {
            Self::Rejected | Self::ScanIndeterminate => true,
            Self::None | Self::Quarantined | Self::Released => false,
        }
    }

    /// Whether this state contains a completed judgment about the bytes.
    /// An indeterminate scan is terminal for its own row, but records no judgment.
    pub fn carries_content_verdict(self) -> bool {
        match self {
            Self::Released | Self::Rejected => true,
            Self::None | Self::Quarantined | Self::ScanIndeterminate => false,
        }
    }

    /// Every variant, so a caller that must reason about the **whole**
    /// vocabulary derives its set from one place instead of re-typing a
    /// list that a sixth variant would silently leave short.
    ///
    /// The motivating consumer is a persisted terminal-status set: a
    /// query that selects "the statuses [`Self::is_terminal`] calls
    /// terminal" by spelling them out is a second definition of the
    /// predicate, and a new terminal variant leaves it narrower than the
    /// predicate with nothing failing. Filtering this constant through
    /// the predicate cannot go narrow.
    ///
    /// `all_lists_every_variant` pins the pairing: the match there is
    /// wildcard-free, so a sixth variant is a compile error, and the
    /// length assertion beside it fails until the variant joins this
    /// constant.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Quarantined,
        Self::Released,
        Self::Rejected,
        Self::ScanIndeterminate,
    ];
}

// ---------------------------------------------------------------------------
// Artifact
// ---------------------------------------------------------------------------

/// An uploaded artifact (package, image, file) within a repository.
///
/// The `sha256_checksum` field uses [`ContentHash`] for validated SHA-256.
/// Legacy checksums (`sha1`, `md5`) remain as plain strings — they exist for
/// compatibility but are not the CAS identity.
///
/// `name` stores the normalised form (output of
/// `FormatHandler::normalize_name`) — the lookup key for index paths.
/// `name_as_published` stores the **exact** client-supplied name before
/// any normalisation; it is the drift-resilience safety net. See
/// `docs/architecture/explanation/format-handlers.md`
/// §"Normalisation stability".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub name: String,
    pub name_as_published: String,
    pub version: Option<String>,
    pub path: String,
    pub size_bytes: i64,
    pub sha256_checksum: ContentHash,
    pub sha1_checksum: Option<String>,
    pub md5_checksum: Option<String>,
    pub content_type: String,
    pub quarantine_status: QuarantineStatus,
    /// Why this artifact is in [`QuarantineStatus::Rejected`] — the
    /// structured rejection reason last applied by an `ArtifactRejected`
    /// event (`Scanner`, `CurationRetroactive`, `Curator`, `Admin`).
    /// `None` when the artifact is not rejected (or when the rejection
    /// reason is unknown — e.g. a legacy row, or a rejection from a code
    /// path that predates reason carriage).
    ///
    /// **Cross-axis release eligibility (ADR 0041, invariant #6).** The
    /// scan re-evaluation release path ([`Self::re_evaluate`]) is
    /// scan-clearable only for `Some(RejectionReason::Scanner)`: a
    /// provenance- / curation- / admin-rejected artifact is **ineligible**
    /// for a scan re-judgement and stays held. A reject reason added later
    /// is ineligible by default (`None` is not `Scanner`). The field is set
    /// on the entity reject methods (`reject_from_scan`,
    /// `reject_from_retroactive_curation`, `block_by_curator`) and is
    /// re-hydrated by the application layer from the artifact's stored
    /// `ArtifactRejected` event before [`Self::re_evaluate`] is called
    /// (the projection row does not persist it — same transient-hydration
    /// contract as [`Self::quarantine_deadline`]).
    ///
    /// `#[serde(default)]` so any persisted/replayed `Artifact`
    /// representation that predates the field deserialises as `None`
    /// (defence-in-depth — `Artifact` is materialised from a projection
    /// row, not the event stream, but the field participates in the
    /// derived `Serialize`/`Deserialize`).
    #[serde(default)]
    pub rejection_reason: Option<RejectionReason>,
    /// Immutable observation-window **anchor** (ADR 0007). The resolved
    /// window start: the earliest defensible evidence of the content's
    /// age, computed by
    /// [`derive_quarantine_anchor`](crate::policy::derive_quarantine_anchor)
    /// as the minimum over the applicable sources — the mint instant, the
    /// earliest moment hort observed this content in any of its
    /// repositories, a trusted upstream publish time from this
    /// repository's own mapping, and the referenced-tree-descendant
    /// carve-out (ADR 0054). `None` ⇒ not quarantined.
    ///
    /// The window *deadline* is **not stored** — it is computed live as
    /// `quarantine_window_start + duration` (the duration resolved from
    /// the matched `ScanPolicy`), because the duration is config that
    /// can change after the artifact is quarantined. See
    /// [`crate::policy::effective_quarantine_deadline`].
    pub quarantine_window_start: Option<DateTime<Utc>>,
    /// **Transient, non-persisted** computed quarantine deadline.
    /// The adapter never reads or writes this field —
    /// it is hydrated by the application/use-case layer on the artifact
    /// representation returned to format-crate read paths so the
    /// proxy-`503` `Retry-After` sites can read a deadline without
    /// resolving a `ScanPolicy` themselves (the adapter-free
    /// `hort-http-<format>` crates cannot). `#[serde(skip)]` so it never
    /// enters any wire/event form; always `None` on a fresh load from
    /// the store.
    ///
    /// A **minting** path fills it in too, from the anchor and duration it
    /// resolved in order to decide the quarantine: the artifact an ingest
    /// hands back is rendered straight into a `503` by the cross-repo
    /// coalesced-follower branch of every format's pull-through, and that
    /// row has no later read to hydrate it. So "hydrated by the use-case
    /// layer" covers both directions — a row that carries
    /// [`Self::quarantine_window_start`] set by THIS request carries the
    /// deadline that window implies.
    #[serde(skip)]
    pub quarantine_deadline: Option<DateTime<Utc>>,
    /// **Transient, non-persisted** marker that this hold has no
    /// self-resolving deadline: `true` iff the artifact is
    /// [`QuarantineStatus::Quarantined`], its observation window has
    /// **already elapsed**, and its `Required`-mode provenance clearance
    /// is still [`ProvenanceClearance::Pending`].
    ///
    /// Such a hold is waiting on an **external event** — a signature
    /// reaching Hort — not on the passage of time, so the `503` read
    /// paths must not advertise a retry schedule for it (ADR 0039's
    /// 2026-09-12 amendment, D5: keep the `503`, drop `Retry-After`).
    /// A hold whose window has *not* elapsed keeps its honest computed
    /// [`Self::quarantine_deadline`]; there the deadline is real.
    ///
    /// Hydrated by the application/use-case layer alongside
    /// [`Self::quarantine_deadline`] and under the same contract: the
    /// adapter never reads or writes it, `#[serde(skip)]` keeps it out
    /// of every wire/event form, and a fresh load from the store always
    /// yields `false`. `false` is the safe default — it means "the
    /// computed deadline is the whole story", which is the behaviour
    /// every non-provenance hold has.
    #[serde(skip)]
    pub provenance_hold_indefinite: bool,
    /// Upstream-asserted publish timestamp —
    /// **untrusted, audit only**. Populated best-effort at ingest from
    /// per-format upstream metadata (npm packument `time[<version>]`,
    /// PyPI `upload_time_iso_8601`, Cargo / OCI `Last-Modified` header).
    /// `None` when the upstream did not supply a parseable value, or
    /// when the artifact was directly uploaded (no upstream at all).
    ///
    /// **Recorded unconditionally** — recording an untrusted,
    /// clearly-labelled value is not trusting it. The window-anchor
    /// *computation* that consumes it is what is
    /// gated on the per-upstream
    /// `RepositoryUpstreamMapping.trust_upstream_publish_time`
    /// opt-in (interaction constraints: ADR 0016).
    pub upstream_published_at: Option<DateTime<Utc>>,
    pub uploaded_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Soft-delete marker. `None` ⇒ the artifact is **live**; `Some(ts)`
    /// ⇒ it was deleted at `ts` and is no longer part of the repository's
    /// served catalog.
    ///
    /// Deliberately a dedicated field rather than a
    /// [`QuarantineStatus`] variant: deletion is **orthogonal** to scan
    /// state (a `Released` artifact and a `Rejected` one are both
    /// deletable), so folding it into the status enum would conflate two
    /// axes and destroy the pre-deletion state the audit trail needs.
    ///
    /// Every live read filters `deleted_at IS NULL`, so an artifact
    /// materialised by a normal lookup always carries `None` here; the
    /// non-`None` case is observable only on the deletion path itself.
    /// The projection column is what a fresh ingest at the same path
    /// consults — the `(repository_id, path)` unique index is predicated
    /// on `deleted_at IS NULL`, so a deleted row no longer reserves its
    /// path.
    ///
    /// `#[serde(default)]` so any persisted/replayed `Artifact`
    /// representation that predates the field deserialises as live —
    /// which is exactly what those rows were.
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// ArtifactMetadata
// ---------------------------------------------------------------------------

/// Format-specific metadata attached to an artifact — 1:1 projection of
/// format payload captured at ingest time.
///
/// `artifact_id` is the only identifier: the projection is 1:1 with
/// [`Artifact`], and the `artifact_metadata` table's primary key is the
/// same UUID. No separate `id` column exists.
///
/// `format` uses [`RepositoryFormat`] — the same vocabulary as
/// [`Repository.format`](super::repository::Repository).
///
/// `metadata` is the opaque JSON blob produced by the format handler at
/// ingest (e.g., PyPI METADATA fields; npm packument entry) — the full
/// payload when it fit in the `ArtifactIngested` event, otherwise the
/// handler-extracted summary (what index/listing rendering needs), or
/// `Null` when the summary did not fit either.
///
/// `metadata_blob` is `Some(hash)` exactly when the full payload did
/// not fit in the event and so lives at `hash` in CAS — whatever the
/// handler's
/// [`MetadataStrategy`](crate::ports::format_handler::MetadataStrategy),
/// because every strategy's inline budget is bounded by what an event
/// can carry
/// ([`inline_event_budget_bytes`](crate::ports::format_handler::MetadataStrategy::inline_event_budget_bytes)).
///
/// **The two fields are read as a pair, never separately**: `metadata`
/// alone cannot be told apart from the payload, and
/// `ArtifactUseCase::load_full_metadata` is the one place that resolves
/// them. That holds for a consumer wanting one field as much as for one
/// wanting the document — `metadata` is not a summary by construction,
/// because a format whose strategy is
/// [`MetadataStrategy::Inline`](crate::ports::format_handler::MetadataStrategy::Inline)
/// has no summary extractor, so a spill there leaves `Null` and a
/// direct read answers with no field rather than a smaller one.
///
/// `properties` is reserved for user-assigned key/values; v2 never writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub artifact_id: Uuid,
    pub format: RepositoryFormat,
    pub metadata: serde_json::Value,
    pub metadata_blob: Option<ContentHash>,
    pub properties: serde_json::Value,
}

// ---------------------------------------------------------------------------
// ReleaseAuthorization (fail-closed release predicate, ADR 0007)
// ---------------------------------------------------------------------------

/// Why a release is authorized. Constructed only by the application
/// layer from verified facts; the entity trusts it as the predicate
/// input (it owns the event store and the policy projection — the
/// entity stays pure). Each variant is a distinct, audited release
/// authority (ADR 0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAuthorization {
    /// A successful `ScanCompleted` exists for this artifact (the app
    /// layer proved it by reading the artifact stream). The normal
    /// timer-sweep release path: window expired AND scan succeeded.
    ///
    /// "Successful" is the NARROW claim: the artifact's latest
    /// `ScanCompleted` carries `finding_count == 0`. A scan that found
    /// things the active policy did not block releases under
    /// [`Self::ScanCleared`] instead — this token must keep meaning
    /// "the scanner found nothing", because that is what every reader
    /// of `authority = scan_succeeded` takes it to mean.
    ScanSucceeded,
    /// The artifact was scanned, the scan produced findings, and the
    /// verdict reached on that scan did NOT block: the latest
    /// `ScanCompleted` on the artifact's own stream has a
    /// `PolicyEvaluated{Pass}` after it, and no later `ArtifactRejected`.
    /// Findings are permitted here — the active policy weighed them and
    /// released the artifact.
    ///
    /// **Deliberately NOT folded into [`Self::ScanSucceeded`].** That
    /// authority asserts an EMPTY finding list; widening it to cover a
    /// scan with permitted findings would make the release audit
    /// (`authority = scan_succeeded`) claim a finding-free scan that
    /// never happened, and it would do so for the common case rather
    /// than an edge one. The release decision is identical either way,
    /// which is exactly why only the token can carry the difference.
    /// It is not [`Self::ScanRecorded`] either — that authority asserts
    /// the operator declared the verdict non-gating
    /// (`enforcement: record`), i.e. a verdict that DID block and was
    /// acted on anyway; here nothing blocked and no policy field was
    /// needed to release. Keeping the two apart is what lets an
    /// operator tell "the policy passed this artifact" from "the policy
    /// failed it and the mode let it through".
    ///
    /// Constructible only by the application layer, from the stream:
    /// the latest `ScanCompleted`, a non-blocking verdict recorded
    /// beside it, no later `ArtifactRejected`, and a non-zero
    /// `finding_count` (a zero count is [`Self::ScanSucceeded`]). Pairs
    /// only with [`ReleaseReason::Timer`] and carries the same
    /// provenance AND-precondition as the other scan-axis timer
    /// authorities — a passing scan verdict says nothing about
    /// provenance or curation.
    ScanCleared,
    /// The artifact's resolved `ScanPolicy` has `scan_backends: []`
    /// (scanning explicitly waived by operator policy). Timer-sweep
    /// release is permitted without a scan because the operator
    /// declared this repo/scope un-scanned by design.
    ScanWaived,
    /// The artifact was scanned, the scan produced findings, and the
    /// artifact's resolved `ScanPolicy` declares
    /// `enforcement: record` — the operator has said the scan verdict is
    /// recorded, not gating ("publish proceeds with findings; blocking at
    /// retrieval is the consuming policy's job").
    ///
    /// **Deliberately NOT folded into [`Self::ScanSucceeded`].** That
    /// authority means the artifact's latest `ScanCompleted` carries
    /// `finding_count == 0`; widening it to cover a dirty scan would make
    /// the ADR 0007 "latest verdict, not mere presence" clause
    /// conditional on a policy field, and would make the release audit
    /// (`authority = scan_succeeded`) claim a pass that never happened.
    /// It is not [`Self::ScanCleared`] either — that authority asserts
    /// the verdict did not block; here the verdict DID block and the
    /// operator's `enforcement` mode is the only reason the artifact
    /// moves. It is not [`Self::ScanWaived`] either — that authority
    /// asserts the operator declared the scope un-scanned; here the scan
    /// ran and its evidence exists. A distinct token keeps "released
    /// with recorded, over-threshold findings" queryable in the audit
    /// trail and on the release metric.
    ///
    /// Constructible only by the application layer, from two verified
    /// facts: a `ScanCompleted` exists on the artifact's own stream with
    /// no later `ArtifactRejected`, AND the resolved policy's
    /// `enforcement` is `record`. Pairs only with
    /// [`ReleaseReason::Timer`] and carries the same provenance
    /// AND-precondition as the other scan-axis timer authorities —
    /// `record` un-gates the scan axis, never the provenance or
    /// curation ones.
    ScanRecorded,
    /// A policy re-evaluation re-derived the verdict over the stored
    /// findings of the artifact's latest scan and found it no longer
    /// holds the artifact (ADR 0041's un-reject direction). Two pairings:
    ///
    /// - with [`ReleaseReason::PolicyReEvaluation`] — the pass released
    ///   the artifact itself because its window had already elapsed;
    /// - with [`ReleaseReason::Timer`] — the pass returned the artifact
    ///   from a scan-axis rejection to the hold because its window had
    ///   **not** elapsed, and a timer release — the sweep's, or the scan
    ///   path's inline one on an unchanged verdict — completes it once it
    ///   has. The timer is candidacy, the re-judgement is the authority.
    ///   Constructible only by the application layer from the stream (an
    ///   `ArtifactReEvaluated` with a verdict-re-deriving trigger from
    ///   `Rejected`, later than the latest `ScanCompleted`, appended while
    ///   at least one condemnation was in force and every one in force
    ///   was scan-clearable, with no `ArtifactRejected` later than it),
    ///   and carrying the same
    ///   provenance AND-precondition as every other timer authority.
    PolicyReEvaluation,
    /// A curator (`Permission::Curate`) issued a manual release
    /// ("waive"). Pairs ONLY with [`ReleaseReason::Curator`] in the
    /// deny-by-default predicate, and accepts `Quarantined` **and**
    /// `ScanIndeterminate`: admin serves technical and operative
    /// actions while the curator holds the domain's authority, so a
    /// curator who may override findings a policy weighed may also act
    /// where no verdict was reached at all (ADR 0007, "One authority
    /// owns the manual release"). Attribution lives on the event
    /// (released-by user + justification), not on the authorization
    /// tag, so the variant carries no inline data.
    CuratorWaiver,
}

// ---------------------------------------------------------------------------
// ProvenanceClearance (ADR 0027)
// ---------------------------------------------------------------------------

/// The provenance side of the fail-closed release gate (ADR 0027 +
/// ADR 0007). Computed by the release sweep per release candidate and
/// threaded into [`Artifact::release`] as an **AND-precondition** on the
/// *timer* release arm — never a new [`ReleaseAuthorization`], never a
/// blocker for an explicit Admin/Curator/PolicyReEval release.
///
/// - [`NotRequired`](Self::NotRequired) — `provenance_mode ∈ {Off,
///   VerifyIfPresent}`. Provenance never gates release in these modes
///   (`VerifyIfPresent`'s protection is `complete_provenance(Rejected) ->
///   rejected`, which removes a bad artifact from candidacy, not a
///   release-gate).
/// - [`Cleared`](Self::Cleared) — `Required` mode AND a
///   `ProvenanceVerified` event exists for this artifact.
/// - [`Pending`](Self::Pending) — `Required` mode with no
///   `ProvenanceVerified` yet (the transient pre-verify window).
///   **Fail-closed**: a `Pending` artifact does not timer-release before
///   verification completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceClearance {
    /// Provenance does not gate release (mode `Off` / `VerifyIfPresent`).
    NotRequired,
    /// `Required` mode and a `ProvenanceVerified` event exists.
    Cleared,
    /// `Required` mode, not yet verified — fail-closed, denies the timer arm.
    Pending,
}

// ---------------------------------------------------------------------------
// CurationClearance (ADR 0041, invariant #6 conjunct (c))
// ---------------------------------------------------------------------------

/// The curation side of the cross-axis re-evaluation release gate
/// (ADR 0041, invariant #6). Computed by the application layer per
/// re-evaluation candidate from the live curation rule set
/// (`CurationRuleRepository::list_for_repo` → `evaluate_curation`) and
/// threaded into [`Artifact::re_evaluate`] as an **AND-precondition** on
/// the `Rejected → Released` arm — mirroring the
/// [`ProvenanceClearance`] param on [`Artifact::release`].
///
/// This conjunct is **not** subsumed by the rejection-reason eligibility
/// guard: a *scan*-rejected artifact (eligible) that a curation rule
/// added *after* the scan rejection would now block is **not** re-marked
/// by the retroactive curation pass (`reject_from_retroactive_curation`
/// transitions only `Quarantined` / `Released`, never an already-
/// `Rejected` artifact). Without this active re-check, a scan loosen
/// would release it past the live curation block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurationClearance {
    /// No currently-active curation rule blocks the artifact — the
    /// curation conjunct of the release gate is satisfied.
    Cleared,
    /// A currently-active curation rule (`evaluate_curation` →
    /// `CurationOutcome::Block`) matches the artifact — the
    /// `Rejected → Released` arm is denied (fail-closed). A `Warn` /
    /// `Allow` curation outcome resolves to [`Self::Cleared`]; only a
    /// `Block` resolves to `Blocked`.
    Blocked,
}

// ---------------------------------------------------------------------------
// ReleaseOrigin
// ---------------------------------------------------------------------------

/// **Who** released this artifact — the verified stream fact
/// [`Artifact::reject_from_scan`] takes as its precondition for
/// re-blocking a [`QuarantineStatus::Released`] artifact.
///
/// A later scan verdict that breaches the policy threshold re-blocks an
/// artifact that was released **automatically**, and never one an
/// operator released on purpose: an explicit `Admin` / `Curator` release
/// is a human decision about this artifact, and it outweighs any scan
/// result reached after it. The timer and the policy re-evaluation pass
/// made no such decision, so there is nothing for a fresh verdict to
/// outweigh.
///
/// Resolved by the application layer from the artifact's event stream
/// (the latest [`ArtifactReleased`]) and threaded into the domain as a
/// value, exactly like [`ProvenanceClearance`] on [`Artifact::release`]
/// and [`ProvenanceRejectionEvidence`] on
/// [`Artifact::repair_provenance_misrejection`]. The domain never reads
/// a stream.
///
/// It is NOT a [`ReleaseAuthorization`], and could not be: that token
/// says what the release *checked* (which gate opened) and is **never
/// persisted** — [`ArtifactReleased`] carries no authority field, by
/// design, because the durable audit answer to "what was checked?" is
/// the independently-written stream evidence the authority was derived
/// from. So the only thing a later reader can recover about a past
/// release is [`ArtifactReleased::released_by`], which is the question
/// this type asks anyway: not what was checked, but who decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseOrigin {
    /// The artifact's stream carries no [`ArtifactReleased`] at all.
    ///
    /// The ordinary value for every artifact that has never been
    /// released — `None` / `Quarantined` / a first-time `Rejected` — for
    /// which the source-state guard decides on status alone.
    ///
    /// Paired with a `Released` status it is the release-side mirror of
    /// the illegal state ADR 0039's D6 names on the rejection side: a
    /// projection with no event behind it. See
    /// [`Self::permits_scan_reblock`] for which way that falls and why.
    NeverReleased,
    /// The reason carried by the **latest** [`ArtifactReleased`] on the
    /// stream. Latest, not first: an artifact the timer released, a
    /// curation rule re-blocked and an admin then released again is
    /// protected by the admin's decision, not exposed by the timer's.
    Released(ReleaseReason),
}

impl ReleaseOrigin {
    /// **The one definition of the automatic/explicit release
    /// partition**: may a blocking scan verdict re-block an artifact
    /// released under this origin?
    ///
    /// - [`ReleaseReason::Timer`] — the observation window elapsed and
    ///   nothing blocked at the time. No operator looked at the
    ///   artifact, so a later verdict is the first judgement anyone
    ///   has made about it.
    /// - [`ReleaseReason::PolicyReEvaluation`] — automatic **by
    ///   deliberate reading**. The pass did not absolve the artifact; it
    ///   re-judged it under the evidence and policy of that day. Fresh
    ///   findings are new evidence, and the same pass would re-judge it
    ///   the other way today — so the earlier re-judgement is not a
    ///   decision to protect.
    /// - [`ReleaseReason::Admin`] / [`ReleaseReason::Curator`] — an
    ///   operator with the authority to do so released this artifact
    ///   knowing what the scan said, and recorded a justification for
    ///   it. That decision outweighs every later scan verdict. The scan
    ///   axis cannot undo it; the curation axis still can
    ///   ([`Artifact::reject_from_retroactive_curation`] remains valid
    ///   from `Released`), which is the intended asymmetry — the
    ///   protection is scan-axis-wide, not axis-wide.
    /// - [`Self::NeverReleased`] — no release event, so no human
    ///   decision to honour. The verdict wins. That is also the
    ///   fail-closed direction on a serving gate (the artifact stops
    ///   being downloadable), and it is the right answer for the
    ///   ordinary non-`Released` callers, whose admissibility the
    ///   status guard alone decides.
    ///
    /// The inner match is **wildcard-free**, so a fifth
    /// [`ReleaseReason`] is a compile error here rather than a silent
    /// classification.
    pub fn permits_scan_reblock(self) -> bool {
        match self {
            Self::NeverReleased => true,
            Self::Released(reason) => match reason {
                ReleaseReason::Timer | ReleaseReason::PolicyReEvaluation => true,
                ReleaseReason::Admin | ReleaseReason::Curator => false,
            },
        }
    }
}

impl fmt::Display for ReleaseOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeverReleased => f.write_str("never_released"),
            Self::Released(ReleaseReason::Timer) => f.write_str("timer"),
            Self::Released(ReleaseReason::PolicyReEvaluation) => f.write_str("policy_reevaluation"),
            Self::Released(ReleaseReason::Admin) => f.write_str("admin"),
            Self::Released(ReleaseReason::Curator) => f.write_str("curator"),
        }
    }
}

// ---------------------------------------------------------------------------
// D6's terminal-event predicate (ADR 0039's 2026-09-12 amendment)
// ---------------------------------------------------------------------------

/// Does this event set carry an [`DomainEvent::ArtifactRejected`] — the
/// terminal event a `Rejected` status must have behind it (ADR 0039's
/// 2026-09-12 amendment, D6)?
///
/// **The single definition of D6's terminal-event half**, asked by one
/// consumer: `crates/hort-domain/tests/rejected_requires_terminal_event.rs`,
/// the structural guard, of the event set a `Rejected`-reaching transition
/// *emits*. It is about the event vocabulary — "is there an
/// `ArtifactRejected`" — and deliberately not about what is in force: a
/// corruption special case here would make a non-compliant transition read
/// as compliant to that guard.
///
/// The provenance-misrejection repair does **not** ask it. Whether a
/// stranded artifact's stream still condemns it is a question about the
/// rejections in force, which [`CondemnationsInForce`] answers — a
/// rejection a competent authority lifted is in the history and no longer
/// in force, and a legacy corruption tombstone carries no `ArtifactRejected`
/// and is in force all the same.
///
/// Takes an iterator rather than a slice so a caller holding
/// `Vec<PersistedEvent>` can pass `.iter().map(|p| &p.event)` without
/// materialising a second collection.
pub fn has_terminal_rejection_event<'a>(events: impl IntoIterator<Item = &'a DomainEvent>) -> bool {
    events
        .into_iter()
        .any(|e| matches!(e, DomainEvent::ArtifactRejected(_)))
}

// ---------------------------------------------------------------------------
// ProvenanceRejectionEvidence (ADR 0039's 2026-09-12 amendment, D1)
// ---------------------------------------------------------------------------

/// What an artifact's event stream says about whether its **provenance**
/// rejection was entitled to be terminal at all — the third conjunct of
/// [`Artifact::repair_provenance_misrejection`].
///
/// D1 splits the provenance verdicts in two. A **positive disproof** — a
/// signature that is *present* and wrong — is a statement about the
/// artifact, equally true at every later moment, and may be terminal. A
/// `ProvenanceRejected{Unsigned}` is a statement about *a point in time*
/// ("no signature had reached Hort when this verify ran"), which the very
/// next second can falsify, and may **never** be terminal.
///
/// So a terminalisation is structurally invalid on this axis for either
/// of two reasons, and the repair takes both: the stream *contradicts*
/// the verdict ([`Contradicted`](Self::Contradicted)), or the verdict was
/// never entitled to terminalise anything
/// ([`NeverTerminal`](Self::NeverTerminal)). The other two variants are
/// the refusals, kept apart because they refuse for different reasons and
/// a reader who sees only one of them learns the wrong rule.
///
/// Resolved by the application layer from a stream read (the domain stays
/// pure) and threaded in as a verified fact, mirroring the
/// [`ProvenanceClearance`] parameter on [`Artifact::release`].
///
/// # The four cases over a positive disproof
///
/// A stream with **no** positive disproof is answered by the evidence
/// arms alone ([`Contradicted`](Self::Contradicted),
/// [`NeverTerminal`](Self::NeverTerminal), [`NoVerdict`](Self::NoVerdict)).
/// A stream carrying one or more is partitioned by four cases, in this
/// priority, because several can be true of one stream at once:
///
/// 1. **any rejection still in force** — refused by the fold, before this
///    evidence is read (the repair's `condemnations` parameter);
/// 2. **any positive disproof unpaired** — refused as
///    [`UnpairedDisproof`](Self::UnpairedDisproof), whatever else the
///    stream carries, a verification included;
/// 3. every positive disproof paired, **no verification** — refused as
///    [`Disproved`](Self::Disproved);
/// 4. every positive disproof paired and its rejection lifted by a
///    **curator waive**, with a verification — admitted as
///    [`Contradicted`](Self::Contradicted). The waive already carried
///    authority on the provenance axis, and the repaired row still faces
///    the live scan, curation and provenance gates.
///
/// Any one disproof unpaired makes the whole stream case 2, and an earlier
/// paired-and-waived disproof does not lift a later unpaired one. A paired
/// disproof whose rejection is still in force is case 1, a scan
/// re-judgement included, because a re-judgement cannot clear a
/// provenance reason. An `Unsigned` rejection beside a positive disproof
/// changes nothing: any positive reason wins over `Unsigned`.
///
/// An empty fold is therefore **not** evidence that a rejection was
/// lifted: for an unpaired disproof nothing was ever in the fold to lift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceRejectionEvidence {
    /// A [`DomainEvent::ProvenanceVerified`] is on the stream: the
    /// artifact's own stream contradicts the rejection its status
    /// records. The measured shape of the defect — the signature landed
    /// ~5.1 s after the verify ran and was written to the same stream.
    ///
    /// Resolved from [`ProvenanceClearance::Cleared`] under
    /// `ProvenanceMode::Required`, so it is the same predicate the
    /// release gate reads. It is tested **after** the unpaired-disproof
    /// check and before everything else: a stream carrying both a
    /// verification and a disproof classifies here only when every
    /// disproof on it is paired (case 4 above) — a disproof with no
    /// companion of its own was never recorded as a rejection, so no waive
    /// lifted it, and it answers
    /// [`UnpairedDisproof`](Self::UnpairedDisproof) however many
    /// verifications the stream carries.
    Contradicted,
    /// The stream's **only** provenance verdict is a
    /// [`DomainEvent::ProvenanceRejected`] whose reason is
    /// [`ProvenanceRejectReason::Unsigned`] — the one verdict D1 forbids
    /// from ever being terminal.
    ///
    /// There is nothing to contradict here, and nothing needs to be: the
    /// rejection is invalid on its own terms. This arm is what reaches a
    /// descriptor that can never carry a signature of its own — a cosign
    /// signature's `application/vnd.oci.empty.v1+json` config, whose
    /// bytes are the two-byte `{}` — for which
    /// [`Contradicted`](Self::Contradicted)'s proof can never arrive.
    ///
    /// **"Only"** is load-bearing: an `Unsigned` followed by a later
    /// disproof is not this population, and resolves to
    /// [`Disproved`](Self::Disproved) instead.
    ///
    /// The population is closed. `Unsigned` has no producer left (see
    /// [`ProvenanceRejectReason::Unsigned`]), so this arm can only ever
    /// name streams written before that producer was removed.
    NeverTerminal,
    /// The stream carries a positive disproof — a signature that is
    /// present and wrong — every one of them paired with its companion,
    /// and **no** verification (case 3 above). D1 permits exactly this to
    /// be terminal, so the repair refuses it and carries the reason for
    /// the audit message.
    Disproved(ProvenanceRejectReason),
    /// The stream carries a positive disproof with **no
    /// `ArtifactRejected{Provenance}` companion of its own** (case 2
    /// above), and this outranks every other answer, a verification
    /// included.
    ///
    /// Reachable, not theoretical: a disproof written **before** the D6
    /// companion existed carries its `ProvenanceRejected` alone, so the
    /// fold holds nothing for it and nothing was ever lifted. Without this
    /// arm a verification anywhere on such a stream would answer
    /// [`Contradicted`](Self::Contradicted), the repair would return the
    /// row to `Quarantined`, and the release sweep would read that same
    /// verification as `Cleared` — **this arm is the only thing standing
    /// between a historical forged-signature rejection and the release
    /// sweep.**
    ///
    /// **"Companion" is per disproof**, and is recognised by
    /// **observation, not proven**: the next event on the stream —
    /// consecutive `stream_position` — is an `ArtifactRejected` on the
    /// provenance axis carrying the disproof's `correlation_id`. Both
    /// halves are required, and either failing reads as unpaired. The
    /// store exposes no append boundary to a reader (`correlation_id` is
    /// one batch-level id the adapter writes onto every event of a batch,
    /// with no uniqueness per append), so two separate adjacent appends
    /// sharing an id are indistinguishable from one; the rule is an
    /// accepted heuristic resting on a census — the one production
    /// `ProvenanceRejected` construction returns its companion next in the
    /// same batch, and the one production `RejectionReason::Provenance`
    /// construction is that companion — so a future writer of a bare
    /// `ArtifactRejected{Provenance}` would widen what it can mistake for
    /// a pair. Ambiguity therefore resolves to unpaired, and unpaired
    /// refuses: a false refusal costs a repairable artifact and is
    /// visible, a false pairing lets the repair move a disproven artifact
    /// toward release.
    UnpairedDisproof(ProvenanceRejectReason),
    /// No provenance verdict on the stream at all, and no verification
    /// either — the shape the release gate reads as
    /// [`ProvenanceClearance::Pending`].
    ///
    /// Refused, and for a different reason than
    /// [`NeverTerminal`](Self::NeverTerminal): there is no verdict here
    /// to classify as never-terminal, so nothing establishes that this
    /// artifact's `Rejected` status came from the provenance axis at all.
    /// Repairing on that would be repairing an unexplained rejection.
    NoVerdict,
}

impl ProvenanceRejectionEvidence {
    /// Does this evidence establish that the terminalisation was
    /// structurally invalid — i.e. is it one of the two proofs the repair
    /// accepts?
    ///
    /// The match is wildcard-free so a future variant must be classified
    /// here before it compiles, rather than defaulting to either answer.
    pub fn disproves_terminality(self) -> bool {
        match self {
            Self::Contradicted | Self::NeverTerminal => true,
            Self::Disproved(_) | Self::UnpairedDisproof(_) | Self::NoVerdict => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Artifact state machine
// ---------------------------------------------------------------------------

impl Artifact {
    /// Transition to quarantined state. Only valid from `None`.
    ///
    /// `window_start` is the immutable observation-window **anchor**
    /// (ADR 0007) — `ingested_at` by default. The window *deadline*
    /// is never stored; it is computed live from the anchor + the
    /// resolved policy duration via
    /// [`crate::policy::effective_quarantine_deadline`].
    pub fn quarantine(&mut self, window_start: DateTime<Utc>) -> DomainResult<ArtifactQuarantined> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::Quarantine,
            self.quarantine_status,
        )
        .is_none()
        {
            return Err(DomainError::Invariant(format!(
                "cannot quarantine artifact in state {}",
                self.quarantine_status
            )));
        }
        self.quarantine_status = QuarantineStatus::Quarantined;
        self.quarantine_window_start = Some(window_start);
        Ok(ArtifactQuarantined {
            artifact_id: self.id,
            quarantine_window_start: window_start,
        })
    }

    /// Record a clean scan result. Does NOT release — the quarantine
    /// observation window still applies when the artifact is in
    /// `Quarantined`.
    ///
    /// Accepts `Quarantined` (strict mode: artifact is being held; clean
    /// scan validates the hold but does not shorten it) and `None`
    /// (permissive mode under `ScanPolicy.quarantineDuration = 0`: the
    /// artifact ingests downloadable and the scan runs alongside; a
    /// clean result is a no-op confirming nothing to block). Rejects
    /// `Released` and `Rejected` — both are terminal-for-this-purpose:
    /// a Released artifact has already passed review and re-running a
    /// "clean scan" against it is meaningless; a Rejected artifact has
    /// been blocked and a contradictory clean signal would mask the
    /// rejection. (This is the `quarantineDuration: 0` permissive-mode
    /// contract — see `docs/architecture/explanation/scanning-pipeline.md`.)
    ///
    /// **This is the state guard for every scan observation that does not
    /// transition the artifact**, not only a literally-clean one: a
    /// blocking verdict under `enforcement: record`
    /// ([`ScanOutcome::FindingsRecorded`]) records its findings through
    /// the same guard, because the artifact's status is likewise
    /// untouched by that verdict. The method reads no findings and
    /// mutates nothing — it answers only "is this artifact in a state
    /// where recording a scan observation is meaningful?".
    pub fn record_clean_scan(&self) -> DomainResult<()> {
        match quarantine_transitions::allowed_targets(
            QuarantineEvent::RecordCleanScan,
            self.quarantine_status,
        ) {
            Some(_) => Ok(()),
            None => {
                let other = self.quarantine_status;
                Err(DomainError::Invariant(format!(
                    "cannot record clean scan for artifact in state {other}"
                )))
            }
        }
    }

    /// A reached verdict supersedes an absent one: a scan that reached a
    /// **non-blocking** verdict for an artifact held in
    /// [`QuarantineStatus::ScanIndeterminate`] returns it to the hold
    /// (ADR 0007, "A reached verdict supersedes an absent one").
    ///
    /// Valid from `ScanIndeterminate` and nothing else, and it targets
    /// `Quarantined` and nothing else. Both halves are the point:
    ///
    /// - **Why a separate method rather than widening
    ///   [`Self::record_clean_scan`].** That method is the state guard
    ///   for a scan observation that does *not* transition the artifact —
    ///   a clean verdict on a held artifact, a `record`-mode blocking
    ///   verdict — and it mutates nothing. This one transitions. One
    ///   method carrying both meanings would leave a reader unable to
    ///   tell which is being asserted at a call site, so
    ///   `record_clean_scan` keeps refusing `ScanIndeterminate`.
    /// - **Why `Quarantined` and never `Released`.** The verdict
    ///   withdraws the *absence* that produced the hold; it does not
    ///   decide whether the artifact may now be served. Returning it to
    ///   the hold puts it back in front of the release gate, which
    ///   applies the live scan, curation and provenance conjunction under
    ///   the unchanged authority enumeration — no authority is added
    ///   here. Same shape as
    ///   [`Self::repair_provenance_misrejection`] and
    ///   [`Self::re_evaluate`]'s re-quarantine arm.
    /// - **Why `Rejected` is not a source state.** An absent verdict is a
    ///   statement about hort's own coverage; a recorded rejection is a
    ///   statement about the artifact. Only the first is being
    ///   withdrawn.
    ///
    /// The blocking half of the same verdict is
    /// [`Self::reject_from_scan`], whose `ScanIndeterminate` source state
    /// the same amendment opened. Which half applies is the caller's
    /// partition of the policy verdict, exactly as it already is between
    /// `record_clean_scan` and `reject_from_scan`.
    ///
    /// The observation-window anchor is **restored, not restarted**:
    /// `min(existing window, derived anchor)`, via
    /// [`DerivedAnchor::re_entry_anchor`]. A quarantine begins where hort
    /// can prove the artifact was already published, so the anchor is a
    /// property of the artifact and not of the run that happens to look
    /// at it — which is why `derived` is a [`DerivedAnchor`] rather than
    /// an instant this method could read off a clock. An artifact that
    /// reached `ScanIndeterminate` from `Quarantined` keeps the window
    /// that was already running unless the content-level evidence has
    /// since moved earlier; the population with no window — the one that
    /// reached the state from `None` under `quarantineDuration: 0` —
    /// takes the derived anchor, whose unconditional `minted_at`
    /// candidate is this row's own ingest instant. Either way a
    /// `Quarantined` artifact never leaves here anchor-less, which it
    /// must not: the scan fast path and `is_window_elapsed` read a held
    /// row with no anchor as having no deadline, and the release sweep,
    /// the one reader that measures such a row at all, measures it from
    /// `created_at` — never earlier than the derived anchor, and later
    /// whenever the evidence moved that anchor back.
    ///
    /// Refuses with [`DomainError::Invariant`] **without mutating**, so a
    /// caller can record the fresh scan evidence and withhold only the
    /// transition.
    pub fn supersede_absent_verdict(
        &mut self,
        derived: DerivedAnchor,
    ) -> DomainResult<ArtifactQuarantined> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::SupersedeAbsentVerdict,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot supersede an absent scan verdict for artifact in state {other}:                  only a scan_indeterminate artifact is held for want of a verdict"
            )));
        }
        self.quarantine_status = QuarantineStatus::Quarantined;
        let anchor = derived.re_entry_anchor(self.quarantine_window_start);
        self.quarantine_window_start = Some(anchor);
        Ok(ArtifactQuarantined {
            artifact_id: self.id,
            quarantine_window_start: anchor,
        })
    }

    /// Record scan with findings. Transitions to `Rejected`.
    ///
    /// Accepts source states `Quarantined` (strict mode: the artifact
    /// was being held pending scan; bad findings convert the hold into
    /// a permanent block) and `None` (permissive mode under
    /// `ScanPolicy.quarantineDuration = 0`: the artifact was
    /// downloadable; bad findings retroactively block downloads).
    ///
    /// Accepts `Released` **iff `prior_release.permits_scan_reblock()`** —
    /// iff the artifact got there automatically. Accepts
    /// `ScanIndeterminate`: an artifact held because no scanner reached a
    /// verdict accepts one that is reached, and a blocking verdict
    /// condemns it exactly as it does a held artifact (ADR 0007, "A
    /// reached verdict supersedes an absent one"; the non-blocking half
    /// is [`Self::supersede_absent_verdict`]). Rejects `Rejected`
    /// (terminal — a positive disproof is a statement about the artifact
    /// and nothing here withdraws it). (The `quarantineDuration: 0`
    /// permissive-mode contract — see
    /// `docs/architecture/explanation/scanning-pipeline.md`.)
    ///
    /// # Why `Released` is conditional rather than refused outright
    ///
    /// This guard used to refuse every `Released` artifact, with the
    /// stated reason "the operator already completed review". That reason
    /// is true of an `Admin` or `Curator` release and **false of a
    /// `Timer` release, which no operator ever looked at** — so the guard
    /// was protecting a decision that, for most released artifacts, had
    /// never been made. What it was really protecting is the explicit
    /// human release, and that is exactly what it now protects: a scan
    /// that newly finds a CRITICAL in a timer-released artifact blocks
    /// it, and the same scan against an admin-released one does not.
    ///
    /// What is outweighed is **a fresh scan's verdict under the policy
    /// that stood when the human released** — not the scan axis as a
    /// whole. Curation can still re-block a manually released artifact
    /// ([`Self::reject_from_retroactive_curation`] remains valid from
    /// `Released`), and so can the curator, the corruption tombstone and
    /// a provenance disproof.
    ///
    /// And so can a **policy tighten**:
    /// [`Self::reject_from_scan_policy_retroactive`] accepts `Released`
    /// without consulting `prior_release` at all, by deliberate
    /// asymmetry. A manual release accepts the findings *against the
    /// standard in force at that moment*; tightening the policy is the
    /// operator changing that standard, an act at least as deliberate as
    /// the waiver, so the waiver does not carry forward to it. A second
    /// scan under an unchanged policy is the case where nothing new was
    /// decided and the human's judgement stands. The re-hold stays
    /// correctable: `ScanPolicyRetroactive` is scan-clearable
    /// ([`is_scan_clearable`]), so excluding the finding or
    /// loosening the policy re-evaluates the artifact out of `Rejected`.
    ///
    /// `prior_release` is a **verified fact resolved by the application
    /// layer** from the artifact's own stream — the domain performs no
    /// stream read; see [`ReleaseOrigin`].
    ///
    /// Both refusals return [`DomainError::Invariant`] **without
    /// mutating**, so a caller can record the fresh scan evidence and
    /// withhold only the transition.
    pub fn reject_from_scan(
        &mut self,
        reason: String,
        prior_release: ReleaseOrigin,
    ) -> DomainResult<ArtifactRejected> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::RejectFromScan,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot reject artifact in state {other}"
            )));
        }
        // The `Released` row's extra conjunct — the one the declared
        // table documents as this event's `required_triggers`. Scoped to
        // `Released` because that is the only state an `ArtifactReleased`
        // can be protecting: a `Quarantined` or `None` artifact released
        // earlier in its life was since re-held, and the hold is what the
        // verdict acts on now.
        if self.quarantine_status == QuarantineStatus::Released
            && !prior_release.permits_scan_reblock()
        {
            return Err(DomainError::Invariant(format!(
                "cannot reject artifact in state released: an explicit {prior_release} release \
                 outweighs a later scan verdict"
            )));
        }
        self.quarantine_status = QuarantineStatus::Rejected;
        self.rejection_reason = Some(RejectionReason::Scanner);
        Ok(ArtifactRejected {
            artifact_id: self.id,
            rejected_by: RejectionReason::Scanner,
            reason,
        })
    }

    /// Reject an artifact because a retroactive curation evaluation hit.
    ///
    /// Valid only from `Quarantined` or `Released` — these are the
    /// "active" states `ArtifactRepository::list_active_for_repo` returns
    /// (already-rejected artifacts are excluded; retro-block on a rejected
    /// artifact is a no-op handled at the call-site by simply not invoking
    /// this method). Both transitions go to `Rejected`.
    pub fn reject_from_retroactive_curation(
        &mut self,
        rule_id: Uuid,
        reason: String,
    ) -> DomainResult<ArtifactRejected> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::RejectFromRetroactiveCuration,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot retroactively-reject artifact in state {other}"
            )));
        }
        self.quarantine_status = QuarantineStatus::Rejected;
        self.rejection_reason = Some(RejectionReason::CurationRetroactive { rule_id });
        Ok(ArtifactRejected {
            artifact_id: self.id,
            rejected_by: RejectionReason::CurationRetroactive { rule_id },
            reason,
        })
    }

    /// Retroactive **scan-policy** re-hold (ADR 0041, the tighten
    /// direction of continuous enforcement). A gate-affecting `ScanPolicy`
    /// change re-derived this artifact's verdict from its **stored**
    /// findings under the new policy; this method applies that verdict.
    ///
    /// The verdict is the single source of truth — the caller (the
    /// re-evaluation pass) computes it via
    /// [`crate::policy::evaluate_scan_result`] over the artifact's stored
    /// findings and threads the [`ScanOutcome`] in; the domain stays pure
    /// (no I/O, no re-scan). When the loosen direction
    /// ([`Self::re_evaluate`]) and this tighten direction read the same
    /// findings, both take the same `evaluate_scan_result` outcome and the
    /// two cannot diverge (invariant #2).
    ///
    /// They do not always read the same findings, and that residual is
    /// open. Each direction fetches the findings blob for itself, so a blob
    /// the loosen walk read and the tighten walk could not sends the
    /// tighten side to `evaluate_scan_summary` over the recorded severity
    /// counts instead — and a count names no CVE, so no exclusion applies
    /// to it. An artifact the loosen direction released in a pass can then
    /// reach this method with [`ScanOutcome::Reject`] in the same pass and
    /// be re-held. It is fail-closed — the artifact is held, not served —
    /// and nothing here closes it.
    ///
    /// - [`ScanOutcome::Reject`] (now-failing) → transition to
    ///   [`QuarantineStatus::Rejected`], emit [`ArtifactRejected`] with
    ///   [`RejectionReason::ScanPolicyRetroactive`]. Mirrors
    ///   [`Self::reject_from_retroactive_curation`]: valid only from the
    ///   "active" states [`QuarantineStatus::Quarantined`] /
    ///   [`QuarantineStatus::Released`] (the set
    ///   `ArtifactRepository::list_active_for_policy` returns).
    /// - [`ScanOutcome::Clean`] (still-passing) → `Ok(None)`, no
    ///   transition, no event (invariant #2's "unchanged verdict → no-op").
    /// - [`ScanOutcome::FindingsRecorded`] (now-failing, but the policy
    ///   declares `enforcement: record`) → `Ok(None)`. The verdict blocks
    ///   nothing, so a tighten pass leaves the artifact where it is; only
    ///   a policy that enforces can re-hold a population.
    ///
    /// **No evidence ⇒ no re-rejection (invariant #4).** This method does
    /// not manufacture a verdict — it applies the one the caller computed.
    /// An artifact with no stored findings evaluates
    /// [`ScanOutcome::Clean`], so the caller threads `Clean` and this is a
    /// no-op: a scan tighten can never re-reject an artifact that has no
    /// evidence it violates.
    ///
    /// **The timer window is NOT re-opened.** A re-rejection does not reset
    /// [`Self::quarantine_window_start`] (or the transient
    /// [`Self::quarantine_deadline`]) — the artifact's original observation
    /// anchor is preserved, exactly as
    /// [`Self::reject_from_retroactive_curation`] leaves it. Re-rejecting a
    /// `Released` artifact blocks **future** downloads (the status gate);
    /// already-served bytes cannot be recalled.
    ///
    /// **Terminal source states reject as `Invariant` *without* mutating**
    /// (mirroring the sibling reject primitives), so the caller skips the
    /// event append:
    /// - [`QuarantineStatus::None`] — a never-held artifact is not in the
    ///   active scanned population this pass walks.
    /// - [`QuarantineStatus::Rejected`] — already blocked (idempotent skip;
    ///   a re-evaluation that finds it still-failing is a no-op).
    /// - [`QuarantineStatus::ScanIndeterminate`] — terminal scan-failure
    ///   state (ADR 0007); its exit is an explicit manual release, never
    ///   a policy pass.
    pub fn reject_from_scan_policy_retroactive(
        &mut self,
        outcome: &ScanOutcome,
        reason: String,
    ) -> DomainResult<Option<ArtifactRejected>> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::RejectFromScanPolicyRetroactive,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot retroactively scan-re-hold artifact in state {other}"
            )));
        }
        match outcome {
            // Still-passing under the new policy — unchanged verdict, no-op
            // (invariant #2). The window is untouched; no event appended.
            ScanOutcome::Clean => Ok(None),
            // The bumped policy computes a blocking verdict but declares
            // `enforcement: record` — the verdict is recorded, never
            // enforced, so a tighten pass must NOT re-hold. Same no-op
            // shape as Clean: no transition, no event. (The recorded
            // violations were already persisted by the scan that produced
            // the findings; a re-evaluation pass appends no new audit for
            // an unchanged download status.)
            ScanOutcome::FindingsRecorded(_) => Ok(None),
            // Now-failing — re-hold. The window anchor is preserved (not
            // re-opened); only the status + reason move.
            ScanOutcome::Reject(_) => {
                self.quarantine_status = QuarantineStatus::Rejected;
                self.rejection_reason = Some(RejectionReason::ScanPolicyRetroactive);
                Ok(Some(ArtifactRejected {
                    artifact_id: self.id,
                    rejected_by: RejectionReason::ScanPolicyRetroactive,
                    reason,
                }))
            }
        }
    }

    /// Block an artifact via a manual curator decision (see
    /// `docs/architecture/how-to/curator-workflow.md`). The
    /// use-case-level entry point is
    /// `CurationUseCase::block`; this method is the entity-
    /// level primitive.
    ///
    /// **Source-state guard:** accepts any **non-terminal** state — `None`
    /// (artifact ingested under `quarantineDuration:0`), `Quarantined`
    /// (currently held), or `Released` (the shadow-IT case: a long-
    /// released artifact is pulled from the catalog after an operator
    /// is paged by external advisory intelligence). All three transition
    /// to `Rejected`. Mirrors `reject_from_retroactive_curation`'s state-
    /// guard SHAPE but widens it to include `None` (manual blocking can
    /// apply to a never-quarantined artifact in permissive-scan mode,
    /// whereas retroactive curation only fires against artifacts the
    /// gitops-apply pass considers "active").
    ///
    /// **Terminal states reject as `Invariant`:**
    /// - `Rejected` — already blocked. The use-case layer
    ///   short-circuits this as an idempotent no-op:
    ///   `BlockOutcome.already_rejected_ids` records the id, no event
    ///   is appended. The entity must return `Err(Invariant)` **without
    ///   mutating** so the caller's commit path skips the append (the
    ///   same convention `tombstone_from_corruption` and
    ///   `fail_scan_indeterminate` use for their idempotent-skip
    ///   branches).
    /// - `ScanIndeterminate` — terminal scan-failure state (ADR 0007),
    ///   whose only exit is an explicit manual release. Only
    ///   `None | Quarantined | Released` are accepted source states.
    ///   This is NOT a narrowing of curator authority against admin —
    ///   the curator's manual *release* reaches `ScanIndeterminate`
    ///   (ADR 0007, "One authority owns the manual release"). It is
    ///   that a block there would decide nothing: `is_downloadable`
    ///   already admits only `None | Released`, so a
    ///   `ScanIndeterminate` artifact is withheld before any curator
    ///   acts, and only the three non-terminal states have a download
    ///   decision left to change.
    ///
    /// Emits `ArtifactRejected { rejected_by: Curator { curator_id },
    /// reason }`. The `reason` is the curator-supplied justification
    /// (≤ 512 bytes at the HTTP boundary; the entity does not enforce
    /// that cap — `ArtifactRejected::validate` caps `reason` at
    /// `MAX_REASON_LEN = 4096`).
    pub fn block_by_curator(
        &mut self,
        curator_id: Uuid,
        reason: String,
    ) -> DomainResult<ArtifactRejected> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::BlockByCurator,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot curator-block artifact in state {other}"
            )));
        }
        self.quarantine_status = QuarantineStatus::Rejected;
        self.rejection_reason = Some(RejectionReason::Curator { curator_id });
        Ok(ArtifactRejected {
            artifact_id: self.id,
            rejected_by: RejectionReason::Curator { curator_id },
            reason,
        })
    }

    /// Tombstone an artifact whose CAS content failed re-verification.
    /// Transitions to
    /// [`QuarantineStatus::Rejected`] from any non-Rejected state.
    ///
    /// Distinct from [`Self::reject_from_scan`] (which requires
    /// `Quarantined`) and [`Self::reject_from_retroactive_curation`]
    /// (which requires `Quarantined` or `Released`): corruption can
    /// surface against any artifact the scrubber walks past, including
    /// long-released artifacts whose bytes were tampered with later.
    /// Reusing `Rejected` rather than introducing a new state is
    /// deliberate: corruption is
    /// structurally identical to a disqualifying scan finding —
    /// permanently bad content, time does not reverse it.
    ///
    /// Already-rejected artifacts (e.g. a previous scrub run already
    /// tombstoned this blob) are an idempotent no-op: the state stays
    /// `Rejected` and this method returns `Err(Invariant)` so the
    /// caller skips the event append rather than emit a duplicate
    /// `ArtifactCorrupted` for a state-noop transition. The scrub
    /// path treats this as a recoverable "already tombstoned" branch.
    ///
    /// `now` is the wall-clock timestamp the scrubber detected the
    /// mismatch — flows through to `ArtifactCorrupted.detected_at` so
    /// the event carries a server-time fact independent of when the
    /// event store appended.
    ///
    /// # Why this returns two events
    ///
    /// `quarantine_status = Rejected` with no `ArtifactRejected` on the
    /// stream is an illegal state: the status is a projection, the stream
    /// is the record (ADR 0002), and a status with no event behind it
    /// cannot be audited or re-derived (ADR 0039's 2026-09-12 amendment,
    /// D6). The corruption axis was the last one still doing that — the
    /// scan, curation, curator, retroactive-policy and provenance-disproof
    /// axes all append the companion, and this method now mirrors
    /// [`Self::complete_provenance`]'s `Rejected` arm by returning both.
    ///
    /// The consequence was not theoretical: the curation-queue projection
    /// resolves a row's rejection reason from the latest `ArtifactRejected`
    /// on the stream, so a curator looking at a corruption-tombstoned
    /// artifact saw no rejection reason at all. The companion carries
    /// [`RejectionReason::Corruption`], which the queue renders as
    /// `corruption` and its `?reason=` filter now accepts.
    pub fn tombstone_from_corruption(
        &mut self,
        computed_hash: ContentHash,
        now: DateTime<Utc>,
    ) -> DomainResult<Vec<DomainEvent>> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::TombstoneFromCorruption,
            self.quarantine_status,
        )
        .is_none()
        {
            return Err(DomainError::Invariant(format!(
                "cannot tombstone artifact in state {} (already rejected)",
                self.quarantine_status
            )));
        }
        let expected_hash = self.sha256_checksum.clone();
        self.quarantine_status = QuarantineStatus::Rejected;
        // Corruption is a terminal condemnation on its own axis and is
        // **not** scan-clearable — `is_scan_clearable` refuses
        // `Corruption`, so a corruption-tombstoned artifact stays
        // ineligible for a scan re-judgement exactly as it was when this
        // column was left `None` for want of a variant to put in it (ADR
        // 0041 invariant #6).
        //
        // The column is not persisted (`mappers.rs` hydrates it `None`;
        // callers re-derive it from the stream via
        // `scan_history::last_rejection_reason`), so what this
        // assignment buys is agreement between the just-transitioned
        // entity and the value a later stream re-derivation reconstructs —
        // which, now that the companion event exists, is exactly
        // `Some(Corruption)`.
        self.rejection_reason = Some(RejectionReason::Corruption);
        // Rendered before either hash moves onto the axis event. The free
        // text repeats both because an operator reading the curation queue
        // sees this event's reason, not the axis event's fields.
        let reason = format!(
            "CAS integrity mismatch: stored bytes hash to {computed_hash}, \
             expected {expected_hash}"
        );
        Ok(vec![
            DomainEvent::ArtifactCorrupted(ArtifactCorrupted {
                artifact_id: self.id,
                computed_hash,
                expected_hash,
                detected_at: now,
            }),
            // The terminal-status companion (D6).
            DomainEvent::ArtifactRejected(ArtifactRejected {
                artifact_id: self.id,
                rejected_by: RejectionReason::Corruption,
                reason,
            }),
        ])
    }

    /// Release after the quarantine period expires, or by a manual
    /// decision. Valid from `Quarantined` or `ScanIndeterminate` for
    /// every `(reason, authz)` pairing, the curator's included — the
    /// wide guard is what lets a manual release clear a stuck-scanner
    /// artifact without a state dance.
    ///
    /// # `Rejected` is a source state for the manual authority alone
    ///
    /// A recorded rejection is reachable only by
    /// `(ReleaseReason::Curator, ReleaseAuthorization::CuratorWaiver)`,
    /// and only on an axis [`is_curator_overridable`] admits. Two
    /// conjuncts beyond the state check, both refused with
    /// [`DomainError::InvalidState`] (409, ADR 0025 — an operator can POST
    /// a waive against an artifact in any state, so both are
    /// caller-reachable):
    ///
    /// 1. **The pairing.** `(Timer, …)` and
    ///    `(PolicyReEvaluation, PolicyReEvaluation)` are refused from
    ///    `Rejected` exactly as before this authority existed. An
    ///    override is a human decision taken with the verdict in view;
    ///    the timer sweep and the policy pass run unattended and must
    ///    never acquire one. `Rejected`'s unattended exit is
    ///    [`Self::re_evaluate`] and its ADR 0041 eligibility, untouched.
    /// 2. **The axis** — see below; it binds every source state.
    ///
    /// # The rejection axis binds every source state
    ///
    /// `condemnations` is the set of rejections **in force** on the
    /// artifact, folded by the application layer from the same paired
    /// stream its append carries the version of — every one of them, not
    /// the latest: a waivable rejection that lands over an unwaivable one
    /// does not make the unwaivable one waivable. It is a mandatory
    /// parameter so that no caller can reach this decision without
    /// supplying it, and the decision is
    /// [`CondemnationsInForce::check_release`], the one answer the
    /// application's pre-flights read too. In short, from **every** source
    /// state: an axis [`is_curator_overridable`] refuses (`Corruption`,
    /// `Admin`) refuses every release, naming every such axis in force; a
    /// `Rejected` row with nothing in force is refused as incoherent (the
    /// reason-less rejection); and an unattended release is refused while
    /// anything is in force, because it lifts nothing. A row moved into the
    /// hold without its condemnations being lifted therefore stays held on
    /// the timer path as on the manual one — and a row whose condemnations
    /// an earlier waive or re-judgement lifted keeps its ordinary release
    /// authority.
    ///
    /// `self.rejection_reason` is **not read** here: it keeps its meaning
    /// ("the latest reason") and no longer feeds an authority decision.
    ///
    /// On a successful override `rejection_reason` returns to `None`: a
    /// `Released` artifact carrying a stale rejection reason is an illegal
    /// state, and the next policy pass would read it. Same clearing
    /// [`Self::re_evaluate`] and
    /// [`Self::repair_provenance_misrejection`] already perform.
    ///
    /// **Fail-closed predicate (ADR 0007).** The release is
    /// authorized only by an explicit, typed [`ReleaseAuthorization`]
    /// the application layer constructs from verified facts. The boolean
    /// is **deny-by-default**: every `(reason, authz)` pair that is not
    /// an explicit allow is refused. The quarantine window is **never
    /// read here** — the computed deadline is the sweep's *candidacy*
    /// filter (which rows to consider), not its *authorization*. A
    /// timer-driven
    /// release requires a finding-free scan, a scan whose verdict
    /// cleared it, an explicit `scan_backends:[]` waiver, a recorded
    /// verdict under `enforcement: record`, or a policy re-evaluation
    /// that re-derived the latest scan's verdict and lifted the
    /// scan-axis rejection it reversed
    /// ([`ReleaseAuthorization::PolicyReEvaluation`]); expiry alone can
    /// never release.
    ///
    /// The entity emits
    /// the event with `released_by_user_id = None` and
    /// `justification = None`. The
    /// [`crate::events::ArtifactReleased::validate`] invariant requires
    /// `Admin` / `Curator` to carry both fields — the application
    /// layer (`CurationUseCase::waive`, the one manual release path) is
    /// responsible for populating them from the verified `ApiActor` and
    /// the HTTP-supplied justification before the event is appended.
    /// `release_expired` (timer sweep) emits `Timer` and leaves both
    /// fields `None`, satisfying the system-driven invariant.
    /// [`ReleaseReason::Admin`] has no minting path left (ADR 0007,
    /// "One authority owns the manual release") and its arm below is
    /// unauthorized for every authority, but the validator still
    /// governs the historical events that carry it.
    pub fn release(
        &mut self,
        reason: ReleaseReason,
        authz: ReleaseAuthorization,
        provenance: ProvenanceClearance,
        condemnations: &CondemnationsInForce,
    ) -> DomainResult<ArtifactReleased> {
        // Source-state guard: Quarantined, ScanIndeterminate and
        // Rejected. (None/Released have nothing to release.) One event
        // covers every `(reason, authz)` pairing, the curator's
        // included: one authority owns the manual release, and what it
        // requires is the source state rather than a second permission
        // tier — a curator trusted to decide with a verdict in view is
        // not the weaker authority for the stuck-scanner case, where
        // there is no verdict to see (ADR 0007, "One authority owns the
        // manual release"). Which authorities may trigger it is the
        // table row's `required_triggers`, enforced at the
        // authorization step below and — for `Rejected` — at the two
        // conjuncts immediately after this guard.
        let source_state_ok = quarantine_transitions::allowed_targets(
            QuarantineEvent::Release,
            self.quarantine_status,
        )
        .is_some();
        if !source_state_ok {
            // Caller-reachable state precondition (an operator can POST
            // release/waive against an artifact in any state) → InvalidState
            // (HTTP 409), NOT Invariant (HTTP 500). ADR 0025.
            return Err(DomainError::InvalidState(format!(
                "cannot release artifact in state {}",
                self.quarantine_status
            )));
        }

        // `Rejected` is reachable by the MANUAL authority alone, and only
        // on an axis the curator's instrument reaches (ADR 0007, "The axis
        // boundary for a `Rejected` artifact"). Both conjuncts are
        // caller-reachable state preconditions → InvalidState (409), never
        // Invariant (500). The pairing is `Rejected`'s alone; the axis
        // conjunct below binds every source state.
        if self.quarantine_status == QuarantineStatus::Rejected {
            // (1) The pairing. The timer sweep and the policy pass run
            // unattended; an override of a recorded verdict is a human
            // decision taken with that verdict in view, so they are
            // refused here exactly as the source-state guard refused
            // them before `Rejected` became a release source state at
            // all. `Rejected`'s unattended exit stays `re_evaluate`.
            if !matches!(
                (&reason, authz),
                (ReleaseReason::Curator, ReleaseAuthorization::CuratorWaiver)
            ) {
                return Err(DomainError::InvalidState(format!(
                    "cannot release artifact in state {}: only a curator's manual waive \
                     overrides a recorded rejection — ({reason:?}, {authz:?}) is an \
                     unattended authority, and the unattended exit from a rejection is \
                     a re-judgement of the evidence (ADR 0041 invariant #6), not an \
                     override",
                    self.quarantine_status
                )));
            }
        }

        // (2) The axis, from EVERY source state, read off the rejections in
        // force rather than the latest one: a waivable rejection that
        // landed over an unwaivable one leaves the unwaivable one in force,
        // and a row a re-evaluation moved into the hold without lifting its
        // condemnations is still condemned there. The one definition the
        // application's pre-flights read too, so a bulk batch is refused
        // whole before any sibling is released rather than mid-apply. No
        // stream read here: the caller folded the evidence, the domain
        // stays pure.
        let manual = matches!(
            (&reason, authz),
            (ReleaseReason::Curator, ReleaseAuthorization::CuratorWaiver)
        );
        condemnations.check_release(self.quarantine_status, manual)?;

        // FAIL-CLOSED PREDICATE (ADR 0007). A timer-driven release
        // (ReleaseReason::Timer) is authorized ONLY by ScanSucceeded,
        // ScanCleared, ScanWaived or ScanRecorded (the four scan-axis
        // authorities: the scan found nothing / the scan's verdict
        // permitted what it found / the operator waived scanning / the
        // operator declared the verdict non-gating), or by
        // PolicyReEvaluation (a re-judgement of the latest scan's stored
        // findings returned the artifact from a scan-axis rejection to a
        // hold whose window has since elapsed). PolicyReEvaluation also
        // pairs with its own ReleaseReason; CuratorWaiver pairs with
        // the curator's alone.
        // A computed deadline `<= now()` alone is NOT a release
        // authority — the window is never read here; expiry is the
        // sweep's *candidacy* signal, not its *authorization*.
        // The `(Curator, CuratorWaiver)` pair is
        // the single allow row for the whole manual-release surface;
        // every other cross pair involving either variant is denied
        // (deny-by-default preserved). `ReleaseReason::Admin` has no
        // allow row at all: no path mints it any more, and the arm
        // below keeps it denied rather than deleting a reason the
        // append-only stream still carries (ADR 0002).
        // ADR 0027: the timer arm carries a provenance
        // AND-precondition. A
        // `(Timer, ScanSucceeded|ScanCleared|ScanWaived|ScanRecorded|PolicyReEvaluation)`
        // release is authorized only when `provenance ∈ {NotRequired, Cleared}` —
        // a `Pending` (Required mode, not yet a `ProvenanceVerified`)
        // candidate stays quarantined (fail-closed). The Curator /
        // PolicyReEval arms IGNORE the provenance param — explicit
        // overrides are never blocked by provenance (the AND-precondition
        // is on the timer arm only, never a new `ReleaseAuthorization`).
        let provenance_clears_timer = matches!(
            provenance,
            ProvenanceClearance::NotRequired | ProvenanceClearance::Cleared
        );
        let authorized = match (&reason, authz) {
            (ReleaseReason::Timer, ReleaseAuthorization::ScanSucceeded) => provenance_clears_timer,
            // The scan found things and the verdict reached on it did
            // not block them. Same AND-precondition as the arm above:
            // a verdict about findings says nothing about provenance,
            // so a `Pending` (Required, unverified) candidate still
            // stays quarantined. Distinct from `ScanSucceeded` only in
            // what the token claims — the decision is the same, and
            // that is the point: the audit record stops asserting a
            // finding-free scan over an artifact that had findings.
            (ReleaseReason::Timer, ReleaseAuthorization::ScanCleared) => provenance_clears_timer,
            (ReleaseReason::Timer, ReleaseAuthorization::ScanWaived) => provenance_clears_timer,
            // `enforcement: record` — the scan ran and its verdict is
            // recorded rather than gating. Same AND-precondition as the
            // two arms above: recording a scan verdict says nothing about
            // provenance, so a `Pending` (Required, unverified) candidate
            // still stays quarantined.
            (ReleaseReason::Timer, ReleaseAuthorization::ScanRecorded) => provenance_clears_timer,
            // A policy re-evaluation re-derived the verdict over the
            // stored findings of the artifact's latest scan, found it no
            // longer holds the artifact, and returned it from a scan-axis
            // rejection to the hold while its window was still open. The
            // timer is candidacy; the re-judgement is the authority (ADR
            // 0041's un-reject direction, completed by a timer release —
            // the sweep's, or the scan path's inline one on an unchanged
            // verdict — once the window it deliberately left running has
            // elapsed). Same
            // AND-precondition as every other timer row: the re-judgement
            // was about scan evidence and says nothing about provenance,
            // so a `Pending` candidate stays held. From `Rejected` this
            // pairing never reaches here — the guard above refuses every
            // unattended pairing on that source state.
            (ReleaseReason::Timer, ReleaseAuthorization::PolicyReEvaluation) => {
                provenance_clears_timer
            }
            (ReleaseReason::Timer, _) => false,
            // No authority pairs with `Admin`. The reason stays in the
            // vocabulary because the stream is append-only and past
            // releases carry it; minting a new one is what this arm
            // refuses.
            (ReleaseReason::Admin, _) => false,
            (ReleaseReason::PolicyReEvaluation, ReleaseAuthorization::PolicyReEvaluation) => true,
            (ReleaseReason::PolicyReEvaluation, _) => false,
            (ReleaseReason::Curator, ReleaseAuthorization::CuratorWaiver) => true,
            (ReleaseReason::Curator, _) => false,
        };
        if !authorized {
            return Err(DomainError::Invariant(
                "release not authorized: timer-only release requires a \
                 finding-free scan, a scan whose verdict cleared the \
                 artifact, an explicit scan_backends:[] waiver, a \
                 recorded verdict under enforcement:record or a policy \
                 re-evaluation that lifted a scan-axis rejection, \
                 and a cleared/not-required provenance gate \
                 (fail-closed release predicate, ADR 0007)"
                    .into(),
            ));
        }

        self.quarantine_status = QuarantineStatus::Released;
        // A `Released` artifact carrying a rejection reason is an illegal
        // state: the column feeds the eligibility guards, and the next
        // policy pass would read it as a live rejection. Cleared
        // unconditionally rather than only on the override arm — the
        // assignment states the invariant instead of relying on the
        // field's incoming value, exactly as `re_evaluate` and
        // `repair_provenance_misrejection` do.
        self.rejection_reason = None;
        Ok(ArtifactReleased {
            artifact_id: self.id,
            released_by: reason,
            released_by_user_id: None,
            justification: None,
        })
    }

    /// Apply a provenance verdict to artifact state (ADR 0027, amended by
    /// ADR 0039's 2026-09-12 amendment). Returns the domain events to
    /// append — empty for the no-op / hold cases.
    ///
    /// **Not source-state-gated** — unlike every other method in this
    /// state machine, there is no `match self.quarantine_status` guard
    /// here; the caller (the provenance orchestrator) only ever invokes
    /// this against a held artifact, but the method itself is total over
    /// every [`QuarantineStatus`]. [`crate::entities::quarantine_transitions`]
    /// represents it as `QuarantineEvent::CompleteProvenance`, unrestricted
    /// (`Allowed` from every state) — there is no guard here for the table
    /// to replace.
    ///
    /// - [`ProvenanceOutcome::Verified`] → emit [`ProvenanceVerified`];
    ///   **status unchanged** (like `ScanCompleted(clean)`, a verified
    ///   attestation is a success record that does NOT release the
    ///   artifact early — the release gate reads its *existence* later).
    /// - [`ProvenanceOutcome::Rejected`] → emit [`ProvenanceRejected`]
    ///   **and** its [`ArtifactRejected`] companion; status →
    ///   [`QuarantineStatus::Rejected`].
    /// - [`ProvenanceOutcome::NoAttestation`] (the unsigned case) → no
    ///   event, status unchanged, in **every** mode. Under `Required` that
    ///   is a HOLD (the artifact stays `Quarantined`, which the release
    ///   gate reads as [`ProvenanceClearance::Pending`] — fail-closed, 503,
    ///   not downloadable); under `VerifyIfPresent` / `Off` it is the
    ///   allowed-unsigned no-op. The two are indistinguishable *here*
    ///   because the state transition is the same one; the application
    ///   layer separates them for reporting.
    /// - [`ProvenanceOutcome::Indeterminate`] (the check could not be
    ///   carried out) → the **same** answer as `NoAttestation`, for a
    ///   stronger reason: no event, status unchanged, in every mode. See
    ///   *Why a check that could not run is never terminal* below.
    ///
    /// # Why an unsigned artifact is never terminally rejected
    ///
    /// `NoAttestation` means "no signature had reached Hort when this
    /// verify ran". That is a statement about **a point in time**, not
    /// about the artifact — the very next second can falsify it, and with
    /// cosign it routinely does: the signer must resolve the subject
    /// manifest before it can attach a signature to it, so the verdict
    /// running first is the *normal* ordering. A terminal state asserts "no
    /// future evidence can change this", which for a missing signature is
    /// simply false.
    ///
    /// Holding costs nothing in safety: a `Quarantined` artifact is exactly
    /// as unrunnable as a `Rejected` one (503 to a pull, `Pending` at the
    /// release gate, layer bytes withheld), so "do not release" and "never
    /// reconsider" are separate properties and only the first is needed.
    /// Holding is also the same answer ADR 0007 already gives on the scan
    /// axis for "the check could not be completed": stay quarantined, write
    /// no status, self-heal when the evidence arrives.
    ///
    /// This arm used to consult three predicates — `window_open`,
    /// `is_referenced_descendant`, `is_constituent` — that enumerated
    /// *shapes* of "the evidence has not arrived yet" (a late anchor; a row
    /// that is already somebody's constituent; a row that can never carry
    /// an attestation of its own). Each was added after an incident, and
    /// each covered one shape; the subject manifest was a fourth shape the
    /// enumeration structurally could not reach. Since the reason holds
    /// regardless of shape, the enumeration is gone rather than extended —
    /// see ADR 0039's 2026-09-12 amendment, D1/D3.
    ///
    /// Only a **positive disproof** — a signature that is *present*,
    /// *readable* and invalid (untrusted key, digest mismatch, broken
    /// chain) — is a statement about the artifact, equally wrong at every
    /// later moment. That, and only that, is terminal, and it is terminal
    /// on every shape: subject, constituent and descendant alike, and
    /// immediately, even mid-window.
    ///
    /// `BundleMalformed` is deliberately absent from that list, and the
    /// distinction is between the domain and the system: handed a
    /// `Rejected(BundleMalformed)` this method still terminalises, because
    /// the domain's job is to apply the verdict it is given. No producer
    /// states it any more. Unreadable bytes are not a signature whose
    /// validity can be judged — nothing was proved, so nothing is
    /// condemned — and the verifiers skip them. See ADR 0039's 2026-10-14
    /// amendment, D10.
    ///
    /// # Why a check that could not run is never terminal
    ///
    /// [`ProvenanceOutcome::Indeterminate`] is the third answer the axis
    /// needs, and it is the argument above carried one step further. An
    /// unsigned artifact at least has a fact recorded about it — no
    /// signature had arrived. An indeterminate verdict records nothing
    /// about the artifact at all: the failure is on **our** side (a trust
    /// root with no usable key, attestation material we could never
    /// fetch), so the publisher's artifact is not implicated and there is
    /// nothing for a terminal state to assert. A misprovisioned key would
    /// otherwise terminalise every artifact it touched, and the operator
    /// who fixed the key would find a fleet of unrecoverable rows behind
    /// it.
    ///
    /// Its arm is therefore byte-identical to the `NoAttestation` arm —
    /// `Ok(Vec::new())`, no status write — and kept as its own arm rather
    /// than folded into an or-pattern, because the two hold for different
    /// reasons and a reader needs both. The mode is not consulted in
    /// either: emitting nothing *is* the hold under `Required` (the
    /// release gate reads the absent `ProvenanceVerified` as
    /// [`ProvenanceClearance::Pending`]) and the no-op under
    /// `VerifyIfPresent` / `Off`.
    ///
    /// # Why the rejection arm appends two events
    ///
    /// `quarantine_status = Rejected` with no `ArtifactRejected` on the
    /// stream is an illegal state: the status is a projection, the stream
    /// is the record (ADR 0002), and a status with no event behind it
    /// cannot be audited or re-derived. Every other axis already appends
    /// one alongside its own axis event (scan in `QuarantineUseCase`,
    /// curation in `CurationUseCase`, the retroactive policy path in
    /// `PolicyUseCase`); this arm is the one that did not. The companion
    /// carries [`RejectionReason::Provenance`] — a reason of its own rather
    /// than `Scanner`, because
    /// [`re_evaluate`](Self::re_evaluate) must keep refusing it: a forged
    /// signature does not become acceptable because a scan later passed
    /// (ADR 0041 invariant #6(a)).
    ///
    /// `self.rejection_reason` stays `None` for the same reason, and is
    /// **not** set to `Provenance`: the column feeds the *scan*-clearability
    /// guard, `None` already fails it, and the callers that re-derive a
    /// rejection reason read it from the stream
    /// (`scan_history::last_rejection_reason`), where the companion
    /// event now carries it.
    ///
    /// `backend` is the id of the verifier that produced the verdict
    /// (`port.name()`, e.g. `"cosign"`) — recorded on the event for audit
    /// attribution and kept consistent with the `hort_provenance_*{backend}`
    /// metric the orchestrator emits from the same value. (Hardcoding
    /// `"cosign"` here would mislabel a future Tier-2 verifier's events while
    /// its metric reported the real backend.)
    pub fn complete_provenance(
        &mut self,
        verdict: ProvenanceVerdict,
        backend: &str,
    ) -> DomainResult<Vec<DomainEvent>> {
        match verdict.outcome {
            ProvenanceOutcome::Verified {
                signer,
                predicate_type,
            } => {
                // Success record only — status is deliberately unchanged
                // (must NOT release early; the release sweep reads the
                // event's existence under `Required`).
                Ok(vec![DomainEvent::ProvenanceVerified(ProvenanceVerified {
                    artifact_id: self.id,
                    content_hash: self.sha256_checksum.clone(),
                    backend: backend.into(),
                    signer,
                    predicate_type,
                    // A direct verification of this artifact's own
                    // attestation — never a cascade (see
                    // `cascade_provenance_clearance`).
                    cascaded_from: None,
                })])
            }
            ProvenanceOutcome::Rejected(reason) => {
                self.quarantine_status = QuarantineStatus::Rejected;
                // A provenance rejection is not scan-clearable. Left `None`
                // (not `Provenance`) — the column feeds the scan-clearability
                // guard, which `None` already fails; the typed attribution
                // rides the `ArtifactRejected` companion below, which is
                // where every caller re-derives a rejection reason from.
                self.rejection_reason = None;
                Ok(vec![
                    DomainEvent::ProvenanceRejected(ProvenanceRejected {
                        artifact_id: self.id,
                        content_hash: self.sha256_checksum.clone(),
                        backend: backend.into(),
                        reason,
                    }),
                    // The terminal-status companion: a `Rejected` projection
                    // must have a terminal event behind it, exactly as the
                    // scan and curation axes already do.
                    DomainEvent::ArtifactRejected(ArtifactRejected {
                        artifact_id: self.id,
                        rejected_by: RejectionReason::Provenance,
                        reason: format!(
                            "provenance verification failed ({reason:?}) — backend {backend}"
                        ),
                    }),
                ])
            }
            // Unsigned — a hold under `Required`, the allowed-unsigned
            // no-op under `VerifyIfPresent` / `Off`. Same transition (none)
            // either way, so the mode is not consulted at all.
            ProvenanceOutcome::NoAttestation => Ok(Vec::new()),
            // The check could not be carried out. Nothing about the
            // artifact was established, so nothing was disproved and
            // nothing may terminalise: the same (absent) transition as the
            // unsigned hold, for a stronger reason — the failure is ours,
            // not the publisher's. Deliberately NOT merged into the arm
            // above: the two hold for different reasons, and a reader who
            // sees only one of them learns the wrong rule.
            ProvenanceOutcome::Indeterminate(_) => Ok(Vec::new()),
        }
    }

    /// Record a **cascaded** provenance clearance: this artifact is a
    /// constituent of a verified subject whose signed bytes bind this
    /// artifact's digest (ADR 0039 provenance-clearance cascade). cosign
    /// signs only the top-level digest, but that digest cryptographically
    /// covers the whole tree — an index's `manifests[]` digests are inside
    /// the signed index bytes and a manifest's config/layer digests are
    /// inside its bytes — so the signature over `cascaded_from` attests
    /// exactly this artifact's content too.
    ///
    /// Returns the [`ProvenanceVerified`] event to append, carrying the
    /// verified subject's hash in `cascaded_from` (the audit attribution:
    /// "cleared via signature over `cascaded_from`") and the subject's
    /// verified `signer`. Like the Verified arm of
    /// [`Self::complete_provenance`], this is a **success record only** —
    /// status is unchanged (`&self`, no mutation); the release sweep reads
    /// the event's existence under `Required` and every other gate (scan,
    /// observation window) stays per-artifact.
    ///
    /// Valid **only** from [`QuarantineStatus::Quarantined`] — the held,
    /// pending-provenance state. Every other state refuses
    /// (`Err(Invariant)`), fail-closed:
    /// - `Rejected` / `ScanIndeterminate` — terminal is terminal; a
    ///   cascade never resurrects a rejected constituent (the operator
    ///   re-pushes instead);
    /// - `Released` / `None` — outside the hold, nothing to clear.
    pub fn cascade_provenance_clearance(
        &self,
        cascaded_from: ContentHash,
        signer: SignerIdentity,
        predicate_type: Option<String>,
        backend: &str,
    ) -> DomainResult<ProvenanceVerified> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::CascadeProvenanceClearance,
            self.quarantine_status,
        )
        .is_none()
        {
            return Err(DomainError::Invariant(format!(
                "cannot cascade provenance clearance to artifact in state {}",
                self.quarantine_status
            )));
        }
        Ok(ProvenanceVerified {
            artifact_id: self.id,
            content_hash: self.sha256_checksum.clone(),
            backend: backend.into(),
            signer,
            predicate_type,
            cascaded_from: Some(cascaded_from),
        })
    }

    /// Terminal scan failure: the scanner could not decide. Fail-closed
    /// (ADR 0007). Valid from `Quarantined` (strict: the
    /// hold becomes indeterminate) and `None` (permissive
    /// `quarantineDuration:0`: an undecided scan retroactively blocks
    /// downloads, mirroring [`Self::reject_from_scan`]'s `None` source
    /// state).
    ///
    /// Rejects `Released` (already passed review — a later infra failure
    /// does not un-review it; that retroactive path is the
    /// rescan-amplification concern, deliberately not
    /// widened), `Rejected` (strictly-stronger terminal block — never
    /// downgrade "proven bad" to "unknown"), and `ScanIndeterminate`
    /// (idempotent no-op: returns `Err(Invariant)` *before* mutating so
    /// the orchestrator skips a duplicate event append, mirroring
    /// [`Self::tombstone_from_corruption`]'s already-rejected branch).
    pub fn fail_scan_indeterminate(
        &mut self,
        scanner: String,
        reason: String,
        attempts: u32,
    ) -> DomainResult<ScanIndeterminate> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::FailScanIndeterminate,
            self.quarantine_status,
        )
        .is_none()
        {
            let other = self.quarantine_status;
            return Err(DomainError::Invariant(format!(
                "cannot mark scan-indeterminate for artifact in state {other}"
            )));
        }
        self.quarantine_status = QuarantineStatus::ScanIndeterminate;
        Ok(ScanIndeterminate {
            artifact_id: self.id,
            scanner,
            reason,
            attempts,
        })
    }

    /// Re-evaluate after a scan-policy change cleared the scan block.
    /// Only valid from `Rejected`.
    ///
    /// If the quarantine observation window is still in the future,
    /// transitions back to `Quarantined` — the remaining window still
    /// applies. Otherwise transitions directly to `Released`.
    ///
    /// # Cross-axis release conjunction (ADR 0041, invariant #6)
    ///
    /// A `Rejected → Released` transition fires only on the full
    /// conjunction `scan ∧ curation ∧ provenance` — each conjunct
    /// *mechanized*, none merely proxied:
    ///
    /// - **(a) Rejection-axis eligibility.** Only an artifact whose
    ///   rejections **in force** (`condemnations`, folded by the caller
    ///   from its paired stream) are non-empty and **all** scan-clearable
    ///   — see [`is_scan_clearable`] and
    ///   [`CondemnationsInForce::check_re_judgement`] — is a candidate for
    ///   a scan re-judgement. A provenance- / curation- / admin- /
    ///   corruption-rejection in force, whatever landed after it, or
    ///   nothing in force at all, is **ineligible** and returns
    ///   `Err(Invariant)` without mutating, so the application pass skips
    ///   it (the artifact stays `Rejected`). `self.rejection_reason` is not
    ///   read: the latest reason is not the set in force.
    /// - **(b) Active provenance precondition.** The `Released` arm fires
    ///   only when `provenance ∈ {NotRequired, Cleared}` — a scan-cleared
    ///   artifact with `Pending` (Required mode, not yet a
    ///   `ProvenanceVerified`) provenance stays `Rejected` (fail-closed).
    /// - **(c) Active curation precondition.** **Both** arms fire only
    ///   when `curation == Cleared` — a `Blocked` (a currently-active
    ///   curation rule matches) artifact stays `Rejected` whether the
    ///   window has elapsed or not. Not covered by (a) (see
    ///   [`CurationClearance`]), and not deferrable the way (b) is: see
    ///   below.
    ///
    /// `provenance` and `curation` are verified facts the application
    /// layer computes from the live provenance state / curation rules and
    /// passes in (mirroring the [`ProvenanceClearance`] param on
    /// [`Self::release`]); the domain stays pure (no I/O). `derived` is
    /// the same shape for the artifact's age evidence: the application
    /// layer owns the reads ADR 0054's sources need, and the
    /// re-quarantine arm stamps
    /// [`DerivedAnchor::re_entry_anchor`] over it. A
    /// [`DerivedAnchor`] can only come from
    /// [`derive_quarantine_anchor`](crate::policy::derive_quarantine_anchor),
    /// so no wall-clock reading can reach the anchor through this
    /// parameter — `now` is for the deadline comparison below and
    /// nothing else.
    ///
    /// **(c) gates the whole method; (b) gates only the release arm.**
    /// The asymmetry is not a judgement about which axis matters more —
    /// it is about which gate the artifact reaches next.
    ///
    /// The **re-quarantine** arm (`Rejected → Quarantined`, window still
    /// active) leaves the artifact held and hands it to the timer sweep,
    /// which releases it through [`Self::release`]. That function carries
    /// a provenance AND-precondition on each of its timer arms, so a
    /// provenance question deferred to it is a question that still gets
    /// asked — which is why (b) may stay on the release arm. It takes no
    /// curation input at all, and nothing else between the re-quarantine
    /// and the timer release asks one: the retroactive curation pass walks
    /// only the *active* population, so a rule applied while this
    /// artifact was `Rejected` never marked it. A curation block deferred
    /// to the timer is therefore a conjunct dropped, not deferred, and
    /// ADR 0041 invariant #6 requires each conjunct mechanized rather than
    /// proxied. So the curation conjunct is checked before the window
    /// branch, and a `Blocked` artifact stays `Rejected` from either arm.
    ///
    /// The reason guard (a) likewise gates the whole method.
    ///
    /// **The window check reads the transient
    /// [`Self::quarantine_deadline`]** — the computed deadline, NOT the
    /// stored anchor [`Self::quarantine_window_start`]
    /// (the anchor is always in the past, so comparing it to `now` would
    /// always read "elapsed" and release a re-evaluated `Rejected`
    /// artifact ~`duration` early). The application caller
    /// (`PolicyUseCase`) hydrates `quarantine_deadline` from
    /// [`crate::policy::effective_quarantine_deadline`] before calling
    /// this method; an un-hydrated `None` is treated as "elapsed",
    /// matching the historic no-quarantine-hold semantics.
    pub fn re_evaluate(
        &mut self,
        now: DateTime<Utc>,
        provenance: ProvenanceClearance,
        curation: CurationClearance,
        derived: DerivedAnchor,
        condemnations: &CondemnationsInForce,
    ) -> DomainResult<DomainEvent> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::ReEvaluate,
            self.quarantine_status,
        )
        .is_none()
        {
            return Err(DomainError::Invariant(format!(
                "cannot re-evaluate artifact in state {}",
                self.quarantine_status
            )));
        }

        // (a) Eligibility guard: only an artifact whose rejections in force
        // are ALL scan-clearable is a candidate for a scan re-judgement —
        // every one of them, not the latest: a scan-axis rejection that
        // landed over a corruption tombstone or a curator's block does not
        // make that block clearable. Nothing in force (the reason-less
        // rejection) is ineligible too. Return without mutating so the
        // application pass leaves the artifact `Rejected`. The same
        // predicate the scan-axis fold asks before it accepts a
        // re-judgement, so the entity and the fold cannot disagree about
        // which re-evaluation lifted a condemnation.
        condemnations.check_re_judgement()?;

        // (c) The active-curation conjunct, before the window branch, so
        // it holds on BOTH targets. Neither one can answer it later: a
        // `Released` artifact is past every gate, and the timer release a
        // re-quarantine hands off to reads provenance only. See the
        // rustdoc for why (b) is not here with it.
        if !matches!(curation, CurationClearance::Cleared) {
            return Err(DomainError::Invariant(format!(
                "cannot re-evaluate artifact under an active curation block: \
                 cross-axis release conjunction not satisfied \
                 (curation={curation:?}) — ADR 0041 invariant #6(c)"
            )));
        }

        let still_in_window = self
            .quarantine_deadline
            .is_some_and(|deadline| deadline > now);

        if still_in_window {
            self.quarantine_status = QuarantineStatus::Quarantined;
            // The artifact stays held; clearing the scan reason here keeps
            // a subsequent re-evaluation from treating a now-re-quarantined
            // artifact as a stale scan rejection. The eventual timer
            // release applies the provenance gate via `release()`, which is
            // what lets `provenance` go unread on this arm; the curation
            // conjunct is already settled above, because that release
            // cannot ask it.
            self.rejection_reason = None;
            // The re-quarantine preserves the original anchor — the
            // observation window is unchanged, not restarted.
            let anchor = derived.re_entry_anchor(self.quarantine_window_start);
            // On the row as well as on the event, because the two must
            // agree: a `Quarantined` row whose anchor is NULL has no
            // deadline for the scan fast path or `is_window_elapsed`, and
            // the release sweep measures it from `created_at` instead of
            // the anchor announced here; a row whose anchor disagrees with
            // the event that announced it describes a window no reader can
            // confirm.
            self.quarantine_window_start = Some(anchor);
            Ok(DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id: self.id,
                quarantine_window_start: anchor,
            }))
        } else {
            // (b) The release arm additionally requires provenance to
            // currently clear — there is no later gate for it here, where
            // the re-quarantine arm has one. A pending/failed provenance
            // keeps the artifact `Rejected` (fail-closed); return without
            // mutating so the pass skips it. (c) was settled before the
            // window branch and holds on this arm too.
            let provenance_clears = matches!(
                provenance,
                ProvenanceClearance::NotRequired | ProvenanceClearance::Cleared
            );
            if !provenance_clears {
                // Curation is provably `Cleared` here — the guard above
                // returned otherwise — so naming it in the message would
                // report a conjunct that did not deny.
                return Err(DomainError::Invariant(format!(
                    "cannot release re-evaluated artifact: cross-axis release \
                     conjunction not satisfied (provenance={provenance:?}) \
                     — ADR 0041 invariant #6(b)"
                )));
            }

            self.quarantine_status = QuarantineStatus::Released;
            self.rejection_reason = None;
            // PolicyReEvaluation is system-driven
            // (no operator attribution); the variant invariant requires
            // both fields `None`.
            Ok(DomainEvent::ArtifactReleased(ArtifactReleased {
                artifact_id: self.id,
                released_by: ReleaseReason::PolicyReEvaluation,
                released_by_user_id: None,
                justification: None,
            }))
        }
    }

    /// **The corrective path out of D6's illegal state.** Returns an
    /// artifact from `Rejected`-with-nothing-in-force back to
    /// `Quarantined`, from which the ordinary release sweep takes over.
    ///
    /// # Why this exists, and why `re_evaluate` is not it
    ///
    /// Before ADR 0039's 2026-09-12 amendment, an artifact under
    /// `provenanceMode: required` whose signature had not yet reached
    /// Hort when the verify ran was driven terminal — status `Rejected`,
    /// `rejection_reason = None`, and **no `ArtifactRejected` on the
    /// stream** (the provenance axis did not append one; see
    /// [`Self::complete_provenance`]). That verdict was never entitled to
    /// terminalise anything (D1), and it stranded two populations:
    ///
    /// - the one where the signature **then landed**, writing a
    ///   `ProvenanceVerified` to the same stream, so the artifact is
    ///   condemned by a verdict its own stream contradicts; and
    /// - the one where it never can — a descriptor that is itself part of
    ///   a signature (the `application/vnd.oci.empty.v1+json` config,
    ///   whose bytes are the two-byte `{}`) receives no signature of its
    ///   own, ever, so no contradiction will arrive to be read. Here the
    ///   rejection's own reason is the proof: `Unsigned` and nothing
    ///   else on the stream.
    ///
    /// Both are reached, and only those two — see conjunct 3.
    ///
    /// [`Self::re_evaluate`] cannot help: its eligibility guard admits
    /// only a *scan-clearable* rejection, and it must keep refusing this
    /// one — a scan re-judgement must never clear a provenance rejection
    /// (ADR 0041 invariant #6(a)). That refusal is correct, which is why
    /// this is a separate, narrower transition rather than a widening of
    /// that guard.
    ///
    /// # The predicate — all three conjuncts, each load-bearing
    ///
    /// 1. `quarantine_status == Rejected` — the source-state guard,
    ///    enforced by the [`quarantine_transitions`] table.
    /// 2. **nothing in force** — `condemnations` (the fold of the
    ///    artifact's complete paired stream) holds no rejection. **Without
    ///    this a genuine terminal rejection would be in range**: every real
    ///    rejection (scan, curation, curator, admin, a paired provenance
    ///    *disproof*, a CAS-corruption tombstone) is in force until an
    ///    authority entitled to lift it does, and nothing lifts corruption
    ///    — a legacy tombstone carrying `ArtifactCorrupted` alone included
    ///    (see [`CondemnationsInForce`]). The question is what is **in
    ///    force**, not what was ever recorded: an earlier rejection a
    ///    competent authority has since lifted is in the history and no
    ///    longer condemns, so such a row is judged on conjunct 3 like any
    ///    other. That widening stays narrow because conjunct 3 still has to
    ///    hold, so a row with no provenance verdict is refused by its own
    ///    arm.
    /// 3. `provenance.disproves_terminality()` — the provenance evidence
    ///    on the stream establishes that this terminalisation was
    ///    structurally invalid. **A disjunction of two proofs**
    ///    (see [`ProvenanceRejectionEvidence`]), because a rejection can
    ///    be entitled to no terminal state for either of two reasons:
    ///    - [`Contradicted`](ProvenanceRejectionEvidence::Contradicted) —
    ///      a `ProvenanceVerified` IS on the stream, so the stream
    ///      contradicts the verdict outright; or
    ///    - [`NeverTerminal`](ProvenanceRejectionEvidence::NeverTerminal)
    ///      — the stream's only provenance verdict is a
    ///      `ProvenanceRejected{Unsigned}`, a statement about a point in
    ///      time, which ADR 0039 D1 forbids from ever being terminal.
    ///
    ///    **Without this conjunct a genuine provenance disproof would be
    ///    in range** — a signature that is present and wrong is a
    ///    statement about the artifact and D1 permits it to be terminal.
    ///    A paired disproof whose rejection a curator waived passes
    ///    conjunct 2 with nothing in force; a disproof written before the
    ///    D6 companion existed passes it too, because nothing was ever in
    ///    force to lift. The companion-less refusal
    ///    ([`UnpairedDisproof`](ProvenanceRejectionEvidence::UnpairedDisproof))
    ///    is what keeps the second out of range whatever verification the
    ///    stream carries, and it outranks the other arms; see
    ///    [`ProvenanceRejectionEvidence`] for the four cases over a
    ///    positive disproof. The refusals
    ///    ([`UnpairedDisproof`](ProvenanceRejectionEvidence::UnpairedDisproof),
    ///    [`Disproved`](ProvenanceRejectionEvidence::Disproved),
    ///    [`NoVerdict`](ProvenanceRejectionEvidence::NoVerdict)) are each
    ///    load-bearing for that reason.
    ///
    /// Together the three are the machine-checkable statement of *"this
    /// artifact's status records a terminal provenance verdict that was
    /// never entitled to be one"*. Conjuncts 2 and 3 are stream facts, so
    /// the application layer resolves them and passes them in as verified
    /// facts — the same shape as [`ProvenanceClearance`] on
    /// [`Self::release`], keeping the domain pure.
    ///
    /// # Why the second arm does not release an unsigned artifact
    ///
    /// The first arm's safety is self-evident: the stream itself
    /// contradicts the verdict. The second arm's rests on conjuncts 1
    /// and 2 — a terminal status with nothing in force behind it — **plus
    /// the hold that follows**, and not on any evidence that the artifact
    /// was signed. It has none.
    ///
    /// That is sufficient because of the next paragraph's exit:
    /// `Rejected -> Quarantined`, never `Released`. The artifact lands
    /// back in front of the ordinary release sweep carrying its original
    /// anchor, and the sweep applies the **live** gates. An artifact that
    /// really was never signed resolves `Pending` at the provenance leg
    /// of a `provenanceMode: required` repository's release gate, and
    /// `Pending` denies the timer arm of [`Self::release`] — so the sweep
    /// **holds** it: it neither releases nor re-rejects. That is exactly
    /// D1's prescribed behaviour for an unsigned artifact, and it is the
    /// sweep's job rather than this repair's. (Restoring the hold is also
    /// what makes the provenance-clearance cascade reachable again:
    /// [`Self::cascade_provenance_clearance`] refuses a `Rejected`
    /// artifact, so for a constituent whose clearance can only ever come
    /// from its parent, the illegal terminal state was the thing
    /// blocking its one real exit.)
    ///
    /// # Why `Quarantined` and not `Released`
    ///
    /// The repair undoes an illegal terminalisation; it does not decide
    /// whether the artifact may now be served. Returning it to the hold
    /// puts it back in front of the ordinary release sweep, which applies
    /// the live scan, curation and provenance gates. The original
    /// observation-window anchor is preserved (not restarted), exactly as
    /// [`Self::re_evaluate`]'s re-quarantine arm does — the window was
    /// always running; only the verdict was wrong.
    ///
    /// `rejection_reason` is cleared for the same reason it is cleared
    /// there: a re-quarantined artifact must not read as a stale
    /// rejection to the next reader. (For this population the column is
    /// already `None`; the assignment states the invariant rather than
    /// relying on the field's incoming value.)
    ///
    /// `derived` is the artifact's age evidence, resolved by the
    /// application layer and composed with the existing window by
    /// [`DerivedAnchor::re_entry_anchor`] — the same shape as
    /// `condemnations` and `provenance`, and for the same reason: the
    /// evidence needs I/O and the domain does none. `condemnations` is a
    /// mandatory parameter, as on [`Self::release`] and
    /// [`Self::re_evaluate`], so the repair is always handed the fold
    /// rather than a summary of the stream it could disagree with.
    pub fn repair_provenance_misrejection(
        &mut self,
        condemnations: &CondemnationsInForce,
        provenance: ProvenanceRejectionEvidence,
        derived: DerivedAnchor,
    ) -> DomainResult<ArtifactQuarantined> {
        if quarantine_transitions::allowed_targets(
            QuarantineEvent::RepairProvenanceMisrejection,
            self.quarantine_status,
        )
        .is_none()
        {
            return Err(DomainError::Invariant(format!(
                "cannot repair a provenance misrejection for artifact in state {}: \
                 only a Rejected artifact can be in the illegal state this repairs",
                self.quarantine_status
            )));
        }

        if condemnations.any_in_force() {
            return Err(DomainError::Invariant(format!(
                "refusing to repair artifact {}: {} in force on its stream, so it is \
                 condemned by a recorded verdict nothing entitled to lift it has lifted — \
                 not the illegal state ADR 0039's 2026-09-12 amendment (D6) names",
                self.id,
                condemnations.in_force_kinds().join(", ")
            )));
        }

        match provenance {
            // The two proofs — see `ProvenanceRejectionEvidence`.
            ProvenanceRejectionEvidence::Contradicted
            | ProvenanceRejectionEvidence::NeverTerminal => {}
            ProvenanceRejectionEvidence::UnpairedDisproof(reason) => {
                return Err(DomainError::Invariant(format!(
                    "refusing to repair artifact {}: its stream carries a positive \
                     provenance disproof ({reason:?}) with no ArtifactRejected{{Provenance}} \
                     companion of its own, so no rejection was ever recorded for it and \
                     nothing has lifted it — whatever verification the stream also carries. \
                     The pairing is an observation, not a proof of one append: a companion \
                     is the next event on the stream carrying the disproof's correlation id, \
                     the store records no append boundary a reader could check, and either \
                     observation failing reads as unpaired",
                    self.id
                )));
            }
            ProvenanceRejectionEvidence::Disproved(reason) => {
                return Err(DomainError::Invariant(format!(
                    "refusing to repair artifact {}: its stream carries a positive \
                     provenance disproof ({reason:?}) — a signature that is present and \
                     wrong is a statement about the artifact, so that verdict is \
                     entitled to be terminal (ADR 0039 D1/D4) and is not the illegal \
                     state this repairs",
                    self.id
                )));
            }
            ProvenanceRejectionEvidence::NoVerdict => {
                return Err(DomainError::Invariant(format!(
                    "refusing to repair artifact {}: its stream carries no provenance \
                     verdict at all and no ProvenanceVerified, so nothing establishes \
                     that this rejection came from the provenance axis or that it was \
                     never entitled to be terminal — an unexplained rejection stays as \
                     it is",
                    self.id
                )));
            }
        }

        self.quarantine_status = QuarantineStatus::Quarantined;
        self.rejection_reason = None;
        // The original anchor — the observation window is restored,
        // not restarted.
        let anchor = derived.re_entry_anchor(self.quarantine_window_start);
        // On the row as well as on the event — see
        // [`Self::re_evaluate`]'s re-quarantine arm for why they must
        // agree. The population this repair reaches is exactly the one
        // where it matters: a `Rejected` artifact can carry no window at
        // all (`reject_from_scan` is admissible from `None` under
        // `quarantineDuration: 0`), and leaving the row NULL would hand
        // the release sweep an artifact it can measure only from
        // `created_at`, and every other window reader one with no
        // deadline at all.
        self.quarantine_window_start = Some(anchor);
        Ok(ArtifactQuarantined {
            artifact_id: self.id,
            quarantine_window_start: anchor,
        })
    }

    /// Record the **deletion** of this artifact — the terminal
    /// artifact-lifecycle transition on the operator/registry-API axis.
    ///
    /// Deletion is a **soft delete**: the projection row survives with
    /// `deleted_at` set and the CAS blob is untouched at this transition
    /// (blob lifetime is refcount-gated GC, never a per-artifact delete —
    /// another repository's artifact may reference the same bytes; the
    /// emitted [`ArtifactDeleted`] is the work item the storage-GC sweep
    /// consumes to release this artifact's references and collect the
    /// blob once nothing else holds it). What changes
    /// is that the artifact leaves the live catalog: every live read
    /// filters `deleted_at IS NULL`, and the `(repository_id, path)`
    /// unique index is predicated on the same, so the freed path admits a
    /// fresh ingest as a NEW artifact (new id, new row, new stream).
    ///
    /// Deliberately **orthogonal to [`QuarantineStatus`]**: this method
    /// does not touch `quarantine_status`, and there is no `Deleted`
    /// status variant. A `Released` artifact and a `Rejected` one are
    /// both deletable, and the pre-deletion status is exactly what an
    /// auditor needs preserved. For the same reason deletion does not go
    /// through the [`quarantine_transitions`] table — that table models
    /// the scan-verdict axis only.
    ///
    /// Idempotency guard: deleting an already-deleted artifact is an
    /// invariant violation, not a second deletion — the terminal event
    /// must appear at most once on the stream. Callers that treat a
    /// re-delete as a benign no-op resolve it before reaching here (the
    /// adapter's conditional `WHERE deleted_at IS NULL` write matches no
    /// row and surfaces `NotFound`).
    ///
    /// `deleted_at` is caller-supplied rather than read from a clock so
    /// the entity stays pure and the persisted column and the entity
    /// agree on one timestamp.
    pub fn delete(&mut self, deleted_at: DateTime<Utc>) -> DomainResult<ArtifactDeleted> {
        if let Some(at) = self.deleted_at {
            return Err(DomainError::Invariant(format!(
                "artifact {} was already deleted at {at}",
                self.id
            )));
        }
        self.deleted_at = Some(deleted_at);
        Ok(ArtifactDeleted {
            artifact_id: self.id,
            repository_id: self.repository_id,
            path: self.path.clone(),
            content_hash: self.sha256_checksum.clone(),
        })
    }

    /// Check if downloads are allowed.
    ///
    /// A deleted artifact is never downloadable, whatever its quarantine
    /// status was when it was deleted. In practice every live read
    /// already filters deleted rows out, so this conjunct is
    /// defence-in-depth against a caller that materialised an artifact
    /// through the deletion path itself.
    pub fn is_downloadable(&self) -> bool {
        self.deleted_at.is_none()
            && matches!(
                self.quarantine_status,
                QuarantineStatus::None | QuarantineStatus::Released
            )
    }

    /// Check if promotion is allowed. Deleted artifacts are not
    /// promotable — same reasoning as [`Self::is_downloadable`].
    pub fn is_promotable(&self) -> bool {
        self.deleted_at.is_none()
            && matches!(
                self.quarantine_status,
                QuarantineStatus::None | QuarantineStatus::Released
            )
    }
}

/// Is a rejection **scan-clearable** — i.e. on the scan axis, so a later
/// scan-policy loosen can re-release it (ADR 0041 invariant #6 (a))?
///
/// The scan-axis reasons are [`RejectionReason::Scanner`] (a fresh-scan
/// rejection) and [`RejectionReason::ScanPolicyRetroactive`] (a retroactive
/// scan-policy tighten re-hold — see
/// [`Artifact::reject_from_scan_policy_retroactive`]). Both are cleared by
/// re-deriving the verdict over the artifact's stored findings, so a
/// subsequent loosen must be able to re-release an artifact re-held by an
/// earlier tighten — otherwise a tighten→loosen sequence would strand it
/// `Rejected` forever.
///
/// Every other reason is **not** scan-clearable and stays held:
/// `Admin`, `Curator` (manual decisions), `CurationRetroactive` (curation
/// axis), `Provenance` (a forged signature does not become acceptable
/// because a scan later passed), `Corruption` (below), and an unknown
/// `None` (a legacy / reason-less rejection). Exhaustive `match` (no
/// wildcard) so a future `RejectionReason` variant forces a deliberate
/// scan-clearable / not decision here rather than silently defaulting to
/// eligible.
///
/// **`Corruption` is refused deliberately.** A byte mismatch does not
/// become curable because a scan passes: the scanner reads the bytes the
/// storage backend returns and reports what it finds *in* them, which says
/// nothing about whether they are the bytes this artifact's content hash
/// names. A clean verdict over corrupt bytes is a clean verdict over
/// somebody else's content. **No manual release reaches it either** — see
/// [`is_curator_overridable`], which refuses it for a reason of its own:
/// the out-of-band comparison a curator can perform confirms nothing about
/// bytes that disagree with the hash naming them, and the storage
/// adapters' `VerifyingReader` fails the read regardless (ADR 0003's
/// read-verification amendment). Recovering a false positive
/// means re-ingesting the restored blob, not clearing a flag. Before the
/// corruption axis had a variant this refusal happened by accident — the
/// column was left `None`, and `None` already fails here; it is now stated
/// rather than inherited.
pub fn is_scan_clearable(reason: Option<&RejectionReason>) -> bool {
    match reason {
        Some(RejectionReason::Scanner) | Some(RejectionReason::ScanPolicyRetroactive) => true,
        Some(RejectionReason::Admin)
        | Some(RejectionReason::Curator { .. })
        | Some(RejectionReason::CurationRetroactive { .. })
        | Some(RejectionReason::Provenance)
        | Some(RejectionReason::Corruption)
        | None => false,
    }
}

/// May a human on the **curation axis** override this rejection — i.e.
/// does the one manual release ([`Artifact::release`] under
/// `(ReleaseReason::Curator, ReleaseAuthorization::CuratorWaiver)`) reach
/// the axis the artifact was rejected on (ADR 0007, "One authority owns
/// the manual release", subsection "The axis boundary for a `Rejected`
/// artifact")?
///
/// # A sibling of [`is_scan_clearable`], never a widening of it
///
/// The two answer different questions. [`is_scan_clearable`] asks *"can a
/// re-judgement of the evidence clear this?"* and is consulted by
/// [`Artifact::re_evaluate`], which runs **unattended** off a policy pass.
/// This one asks *"may a human on the curation axis override this?"*.
/// Widening `is_scan_clearable` to cover the curator's reach would let a
/// *policy re-evaluation* silently clear a curator's own block and a
/// provenance disproof — exactly what ADR 0041's invariant #6(a) forbids:
/// a forged signature does not become acceptable because a scan later
/// passed, and nothing a scan observes bears on a curation decision. A
/// curator's override is not a re-judgement of the evidence, so it gets
/// its own predicate and `is_scan_clearable` keeps its narrow answer.
///
/// Both matches are exhaustive and **wildcard-free**, so an eighth
/// [`RejectionReason`] is a compile error in both and has to be
/// classified on each axis deliberately.
///
/// # Why the scan and curation axes are in
///
/// Both are verdicts about findings, and a curator is the authority
/// trusted to weigh findings: `Scanner` / `ScanPolicyRetroactive` are the
/// scanner's and the policy's reading of them, `Curator` /
/// `CurationRetroactive` are a curator's own and a curation rule's. An
/// authority that may block may unblock; without this the curator could
/// block and never undo it.
///
/// # Why `Provenance` is in
///
/// This is the arm a later reader will want to reverse, so the reasoning
/// is here rather than in a commit message. What a curator verifies out of
/// band — **this content hash against the publisher's own release page** —
/// answers exactly the question a signature answers, which is attribution.
/// The instrument works in **both** directions, and that is what makes it
/// an instrument rather than a loophole:
///
/// - A third party who attached a broken signature to a *genuine*
///   artifact leaves the bytes genuine, and the comparison confirms them.
///   That case is an availability gap today, not a risk.
/// - An attacker who modified the artifact and signed it with their own
///   key fails that same comparison, so the curator does not override.
///
/// The artifact is already *identified* — by its content hash, and on a
/// pull-through path by a verified upstream checksum (ADR 0006). What
/// provenance adds is attribution, and the comparison above is precisely
/// the information a "a curator can hold nothing relevant here" premise
/// claimed could not exist.
///
/// # Why `Corruption` is out, permanently
///
/// The stored bytes do not match the content hash naming them. So
/// whatever the publisher attests, the bytes hort holds are **not those
/// bytes**: the curator's comparison can confirm nothing, and the storage
/// adapters' `VerifyingReader` fails the read regardless (ADR 0003's
/// read-verification amendment). That is the difference between a risky
/// override and a meaningless one — refused permanently, not pending a
/// mechanism. Recovering a false positive means re-ingesting the restored
/// blob.
///
/// # Why `Admin` is out
///
/// Not a severity judgement: no production path mints
/// [`RejectionReason::Admin`] at all (every construction in the tree is
/// inside a `#[cfg(test)]` module), which is the enum-level statement of
/// the same decision ADR 0007 records on the release side — **admin does
/// not make domain verdicts**. There is no admin rejection in the field to
/// override, so this predicate adds no path to one. The variant stays in
/// the vocabulary because the stream is append-only (ADR 0002).
///
/// # Why `None` is out
///
/// A `Rejected` artifact with no recorded reason is the illegal state ADR
/// 0039's 2026-09-12 amendment (D6) names — a terminal status with nothing
/// on the stream to audit it by — not an open door. Its corrective exit is
/// [`Artifact::repair_provenance_misrejection`], which proves the
/// terminalisation was structurally invalid before undoing it — and
/// returns the artifact to the hold rather than releasing it; a release
/// that guessed from an absent reason would override whatever axis
/// actually condemned the artifact.
pub fn is_curator_overridable(reason: Option<&RejectionReason>) -> bool {
    match reason {
        Some(RejectionReason::Scanner)
        | Some(RejectionReason::ScanPolicyRetroactive)
        | Some(RejectionReason::Curator { .. })
        | Some(RejectionReason::CurationRetroactive { .. })
        | Some(RejectionReason::Provenance) => true,
        Some(RejectionReason::Admin) | Some(RejectionReason::Corruption) | None => false,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The rejections in force on a stream that recorded exactly the
    /// reason the fixture holds in `rejection_reason`, and nothing else —
    /// the single-reason stream every fixture that sets the field directly
    /// models. `None` is a stream with no rejection at all. Tests about a
    /// stream with more than one rejection build it with
    /// [`CondemnationsInForce::from_events`] instead.
    fn recorded_in(a: &Artifact) -> CondemnationsInForce {
        match &a.rejection_reason {
            Some(reason) => in_force(std::slice::from_ref(reason)),
            None => CondemnationsInForce::from_events(std::iter::empty()),
        }
    }

    /// The rejections in force on a stream that recorded `reasons`, in
    /// order, with nothing lifting any of them.
    fn in_force(reasons: &[RejectionReason]) -> CondemnationsInForce {
        let events: Vec<DomainEvent> = reasons
            .iter()
            .map(|reason| {
                DomainEvent::ArtifactRejected(ArtifactRejected {
                    artifact_id: Uuid::nil(),
                    rejected_by: reason.clone(),
                    reason: "fixture".into(),
                })
            })
            .collect();
        CondemnationsInForce::from_events(&events)
    }

    use crate::entities::scan_policy::ProvenanceMode;
    use crate::ports::provenance::{IndeterminateReason, ProvenanceRejectReason};

    // -- QuarantineStatus ---------------------------------------------------

    #[test]
    fn quarantine_display() {
        assert_eq!(QuarantineStatus::None.to_string(), "none");
        assert_eq!(QuarantineStatus::Quarantined.to_string(), "quarantined");
        assert_eq!(QuarantineStatus::Released.to_string(), "released");
        assert_eq!(QuarantineStatus::Rejected.to_string(), "rejected");
        // The terminal scan-failure state's wire form (ADR 0007).
        assert_eq!(
            QuarantineStatus::ScanIndeterminate.to_string(),
            "scan_indeterminate"
        );
    }

    #[test]
    fn quarantine_from_str_roundtrip() {
        for name in &[
            "none",
            "quarantined",
            "released",
            "rejected",
            "scan_indeterminate",
        ] {
            let parsed: QuarantineStatus = name.parse().unwrap();
            assert_eq!(parsed.to_string(), *name);
        }
    }

    #[test]
    fn quarantine_from_str_scan_indeterminate_case_insensitive() {
        let parsed: QuarantineStatus = "SCAN_INDETERMINATE".parse().unwrap();
        assert_eq!(parsed, QuarantineStatus::ScanIndeterminate);
    }

    #[test]
    fn quarantine_from_str_case_insensitive() {
        let parsed: QuarantineStatus = "QUARANTINED".parse().unwrap();
        assert_eq!(parsed, QuarantineStatus::Quarantined);
    }

    #[test]
    fn quarantine_from_str_invalid() {
        let result: Result<QuarantineStatus, _> = "pending".parse();
        assert!(result.is_err());
    }

    #[test]
    fn quarantine_copy() {
        let a = QuarantineStatus::Released;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn terminal_is_exactly_rejected_and_scan_indeterminate() {
        assert!(QuarantineStatus::Rejected.is_terminal());
        assert!(QuarantineStatus::ScanIndeterminate.is_terminal());
        assert!(!QuarantineStatus::None.is_terminal());
        assert!(!QuarantineStatus::Released.is_terminal());
        assert!(!QuarantineStatus::Quarantined.is_terminal());
    }

    /// `worst_of` is a fold over a version's per-file statuses, so the
    /// property that matters is not any one pair but that the result
    /// does not depend on the order the files arrived in — which is
    /// exactly what the artifact reads cannot guarantee. Asserted over
    /// the whole vocabulary: commutative, associative, idempotent.
    #[test]
    fn worst_of_is_order_independent_over_the_whole_vocabulary() {
        for a in QuarantineStatus::ALL {
            assert_eq!(a.worst_of(a), a, "idempotent");
            for b in QuarantineStatus::ALL {
                assert_eq!(a.worst_of(b), b.worst_of(a), "commutative: {a:?} {b:?}");
                for c in QuarantineStatus::ALL {
                    assert_eq!(
                        a.worst_of(b).worst_of(c),
                        a.worst_of(b.worst_of(c)),
                        "associative: {a:?} {b:?} {c:?}",
                    );
                }
            }
        }
    }

    /// The load-bearing half of the ordering: a version mixing a
    /// servable file with a non-servable one reports the non-servable
    /// status, so `NonServableStatusFilter` drops the version rather
    /// than advertising one whose download would `503`.
    #[test]
    fn worst_of_lets_any_non_servable_file_decide_the_version() {
        for servable in [QuarantineStatus::Released, QuarantineStatus::None] {
            for non_servable in [
                QuarantineStatus::Quarantined,
                QuarantineStatus::Rejected,
                QuarantineStatus::ScanIndeterminate,
            ] {
                assert_eq!(
                    servable.worst_of(non_servable),
                    non_servable,
                    "{servable:?} + {non_servable:?}",
                );
            }
        }
    }

    /// The exact ordering, pinned pair by pair — this is the rule the
    /// Maven A-level fold carried before it was hoisted here, and
    /// hoisting it must not have changed any format's behaviour.
    #[test]
    fn worst_of_ranks_rejected_over_quarantined_over_indeterminate_over_released_over_none() {
        use QuarantineStatus as Q;
        assert_eq!(Q::Rejected.worst_of(Q::Quarantined), Q::Rejected);
        assert_eq!(
            Q::Quarantined.worst_of(Q::ScanIndeterminate),
            Q::Quarantined
        );
        assert_eq!(
            Q::ScanIndeterminate.worst_of(Q::Released),
            Q::ScanIndeterminate
        );
        assert_eq!(Q::Released.worst_of(Q::None), Q::Released);
        assert_eq!(Q::Rejected.worst_of(Q::None), Q::Rejected);
    }

    /// [`QuarantineStatus::ALL`] is the whole vocabulary, and both
    /// halves of this test are load-bearing: the wildcard-free `match`
    /// makes a sixth variant a compile error here, and the length
    /// assertion makes it a *failure* until that variant also joins the
    /// constant. Without the second half a new variant could compile
    /// (the match would need a new arm, which the author adds) while
    /// `ALL` stayed five long, and every set derived from it — the
    /// persisted terminal-status set among them — would be silently
    /// short.
    #[test]
    fn all_lists_every_variant() {
        for status in QuarantineStatus::ALL {
            match status {
                QuarantineStatus::None
                | QuarantineStatus::Quarantined
                | QuarantineStatus::Released
                | QuarantineStatus::Rejected
                | QuarantineStatus::ScanIndeterminate => {}
            }
        }
        assert_eq!(
            QuarantineStatus::ALL.len(),
            5,
            "a new QuarantineStatus variant must join ALL, or every set derived from it \
             (the terminal-status set a deliverability query binds included) stays narrower \
             than the vocabulary"
        );
        // No duplicates: a repeated variant would make a derived set
        // name the same status twice and could mask a missing one.
        for status in QuarantineStatus::ALL {
            assert_eq!(
                QuarantineStatus::ALL
                    .iter()
                    .filter(|candidate| **candidate == status)
                    .count(),
                1,
                "{status} appears more than once in ALL"
            );
        }
    }

    #[test]
    fn a_hold_with_no_self_resolving_deadline_is_still_not_terminal() {
        // The provenance hold-until-signed state (ADR 0039 D4): held
        // `Quarantined`, no deadline, `provenance_hold_indefinite` set.
        // The predicate is status-only, so it must answer the same as
        // any other hold — ADR 0039 §10 depends on that subject staying
        // readable long enough to be signed.
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_deadline = None;
        a.provenance_hold_indefinite = true;
        assert!(
            !a.quarantine_status.is_terminal(),
            "an indefinite provenance hold is an outstanding evaluation, not a verdict"
        );
    }

    // -- Artifact -----------------------------------------------------------

    const VALID_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// A [`DerivedAnchor`] resolving to exactly `at`.
    ///
    /// Built through [`derive_quarantine_anchor`] because that is the
    /// only way to build one at all — the type's anchor is private, so a
    /// test reaches an anchor by the same route production does and
    /// cannot hand the entity an instant nothing derived.
    fn derived_at(at: DateTime<Utc>) -> DerivedAnchor {
        crate::policy::derive_quarantine_anchor(&crate::policy::AnchorEvidence {
            minted_at: at,
            window: chrono::Duration::zero(),
            explicit_override: None,
            first_seen_at: None,
            trusted_upstream_published_at: None,
            inherits_released_parent_trust: false,
        })
    }

    /// The anchor a re-entry on `a` derives when the mint instant is the
    /// only applicable evidence — the unconditional candidate, and
    /// therefore the answer the application layer reaches whenever hort
    /// holds no earlier observation of these bytes.
    ///
    /// Production cannot stamp a window *later* than the row's own
    /// `created_at`: the mint derivation's unconditional candidate is
    /// that instant, and every other source only moves the result
    /// earlier. So on an artifact that already carries a window this
    /// helper is the "the derivation is not earlier" direction, and
    /// [`derived_at`] with an earlier instant is the other one.
    fn derived_from_mint(a: &Artifact) -> DerivedAnchor {
        derived_at(a.created_at)
    }

    fn sample_artifact() -> Artifact {
        Artifact {
            id: Uuid::nil(),
            repository_id: Uuid::nil(),
            name: "my-package".into(),
            name_as_published: "My_Package".into(),
            version: Some("1.0.0".into()),
            path: "my-package/1.0.0/my-package-1.0.0.tar.gz".into(),
            size_bytes: 1024,
            sha256_checksum: VALID_SHA256.parse().unwrap(),
            sha1_checksum: Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".into()),
            md5_checksum: None,
            content_type: "application/gzip".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: Some(Uuid::nil()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn artifact_clone_eq() {
        let a = sample_artifact();
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn artifact_sha256_is_content_hash() {
        let a = sample_artifact();
        assert_eq!(a.sha256_checksum.as_ref(), VALID_SHA256);
    }

    #[test]
    fn artifact_quarantined_state() {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now());
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert!(a.quarantine_window_start.is_some());
    }

    /// The `upstream_published_at` audit field
    /// defaults to `None` in the sample fixture, mirroring the
    /// constructor default. Writers without parseable upstream metadata
    /// stamp `None`; the ingest path populates the field from
    /// per-format upstream metadata; the prefetch use case is the consumer.
    #[test]
    fn artifact_sample_defaults_upstream_published_at_to_none() {
        let a = sample_artifact();
        assert_eq!(a.upstream_published_at, None);
    }

    /// The field round-trips a value when populated.
    /// The field is a plain `Option<DateTime<Utc>>`; this test pins
    /// the type and clone-equality so a future change cannot silently
    /// drop the field from `PartialEq`/`Clone`.
    #[test]
    fn artifact_upstream_published_at_roundtrips_on_clone() {
        let mut a = sample_artifact();
        let ts = Utc::now();
        a.upstream_published_at = Some(ts);
        let b = a.clone();
        assert_eq!(a.upstream_published_at, Some(ts));
        assert_eq!(b.upstream_published_at, Some(ts));
        assert_eq!(a, b);
    }

    // -- ArtifactMetadata ---------------------------------------------------

    #[test]
    fn artifact_metadata_clone_eq() {
        let meta = ArtifactMetadata {
            artifact_id: Uuid::nil(),
            format: RepositoryFormat::Npm,
            metadata: serde_json::json!({"name": "@scope/pkg"}),
            metadata_blob: None,
            properties: serde_json::json!({}),
        };
        let cloned = meta.clone();
        assert_eq!(meta, cloned);
    }

    #[test]
    fn artifact_metadata_with_other_format() {
        let meta = ArtifactMetadata {
            artifact_id: Uuid::nil(),
            format: RepositoryFormat::Other("custom-wasm".into()),
            metadata: serde_json::json!({}),
            metadata_blob: None,
            properties: serde_json::json!({}),
        };
        assert_eq!(meta.format.to_string(), "custom-wasm");
    }

    // -- State machine: quarantine ------------------------------------------

    fn quarantined_artifact() -> Artifact {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Quarantined;
        // The stored anchor is the window *start* (ingest-time);
        // populated so `release()` tests can prove it is never read.
        a.quarantine_window_start = Some(Utc::now());
        a
    }

    fn rejected_artifact() -> Artifact {
        let mut a = quarantined_artifact();
        a.quarantine_status = QuarantineStatus::Rejected;
        // The default rejected fixture is a *scanner*-rejected artifact —
        // the scan-clearable reason, so `re_evaluate`'s eligibility guard
        // (ADR 0041 invariant #6 (a)) admits it. Non-scanner reasons are
        // exercised by dedicated tests.
        a.rejection_reason = Some(RejectionReason::Scanner);
        a
    }

    fn released_artifact() -> Artifact {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Released;
        a
    }

    /// An artifact already in the terminal
    /// `ScanIndeterminate` state. Built from a quarantined artifact so
    /// `quarantine_window_start` is populated (used to prove `release()`
    /// never reads it).
    fn scan_indeterminate_artifact() -> Artifact {
        let mut a = quarantined_artifact();
        a.quarantine_status = QuarantineStatus::ScanIndeterminate;
        a
    }

    #[test]
    fn quarantine_from_none_succeeds() {
        let mut a = sample_artifact();
        let window_start = Utc::now();
        let event = a.quarantine(window_start).unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        // `quarantine` stores the anchor, not a deadline.
        assert_eq!(a.quarantine_window_start, Some(window_start));
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.quarantine_window_start, window_start);
    }

    #[test]
    fn quarantine_from_quarantined_fails() {
        let mut a = quarantined_artifact();
        let result = a.quarantine(Utc::now());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
    }

    #[test]
    fn quarantine_from_released_fails() {
        let mut a = released_artifact();
        let result = a.quarantine(Utc::now());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
    }

    #[test]
    fn quarantine_from_rejected_fails() {
        let mut a = rejected_artifact();
        let result = a.quarantine(Utc::now());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
    }

    // -- State machine: record_clean_scan -----------------------------------

    #[test]
    fn record_clean_scan_from_quarantined_ok() {
        let a = quarantined_artifact();
        let original_status = a.quarantine_status;
        let original_window_start = a.quarantine_window_start;
        assert!(a.record_clean_scan().is_ok());
        // Status and the window anchor must NOT change.
        assert_eq!(a.quarantine_status, original_status);
        assert_eq!(a.quarantine_window_start, original_window_start);
    }

    /// State-machine extension for `quarantineDuration = 0` (permissive
    /// scan mode): a clean scan against an artifact that was never
    /// quarantined is the normal happy path, NOT an invariant violation.
    /// The artifact stays in `None` and remains downloadable (the
    /// `quarantineDuration: 0` permissive-mode contract).
    #[test]
    fn record_clean_scan_from_none_succeeds_in_permissive_mode() {
        let a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        a.record_clean_scan()
            .expect("clean scan from None is a no-op in permissive mode");
        // State remains None — no transition on clean.
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
    }

    #[test]
    fn record_clean_scan_from_released_fails() {
        let a = released_artifact();
        assert!(matches!(
            a.record_clean_scan(),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn record_clean_scan_from_rejected_fails() {
        let a = rejected_artifact();
        assert!(matches!(
            a.record_clean_scan(),
            Err(DomainError::Invariant(_))
        ));
    }

    /// `record_clean_scan` keeps refusing `ScanIndeterminate` — the
    /// reason [`Artifact::supersede_absent_verdict`] is a separate
    /// method. This event is the guard for an observation that does not
    /// transition the artifact; the `ScanIndeterminate` case does
    /// transition it, and one event with both meanings is one a reader
    /// cannot tell apart at a call site.
    #[test]
    fn record_clean_scan_from_scan_indeterminate_fails() {
        let a = scan_indeterminate_artifact();
        assert!(matches!(
            a.record_clean_scan(),
            Err(DomainError::Invariant(_))
        ));
    }

    /// **The other half of "a `None`-status artifact carries no
    /// window".** Every entity method that writes
    /// `quarantine_window_start` leaves the status `Quarantined` — so a
    /// window and a `None` status cannot coexist, and a reader asking
    /// "was this artifact ever quarantined?" gets the same answer from
    /// either field.
    ///
    /// The four writers are exhaustive by census, not by assumption: the
    /// structural guard
    /// `crates/hort-app/tests/quarantine_anchor_is_artifact_time.rs::the_scan_still_finds_every_domain_anchor_write`
    /// enumerates every anchor write in this file, and a fifth would have
    /// to be added there before it could land here unnoticed. The `None`
    /// side is pinned by
    /// `quarantine_transitions::tests::no_transition_returns_an_artifact_to_the_none_status`:
    /// no event moves a quarantined artifact back to `None`, so the
    /// window these methods stamp outlives nothing that could reset the
    /// status under it.
    #[test]
    fn every_anchor_write_leaves_the_artifact_quarantined() {
        // 1. `quarantine` — the mint path's writer.
        let mut minted = sample_artifact();
        minted
            .quarantine(minted.created_at)
            .expect("`None` is a quarantine source state");
        assert!(minted.quarantine_window_start.is_some());
        assert_eq!(minted.quarantine_status, QuarantineStatus::Quarantined);

        // 2. `supersede_absent_verdict`.
        let mut superseded = scan_indeterminate_artifact();
        superseded.quarantine_window_start = None;
        superseded
            .supersede_absent_verdict(derived_from_mint(&superseded))
            .expect("a reached verdict is admissible from scan_indeterminate");
        assert!(superseded.quarantine_window_start.is_some());
        assert_eq!(superseded.quarantine_status, QuarantineStatus::Quarantined);

        // 3. `re_evaluate`'s re-quarantine arm.
        let mut requarantined = rejected_artifact();
        requarantined.quarantine_window_start = None;
        requarantined.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let (prov, cur) = clears();
        requarantined
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&requarantined),
                &recorded_in(&requarantined),
            )
            .expect("an in-window scan-clearable rejection re-quarantines");
        assert!(requarantined.quarantine_window_start.is_some());
        assert_eq!(
            requarantined.quarantine_status,
            QuarantineStatus::Quarantined
        );

        // 4. `repair_provenance_misrejection`.
        let mut repaired = stranded_artifact();
        repaired.quarantine_window_start = None;
        repaired
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&repaired),
            )
            .expect("the three-conjunct state is exactly what this repairs");
        assert!(repaired.quarantine_window_start.is_some());
        assert_eq!(repaired.quarantine_status, QuarantineStatus::Quarantined);

        // The release arm is the counter-case that makes the statement
        // non-vacuous: it is the one `re_evaluate` outcome that does NOT
        // stamp an anchor, and it does not leave a `None` status either.
        let mut released = rejected_artifact();
        released.quarantine_window_start = None;
        released.quarantine_deadline = None;
        let (prov, cur) = clears();
        released
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&released),
                &recorded_in(&released),
            )
            .expect("an elapsed window with both conjuncts clear releases");
        assert_eq!(released.quarantine_status, QuarantineStatus::Released);
        assert!(released.quarantine_window_start.is_none());
    }

    // -- State machine: supersede_absent_verdict ----------------------------
    //
    // ADR 0007, "A reached verdict supersedes an absent one": the
    // non-blocking half. `ScanIndeterminate -> Quarantined`, the
    // original anchor preserved, every other source state refused
    // without mutating.

    #[test]
    fn supersede_absent_verdict_from_scan_indeterminate_returns_to_the_hold() {
        let mut a = scan_indeterminate_artifact();
        let anchor = Utc::now() - chrono::Duration::days(3);
        a.quarantine_window_start = Some(anchor);
        // Distinct from the anchor, and LATER than it, which is the only
        // ordering production can produce: the mint derivation's
        // unconditional candidate is this instant and every other source
        // only moves the result earlier, so a stored window is never
        // after the row's own ingest instant. Distinct is what makes the
        // assertions below fail for a method that stamped the derived
        // anchor instead of composing it with the window already running.
        a.created_at = anchor + chrono::Duration::hours(1);

        let event = a
            .supersede_absent_verdict(derived_from_mint(&a))
            .expect("a reached verdict is admissible from scan_indeterminate");

        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(event.artifact_id, a.id);
        // Restored, not restarted — the window was always running; only
        // the verdict was missing. An already-elapsed window is what
        // makes the artifact a release candidate on the very next sweep.
        assert_eq!(event.quarantine_window_start, anchor);
        assert_eq!(a.quarantine_window_start, Some(anchor));
        assert_ne!(
            event.quarantine_window_start, a.created_at,
            "an artifact that carries a window keeps it — the mint instant is \
             one candidate inside the derivation, not a replacement for the \
             window already in force"
        );
        // Never `Released`: the release decision stays with the gate.
        assert!(!a.is_downloadable());
    }

    /// The other direction, and the reason the stamp is a `min` rather
    /// than "keep whatever is stored": ADR 0054's content-level evidence
    /// can move an anchor **earlier** after the row was stamped — hort
    /// ingests the same bytes into a second repository and discovers it
    /// has held them for months, or an operator enables an upstream's
    /// `trust_upstream_publish_time`. A re-entry takes that anchor.
    #[test]
    fn supersede_absent_verdict_takes_an_earlier_derived_anchor() {
        let mut a = scan_indeterminate_artifact();
        let stored = Utc::now() - chrono::Duration::hours(2);
        a.quarantine_window_start = Some(stored);
        a.created_at = stored;
        let older = Utc::now() - chrono::Duration::days(90);

        let event = a
            .supersede_absent_verdict(derived_at(older))
            .expect("a reached verdict is admissible from scan_indeterminate");

        assert_eq!(event.quarantine_window_start, older);
        assert_eq!(a.quarantine_window_start, Some(older));
    }

    /// The one population with no anchor — it reached
    /// `ScanIndeterminate` from `None` under `quarantineDuration: 0`, so
    /// it never had a window. Its ingest instant becomes the anchor, on
    /// the entity as well as on the event: a `Quarantined` artifact with
    /// a NULL anchor is invisible to every release-candidacy query, so
    /// leaving the field empty would trade one dead end for another.
    ///
    /// The anchor is the artifact's own time evidence and never a clock
    /// reading taken at the hold. An artifact long past its quarantine
    /// duration must come back to the hold with an **elapsed** window,
    /// so the release gate can decide it immediately; anchoring at the
    /// moment hort looked would withhold it for another full duration
    /// and do so again on every pass.
    #[test]
    fn supersede_absent_verdict_anchors_a_window_less_artifact_at_its_ingest_instant() {
        let mut a = scan_indeterminate_artifact();
        a.quarantine_window_start = None;
        a.created_at = Utc::now() - chrono::Duration::days(30);

        let event = a
            .supersede_absent_verdict(derived_from_mint(&a))
            .expect("admissible");

        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(event.quarantine_window_start, a.created_at);
        assert_eq!(a.quarantine_window_start, Some(a.created_at));
    }

    #[test]
    fn supersede_absent_verdict_refuses_every_other_source_state() {
        // `Rejected` is the load-bearing refusal: an absent verdict is a
        // statement about hort's own coverage, a recorded rejection is a
        // statement about the artifact, and only the first is withdrawn
        // here.
        for mut a in [
            sample_artifact(),
            quarantined_artifact(),
            released_artifact(),
            rejected_artifact(),
        ] {
            let before = a.quarantine_status;
            let before_anchor = a.quarantine_window_start;
            let err = a
                .supersede_absent_verdict(derived_from_mint(&a))
                .expect_err("only scan_indeterminate is admissible");
            match err {
                DomainError::Invariant(msg) => assert!(
                    msg.contains(&before.to_string()),
                    "the refusal must name the state it refused, got {msg:?}"
                ),
                other => panic!("expected Invariant, got {other:?}"),
            }
            // Refused without mutating — the caller still records the
            // fresh scan evidence.
            assert_eq!(a.quarantine_status, before);
            assert_eq!(a.quarantine_window_start, before_anchor);
        }
    }

    // -- State machine: reject_from_scan ------------------------------------

    #[test]
    fn reject_from_scan_from_quarantined_succeeds() {
        let mut a = quarantined_artifact();
        let event = a
            .reject_from_scan("CVE-2024-0001".into(), ReleaseOrigin::NeverReleased)
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::Scanner);
        assert_eq!(event.reason, "CVE-2024-0001");
        // ADR 0041: the scan-clearable reason is carried on the aggregate.
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
    }

    /// State-machine extension for `quarantineDuration = 0` (permissive
    /// scan mode): the artifact ingests at `None` and is downloadable;
    /// the scan runs in the background; bad findings retroactively
    /// block the artifact via `None → Rejected`. Pre-extension this
    /// transition was rejected as an invariant violation — preserving
    /// that behaviour would force every scan-policy workflow through
    /// `Quarantined`, which the smoke's `quarantineDuration: 0s`
    /// configuration explicitly opts out of.
    #[test]
    fn reject_from_scan_from_none_succeeds_in_permissive_mode() {
        let mut a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        let event = a
            .reject_from_scan("CVE-2021-23337".into(), ReleaseOrigin::NeverReleased)
            .expect("reject_from_scan must accept None in permissive mode");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::Scanner);
        assert_eq!(event.reason, "CVE-2021-23337");
    }

    /// A `Quarantined` artifact that had been released EARLIER in its
    /// life — released on the timer, re-held, and now failing a scan —
    /// is decided by its status, not by that stale release: the extra
    /// conjunct is scoped to a `Released` source state.
    #[test]
    fn reject_from_scan_from_quarantined_ignores_a_stale_explicit_release() {
        let mut a = quarantined_artifact();
        a.reject_from_scan(
            "CVE-2024-0001".into(),
            ReleaseOrigin::Released(ReleaseReason::Admin),
        )
        .expect("the Released-only conjunct must not reach a Quarantined artifact");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// The timer released this artifact — no operator ever looked at it,
    /// so the first blocking verdict reached on it blocks it.
    #[test]
    fn reject_from_scan_re_blocks_a_timer_released_artifact() {
        let mut a = released_artifact();
        let event = a
            .reject_from_scan(
                "CVE-2026-0001".into(),
                ReleaseOrigin::Released(ReleaseReason::Timer),
            )
            .expect("an automatic release must not protect against a blocking scan verdict");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
        assert_eq!(event.rejected_by, RejectionReason::Scanner);
        assert_eq!(event.reason, "CVE-2026-0001");
    }

    /// `PolicyReEvaluation` is automatic by deliberate reading: the pass
    /// re-judged the artifact under the evidence of its day, it did not
    /// absolve it. Fresh findings are fresh evidence.
    #[test]
    fn reject_from_scan_re_blocks_a_policy_reevaluation_released_artifact() {
        let mut a = released_artifact();
        a.reject_from_scan(
            "CVE-2026-0002".into(),
            ReleaseOrigin::Released(ReleaseReason::PolicyReEvaluation),
        )
        .expect("a policy re-evaluation release is automatic, not an operator decision");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// No `ArtifactReleased` behind a `Released` status is the
    /// release-side mirror of D6's illegal state. There is no operator
    /// decision recorded, so there is nothing to outweigh the verdict —
    /// and blocking is the fail-closed direction on a serving gate.
    #[test]
    fn reject_from_scan_re_blocks_a_released_artifact_with_no_release_event() {
        let mut a = released_artifact();
        a.reject_from_scan("CVE-2026-0003".into(), ReleaseOrigin::NeverReleased)
            .expect("a Released status with no release event records no decision to honour");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// An admin released this artifact knowing what the scan said. That
    /// decision outweighs every later scan verdict — and the refusal
    /// must not mutate, so the caller can still record the findings.
    #[test]
    fn reject_from_scan_refuses_an_artifact_released_by_admin() {
        let mut a = released_artifact();
        let err = a
            .reject_from_scan(
                "CVE-2026-0004".into(),
                ReleaseOrigin::Released(ReleaseReason::Admin),
            )
            .expect_err("an explicit admin release outweighs a later scan verdict");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert!(
            err.to_string().contains("admin"),
            "the refusal must name the authority it is honouring; got {err}"
        );
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(a.rejection_reason, None);
    }

    /// Same for a curator waiver — `Permission::Curate` is the other
    /// explicit human release.
    #[test]
    fn reject_from_scan_refuses_a_curator_released_artifact() {
        let mut a = released_artifact();
        let err = a
            .reject_from_scan(
                "CVE-2026-0005".into(),
                ReleaseOrigin::Released(ReleaseReason::Curator),
            )
            .expect_err("an explicit curator waiver outweighs a later scan verdict");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert!(
            err.to_string().contains("curator"),
            "the refusal must name the authority it is honouring; got {err}"
        );
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// A release an admin granted before the one-authority amendment
    /// (ADR 0007) is still on the stream, and the stream is append-only
    /// (ADR 0002): reading it back must still resolve a **manual**
    /// release and must still refuse a later scan verdict. This goes
    /// through serde deliberately — the event-store adapter hands the
    /// application layer a `DomainEvent` deserialised from the stored
    /// payload, so the wire form of `released_by` is the thing a future
    /// change could break, not the enum arm. `ReleaseReason::Admin` has
    /// no minting path left; what this pins is the reading.
    #[test]
    fn a_historical_release_by_admin_read_back_from_a_stream_still_refuses_a_scan_reblock() {
        let artifact_id = Uuid::from_u128(0xAD);
        let user_id = Uuid::from_u128(0xBEEF);
        // Byte-for-byte the payload the adapter stored for an
        // admin-granted release: externally-tagged `DomainEvent`, with
        // `released_by` as the bare variant name.
        let stored = serde_json::json!({
            "ArtifactReleased": {
                "artifact_id": artifact_id,
                "released_by": "Admin",
                "released_by_user_id": user_id,
                "justification": "CVE-2026-0005 accepted after manual review",
            }
        });
        let decoded: DomainEvent =
            serde_json::from_value(stored).expect("a stored admin release still decodes");
        let DomainEvent::ArtifactReleased(event) = decoded else {
            panic!("expected ArtifactReleased, got {decoded:?}")
        };
        assert_eq!(event.released_by, ReleaseReason::Admin);
        event
            .validate()
            .expect("the historical event still satisfies its own variant invariant");

        // Resolved as a manual release: the scan axis may not re-block it.
        let origin = ReleaseOrigin::Released(event.released_by);
        assert!(!origin.permits_scan_reblock());

        let mut a = released_artifact();
        let err = a
            .reject_from_scan("CVE-2026-0006".into(), origin)
            .expect_err("a release an admin granted outweighs a later scan verdict");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// The protection is scan-axis-wide, not axis-wide: curation still
    /// re-blocks a manually released artifact. Pinned here beside the
    /// scan-axis refusal so the asymmetry cannot be "tidied up".
    #[test]
    fn retroactive_curation_still_re_blocks_an_artifact_released_by_admin() {
        let mut a = released_artifact();
        a.reject_from_retroactive_curation(Uuid::from_u128(0xC0), "curation hit".into())
            .expect("curation keeps its ability to re-block a manually released artifact");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// `Rejected` stays terminal for the scan axis whatever the stream
    /// says about an earlier release — the state row forbids it, and the
    /// `Released`-only conjunct never gets a say.
    #[test]
    fn reject_from_scan_from_rejected_fails() {
        let mut a = rejected_artifact();
        assert!(matches!(
            a.reject_from_scan("reason".into(), ReleaseOrigin::NeverReleased),
            Err(DomainError::Invariant(_))
        ));
        assert!(matches!(
            a.reject_from_scan(
                "reason".into(),
                ReleaseOrigin::Released(ReleaseReason::Timer)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// `ScanIndeterminate` is an admissible source state as of ADR
    /// 0007's "A reached verdict supersedes an absent one": an artifact
    /// held because no scanner reached a verdict accepts one that is
    /// reached, and a blocking verdict condemns it exactly as it does a
    /// held artifact. This test asserted the opposite until that
    /// amendment — the state's only exit was the curator's manual
    /// release, so a blocking rescan verdict landed nowhere.
    #[test]
    fn reject_from_scan_from_scan_indeterminate_rejects() {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::ScanIndeterminate;
        let event = a
            .reject_from_scan(
                "critical finding".into(),
                ReleaseOrigin::Released(ReleaseReason::Timer),
            )
            .expect("a blocking verdict condemns a scan_indeterminate artifact");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
        assert_eq!(event.rejected_by, RejectionReason::Scanner);
        assert_eq!(event.reason, "critical finding");
    }

    /// **The release origin is a parameter, not entity state.** Two
    /// clones of the SAME `Released` artifact — identical
    /// `quarantine_status`, `rejection_reason`, window anchor, every
    /// field — reach opposite outcomes under opposite origins. So the
    /// decision cannot have come from anything the entity holds, and the
    /// entity holds nothing that could tell the two apart: who released
    /// an artifact lives on its event stream, which `hort-domain` has no
    /// way to read. The signature is the structural half of that claim
    /// ([`Artifact::reject_from_scan`] takes [`ReleaseOrigin`] by
    /// value); this is the behavioural half.
    #[test]
    fn reject_from_scan_decides_from_its_parameter_not_from_entity_state() {
        let base = released_artifact();

        let mut automatic = base.clone();
        let mut explicit = base.clone();
        assert_eq!(automatic.quarantine_status, explicit.quarantine_status);
        assert_eq!(automatic.rejection_reason, explicit.rejection_reason);

        assert!(automatic
            .reject_from_scan(
                "same verdict".into(),
                ReleaseOrigin::Released(ReleaseReason::Timer)
            )
            .is_ok());
        assert!(explicit
            .reject_from_scan(
                "same verdict".into(),
                ReleaseOrigin::Released(ReleaseReason::Admin)
            )
            .is_err());

        assert_eq!(automatic.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(explicit.quarantine_status, QuarantineStatus::Released);
    }

    // -- ReleaseOrigin: the automatic/explicit partition --------------------

    /// Every arm of the partition, so a re-classification of any one
    /// reason has to change this test.
    #[test]
    fn release_origin_partitions_automatic_from_explicit() {
        assert!(ReleaseOrigin::NeverReleased.permits_scan_reblock());
        assert!(ReleaseOrigin::Released(ReleaseReason::Timer).permits_scan_reblock());
        assert!(ReleaseOrigin::Released(ReleaseReason::PolicyReEvaluation).permits_scan_reblock());
        assert!(!ReleaseOrigin::Released(ReleaseReason::Admin).permits_scan_reblock());
        assert!(!ReleaseOrigin::Released(ReleaseReason::Curator).permits_scan_reblock());
    }

    #[test]
    fn release_origin_display_names_the_authority() {
        assert_eq!(ReleaseOrigin::NeverReleased.to_string(), "never_released");
        assert_eq!(
            ReleaseOrigin::Released(ReleaseReason::Timer).to_string(),
            "timer"
        );
        assert_eq!(
            ReleaseOrigin::Released(ReleaseReason::PolicyReEvaluation).to_string(),
            "policy_reevaluation"
        );
        assert_eq!(
            ReleaseOrigin::Released(ReleaseReason::Admin).to_string(),
            "admin"
        );
        assert_eq!(
            ReleaseOrigin::Released(ReleaseReason::Curator).to_string(),
            "curator"
        );
    }

    // -- State machine: reject_from_retroactive_curation --------------------

    #[test]
    fn reject_from_retroactive_curation_from_quarantined_succeeds() {
        let mut a = quarantined_artifact();
        let rule_id = Uuid::new_v4();
        let event = a
            .reject_from_retroactive_curation(rule_id, "policy block".into())
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(
            event.rejected_by,
            RejectionReason::CurationRetroactive { rule_id }
        );
        assert_eq!(event.reason, "policy block");
        // ADR 0041: a curation rejection is NOT scan-clearable; the
        // aggregate carries the curation reason (ineligible for
        // `re_evaluate`'s scan re-judgement).
        assert_eq!(
            a.rejection_reason,
            Some(RejectionReason::CurationRetroactive { rule_id })
        );
    }

    #[test]
    fn reject_from_retroactive_curation_from_released_succeeds() {
        let mut a = released_artifact();
        let rule_id = Uuid::new_v4();
        let event = a
            .reject_from_retroactive_curation(rule_id, "policy block".into())
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(
            event.rejected_by,
            RejectionReason::CurationRetroactive { rule_id }
        );
    }

    #[test]
    fn reject_from_retroactive_curation_from_none_fails() {
        let mut a = sample_artifact();
        let result = a.reject_from_retroactive_curation(Uuid::new_v4(), "reason".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
    }

    #[test]
    fn reject_from_retroactive_curation_from_rejected_fails() {
        let mut a = rejected_artifact();
        let result = a.reject_from_retroactive_curation(Uuid::new_v4(), "reason".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
    }

    // -- State machine: block_by_curator ------------------------------------
    //
    // Mirrors `reject_from_retroactive_curation`'s state-guard SHAPE
    // but emits the `RejectionReason::Curator { curator_id }`
    // variant. Source-state guard:
    //   None | Quarantined | Released → Rejected (any non-terminal state).
    //   Rejected → DomainError::Invariant (the use-case layer treats
    //   this as an idempotent no-op short-circuit).
    // ScanIndeterminate is a TERMINAL scan-failure state (ADR 0007) and
    // is therefore NOT a valid block_by_curator source state: only the
    // three non-terminal states are accepted. Not a narrowing against
    // admin — the curator's manual release does reach it; a block
    // there would simply decide nothing, since the state is already
    // not downloadable.

    #[test]
    fn block_by_curator_from_none_succeeds() {
        let mut a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        let curator_id = Uuid::new_v4();
        let event = a
            .block_by_curator(curator_id, "shadow IT block".into())
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::Curator { curator_id });
        assert_eq!(event.reason, "shadow IT block");
        // ADR 0041: a curator block is NOT scan-clearable.
        assert_eq!(
            a.rejection_reason,
            Some(RejectionReason::Curator { curator_id })
        );
    }

    #[test]
    fn block_by_curator_from_quarantined_succeeds() {
        let mut a = quarantined_artifact();
        let curator_id = Uuid::new_v4();
        let event = a
            .block_by_curator(curator_id, "blocked while held".into())
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::Curator { curator_id });
        assert_eq!(event.reason, "blocked while held");
    }

    #[test]
    fn block_by_curator_from_released_succeeds() {
        // The shadow-IT case: an already-released artifact is pulled from
        // the catalog after the operator is paged by external advisory
        // intelligence. Mirrors reject_from_retroactive_curation's
        // Released → Rejected transition (same shape as reject_from_retroactive_curation).
        let mut a = released_artifact();
        let curator_id = Uuid::new_v4();
        let event = a
            .block_by_curator(curator_id, "advisory paged".into())
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::Curator { curator_id });
        assert_eq!(event.reason, "advisory paged");
    }

    #[test]
    fn block_by_curator_from_rejected_fails() {
        // The use-case layer treats this Err as the idempotent no-op
        // short-circuit (BlockOutcome.already_rejected_ids; no event
        // appended). The entity contract is: do NOT mutate state, do NOT
        // emit an event — return Invariant so the caller skips append.
        let mut a = rejected_artifact();
        let result = a.block_by_curator(Uuid::new_v4(), "redundant".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    #[test]
    fn block_by_curator_from_scan_indeterminate_fails() {
        // ScanIndeterminate is a terminal scan-failure state
        // (ADR 0007); only None | Quarantined | Released are accepted
        // source states. The curator's manual RELEASE does reach
        // ScanIndeterminate (ADR 0007, "One authority owns the manual
        // release"); the block side does not, because a block there
        // changes no download decision — the state is already
        // withheld.
        let mut a = scan_indeterminate_artifact();
        let result = a.block_by_curator(Uuid::new_v4(), "should not block".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
    }

    #[test]
    fn block_by_curator_event_payload_carries_curator_id() {
        // Explicit payload pin: a freshly-generated curator_id must
        // round-trip onto the `Curator { curator_id }` variant. Defends
        // against a future refactor swapping curator_id for, e.g., the
        // artifact's `uploaded_by` (which would compile but be wrong).
        let mut a = quarantined_artifact();
        let curator_id = Uuid::new_v4();
        let event = a
            .block_by_curator(curator_id, "payload pin".into())
            .unwrap();
        match event.rejected_by {
            RejectionReason::Curator { curator_id: cid } => assert_eq!(cid, curator_id),
            other => panic!("expected RejectionReason::Curator, got {other:?}"),
        }
    }

    // -- State machine: tombstone_from_corruption ----------------------------

    fn computed_hash() -> ContentHash {
        // Distinct from the artifact's `sha256_checksum` so the
        // computed-vs-expected pair on the event is observably non-equal.
        "aa".repeat(32).parse().unwrap()
    }

    /// Unwrap the `ArtifactCorrupted` the tombstone emits first (the axis
    /// event), asserting the shape rather than indexing blindly.
    fn corrupted_of(events: &[DomainEvent]) -> &ArtifactCorrupted {
        match &events[0] {
            DomainEvent::ArtifactCorrupted(e) => e,
            other => panic!("expected ArtifactCorrupted first, got {other:?}"),
        }
    }

    /// Unwrap the `ArtifactRejected` companion (the terminal-status event).
    fn rejected_of(events: &[DomainEvent]) -> &ArtifactRejected {
        match &events[1] {
            DomainEvent::ArtifactRejected(e) => e,
            other => panic!("expected ArtifactRejected second, got {other:?}"),
        }
    }

    #[test]
    fn tombstone_from_corruption_from_none_succeeds() {
        let mut a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        let now = Utc::now();
        let events = a
            .tombstone_from_corruption(computed_hash(), now)
            .expect("tombstone from None must succeed");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        let event = corrupted_of(&events);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.computed_hash, computed_hash());
        assert_eq!(event.expected_hash, a.sha256_checksum);
        assert_eq!(event.detected_at, now);
        // ADR 0041: corruption is not scan-clearable — the typed reason is
        // refused by `is_scan_clearable`, so the artifact stays ineligible
        // for `re_evaluate`'s scan re-judgement.
        assert_eq!(a.rejection_reason, Some(RejectionReason::Corruption));
        assert!(!is_scan_clearable(a.rejection_reason.as_ref()));
    }

    /// **D6: the tombstone appends its own terminal event.** A `Rejected`
    /// projection with no `ArtifactRejected` behind it cannot be audited or
    /// re-derived, and the curation queue — which resolves a row's
    /// rejection reason from that event alone — showed a
    /// corruption-tombstoned artifact with no reason at all.
    #[test]
    fn tombstone_from_corruption_appends_both_events_with_the_corruption_reason() {
        let mut a = quarantined_artifact();
        let now = Utc::now();
        let events = a
            .tombstone_from_corruption(computed_hash(), now)
            .expect("tombstone from Quarantined must succeed");
        assert_eq!(
            events.len(),
            2,
            "a terminal status needs a terminal event beside its axis event"
        );
        assert!(
            has_terminal_rejection_event(&events),
            "the emitted set must satisfy D6's own predicate"
        );

        let corrupted = corrupted_of(&events);
        assert_eq!(corrupted.computed_hash, computed_hash());
        assert_eq!(corrupted.expected_hash, a.sha256_checksum);
        assert_eq!(corrupted.detected_at, now);

        let rejected = rejected_of(&events);
        assert_eq!(rejected.artifact_id, a.id);
        assert_eq!(
            rejected.rejected_by,
            RejectionReason::Corruption,
            "corruption is its own axis — never `Scanner`, which \
             `is_scan_clearable` would admit for a scan re-judgement"
        );
        assert!(!is_scan_clearable(Some(&rejected.rejected_by)));
        assert!(
            rejected.reason.contains(computed_hash().as_ref())
                && rejected.reason.contains(a.sha256_checksum.as_ref()),
            "the free-text reason must name both hashes, got {:?}",
            rejected.reason
        );
        rejected.validate().expect("the companion event is valid");
    }

    #[test]
    fn tombstone_from_corruption_from_quarantined_succeeds() {
        let mut a = quarantined_artifact();
        let events = a
            .tombstone_from_corruption(computed_hash(), Utc::now())
            .expect("tombstone from Quarantined must succeed");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(corrupted_of(&events).expected_hash, a.sha256_checksum);
    }

    #[test]
    fn tombstone_from_corruption_from_released_succeeds() {
        // Released artifacts are the most-likely target — quarantine
        // window expired, downloads have been served, scrubber catches
        // a later at-rest corruption.
        let mut a = released_artifact();
        let events = a
            .tombstone_from_corruption(computed_hash(), Utc::now())
            .expect("tombstone from Released must succeed");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(corrupted_of(&events).expected_hash, a.sha256_checksum);
    }

    /// A corruption-rejected artifact is refused by `re_evaluate` — the
    /// scan re-judgement path — for the same reason a provenance-rejected
    /// one is: the verdict is not on the scan axis. Without mutating, so
    /// the application pass leaves it `Rejected`.
    #[test]
    fn re_evaluate_refuses_a_corruption_rejected_artifact() {
        let mut a = rejected_artifact();
        a.rejection_reason = Some(RejectionReason::Corruption);
        // Window long past, and both cross-axis conjuncts clear — so the
        // ONLY thing that can refuse the release is the reason guard (a).
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let result = a.re_evaluate(
            Utc::now(),
            ProvenanceClearance::NotRequired,
            CurationClearance::Cleared,
            derived_from_mint(&a),
            &recorded_in(&a),
        );
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(RejectionReason::Corruption));
    }

    #[test]
    fn tombstone_from_corruption_from_rejected_is_idempotent_skip() {
        // Already-rejected: returning Err signals the use case to skip
        // emitting a duplicate event. State stays Rejected (caller does
        // not mutate on Err — we still flip the field internally?
        // No — we return Err BEFORE mutating, so the entity is
        // unchanged for the caller's downstream commit_transition.)
        let mut a = rejected_artifact();
        let result = a.tombstone_from_corruption(computed_hash(), Utc::now());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    // -- State machine: release (fail-closed predicate, ADR 0007) -----------

    // --- Source-state guard (widened to Quarantined | ScanIndeterminate) ---

    #[test]
    fn release_from_quarantined_with_scan_succeeded_succeeds() {
        let mut a = quarantined_artifact();
        let event = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.released_by, ReleaseReason::Timer);
        assert_eq!(event.released_by_user_id, None);
        assert_eq!(event.justification, None);
    }

    #[test]
    fn release_from_none_fails_source_state_guard() {
        let mut a = sample_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
    }

    #[test]
    fn release_from_released_fails_source_state_guard() {
        let mut a = released_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::InvalidState(_))
        ));
    }

    // --- Rejected: the manual authority's own source state ----------------
    //
    // ADR 0007, "The axis boundary for a `Rejected` artifact". One test per
    // admitted reason rather than a loop, so a predicate that only answers
    // for the first one cannot pass the set. Each asserts the status moved,
    // the event names the curator as the authority, and the rejection
    // reason was cleared — a `Released` artifact carrying a stale reason is
    // an illegal state the next policy pass would read. Attribution
    // (`released_by_user_id` / `justification`) is the application layer's
    // to populate, which `CurationUseCase::waive`'s own tests assert; the
    // entity emits the skeleton with both `None`.

    /// Build a `Rejected` artifact whose rejection reason is `reason` —
    /// the display field the application layer hydrates from the latest
    /// `ArtifactRejected`. No decision reads it: the tests using this
    /// fixture hand the domain the rejections in force separately.
    fn rejected_with(reason: Option<RejectionReason>) -> Artifact {
        let mut a = rejected_artifact();
        a.rejection_reason = reason;
        a
    }

    fn curator_waive(a: &mut Artifact) -> DomainResult<ArtifactReleased> {
        a.release(
            ReleaseReason::Curator,
            ReleaseAuthorization::CuratorWaiver,
            // The curator arm ignores the provenance param — an explicit
            // override is never blocked by the provenance gate (ADR 0027;
            // the AND-precondition is on the timer arm alone). `Pending`
            // is passed deliberately, to prove it.
            ProvenanceClearance::Pending,
            &recorded_in(a),
        )
    }

    fn assert_curator_override_succeeded(a: &Artifact, event: &ArtifactReleased) {
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.released_by, ReleaseReason::Curator);
        assert_eq!(
            a.rejection_reason, None,
            "a successful override must clear the rejection reason — a Released \
             artifact carrying one is an illegal state"
        );
    }

    /// A scan rejection whose findings still block. Before this authority
    /// existed it had **no** exit at all: `re_evaluate` clears a scan
    /// rejection only when the re-judged evidence no longer blocks.
    #[test]
    fn release_from_rejected_curator_overrides_a_scanner_rejection() {
        let mut a = rejected_with(Some(RejectionReason::Scanner));
        let event = curator_waive(&mut a).expect("a curator may override a scan rejection");
        assert_curator_override_succeeded(&a, &event);
    }

    /// A retroactive scan-policy tighten re-held the artifact (ADR 0041).
    #[test]
    fn release_from_rejected_curator_overrides_a_scan_policy_retroactive_rejection() {
        let mut a = rejected_with(Some(RejectionReason::ScanPolicyRetroactive));
        let event =
            curator_waive(&mut a).expect("a curator may override a retroactive scan re-hold");
        assert_curator_override_succeeded(&a, &event);
    }

    /// The case the whole unit exists for: a curator could block and could
    /// not unblock. The blocking curator's id is on the rejection and a
    /// different curator's release is equally admitted — the authority is
    /// the role, not the individual.
    #[test]
    fn release_from_rejected_curator_overrides_a_curator_block() {
        let blocking_curator = Uuid::from_u128(0xB10C);
        let mut a = rejected_with(Some(RejectionReason::Curator {
            curator_id: blocking_curator,
        }));
        let event = curator_waive(&mut a).expect("a curator may undo a curator's own block");
        assert_curator_override_succeeded(&a, &event);
    }

    /// A retroactive curation rule matched during gitops apply.
    #[test]
    fn release_from_rejected_curator_overrides_a_retroactive_curation_rejection() {
        let mut a = rejected_with(Some(RejectionReason::CurationRetroactive {
            rule_id: Uuid::from_u128(0xEE),
        }));
        let event =
            curator_waive(&mut a).expect("a curator may override a retroactive curation hit");
        assert_curator_override_succeeded(&a, &event);
    }

    /// The arm a later reader will want to reverse. What the curator
    /// verifies out of band — this content hash against the publisher's
    /// release page — answers exactly the question a signature answers, in
    /// both directions: a broken signature over genuine bytes is confirmed
    /// by the comparison, and an attacker's own-key signature over modified
    /// bytes fails it.
    #[test]
    fn release_from_rejected_curator_overrides_a_provenance_rejection() {
        let mut a = rejected_with(Some(RejectionReason::Provenance));
        let event = curator_waive(&mut a).expect("a curator may override a provenance disproof");
        assert_curator_override_succeeded(&a, &event);
    }

    /// The corruption tombstone is the one axis the override never
    /// reaches, and the refusal is a caller-reachable state precondition
    /// (`InvalidState` → 409, ADR 0025) whose message names the axis.
    #[test]
    fn release_from_rejected_refuses_a_corruption_tombstone() {
        let mut a = rejected_with(Some(RejectionReason::Corruption));
        let err = curator_waive(&mut a).expect_err("corruption is never overridable");
        let DomainError::InvalidState(msg) = &err else {
            panic!("expected InvalidState (409), not {err:?} — an operator can POST a waive");
        };
        assert!(
            msg.contains("corruption"),
            "the refusal must name the axis so the operator learns why: {msg}"
        );
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(RejectionReason::Corruption));
    }

    /// `RejectionReason::Admin` has no override arm, and not because an
    /// admin rejection is graver: no production path mints one at all, so
    /// there is nothing in the field to override. Admin does not make
    /// domain verdicts.
    #[test]
    fn release_from_rejected_refuses_an_admin_rejection() {
        let mut a = rejected_with(Some(RejectionReason::Admin));
        let err = curator_waive(&mut a).expect_err("admin rejections get no override path");
        let DomainError::InvalidState(msg) = &err else {
            panic!("expected InvalidState (409), not {err:?}");
        };
        assert!(
            msg.contains("admin"),
            "the refusal must name the axis: {msg}"
        );
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// A `Rejected` artifact with no recorded reason is the illegal state
    /// D6 names, not an open door — and it is also what an un-hydrated
    /// `rejection_reason` looks like, so the refusal is what keeps the
    /// guard fail-closed when a caller forgets to re-derive the reason.
    #[test]
    fn release_from_rejected_refuses_a_reason_less_rejection() {
        let mut a = rejected_with(None);
        let err = curator_waive(&mut a).expect_err("a reason-less rejection is not an open door");
        let DomainError::InvalidState(msg) = &err else {
            panic!("expected InvalidState (409), not {err:?}");
        };
        assert!(
            msg.contains("no recorded reason"),
            "the refusal must say what is missing: {msg}"
        );
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// The widening must not leak to the unattended arms: the timer sweep
    /// and the policy re-evaluation still refuse `Rejected` for every
    /// authority and **every overridable reason**, which is the version of
    /// this sweep that can actually fail — a reason-less fixture would
    /// pass it by accident. `Rejected`'s unattended exit stays
    /// `re_evaluate` and its ADR 0041 eligibility.
    #[test]
    fn release_from_rejected_refuses_every_unattended_pairing() {
        let overridable = [
            RejectionReason::Scanner,
            RejectionReason::ScanPolicyRetroactive,
            RejectionReason::Curator {
                curator_id: Uuid::from_u128(0xC0),
            },
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::from_u128(0xEE),
            },
            RejectionReason::Provenance,
        ];
        let unattended = [ReleaseReason::Timer, ReleaseReason::PolicyReEvaluation];
        let authorities = [
            ReleaseAuthorization::ScanSucceeded,
            ReleaseAuthorization::ScanCleared,
            ReleaseAuthorization::ScanWaived,
            ReleaseAuthorization::ScanRecorded,
            ReleaseAuthorization::PolicyReEvaluation,
            ReleaseAuthorization::CuratorWaiver,
        ];
        for reason in &overridable {
            assert!(
                is_curator_overridable(Some(reason)),
                "fixture guard: {reason:?} must be overridable, or this sweep passes \
                 for the wrong reason"
            );
            for release_reason in unattended {
                for authz in authorities {
                    let mut a = rejected_with(Some(reason.clone()));
                    let err = a
                        .release(
                            release_reason,
                            authz,
                            ProvenanceClearance::NotRequired,
                            &recorded_in(&a),
                        )
                        .expect_err("an unattended authority never overrides a rejection");
                    assert!(
                        matches!(err, DomainError::InvalidState(_)),
                        "({release_reason:?}, {authz:?}) from Rejected({reason:?}) must be \
                         InvalidState (409), got {err:?}"
                    );
                    assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
                    assert_eq!(a.rejection_reason.as_ref(), Some(reason));
                }
            }
        }
    }

    /// `(Curator, …)` with the wrong authority token is refused at the
    /// pairing conjunct too — the manual authority is the pair, not the
    /// reason alone.
    #[test]
    fn release_from_rejected_refuses_a_curator_reason_without_the_waiver_authority() {
        for authz in [
            ReleaseAuthorization::ScanSucceeded,
            ReleaseAuthorization::ScanCleared,
            ReleaseAuthorization::ScanWaived,
            ReleaseAuthorization::ScanRecorded,
            ReleaseAuthorization::PolicyReEvaluation,
        ] {
            let mut a = rejected_with(Some(RejectionReason::Scanner));
            let err = a
                .release(
                    ReleaseReason::Curator,
                    authz,
                    ProvenanceClearance::NotRequired,
                    &recorded_in(&a),
                )
                .expect_err("only (Curator, CuratorWaiver) reaches a Rejected artifact");
            assert!(
                matches!(err, DomainError::InvalidState(_)),
                "(Curator, {authz:?}) from Rejected must be InvalidState, got {err:?}"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        }
    }

    /// `ReleaseReason::Admin` still mints nothing, in the new source state
    /// as in the old ones.
    #[test]
    fn release_from_rejected_refuses_the_retired_admin_reason() {
        let mut a = rejected_with(Some(RejectionReason::Scanner));
        let err = a
            .release(
                ReleaseReason::Admin,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .expect_err("no path mints an admin release");
        assert!(matches!(err, DomainError::InvalidState(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    /// `re_evaluate` is untouched by the override: a curator's own block
    /// is still not scan-clearable, so an unattended policy pass cannot
    /// clear it. This is the test that fails if someone "simplifies" the
    /// unit by widening `is_scan_clearable` instead (ADR 0041 invariant
    /// #6(a)).
    #[test]
    fn re_evaluate_still_refuses_a_curator_block_the_waive_can_override() {
        let reason = RejectionReason::Curator {
            curator_id: Uuid::from_u128(0xB10C),
        };
        assert!(
            is_curator_overridable(Some(&reason)),
            "the curator's waive reaches this reason"
        );
        assert!(
            !is_scan_clearable(Some(&reason)),
            "...and a scan re-judgement must still not"
        );
        let mut a = rejected_with(Some(reason.clone()));
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::NotRequired,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .expect_err("a policy re-evaluation never clears a curator's block");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(reason));
    }

    /// Same, for the provenance axis — ADR 0041 invariant #6(a) verbatim:
    /// a forged signature does not become acceptable because a scan later
    /// passed, even though a curator's out-of-band comparison may clear it.
    #[test]
    fn re_evaluate_still_refuses_a_provenance_rejection_the_waive_can_override() {
        assert!(is_curator_overridable(Some(&RejectionReason::Provenance)));
        assert!(!is_scan_clearable(Some(&RejectionReason::Provenance)));
        let mut a = rejected_with(Some(RejectionReason::Provenance));
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::Cleared,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .expect_err("a scan re-judgement never clears a provenance disproof");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.rejection_reason, Some(RejectionReason::Provenance));
    }

    // --- Deny-by-default authorization predicate (every (reason,authz)) ---

    #[test]
    fn release_timer_scan_succeeded_authorized() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
    }

    #[test]
    fn release_timer_scan_waived_authorized() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
    }

    /// `(Timer, PolicyReEvaluation)` — the release sweep completing a
    /// re-judgement that returned the artifact to the hold in-window.
    /// Authorized under the same provenance AND-precondition as every
    /// other timer row: `NotRequired` and `Cleared` release, `Pending`
    /// holds. The `Pending` half is what keeps the re-judgement — a
    /// statement about scan evidence — from releasing past an unverified
    /// `Required`-mode signature.
    #[test]
    fn release_timer_policy_re_evaluation_carries_the_provenance_precondition() {
        for (clearance, releases) in [
            (ProvenanceClearance::NotRequired, true),
            (ProvenanceClearance::Cleared, true),
            (ProvenanceClearance::Pending, false),
        ] {
            let mut a = quarantined_artifact();
            let result = a.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::PolicyReEvaluation,
                clearance,
                &recorded_in(&a),
            );
            if releases {
                let event = result.expect("(Timer, PolicyReEvaluation) releases");
                assert_eq!(event.released_by, ReleaseReason::Timer);
                assert_eq!(a.quarantine_status, QuarantineStatus::Released);
            } else {
                assert!(
                    matches!(result, Err(DomainError::Invariant(_))),
                    "{clearance:?} must hold the artifact, got {result:?}"
                );
                assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
            }
        }
    }

    /// `ReleaseReason::Admin` has no allow row left: one authority owns
    /// the manual release and it is the curator's (ADR 0007, "One
    /// authority owns the manual release"). The reason stays in the
    /// vocabulary because the stream is append-only (ADR 0002) and past
    /// releases carry it — what went is the ability to mint one, and
    /// this is the test that says so for *every* authority rather than
    /// for the one token that used to pair with it.
    #[test]
    fn release_admin_denied_for_every_authority() {
        for authz in [
            ReleaseAuthorization::ScanSucceeded,
            ReleaseAuthorization::ScanCleared,
            ReleaseAuthorization::ScanWaived,
            ReleaseAuthorization::ScanRecorded,
            ReleaseAuthorization::PolicyReEvaluation,
            ReleaseAuthorization::CuratorWaiver,
        ] {
            let mut a = quarantined_artifact();
            assert!(
                matches!(
                    a.release(
                        ReleaseReason::Admin,
                        authz,
                        ProvenanceClearance::NotRequired,
                        &recorded_in(&a)
                    ),
                    Err(DomainError::Invariant(_))
                ),
                "(Admin, {authz:?}) must be denied — no path mints an admin release"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    #[test]
    fn release_admin_scan_succeeded_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Admin,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    #[test]
    fn release_admin_scan_waived_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Admin,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn release_admin_policy_re_evaluation_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Admin,
                ReleaseAuthorization::PolicyReEvaluation,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn release_policy_re_evaluation_policy_re_evaluation_authorized() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::PolicyReEvaluation,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
    }

    #[test]
    fn release_policy_re_evaluation_scan_succeeded_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn release_policy_re_evaluation_scan_waived_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    /// The quarantine window is NEVER read in `release()` — expiry is
    /// the sweep's *candidacy* signal, not its *authorization*. Proven
    /// by: an expired-window artifact with no scan authority is NOT
    /// released (it would be under a timer-only guard).
    /// Sets both the stored anchor and the transient computed deadline
    /// to an elapsed window so neither is read.
    #[test]
    fn release_does_not_read_quarantine_window_expired_window_still_denied() {
        let mut a = quarantined_artifact();
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(72));
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(48));
        // `CuratorWaiver` is the one authority with no timer row at all
        // — every other one is a timer authority since
        // `(Timer, PolicyReEvaluation)` became an allow row.
        let err = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// Symmetric proof: a *future*-window artifact WITH a scan authority
    /// IS released — `release()` decides on the authz token alone, never
    /// on the timestamp.
    #[test]
    fn release_does_not_read_quarantine_window_future_window_still_released() {
        let mut a = quarantined_artifact();
        a.quarantine_window_start = Some(Utc::now());
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(48));
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    // -- ProvenanceClearance gate on the timer arm (ADR 0027) ---------------
    //
    // The timer arm carries a provenance AND-precondition:
    //   (Timer, ScanSucceeded|ScanWaived) && provenance in {NotRequired,Cleared} => release
    //   (Timer, ScanSucceeded|ScanWaived) && Pending => deny (stay quarantined)
    // The Curator / PolicyReEval arms IGNORE the provenance param
    // (explicit overrides are unaffected — no new ReleaseAuthorization).

    /// `(Timer, ScanSucceeded, Pending)` is denied — a `Required`-mode
    /// artifact with no `ProvenanceVerified` yet stays quarantined
    /// (fail-closed), even though the scan/time gate would otherwise
    /// release it.
    #[test]
    fn release_timer_scan_succeeded_provenance_pending_denied() {
        let mut a = quarantined_artifact();
        let err = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Timer, ScanWaived, Pending)` is denied for the same reason — the
    /// provenance AND-precondition holds regardless of which scan
    /// authority drives the timer arm.
    #[test]
    fn release_timer_scan_waived_provenance_pending_denied() {
        let mut a = quarantined_artifact();
        let err = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Timer, ScanSucceeded, Cleared)` releases — `Required` mode with a
    /// `ProvenanceVerified` event present clears the gate.
    #[test]
    fn release_timer_scan_succeeded_provenance_cleared_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::Cleared,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanWaived, Cleared)` releases.
    #[test]
    fn release_timer_scan_waived_provenance_cleared_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::Cleared,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanSucceeded, NotRequired)` releases — the
    /// `Off`/`VerifyIfPresent` mode never gates the timer arm.
    #[test]
    fn release_timer_scan_succeeded_provenance_not_required_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanWaived, NotRequired)` releases.
    #[test]
    fn release_timer_scan_waived_provenance_not_required_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// Curator waiver releases regardless of the provenance param — pass
    /// `Pending` and confirm it still releases (the manual arm ignores
    /// provenance; explicit Curator/PolicyReEval releases are never
    /// blocked by the provenance gate).
    #[test]
    fn release_curator_waiver_ignores_provenance_pending() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// Policy re-evaluation releases regardless of the provenance param.
    #[test]
    fn release_policy_re_evaluation_ignores_provenance_pending() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::PolicyReEvaluation,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// Fail-closed property re-asserted across the provenance dimension:
    /// a never-scanned artifact (no `ScanSucceeded`/`ScanWaived` authority
    /// constructible) does NOT timer-release under ANY `ProvenanceClearance`
    /// — provenance never *adds* release authority, only ever an
    /// AND-precondition that can subtract it.
    ///
    /// `PolicyReEvaluation` is no longer in this sweep: it is a timer
    /// authority, and what keeps it away from a never-scanned artifact is
    /// that the application layer constructs it only from a stream
    /// carrying a `ScanCompleted` (the re-judgement re-derives *that*
    /// scan's verdict) — pinned at the fold, not here.
    #[test]
    fn f6_fail_closed_unscanned_never_timer_releases_under_any_clearance() {
        for clearance in [
            ProvenanceClearance::NotRequired,
            ProvenanceClearance::Cleared,
            ProvenanceClearance::Pending,
        ] {
            let authz = ReleaseAuthorization::CuratorWaiver;
            let mut a = quarantined_artifact();
            assert!(
                matches!(
                    a.release(ReleaseReason::Timer, authz, clearance, &recorded_in(&a)),
                    Err(DomainError::Invariant(_))
                ),
                "timer release with non-scan authority {authz:?} and clearance \
                 {clearance:?} must be denied (fail-closed predicate)"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    // -- ScanRecorded (enforcement: record) --------------------------------
    //
    // The sixth authority behaves exactly like the other two scan-axis
    // timer authorities: it releases on the timer arm, carries the same
    // provenance AND-precondition, and pairs with NO other reason.

    /// `(Timer, ScanRecorded, NotRequired)` releases — the operator
    /// declared the scan verdict recorded rather than gating, so the
    /// artifact's own dirty `ScanCompleted` no longer holds it.
    #[test]
    fn release_timer_scan_recorded_provenance_not_required_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanRecorded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanRecorded, Cleared)` releases.
    #[test]
    fn release_timer_scan_recorded_provenance_cleared_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanRecorded,
                ProvenanceClearance::Cleared,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanRecorded, Pending)` is DENIED — `enforcement: record`
    /// un-gates the scan axis only. A `Required`-mode artifact with no
    /// `ProvenanceVerified` yet stays quarantined, exactly as it does
    /// under `ScanSucceeded` / `ScanWaived`. This is the load-bearing
    /// cross-axis pin: the new authority must not become a way to release
    /// past the provenance gate.
    #[test]
    fn release_timer_scan_recorded_provenance_pending_denied() {
        let mut a = quarantined_artifact();
        let err = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanRecorded,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `ScanRecorded` pairs ONLY with `Timer` — deny-by-default is
    /// preserved for every other reason (an Admin/Curator/PolicyReEval
    /// release carries its own authority token).
    #[test]
    fn release_scan_recorded_denied_for_every_non_timer_reason() {
        for reason in [
            ReleaseReason::Admin,
            ReleaseReason::Curator,
            ReleaseReason::PolicyReEvaluation,
        ] {
            let mut a = quarantined_artifact();
            assert!(
                matches!(
                    a.release(
                        reason,
                        ReleaseAuthorization::ScanRecorded,
                        ProvenanceClearance::NotRequired,
                        &recorded_in(&a),
                    ),
                    Err(DomainError::Invariant(_))
                ),
                "({reason:?}, ScanRecorded) must be denied (deny-by-default)"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    // -- ScanCleared (a verdict that permitted the findings) ---------------
    //
    // The authority for "the scan found things and the policy did not
    // block them" — the case `ScanSucceeded` used to be minted for while
    // its own documentation claimed an empty finding list. It pairs
    // exactly like the other scan-axis timer authorities: it releases on
    // the timer arm, carries the same provenance AND-precondition, and
    // pairs with NO other reason.

    /// `(Timer, ScanCleared, NotRequired)` releases — the verdict
    /// recorded beside the artifact's latest scan did not block, so the
    /// findings it carries do not hold it past its window.
    #[test]
    fn release_timer_scan_cleared_provenance_not_required_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanCleared,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanCleared, Cleared)` releases.
    #[test]
    fn release_timer_scan_cleared_provenance_cleared_released() {
        let mut a = quarantined_artifact();
        assert!(a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanCleared,
                ProvenanceClearance::Cleared,
                &recorded_in(&a),
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// `(Timer, ScanCleared, Pending)` is DENIED. A passing scan verdict
    /// is a statement about findings and nothing else — it says nothing
    /// about provenance, so a `Required`-mode artifact with no
    /// `ProvenanceVerified` yet stays quarantined, exactly as it does
    /// under `ScanSucceeded` / `ScanWaived` / `ScanRecorded`. The
    /// load-bearing cross-axis pin: naming the honest authority must not
    /// become a way to release past the provenance gate.
    #[test]
    fn release_timer_scan_cleared_provenance_pending_denied() {
        let mut a = quarantined_artifact();
        let err = a
            .release(
                ReleaseReason::Timer,
                ReleaseAuthorization::ScanCleared,
                ProvenanceClearance::Pending,
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `ScanCleared` pairs ONLY with `Timer` — deny-by-default is
    /// preserved for every other reason (an Admin/Curator/PolicyReEval
    /// release carries its own authority token).
    #[test]
    fn release_scan_cleared_denied_for_every_non_timer_reason() {
        for reason in [
            ReleaseReason::Admin,
            ReleaseReason::Curator,
            ReleaseReason::PolicyReEvaluation,
        ] {
            let mut a = quarantined_artifact();
            assert!(
                matches!(
                    a.release(
                        reason,
                        ReleaseAuthorization::ScanCleared,
                        ProvenanceClearance::NotRequired,
                        &recorded_in(&a),
                    ),
                    Err(DomainError::Invariant(_))
                ),
                "({reason:?}, ScanCleared) must be denied (deny-by-default)"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    /// `Cleared`/`NotRequired` cannot rescue a non-timer authority —
    /// provenance clearing the gate does NOT substitute for the scan gate.
    #[test]
    fn provenance_cleared_does_not_substitute_for_scan_authority() {
        for clearance in [
            ProvenanceClearance::Cleared,
            ProvenanceClearance::NotRequired,
        ] {
            let mut a = quarantined_artifact();
            assert!(matches!(
                a.release(
                    ReleaseReason::Timer,
                    ReleaseAuthorization::CuratorWaiver,
                    clearance,
                    &recorded_in(&a),
                ),
                Err(DomainError::Invariant(_))
            ));
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    // -- complete_provenance verdict -> state (ADR 0027 + ADR 0039's
    //    2026-09-12 amendment) ----------------------------------------------

    #[test]
    fn complete_provenance_verified_emits_event_and_leaves_status_unchanged() {
        // A Verified verdict must NOT release early (like
        // ScanCompleted(clean)) — status stays Quarantined and a
        // ProvenanceVerified event is emitted for the audit trail / the
        // release-sweep `Cleared` computation.
        let mut a = quarantined_artifact();
        let signer = SignerIdentity {
            issuer: "https://token.actions.githubusercontent.com".into(),
            san: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
                .into(),
        };
        let verdict = ProvenanceVerdict::verified(
            signer.clone(),
            Some("https://slsa.dev/provenance/v1".into()),
        );
        // A deliberately non-"cosign" backend proves the id is threaded
        // from the running verifier, not hardcoded (Tier-2 readiness).
        let events = a.complete_provenance(verdict, "pgp").expect("Ok");
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Quarantined,
            "Verified must NOT release early (status unchanged)"
        );
        assert_eq!(events.len(), 1, "Verified emits exactly one event");
        match &events[0] {
            DomainEvent::ProvenanceVerified(e) => {
                assert_eq!(e.artifact_id, a.id);
                assert_eq!(e.content_hash, a.sha256_checksum);
                assert_eq!(
                    e.backend, "pgp",
                    "backend is threaded from the verifier, not hardcoded"
                );
                assert_eq!(e.signer, signer);
                assert_eq!(
                    e.predicate_type.as_deref(),
                    Some("https://slsa.dev/provenance/v1")
                );
            }
            other => panic!("expected ProvenanceVerified, got {other:?}"),
        }
    }

    /// A **positive disproof** — a signature that is present and invalid —
    /// is the one provenance verdict that may be terminal (ADR 0039's
    /// 2026-09-12 amendment, D1/D4), and it is terminal on every shape and
    /// in every mode.
    ///
    /// It must append BOTH events: `ProvenanceRejected` (the axis record)
    /// and `ArtifactRejected` (the terminal-status record). A `Rejected`
    /// projection with no terminal event behind it is the illegal state D6
    /// outlaws — it cannot be audited or re-derived, and it is invisible to
    /// anyone reading the stream to find out what happened.
    ///
    /// **And in exactly this order, adjacent, in one batch — a reader
    /// depends on it.** The provenance-misrejection repair recognises a
    /// disproof's companion by observation: the very next event on the
    /// stream, an `ArtifactRejected{Provenance}` carrying the disproof's
    /// correlation id. One returned batch is one append, which the store
    /// writes at consecutive positions under one correlation id, so this
    /// producer's pair is what that observation finds. An event inserted
    /// between the two, or the companion moved to a batch of its own, makes
    /// every disproof this producer writes read as **unpaired** to that
    /// repair, which then refuses a waived-and-verified row it should
    /// admit — and nothing else would fail.
    #[test]
    fn complete_provenance_rejected_appends_the_disproof_then_its_adjacent_companion() {
        let reasons = [
            ProvenanceRejectReason::Unsigned,
            ProvenanceRejectReason::UntrustedIdentity,
            ProvenanceRejectReason::RekorNotFound,
            ProvenanceRejectReason::CertChainInvalid,
            ProvenanceRejectReason::BundleMalformed,
            ProvenanceRejectReason::DigestMismatch,
        ];
        for reason in reasons {
            let mut a = quarantined_artifact();
            let events = a
                .complete_provenance(ProvenanceVerdict::rejected(reason), "cosign")
                .expect("Ok");
            assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
            // ADR 0041: the column stays `None` so a SCAN re-judgement
            // cannot clear it; the typed attribution rides the companion.
            assert_eq!(a.rejection_reason, None);
            assert_eq!(
                events.len(),
                2,
                "reason {reason:?}: a terminal status needs a terminal event beside \
                 its axis event — and nothing between them, because the repair's \
                 companion check reads the event after a disproof as its companion"
            );
            match &events[0] {
                DomainEvent::ProvenanceRejected(e) => {
                    assert_eq!(e.artifact_id, a.id);
                    assert_eq!(e.content_hash, a.sha256_checksum);
                    assert_eq!(e.backend, "cosign");
                    assert_eq!(e.reason, reason);
                }
                other => panic!("expected ProvenanceRejected, got {other:?}"),
            }
            match &events[1] {
                DomainEvent::ArtifactRejected(e) => {
                    assert_eq!(e.artifact_id, a.id);
                    assert_eq!(
                        e.rejected_by,
                        RejectionReason::Provenance,
                        "a provenance disproof is its own axis — never `Scanner`, which \
                         `is_scan_clearable` would admit for a scan re-judgement"
                    );
                    assert!(!is_scan_clearable(Some(&e.rejected_by)));
                    assert!(
                        e.reason.contains(&format!("{reason:?}")) && e.reason.contains("cosign"),
                        "the free-text reason must name the typed cause and the backend, \
                         got {:?}",
                        e.reason
                    );
                    e.validate().expect("the companion event is valid");
                }
                other => panic!("expected ArtifactRejected, got {other:?}"),
            }
        }
    }

    /// **The defect ADR 0039's 2026-09-12 amendment closes (D1).** An
    /// artifact with no attestation is HELD, not rejected — in every mode
    /// and, under `Required`, regardless of the artifact's shape.
    ///
    /// `ProvenanceRejected{Unsigned}` was a statement about a point in
    /// time ("no signature had reached Hort when this verify ran"), and
    /// with cosign the signature necessarily follows the subject it signs,
    /// so the verdict running first is the *normal* ordering. Holding costs
    /// nothing in safety — a `Quarantined` artifact is exactly as
    /// unrunnable as a `Rejected` one — and preserves correctability.
    #[test]
    fn complete_provenance_no_attestation_always_holds_never_terminalises() {
        for mode in [
            ProvenanceMode::Required,
            ProvenanceMode::VerifyIfPresent,
            ProvenanceMode::Off,
        ] {
            let mut a = quarantined_artifact();
            // `mode` is not an input any more — the transition is the same
            // (none) in all three. Looping over it pins exactly that: there
            // is no mode for which an unsigned artifact terminalises.
            let events = a
                .complete_provenance(ProvenanceVerdict::no_attestation(), "cosign")
                .expect("Ok");
            assert!(
                events.is_empty(),
                "{mode:?}: an unsigned artifact must emit no event"
            );
            assert_eq!(
                a.quarantine_status,
                QuarantineStatus::Quarantined,
                "{mode:?}: an unsigned artifact stays Quarantined — under Required the \
                 release gate reads that as Pending (fail-closed, 503, held)"
            );
            // A hold is never a rejection — it must leave the
            // scan-clearability field alone.
            assert_eq!(a.rejection_reason, None);
        }
    }

    /// The shapes that used to need their own predicate — a subject with a
    /// closed window, a referenced-tree descendant, a constituent — now all
    /// reach the same hold through the *reason*. This is what proves the
    /// three-predicate enumeration (`window_open ||
    /// is_referenced_descendant || is_constituent`) was redundant rather
    /// than load-bearing: the entity cannot tell them apart any more, and
    /// none of them terminalises.
    ///
    /// It also covers the fourth shape the enumeration structurally could
    /// not reach — the **subject manifest**, whose signature has not
    /// arrived yet for the whole interval between push and sign.
    #[test]
    fn complete_provenance_unsigned_holds_on_every_shape() {
        // Repeated verifies stand in for the window-expiry backstop
        // re-running after the deadline: the hold must be idempotent, or
        // the backstop would just move a terminal one sweep tick later.
        let mut a = quarantined_artifact();
        for attempt in 1..=3 {
            let events = a
                .complete_provenance(ProvenanceVerdict::no_attestation(), "cosign")
                .expect("Ok");
            assert!(
                events.is_empty(),
                "attempt {attempt}: the expiry backstop must not terminalize a held artifact"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
            assert_eq!(a.rejection_reason, None);
        }
    }

    /// **The state this unit adds.** A verdict that could not be reached
    /// — no usable trust-root key, attestation material that could never
    /// be fetched, a verifier that returned no verdict — is HELD, never
    /// rejected, over every [`IndeterminateReason`] and in every mode.
    ///
    /// This is D4 applied to the case where **nobody's material is at
    /// fault**: the failure is on our side, so nothing about the artifact
    /// was established and there is nothing for a terminal state to
    /// assert. A misprovisioned trust root would otherwise terminalise
    /// every artifact it touched, leaving the operator who fixed the key
    /// with a fleet of unrecoverable rows behind it.
    #[test]
    fn complete_provenance_indeterminate_always_holds_never_terminalises() {
        for reason in [
            IndeterminateReason::AttestationFetchFailed,
            IndeterminateReason::TrustRootUnusable,
            IndeterminateReason::VerifierUnavailable,
        ] {
            for mode in [
                ProvenanceMode::Required,
                ProvenanceMode::VerifyIfPresent,
                ProvenanceMode::Off,
            ] {
                // As with the unsigned hold, `mode` is not an input — the
                // transition is the same (none) in all three. Looping over
                // it pins exactly that: there is no mode in which a check
                // we could not run terminalises.
                let mut a = quarantined_artifact();
                let events = a
                    .complete_provenance(ProvenanceVerdict::indeterminate(reason), "cosign")
                    .expect("Ok");
                assert!(
                    events.is_empty(),
                    "{reason:?}/{mode:?}: an unreachable verdict must emit no event"
                );
                assert_eq!(
                    a.quarantine_status,
                    QuarantineStatus::Quarantined,
                    "{reason:?}/{mode:?}: the artifact stays Quarantined — under Required \
                     the release gate reads that as Pending (fail-closed, 503, held)"
                );
                assert_eq!(
                    a.rejection_reason, None,
                    "{reason:?}/{mode:?}: a hold is never a rejection"
                );
            }

            // Idempotent across repeated verifies, for the same reason the
            // unsigned hold is: a retry of the failed check must not
            // terminalise what the first attempt held.
            let mut a = quarantined_artifact();
            for attempt in 1..=3 {
                let events = a
                    .complete_provenance(ProvenanceVerdict::indeterminate(reason), "cosign")
                    .expect("Ok");
                assert!(events.is_empty(), "{reason:?} attempt {attempt}");
                assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
            }
        }
    }

    /// All four outcome shapes in one place: what each one answers, and
    /// that the two held shapes answer **identically**.
    ///
    /// The identity is the property, not a coincidence of two arms that
    /// happen to agree today: `Indeterminate` holds because nothing was
    /// established and `NoAttestation` holds because nothing had arrived
    /// yet, and if the two ever produced different state the release gate
    /// would read one of them as something other than `Pending`.
    #[test]
    fn complete_provenance_answers_every_outcome_shape() {
        // Verified — one event, status untouched (a success record that
        // does NOT release early).
        let mut verified = quarantined_artifact();
        let events = verified
            .complete_provenance(
                ProvenanceVerdict::verified(
                    SignerIdentity {
                        issuer: "https://token.actions.githubusercontent.com".into(),
                        san: "https://github.com/acme/repo/.github/workflows/r.yml@refs/heads/main"
                            .into(),
                    },
                    None,
                ),
                "cosign",
            )
            .expect("Ok");
        assert!(matches!(
            events.as_slice(),
            [DomainEvent::ProvenanceVerified(_)]
        ));
        assert_eq!(verified.quarantine_status, QuarantineStatus::Quarantined);

        // Rejected — two events, terminal.
        let mut rejected = quarantined_artifact();
        let events = rejected
            .complete_provenance(
                ProvenanceVerdict::rejected(ProvenanceRejectReason::DigestMismatch),
                "cosign",
            )
            .expect("Ok");
        assert!(matches!(
            events.as_slice(),
            [
                DomainEvent::ProvenanceRejected(_),
                DomainEvent::ArtifactRejected(_)
            ]
        ));
        assert_eq!(rejected.quarantine_status, QuarantineStatus::Rejected);

        // The two held shapes — no event, no status write, and the same
        // answer as each other.
        let mut unsigned = quarantined_artifact();
        let unsigned_events = unsigned
            .complete_provenance(ProvenanceVerdict::no_attestation(), "cosign")
            .expect("Ok");
        let mut unchecked = quarantined_artifact();
        let unchecked_events = unchecked
            .complete_provenance(
                ProvenanceVerdict::indeterminate(IndeterminateReason::TrustRootUnusable),
                "cosign",
            )
            .expect("Ok");
        assert!(unsigned_events.is_empty());
        assert_eq!(
            unsigned_events, unchecked_events,
            "the two held shapes must emit the same (empty) batch"
        );
        assert_eq!(unsigned.quarantine_status, unchecked.quarantine_status);
        assert_eq!(unsigned.rejection_reason, unchecked.rejection_reason);
        assert_eq!(unchecked.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// The hold covers a MISSING attestation and nothing else. A forged /
    /// untrusted / digest-mismatch signature is *position*-independent (a
    /// forged signature on a layer blob is still forged) and
    /// *time*-independent (it is equally wrong at every later moment), so
    /// it still rejects terminally — on a constituent, on a descendant, and
    /// mid-window alike. Without this the hold would degenerate into
    /// "unsigned-shaped rows are never rejected", letting a tampered layer
    /// through.
    #[test]
    fn complete_provenance_bad_signature_is_terminal_on_every_shape() {
        for reason in [
            ProvenanceRejectReason::UntrustedIdentity,
            ProvenanceRejectReason::CertChainInvalid,
            // A corrupt upload and a re-tag attack are the same variant's
            // two halves until the producers part company; the ENTITY
            // terminalises both, and this unit does not change that.
            ProvenanceRejectReason::BundleMalformed,
            ProvenanceRejectReason::DigestMismatch,
            ProvenanceRejectReason::RekorNotFound,
        ] {
            // The entity is shape-blind now, so "every shape" is expressed
            // by the source states a constituent / descendant / subject can
            // be in when its verdict lands.
            for from in [QuarantineStatus::Quarantined, QuarantineStatus::None] {
                let mut a = quarantined_artifact();
                a.quarantine_status = from;
                let events = a
                    .complete_provenance(ProvenanceVerdict::rejected(reason), "cosign")
                    .expect("Ok");
                assert_eq!(
                    a.quarantine_status,
                    QuarantineStatus::Rejected,
                    "reason {reason:?} from {from:?}: a bad signature is still terminal"
                );
                assert!(matches!(
                    events.as_slice(),
                    [
                        DomainEvent::ProvenanceRejected(_),
                        DomainEvent::ArtifactRejected(_)
                    ]
                ));
            }
        }
    }

    /// ADR 0041 invariant #6(a) must survive the companion event: a *scan*
    /// re-judgement still refuses a provenance-rejected artifact. The
    /// companion carries `RejectionReason::Provenance` precisely so that
    /// `re_evaluate`'s eligibility guard — which reads the reason
    /// re-derived from the stream — keeps saying no. A forged signature
    /// must not become clearable because a scan later passed.
    #[test]
    fn re_evaluate_still_refuses_a_provenance_rejection_after_the_companion_event() {
        let mut a = quarantined_artifact();
        let events = a
            .complete_provenance(
                ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
                "cosign",
            )
            .expect("Ok");
        let DomainEvent::ArtifactRejected(companion) = &events[1] else {
            panic!("expected the ArtifactRejected companion");
        };

        // Hydrated the way `rejected_reevaluation::derive_rejected_outcome`
        // does it: the reason is re-derived from the stream's last
        // `ArtifactRejected`, not from the (deliberately `None`) column.
        a.rejection_reason = Some(companion.rejected_by.clone());
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::Cleared,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .expect_err("a provenance rejection is not scan-clearable");
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Rejected,
            "the refusal must not mutate the artifact"
        );
    }

    // -- cascade_provenance_clearance (ADR 0039 cascade) ---------------------

    #[test]
    fn cascade_provenance_clearance_from_quarantined_emits_attributed_event() {
        // A held constituent takes the cascaded clearance: the returned
        // ProvenanceVerified carries THIS artifact's identity/hash, the
        // subject's verified signer, and the subject hash in
        // `cascaded_from` (the "cleared via signature over <root>" audit
        // attribution). `&self` — status untouched (success record only;
        // the scan/window gates stay per-artifact).
        let a = quarantined_artifact();
        let subject: ContentHash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .unwrap();
        let signer = SignerIdentity {
            issuer: "operator-pinned-key".into(),
            san: "cosign-key".into(),
        };
        let ev = a
            .cascade_provenance_clearance(
                subject.clone(),
                signer.clone(),
                Some("https://sigstore.dev/cosign/sign/v1".into()),
                "cosign-key",
            )
            .expect("Quarantined constituent takes the cascade");
        assert_eq!(ev.artifact_id, a.id);
        assert_eq!(ev.content_hash, a.sha256_checksum);
        assert_eq!(ev.backend, "cosign-key");
        assert_eq!(ev.signer, signer);
        assert_eq!(
            ev.predicate_type.as_deref(),
            Some("https://sigstore.dev/cosign/sign/v1")
        );
        assert_eq!(
            ev.cascaded_from,
            Some(subject),
            "the cascaded event must attribute the clearance to the verified subject digest"
        );
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Quarantined,
            "a cascaded clearance is a success record only — status unchanged"
        );
    }

    #[test]
    fn cascade_provenance_clearance_refuses_every_non_quarantined_state() {
        // Fail-closed edges: terminal states stay terminal (Rejected /
        // ScanIndeterminate are never resurrected by a cascade) and
        // Released / None are outside the hold — all four refuse.
        let subject: ContentHash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .unwrap();
        let signer = SignerIdentity {
            issuer: "iss".into(),
            san: "san".into(),
        };
        for status in [
            QuarantineStatus::None,
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            QuarantineStatus::ScanIndeterminate,
        ] {
            let mut a = sample_artifact();
            a.quarantine_status = status;
            let err = a
                .cascade_provenance_clearance(subject.clone(), signer.clone(), None, "cosign-key")
                .expect_err("only a held (Quarantined) constituent takes a cascaded clearance");
            assert!(
                matches!(err, DomainError::Invariant(_)),
                "expected Invariant for {status}, got {err:?}"
            );
            assert_eq!(
                a.quarantine_status, status,
                "the refusal must not mutate state"
            );
        }
    }

    #[test]
    fn complete_provenance_verified_from_none_permissive_mode_status_unchanged() {
        // Permissive (quarantineDuration:0) ingest sits at None; a Verified
        // verdict is a success record that does not move state.
        let mut a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        let signer = SignerIdentity {
            issuer: "iss".into(),
            san: "san".into(),
        };
        let events = a
            .complete_provenance(ProvenanceVerdict::verified(signer, None), "cosign")
            .expect("Ok");
        assert!(matches!(
            events.as_slice(),
            [DomainEvent::ProvenanceVerified(_)]
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
    }

    // -- Curator + CuratorWaiver release pair -------------------------------

    /// The curator-waive pair is the single allow row for the whole
    /// manual-release surface: a curator-issued release transitions a
    /// `Quarantined` artifact to `Released` via the explicit typed
    /// authorization token.
    #[test]
    fn release_curator_curator_waiver_authorized() {
        let mut a = quarantined_artifact();
        let event = a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.released_by, ReleaseReason::Curator);
        // Attribution is populated by the application layer
        // (`CurationUseCase::waive`). The entity
        // emits the event with attribution fields `None`; the use case
        // is responsible for the released_by_user_id +
        // justification before the event is appended.
        assert_eq!(event.released_by_user_id, None);
        assert_eq!(event.justification, None);
    }

    // --- Deny-by-default: every cross pair involving the new variants ---

    /// `(Timer, CuratorWaiver)` is denied: a timer must never
    /// release on a curator authority (the timer authority is scan-bound).
    #[test]
    fn release_timer_curator_waiver_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Admin, CuratorWaiver)` is denied: a curator waiver under the
    /// admin reason tag is a mis-construction the deny-by-default
    /// predicate rejects. `Admin` pairs with nothing at all now, which
    /// `release_admin_denied_for_every_authority` states in full; this
    /// arm keeps the cross-pair census over the curator token complete.
    #[test]
    fn release_admin_curator_waiver_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Admin,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(PolicyReEvaluation, CuratorWaiver)` is denied.
    #[test]
    fn release_policy_re_evaluation_curator_waiver_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Curator, ScanSucceeded)` is denied: a curator
    /// authority pairs ONLY with `CuratorWaiver`.
    #[test]
    fn release_curator_scan_succeeded_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Curator,
                ReleaseAuthorization::ScanSucceeded,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Curator, ScanWaived)` is denied.
    #[test]
    fn release_curator_scan_waived_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Curator,
                ReleaseAuthorization::ScanWaived,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// `(Curator, PolicyReEvaluation)` is denied.
    #[test]
    fn release_curator_policy_re_evaluation_denied() {
        let mut a = quarantined_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Curator,
                ReleaseAuthorization::PolicyReEvaluation,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    // --- Source-state guard for the curator pair ---

    /// The curator reaches the stuck-scanner state too: `CuratorWaiver`
    /// accepts `Quarantined` **and** `ScanIndeterminate`, because one
    /// authority owns the manual release and its requirement is the
    /// source state, not a second permission tier (ADR 0007, "One
    /// authority owns the manual release").
    #[test]
    fn release_curator_curator_waiver_from_scan_indeterminate_succeeds() {
        let mut a = scan_indeterminate_artifact();
        let event = a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a),
            )
            .expect("a curator may clear a stuck scanner");
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(event.released_by, ReleaseReason::Curator);
        // The entity emits the attribution skeleton; `CurationUseCase::waive`
        // populates both fields before the append (the `Curator` variant
        // invariant requires them).
        assert_eq!(event.released_by_user_id, None);
        assert_eq!(event.justification, None);
    }

    /// `Rejected` **is** a curator-waive source state, on the axes the
    /// curator's instrument reaches (ADR 0007's axis boundary). The
    /// per-axis verdicts — five admitted, three refused with the axis
    /// named — are in the "Rejected: the manual authority's own source
    /// state" block above; this one pins only that the state itself is
    /// reachable for the manual pairing and unreachable for the
    /// unattended ones, so the two facts stay legible side by side with
    /// the `None` / `Released` refusals below.
    #[test]
    fn release_curator_curator_waiver_from_rejected_is_the_override() {
        let mut a = rejected_artifact();
        a.release(
            ReleaseReason::Curator,
            ReleaseAuthorization::CuratorWaiver,
            ProvenanceClearance::NotRequired,
            &recorded_in(&a),
        )
        .expect("the scan-rejected fixture is on an overridable axis");
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);

        let mut b = rejected_artifact();
        assert!(matches!(
            b.release(
                ReleaseReason::PolicyReEvaluation,
                ReleaseAuthorization::PolicyReEvaluation,
                ProvenanceClearance::NotRequired,
                &recorded_in(&b)
            ),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(b.quarantine_status, QuarantineStatus::Rejected);
    }

    /// `None` is not a curator-waive source state (nothing
    /// to release).
    #[test]
    fn release_curator_curator_waiver_from_none_denied() {
        let mut a = sample_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
    }

    /// `Released` is not a curator-waive source state
    /// (already released).
    #[test]
    fn release_curator_curator_waiver_from_released_denied() {
        let mut a = released_artifact();
        assert!(matches!(
            a.release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    // --- ADR 0007 invariant: predicate never reads quarantine_window_start ---

    /// ADR 0007 invariant: the release
    /// predicate must NOT read `quarantine_window_start`. Proof: two
    /// artifacts identical except for the stored anchor + computed
    /// deadline produce the same predicate verdict for the same
    /// `(reason, authz)` input. Pairs an *elapsed* window against the
    /// new curator allow pair — if the predicate were reading the
    /// timestamp, the verdict could differ between artifacts; it must
    /// not.
    #[test]
    fn release_curator_predicate_does_not_read_quarantine_window() {
        // Artifact A — window in the far past (would read "elapsed").
        let mut a = quarantined_artifact();
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(72));
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(48));

        // Artifact B — window in the far future (would read "not yet").
        let mut b = quarantined_artifact();
        b.quarantine_window_start = Some(Utc::now());
        b.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(48));

        // Same `(reason, authz)` input → same verdict (Ok) on both,
        // independent of the window.
        assert!(a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
        assert!(b
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&b)
            )
            .is_ok());

        // And: a deny pair stays denied on both, independent of the
        // window — the predicate decides on the authz token alone.
        let mut c = quarantined_artifact();
        c.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(72));
        c.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(48));
        let mut d = quarantined_artifact();
        d.quarantine_window_start = Some(Utc::now());
        d.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(48));
        assert!(matches!(
            c.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&c)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert!(matches!(
            d.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&d)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    /// ADR 0007 invariant: the window-not-read
    /// guarantee also holds when `quarantine_window_start = None`. A
    /// `Quarantined` artifact with `None` anchor (defensive — should
    /// not happen in practice, but the predicate must not crash or read
    /// the field) still produces the correct verdict on `(Curator,
    /// CuratorWaiver)`.
    #[test]
    fn release_curator_predicate_none_anchor_still_authorized() {
        let mut a = quarantined_artifact();
        a.quarantine_window_start = None;
        a.quarantine_deadline = None;
        assert!(a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    // -- State machine: fail_scan_indeterminate (ADR 0007) ------------------

    #[test]
    fn fail_scan_indeterminate_from_quarantined_succeeds() {
        // Strict mode: the hold becomes indeterminate.
        let mut a = quarantined_artifact();
        let event = a
            .fail_scan_indeterminate("trivy,osv".into(), "all backends down".into(), 5)
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.scanner, "trivy,osv");
        assert_eq!(event.reason, "all backends down");
        assert_eq!(event.attempts, 5);
    }

    #[test]
    fn fail_scan_indeterminate_from_none_succeeds_in_permissive_mode() {
        // Permissive mode (quarantineDuration:0): the artifact ingested
        // downloadable; an undecided scan retroactively blocks it.
        // Mirrors reject_from_scan's None source state.
        let mut a = sample_artifact();
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        assert!(a.is_downloadable());
        let event = a
            .fail_scan_indeterminate("trivy".into(), "scanner crashed".into(), 5)
            .expect("fail_scan_indeterminate must accept None in permissive mode");
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
        // The fail-open-today half is closed: no longer downloadable.
        assert!(!a.is_downloadable());
        assert_eq!(event.artifact_id, a.id);
    }

    #[test]
    fn fail_scan_indeterminate_from_released_fails() {
        // A released artifact passed review; a later infra failure does
        // not retroactively un-review it (the rescan-amplification concern).
        let mut a = released_artifact();
        let result = a.fail_scan_indeterminate("trivy".into(), "down".into(), 5);
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    #[test]
    fn fail_scan_indeterminate_from_rejected_fails() {
        // Rejected is strictly stronger than ScanIndeterminate — never
        // downgrade "proven bad" to "unknown".
        let mut a = rejected_artifact();
        let result = a.fail_scan_indeterminate("trivy".into(), "down".into(), 5);
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
    }

    #[test]
    fn fail_scan_indeterminate_from_scan_indeterminate_is_idempotent_skip() {
        // Already terminal: return Err(Invariant) so the orchestrator
        // skips a duplicate event append (mirrors
        // tombstone_from_corruption's already-rejected branch).
        let mut a = scan_indeterminate_artifact();
        let result = a.fail_scan_indeterminate("trivy".into(), "down".into(), 5);
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
    }

    // -- Quarantine-Invariant interaction arms ------------------------------

    /// Inv #1 — downloads blocked: ScanIndeterminate is outside the
    /// `is_downloadable` whitelist, so the gate blocks it by construction.
    #[test]
    fn invariant_1_scan_indeterminate_is_not_downloadable() {
        assert!(!scan_indeterminate_artifact().is_downloadable());
    }

    /// Inv #2 — a missing scan does NOT release on a timer alone.
    #[test]
    fn invariant_2_timer_alone_never_releases_unscanned_artifact() {
        let mut a = quarantined_artifact();
        // No ScanSucceeded / ScanWaived authority is constructible, and
        // neither is PolicyReEvaluation: the application layer derives
        // it only from a re-judgement of a `ScanCompleted` on the stream,
        // so an unscanned artifact never holds it. What is left is the
        // authority with no timer row at all.
        assert!(matches!(
            a.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// Inv #3 — the curator's manual release is a valid
    /// `ScanIndeterminate` exit, and since one authority owns that
    /// release it is the only *manual* one (ADR 0007, "One authority owns
    /// the manual release"). It is not the only exit: the timer release
    /// on an enumerated scan-axis authority is admitted from this state
    /// too, and the release sweep drives it for a scan-waived scope — see
    /// `invariant_3_scan_indeterminate_releases_via_timer_on_scan_authority`.
    /// The findings path `reject_from_scan` is disjoint and unchanged.
    #[test]
    fn invariant_3_scan_indeterminate_releases_via_curator_waiver() {
        let mut a = scan_indeterminate_artifact();
        assert!(a
            .release(
                ReleaseReason::Curator,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&a)
            )
            .is_ok());
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
    }

    /// Inv #3 — the unattended exit. `Release` from `ScanIndeterminate`
    /// admits the timer pairing with every scan-axis authority, and the
    /// release sweep depends on it: in a scan-waived scope it selects a
    /// `scan_indeterminate` artifact and releases it on `ScanWaived` (or,
    /// where the stream carries a standing verdict, on the authority that
    /// verdict yields). Narrowing the timer arm to `Quarantined` would
    /// strand every such artifact; this is the domain-side pin.
    ///
    /// The provenance precondition still applies on this edge: a
    /// `Pending` clearance refuses the same timer release.
    #[test]
    fn invariant_3_scan_indeterminate_releases_via_timer_on_scan_authority() {
        // `PolicyReEvaluation` is here because it is a timer authority:
        // a re-judgement standing on the stream gains, at this status,
        // exactly the reach every clearing authority has — confined to
        // waived scopes by the sweep's candidate selection, not here.
        for authz in [
            ReleaseAuthorization::ScanWaived,
            ReleaseAuthorization::ScanSucceeded,
            ReleaseAuthorization::ScanCleared,
            ReleaseAuthorization::ScanRecorded,
            ReleaseAuthorization::PolicyReEvaluation,
        ] {
            let mut a = scan_indeterminate_artifact();
            assert!(
                a.release(
                    ReleaseReason::Timer,
                    authz,
                    ProvenanceClearance::NotRequired,
                    &recorded_in(&a)
                )
                .is_ok(),
                "{authz:?}: the timer release from ScanIndeterminate is admitted"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Released);

            let mut pending = scan_indeterminate_artifact();
            assert!(
                matches!(
                    pending.release(
                        ReleaseReason::Timer,
                        authz,
                        ProvenanceClearance::Pending,
                        &recorded_in(&pending)
                    ),
                    Err(DomainError::Invariant(_))
                ),
                "{authz:?}: a Pending provenance clearance still refuses it"
            );
            assert_eq!(
                pending.quarantine_status,
                QuarantineStatus::ScanIndeterminate
            );
        }
    }

    /// Inv #2/#3 fail-closed: the realistic sweep scenario for a
    /// never-successfully-scanned `ScanIndeterminate` artifact — the app
    /// layer cannot mint `ScanSucceeded`/`ScanWaived` (no successful
    /// `ScanCompleted`, scanning not waived), so a timer release with
    /// any non-scan authority is denied. The entity stays pure: it
    /// trusts the typed token; the app layer guarantees no `ScanSucceeded`
    /// token is ever constructed for an unscanned artifact.
    #[test]
    fn invariant_3_scan_indeterminate_timer_without_scan_authority_denied() {
        // `PolicyReEvaluation` is a timer authority constructible only
        // over a scanned stream (see `invariant_2_…`); the one token with
        // no timer row is what an unscanned artifact is left with.
        let mut b = scan_indeterminate_artifact();
        assert!(matches!(
            b.release(
                ReleaseReason::Timer,
                ReleaseAuthorization::CuratorWaiver,
                ProvenanceClearance::NotRequired,
                &recorded_in(&b)
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(b.quarantine_status, QuarantineStatus::ScanIndeterminate);
    }

    /// Inv #3 — re_evaluate() is NOT widened to ScanIndeterminate (spec
    /// re_evaluate is not widened to ScanIndeterminate: a finding-exclusion
    /// is a no-op for an artifact with no finding. re_evaluate from
    /// ScanIndeterminate is an Invariant error.
    #[test]
    fn invariant_3_re_evaluate_not_widened_to_scan_indeterminate() {
        let mut a = scan_indeterminate_artifact();
        assert!(matches!(
            a.re_evaluate(
                Utc::now(),
                ProvenanceClearance::NotRequired,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            ),
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
    }

    /// Inv #4 — promotion blocked: ScanIndeterminate is outside the
    /// `is_promotable` whitelist.
    #[test]
    fn invariant_4_scan_indeterminate_is_not_promotable() {
        assert!(!scan_indeterminate_artifact().is_promotable());
    }

    // -- State machine: re_evaluate -----------------------------------------
    //
    // ADR 0041 invariant #6 — the `Rejected → Released` arm fires only on
    // the cross-axis conjunction `scan ∧ curation ∧ provenance`. The
    // happy-path tests pass `(NotRequired, Cleared)` (both conjuncts
    // satisfied); dedicated tests below exercise each non-satisfied
    // conjunct and the reason-eligibility guard.

    /// Convenience: the "both cross-axis conjuncts clear" inputs — the
    /// default that mirrors the pre-ADR-0041 `re_evaluate(now)` happy
    /// path.
    fn clears() -> (ProvenanceClearance, CurationClearance) {
        (ProvenanceClearance::NotRequired, CurationClearance::Cleared)
    }

    #[test]
    fn re_evaluate_rejected_future_quarantine_goes_quarantined() {
        let mut a = rejected_artifact();
        // `re_evaluate` reads the transient computed deadline, not the
        // stored anchor.
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let now = Utc::now();
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(now, prov, cur, derived_from_mint(&a), &recorded_in(&a))
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert!(matches!(event, DomainEvent::ArtifactQuarantined(_)));
        // The re-quarantine clears the scan reason — the artifact is now
        // held under the window, no longer a scan rejection.
        assert_eq!(a.rejection_reason, None);
    }

    #[test]
    fn re_evaluate_rejected_past_quarantine_goes_released() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let now = Utc::now();
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(now, prov, cur, derived_from_mint(&a), &recorded_in(&a))
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(a.rejection_reason, None);
        match event {
            DomainEvent::ArtifactReleased(e) => {
                assert_eq!(e.released_by, ReleaseReason::PolicyReEvaluation);
            }
            _ => panic!("expected ArtifactReleased"),
        }
    }

    #[test]
    fn re_evaluate_rejected_quarantine_at_now_goes_released() {
        let mut a = rejected_artifact();
        let now = Utc::now();
        a.quarantine_deadline = Some(now);
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(now, prov, cur, derived_from_mint(&a), &recorded_in(&a))
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert!(matches!(event, DomainEvent::ArtifactReleased(_)));
    }

    #[test]
    fn re_evaluate_rejected_no_quarantine_deadline_goes_released() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = None;
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert!(matches!(event, DomainEvent::ArtifactReleased(_)));
    }

    /// Correctness landmine: `re_evaluate` must read the
    /// computed `quarantine_deadline`, NEVER the stored anchor
    /// `quarantine_window_start`. The anchor is always in the past, so
    /// branching on it would always read "elapsed" and release a
    /// re-evaluated `Rejected` artifact ~`duration` early. Here the
    /// anchor is far in the past but the computed deadline is still in
    /// the future — the artifact must return to `Quarantined`, not
    /// `Released`.
    #[test]
    fn re_evaluate_reads_computed_deadline_not_stored_anchor() {
        let mut a = rejected_artifact();
        // Anchor is in the past (an artifact ingested hours ago)...
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(6));
        // ...but the computed deadline is still in the future.
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(18));
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Quarantined,
            "must re-quarantine: the computed deadline is still in the future"
        );
        match event {
            DomainEvent::ArtifactQuarantined(e) => {
                // The re-quarantine preserves the original anchor.
                assert_eq!(Some(e.quarantine_window_start), a.quarantine_window_start);
            }
            _ => panic!("expected ArtifactQuarantined"),
        }
    }

    /// The re-quarantine arm's anchor, both halves. `RejectFromScan` is
    /// admissible from `None` (permissive mode under
    /// `quarantineDuration: 0`: the artifact was downloadable and
    /// findings retroactively blocked it), so a `Rejected` artifact can
    /// carry no window — and the arm must hand it the artifact's own
    /// ingest instant rather than a clock reading, which would restart
    /// the window the comment at that line says it keeps.
    #[test]
    fn re_evaluate_re_quarantine_keeps_an_existing_anchor() {
        let mut a = rejected_artifact();
        let anchor = Utc::now() - chrono::Duration::hours(6);
        a.quarantine_window_start = Some(anchor);
        // After the anchor — see the note in
        // `supersede_absent_verdict_from_scan_indeterminate_returns_to_the_hold`
        // on why that is the only ordering production reaches.
        a.created_at = anchor + chrono::Duration::hours(1);
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(18));
        let (prov, cur) = clears();

        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();

        match event {
            DomainEvent::ArtifactQuarantined(e) => {
                assert_eq!(e.quarantine_window_start, anchor);
                assert_ne!(
                    e.quarantine_window_start, a.created_at,
                    "the mint instant is one candidate inside the derivation, not a \
                     replacement for the window already in force"
                );
            }
            other => panic!("expected ArtifactQuarantined, got {other:?}"),
        }
    }

    /// The `min`'s other direction on the re-quarantine arm — see
    /// `supersede_absent_verdict_takes_an_earlier_derived_anchor` for
    /// why a stored anchor is not the end of the question.
    #[test]
    fn re_evaluate_re_quarantine_takes_an_earlier_derived_anchor() {
        let mut a = rejected_artifact();
        let stored = Utc::now() - chrono::Duration::hours(6);
        a.quarantine_window_start = Some(stored);
        a.created_at = stored;
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(18));
        let older = Utc::now() - chrono::Duration::days(90);
        let (prov, cur) = clears();

        let event = a
            .re_evaluate(Utc::now(), prov, cur, derived_at(older), &recorded_in(&a))
            .unwrap();

        match event {
            DomainEvent::ArtifactQuarantined(e) => {
                assert_eq!(e.quarantine_window_start, older);
            }
            other => panic!("expected ArtifactQuarantined, got {other:?}"),
        }
    }

    #[test]
    fn re_evaluate_re_quarantine_anchors_a_window_less_artifact_at_its_ingest_instant() {
        let mut a = rejected_artifact();
        a.quarantine_window_start = None;
        a.created_at = Utc::now() - chrono::Duration::days(30);
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(18));
        let (prov, cur) = clears();

        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();

        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        // On the row too: a `Quarantined` artifact whose anchor is NULL
        // has no deadline for any window reader but the release sweep's
        // `created_at` fallback, so the row must carry what the event
        // announced.
        assert_eq!(a.quarantine_window_start, Some(a.created_at));
        match event {
            DomainEvent::ArtifactQuarantined(e) => {
                assert_eq!(e.quarantine_window_start, a.created_at);
            }
            other => panic!("expected ArtifactQuarantined, got {other:?}"),
        }
    }

    #[test]
    fn re_evaluate_from_none_fails() {
        let mut a = sample_artifact();
        let (prov, cur) = clears();
        assert!(matches!(
            a.re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn re_evaluate_from_quarantined_fails() {
        let mut a = quarantined_artifact();
        let (prov, cur) = clears();
        assert!(matches!(
            a.re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    #[test]
    fn re_evaluate_from_released_fails() {
        let mut a = released_artifact();
        let (prov, cur) = clears();
        assert!(matches!(
            a.re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a)
            ),
            Err(DomainError::Invariant(_))
        ));
    }

    // -- ADR 0041 invariant #6 — cross-axis release conjunction -------------

    /// (a) Eligibility guard: a non-`Scanner` rejection reason is
    /// ineligible for a scan re-judgement. Each non-scan reason (and the
    /// unknown `None` case) must keep the artifact `Rejected` and return
    /// `Err(Invariant)` *without mutating* — the application pass skips it.
    #[test]
    fn re_evaluate_non_scanner_reason_is_ineligible_stays_rejected() {
        let non_scanner = [
            None,
            Some(RejectionReason::Admin),
            Some(RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            }),
            Some(RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            }),
        ];
        for reason in non_scanner {
            let mut a = rejected_artifact();
            a.rejection_reason = reason.clone();
            // Elapsed window — would release under the old reason-blind path.
            a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
            let (prov, cur) = clears();
            let err = a
                .re_evaluate(
                    Utc::now(),
                    prov,
                    cur,
                    derived_from_mint(&a),
                    &recorded_in(&a),
                )
                .unwrap_err();
            assert!(
                matches!(err, DomainError::Invariant(_)),
                "reason {reason:?} must be ineligible"
            );
            assert_eq!(
                a.quarantine_status,
                QuarantineStatus::Rejected,
                "reason {reason:?} must stay Rejected (no mutation)"
            );
            // Reason is left untouched (not cleared) on the ineligible path.
            assert_eq!(a.rejection_reason, reason);
        }
    }

    /// (b) Active provenance precondition: a scan-cleared artifact with
    /// `Pending` provenance (Required mode, not yet verified) must NOT be
    /// released — stays `Rejected` (fail-closed).
    #[test]
    fn re_evaluate_provenance_pending_blocks_release() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::Pending,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        // The scan reason is preserved — a later verify can clear it.
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
    }

    /// (c) Active curation precondition: a scan-rejected artifact that a
    /// curation rule now blocks (`Blocked`) must NOT be released — the
    /// case the reason guard alone misses (a scan-rejected artifact is
    /// *eligible* under (a), so only the active curation re-check stops
    /// it). Stays `Rejected`.
    #[test]
    fn re_evaluate_curation_blocked_blocks_release() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::NotRequired,
                CurationClearance::Blocked,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
    }

    /// The conjunction is an AND: `Cleared` provenance still cannot
    /// release past a curation `Blocked`, and vice versa. Exhaustive over
    /// the "exactly one conjunct fails" cross product.
    #[test]
    fn re_evaluate_release_requires_both_conjuncts() {
        let blocking = [
            (ProvenanceClearance::Pending, CurationClearance::Cleared),
            (ProvenanceClearance::Pending, CurationClearance::Blocked),
            (ProvenanceClearance::NotRequired, CurationClearance::Blocked),
            (ProvenanceClearance::Cleared, CurationClearance::Blocked),
        ];
        for (prov, cur) in blocking {
            let mut a = rejected_artifact();
            a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
            let err = a
                .re_evaluate(
                    Utc::now(),
                    prov,
                    cur,
                    derived_from_mint(&a),
                    &recorded_in(&a),
                )
                .unwrap_err();
            assert!(
                matches!(err, DomainError::Invariant(_)),
                "({prov:?}, {cur:?}) must block release"
            );
            assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        }
        // Both clear → released (the only allow combination on the elapsed
        // window). `Cleared` provenance is also an allow.
        for prov in [
            ProvenanceClearance::NotRequired,
            ProvenanceClearance::Cleared,
        ] {
            let mut a = rejected_artifact();
            a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
            assert!(a
                .re_evaluate(
                    Utc::now(),
                    prov,
                    CurationClearance::Cleared,
                    derived_from_mint(&a),
                    &recorded_in(&a)
                )
                .is_ok());
            assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        }
    }

    /// The re-quarantine arm (future window) is NOT gated by the
    /// **provenance** conjunct, and that deferral is sound because the
    /// timer release it hands the artifact to re-applies it:
    /// [`Artifact::release`]'s timer arms each carry the provenance
    /// AND-precondition. A `Pending` provenance therefore re-quarantines
    /// rather than erroring.
    #[test]
    fn re_evaluate_future_window_requarantines_despite_pending_provenance() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let event = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::Pending,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert!(matches!(event, DomainEvent::ArtifactQuarantined(_)));
    }

    /// **The curation conjunct is not deferrable, so it gates this arm
    /// too.** A re-quarantine hands the artifact to the timer sweep, and
    /// [`Artifact::release`] takes no curation input — nor does anything
    /// else between here and that release: the retroactive curation pass
    /// walks only the active population, so the rule that was applied
    /// while this artifact was `Rejected` never marked it. Re-quarantining
    /// under an active block would therefore be the last point at which
    /// the question could be asked, and the timer would release the
    /// artifact past a live curation block.
    #[test]
    fn re_evaluate_future_window_refuses_an_active_curation_block() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::NotRequired,
                CurationClearance::Blocked,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("curation"),
            "the error must name the conjunct that denied it, got: {err}"
        );
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Rejected,
            "a denied re-evaluation must not mutate the artifact"
        );
    }

    /// Counter to the test above: a `Cleared` curation still
    /// re-quarantines on a future window. Without this the curation gate
    /// could be spelled as "always refuse" and the test above would not
    /// notice.
    #[test]
    fn re_evaluate_future_window_requarantines_when_curation_clears() {
        let mut a = rejected_artifact();
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let event = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::NotRequired,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert!(matches!(event, DomainEvent::ArtifactQuarantined(_)));
    }

    /// `CurationClearance` derives (Debug/Clone/Copy/Eq) coverage.
    #[test]
    fn curation_clearance_derives() {
        let a = CurationClearance::Cleared;
        let b = a;
        #[allow(clippy::clone_on_copy)]
        let c = a.clone();
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert_ne!(a, CurationClearance::Blocked);
        assert!(!format!("{:?}", CurationClearance::Blocked).is_empty());
    }

    // -- is_scan_clearable (ADR 0041 invariant #6 (a)) ----------------------
    //
    // The eligibility predicate that `re_evaluate` consults. The scan-axis
    // reasons (Scanner + ScanPolicyRetroactive) are clearable; every other
    // reason (and None) is not.

    #[test]
    fn is_scan_clearable_scan_axis_reasons_are_clearable() {
        assert!(is_scan_clearable(Some(&RejectionReason::Scanner)));
        assert!(is_scan_clearable(Some(
            &RejectionReason::ScanPolicyRetroactive
        )));
    }

    #[test]
    fn is_scan_clearable_non_scan_reasons_and_none_are_not_clearable() {
        assert!(!is_scan_clearable(None));
        assert!(!is_scan_clearable(Some(&RejectionReason::Admin)));
        assert!(!is_scan_clearable(Some(&RejectionReason::Curator {
            curator_id: Uuid::new_v4(),
        })));
        assert!(!is_scan_clearable(Some(
            &RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            }
        )));
        assert!(!is_scan_clearable(Some(&RejectionReason::Provenance)));
        // A byte mismatch does not become curable because a scan passes:
        // the scanner reports on whatever bytes storage returned, which
        // says nothing about whether they are the bytes the content hash
        // names.
        assert!(!is_scan_clearable(Some(&RejectionReason::Corruption)));
    }

    /// The scan-clearable set is exactly two members, asserted over the
    /// domain's own variant list rather than a copy — so a future
    /// `RejectionReason` that is wrongly admitted here fails a test as
    /// well as forcing the wildcard-free `match` to be edited.
    #[test]
    fn is_scan_clearable_admits_only_the_two_scan_axis_reasons() {
        let clearable: Vec<&'static str> = RejectionReason::ALL_KIND_SAMPLES
            .iter()
            .filter(|r| is_scan_clearable(Some(r)))
            .map(RejectionReason::wire_kind)
            .collect();
        assert_eq!(clearable, vec!["scanner", "scan_policy_retroactive"]);
    }

    // -- is_curator_overridable (ADR 0007's axis boundary) ------------------
    //
    // The sibling predicate `Artifact::release` consults for a `Rejected`
    // source state. A different question from `is_scan_clearable` — "may a
    // human on the curation axis override this?" rather than "can a
    // re-judgement of the evidence clear this?" — which is why it is a
    // second predicate and not a widening: widening the other one would
    // let an unattended policy pass clear a curator's block.

    #[test]
    fn is_curator_overridable_admits_the_scan_and_curation_axes() {
        assert!(is_curator_overridable(Some(&RejectionReason::Scanner)));
        assert!(is_curator_overridable(Some(
            &RejectionReason::ScanPolicyRetroactive
        )));
        assert!(is_curator_overridable(Some(&RejectionReason::Curator {
            curator_id: Uuid::new_v4(),
        })));
        assert!(is_curator_overridable(Some(
            &RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            }
        )));
    }

    /// The instrument reaches a missing signature and a disproved one
    /// alike: the comparison a curator performs — this content hash
    /// against the publisher's release page — answers the same question
    /// the signature answers, and it fails for an attacker's own-key
    /// signature over modified bytes.
    #[test]
    fn is_curator_overridable_admits_the_provenance_axis() {
        assert!(is_curator_overridable(Some(&RejectionReason::Provenance)));
    }

    #[test]
    fn is_curator_overridable_refuses_corruption_admin_and_none() {
        // The bytes are not the bytes the hash names, so the curator's
        // comparison confirms nothing and the read fails verification
        // regardless (ADR 0003).
        assert!(!is_curator_overridable(Some(&RejectionReason::Corruption)));
        // No production path mints an admin rejection — admin does not
        // make domain verdicts — so there is nothing to override.
        assert!(!is_curator_overridable(Some(&RejectionReason::Admin)));
        // A `Rejected` artifact with no recorded reason is D6's illegal
        // state, not an open door; it is also what an un-hydrated
        // `rejection_reason` looks like.
        assert!(!is_curator_overridable(None));
    }

    /// The overridable set is exactly these five, asserted over the
    /// domain's own variant list rather than a copy — so a future
    /// `RejectionReason` wrongly admitted fails a test as well as forcing
    /// the wildcard-free `match` to be edited.
    #[test]
    fn is_curator_overridable_admits_exactly_the_three_axes() {
        let overridable: Vec<&'static str> = RejectionReason::ALL_KIND_SAMPLES
            .iter()
            .filter(|r| is_curator_overridable(Some(r)))
            .map(RejectionReason::wire_kind)
            .collect();
        assert_eq!(
            overridable,
            vec![
                "scanner",
                "curation_retroactive",
                "scan_policy_retroactive",
                "curator",
                "provenance",
            ]
        );
    }

    /// The two predicates are **different** questions, and the difference
    /// is exactly the curation and provenance axes. Pinned as a relation
    /// rather than two lists, so a change that collapses them into one
    /// answer fails here even if both per-reason lists were edited to
    /// match.
    #[test]
    fn the_curator_override_is_strictly_wider_than_scan_clearability() {
        let only_the_curator: Vec<&'static str> = RejectionReason::ALL_KIND_SAMPLES
            .iter()
            .filter(|r| is_curator_overridable(Some(r)) && !is_scan_clearable(Some(r)))
            .map(RejectionReason::wire_kind)
            .collect();
        assert_eq!(
            only_the_curator,
            vec!["curation_retroactive", "curator", "provenance"],
            "the curation and provenance axes are overridable by a human and not by a \
             re-judgement of the evidence — that gap IS why there are two predicates"
        );
        assert!(
            RejectionReason::ALL_KIND_SAMPLES
                .iter()
                .chain(std::iter::once(&RejectionReason::Scanner))
                .all(|r| !is_scan_clearable(Some(r)) || is_curator_overridable(Some(r))),
            "every scan-clearable reason is also curator-overridable: an artifact a \
             policy loosen could release must not be unreachable to the human who \
             could have decided the same thing"
        );
    }

    // -- State machine: reject_from_scan_policy_retroactive (ADR 0041) ------
    //
    // The tighten direction of continuous enforcement. The caller computes
    // the verdict via `evaluate_scan_result` over the artifact's STORED
    // findings and threads the `ScanOutcome` in; this method applies it.
    //   Reject           → Rejected (ScanPolicyRetroactive), window NOT re-opened.
    //   Clean            → no-op (Ok(None)), no mutation, no event.
    //   FindingsRecorded → no-op (Ok(None)) — the bumped policy computes a
    //                      blocking verdict but declares enforcement:record,
    //                      so it holds nothing.
    // Valid only from the "active" states Quarantined / Released; terminal
    // source states return Err(Invariant) WITHOUT mutating.

    fn reject_outcome() -> ScanOutcome {
        // The violation list is immaterial to the transition — the verdict
        // (Reject vs Clean) is the only thing the method reads.
        ScanOutcome::Reject(vec![])
    }

    #[test]
    fn reject_from_scan_policy_retroactive_released_now_failing_re_holds() {
        // The headline tighten case: a long-released artifact whose stored
        // findings now cross the tightened gate is re-held to Rejected.
        let mut a = released_artifact();
        // A released artifact has no live quarantine window; set an anchor
        // to prove it is NOT re-opened by the re-hold.
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(6));
        let anchor = a.quarantine_window_start;
        let event = a
            .reject_from_scan_policy_retroactive(&reject_outcome(), "now exceeds threshold".into())
            .expect("Ok")
            .expect("a now-failing verdict re-holds (emits ArtifactRejected)");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.artifact_id, a.id);
        assert_eq!(event.rejected_by, RejectionReason::ScanPolicyRetroactive);
        assert_eq!(event.reason, "now exceeds threshold");
        // The scan-axis reason is carried on the aggregate so a later
        // loosen can re-release it (invariant #6 (a)).
        assert_eq!(
            a.rejection_reason,
            Some(RejectionReason::ScanPolicyRetroactive)
        );
        // The timer window is NOT re-opened — the original anchor is intact.
        assert_eq!(a.quarantine_window_start, anchor);
    }

    #[test]
    fn reject_from_scan_policy_retroactive_quarantined_now_failing_re_holds() {
        // A still-held artifact whose stored findings now fail is re-held
        // to Rejected (the other accepted active source state).
        let mut a = quarantined_artifact();
        let anchor = a.quarantine_window_start;
        let event = a
            .reject_from_scan_policy_retroactive(&reject_outcome(), "tighten".into())
            .expect("Ok")
            .expect("now-failing re-holds");
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(event.rejected_by, RejectionReason::ScanPolicyRetroactive);
        // Window anchor preserved, not re-opened.
        assert_eq!(a.quarantine_window_start, anchor);
    }

    #[test]
    fn reject_from_scan_policy_retroactive_clean_verdict_is_noop() {
        // Unchanged verdict (still-passing under the new policy) → no-op:
        // no transition, no event, no mutation (invariant #2).
        for mut a in [released_artifact(), quarantined_artifact()] {
            let before = a.clone();
            let out = a
                .reject_from_scan_policy_retroactive(&ScanOutcome::Clean, "irrelevant".into())
                .expect("Clean is Ok(None), never an error");
            assert!(out.is_none(), "Clean must emit no event");
            // Status, reason, and window all unchanged.
            assert_eq!(a, before);
        }
    }

    /// Invariant #4 — no evidence ⇒ no re-rejection. An artifact with no
    /// stored findings evaluates `ScanOutcome::Clean`, so threading `Clean`
    /// here is a no-op: a scan tighten can NEVER re-reject an artifact that
    /// has no evidence it violates. This pins the contract that the method
    /// applies the caller's verdict and never manufactures one.
    #[test]
    fn reject_from_scan_policy_retroactive_no_evidence_clean_never_re_rejects() {
        let mut a = released_artifact();
        let out = a
            .reject_from_scan_policy_retroactive(
                // The verdict a findings-less artifact produces.
                &ScanOutcome::Clean,
                "no findings".into(),
            )
            .expect("Ok");
        assert!(out.is_none());
        assert_eq!(
            a.quarantine_status,
            QuarantineStatus::Released,
            "an artifact with no evidence is never re-rejected on a tighten"
        );
    }

    #[test]
    fn reject_from_scan_policy_retroactive_findings_recorded_is_noop() {
        // A bumped policy whose verdict BLOCKS but whose enforcement is
        // `record`: the tighten pass must leave the artifact exactly where
        // it is. Without this arm a record-mode policy change would
        // re-hold the population it explicitly declared non-gating.
        for mut a in [released_artifact(), quarantined_artifact()] {
            let before = a.clone();
            let out = a
                .reject_from_scan_policy_retroactive(
                    &ScanOutcome::FindingsRecorded(vec![crate::events::PolicyViolation {
                        rule: "cve-severity-threshold".into(),
                        severity: crate::entities::scan_policy::SeverityThreshold::Critical,
                        message: "critical finding".into(),
                        details: serde_json::Value::Null,
                    }]),
                    "irrelevant".into(),
                )
                .expect("FindingsRecorded is Ok(None), never an error");
            assert!(out.is_none(), "a recorded verdict must emit no event");
            assert_eq!(a, before, "a recorded verdict must not mutate the artifact");
        }
    }

    #[test]
    fn reject_from_scan_policy_retroactive_from_none_fails_without_mutating() {
        // A never-held artifact is not in the active scanned population the
        // pass walks; Err(Invariant) without mutating.
        let mut a = sample_artifact();
        let result = a.reject_from_scan_policy_retroactive(&reject_outcome(), "x".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::None);
        assert_eq!(a.rejection_reason, None);
    }

    #[test]
    fn reject_from_scan_policy_retroactive_from_rejected_fails_without_mutating() {
        // Already blocked — idempotent skip. The fixture is Scanner-rejected;
        // the source-state guard rejects before reading the reason.
        let mut a = rejected_artifact();
        let result = a.reject_from_scan_policy_retroactive(&reject_outcome(), "x".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::Rejected);
        // Reason untouched.
        assert_eq!(a.rejection_reason, Some(RejectionReason::Scanner));
    }

    #[test]
    fn reject_from_scan_policy_retroactive_from_scan_indeterminate_fails_without_mutating() {
        // Terminal scan-failure state (ADR 0007); exited by an explicit
        // manual release, never re-held by a policy pass.
        let mut a = scan_indeterminate_artifact();
        let result = a.reject_from_scan_policy_retroactive(&reject_outcome(), "x".into());
        assert!(matches!(result, Err(DomainError::Invariant(_))));
        assert_eq!(a.quarantine_status, QuarantineStatus::ScanIndeterminate);
    }

    /// The guard-widening case (ADR 0041 Item 1): an artifact re-held by a
    /// tighten (`ScanPolicyRetroactive`) whose stored findings a LATER
    /// loosen passes must be re-releasable by `re_evaluate` — otherwise a
    /// tighten→loosen sequence would strand it `Rejected` forever. The
    /// eligibility guard admits `ScanPolicyRetroactive` alongside `Scanner`.
    #[test]
    fn re_evaluate_scan_policy_retroactive_reason_is_re_releasable() {
        let mut a = rejected_artifact();
        a.rejection_reason = Some(RejectionReason::ScanPolicyRetroactive);
        // Elapsed window → the release arm (not re-quarantine).
        a.quarantine_deadline = Some(Utc::now() - chrono::Duration::hours(1));
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .expect("a ScanPolicyRetroactive rejection is scan-clearable");
        assert_eq!(a.quarantine_status, QuarantineStatus::Released);
        assert_eq!(a.rejection_reason, None);
        match event {
            DomainEvent::ArtifactReleased(e) => {
                assert_eq!(e.released_by, ReleaseReason::PolicyReEvaluation);
            }
            other => panic!("expected ArtifactReleased, got {other:?}"),
        }
    }

    /// Companion to the guard-widening test: a `ScanPolicyRetroactive`
    /// rejection with a still-active window re-quarantines (not releases),
    /// proving the widened eligibility admits it on the re-quarantine arm too.
    #[test]
    fn re_evaluate_scan_policy_retroactive_future_window_requarantines() {
        let mut a = rejected_artifact();
        a.rejection_reason = Some(RejectionReason::ScanPolicyRetroactive);
        a.quarantine_deadline = Some(Utc::now() + chrono::Duration::hours(12));
        let (prov, cur) = clears();
        let event = a
            .re_evaluate(
                Utc::now(),
                prov,
                cur,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .unwrap();
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert!(matches!(event, DomainEvent::ArtifactQuarantined(_)));
        assert_eq!(a.rejection_reason, None);
    }

    // -- is_downloadable / is_promotable ------------------------------------

    #[test]
    fn is_downloadable_none() {
        assert!(sample_artifact().is_downloadable());
    }

    #[test]
    fn is_downloadable_quarantined() {
        assert!(!quarantined_artifact().is_downloadable());
    }

    #[test]
    fn is_downloadable_released() {
        assert!(released_artifact().is_downloadable());
    }

    #[test]
    fn is_downloadable_rejected() {
        assert!(!rejected_artifact().is_downloadable());
    }

    #[test]
    fn is_downloadable_scan_indeterminate() {
        assert!(!scan_indeterminate_artifact().is_downloadable());
    }

    #[test]
    fn is_promotable_none() {
        assert!(sample_artifact().is_promotable());
    }

    #[test]
    fn is_promotable_quarantined() {
        assert!(!quarantined_artifact().is_promotable());
    }

    #[test]
    fn is_promotable_released() {
        assert!(released_artifact().is_promotable());
    }

    #[test]
    fn is_promotable_rejected() {
        assert!(!rejected_artifact().is_promotable());
    }

    #[test]
    fn is_promotable_scan_indeterminate() {
        assert!(!scan_indeterminate_artifact().is_promotable());
    }

    // -- delete (soft delete, terminal) -------------------------------------

    fn deletion_ts() -> DateTime<Utc> {
        "2026-03-04T05:06:07Z".parse().unwrap()
    }

    #[test]
    fn delete_marks_deleted_and_returns_event_with_denormalised_coordinates() {
        let mut a = sample_artifact();
        let repo = Uuid::new_v4();
        let id = Uuid::new_v4();
        a.id = id;
        a.repository_id = repo;

        let event = a.delete(deletion_ts()).expect("live artifact is deletable");

        assert_eq!(a.deleted_at, Some(deletion_ts()));
        assert_eq!(event.artifact_id, id);
        assert_eq!(event.repository_id, repo);
        assert_eq!(event.path, a.path);
        assert_eq!(event.content_hash, a.sha256_checksum);
    }

    #[test]
    fn delete_does_not_touch_quarantine_status_or_rejection_reason() {
        // Deletion is orthogonal to the scan axis: the pre-deletion state
        // is exactly what an auditor needs preserved.
        for mut a in [
            sample_artifact(),
            quarantined_artifact(),
            released_artifact(),
            rejected_artifact(),
            scan_indeterminate_artifact(),
        ] {
            let before = a.quarantine_status;
            let reason_before = a.rejection_reason.clone();
            a.delete(deletion_ts()).expect("deletable in any state");
            assert_eq!(a.quarantine_status, before, "status must be preserved");
            assert_eq!(a.rejection_reason, reason_before);
        }
    }

    #[test]
    fn delete_is_terminal_second_delete_is_an_invariant_violation() {
        let mut a = sample_artifact();
        a.delete(deletion_ts()).expect("first delete succeeds");
        let err = a
            .delete(deletion_ts())
            .expect_err("a deleted artifact cannot be deleted again");
        assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
        assert!(err.to_string().contains("already deleted"));
        // The rejected second attempt must not move the recorded instant.
        assert_eq!(a.deleted_at, Some(deletion_ts()));
    }

    #[test]
    fn deleted_artifact_is_neither_downloadable_nor_promotable() {
        // Even from `Released`, the state that otherwise permits both.
        let mut a = released_artifact();
        assert!(a.is_downloadable() && a.is_promotable());
        a.delete(deletion_ts()).unwrap();
        assert!(!a.is_downloadable());
        assert!(!a.is_promotable());
    }

    #[test]
    fn delete_event_validates_and_rejects_an_oversize_path() {
        let mut a = sample_artifact();
        let event = a.delete(deletion_ts()).unwrap();
        event.validate().expect("well-formed payload validates");

        let mut oversize = event.clone();
        oversize.path = "x".repeat(2049);
        let err = oversize.validate().expect_err("path is length-capped");
        assert!(err.to_string().contains("path"));
    }

    #[test]
    fn delete_event_rejects_an_empty_path() {
        let mut a = sample_artifact();
        let mut event = a.delete(deletion_ts()).unwrap();
        event.path = String::new();
        let err = event.validate().expect_err("empty path is not a location");
        assert!(err.to_string().contains("path"));
    }

    // -- has_terminal_rejection_event, and the fold beside it --------------

    fn artifact_rejected_event(reason: RejectionReason) -> DomainEvent {
        DomainEvent::ArtifactRejected(ArtifactRejected {
            artifact_id: Uuid::nil(),
            rejected_by: reason,
            reason: "fixture".into(),
        })
    }

    fn provenance_verified_event() -> DomainEvent {
        DomainEvent::ProvenanceVerified(ProvenanceVerified {
            artifact_id: Uuid::nil(),
            content_hash: VALID_SHA256.parse().unwrap(),
            backend: "cosign".into(),
            signer: SignerIdentity {
                issuer: "https://token.actions.githubusercontent.com".into(),
                san: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
                    .into(),
            },
            predicate_type: None,
            cascaded_from: None,
        })
    }

    fn artifact_corrupted_event() -> DomainEvent {
        DomainEvent::ArtifactCorrupted(ArtifactCorrupted {
            artifact_id: Uuid::nil(),
            computed_hash: VALID_SHA256.parse().unwrap(),
            expected_hash: VALID_SHA256.parse().unwrap(),
            detected_at: Utc::now(),
        })
    }

    #[test]
    fn terminal_rejection_predicate_sees_the_event_anywhere_on_the_stream() {
        // Not first, not last — the predicate scans the whole set.
        let events = vec![
            provenance_verified_event(),
            artifact_rejected_event(RejectionReason::Scanner),
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id: Uuid::nil(),
                quarantine_window_start: Utc::now(),
            }),
        ];
        assert!(has_terminal_rejection_event(&events));
    }

    #[test]
    fn terminal_rejection_predicate_is_false_without_the_event() {
        // The exact stranded shape: a verified signature, no terminal
        // event. A `ProvenanceRejected` on its own does NOT count — the
        // axis event is not the terminal event (that distinction is the
        // whole of D6).
        let events = vec![
            provenance_verified_event(),
            DomainEvent::ProvenanceRejected(ProvenanceRejected {
                artifact_id: Uuid::nil(),
                content_hash: VALID_SHA256.parse().unwrap(),
                backend: "cosign".into(),
                reason: ProvenanceRejectReason::UntrustedIdentity,
            }),
        ];
        assert!(!has_terminal_rejection_event(&events));
        // And the empty stream.
        assert!(!has_terminal_rejection_event(&[]));
    }

    /// **A HISTORICAL corruption tombstone** — `ArtifactCorrupted` alone,
    /// the shape every stream written before the D6 companion carries, and
    /// the shape the event store's append-only nature makes permanent.
    /// D6's own predicate (correctly) reads `false` on it: it asks about
    /// the event vocabulary, and widening it to treat `ArtifactCorrupted`
    /// as terminal would make a non-compliant transition read as compliant
    /// to the structural guard. The fold, which asks what is **in force**,
    /// holds the corruption axis — which is what keeps the repair off this
    /// population, since repairing it would hand corrupt bytes back to the
    /// release sweep.
    #[test]
    fn a_historical_corruption_tombstone_is_in_force_though_d6_reads_false() {
        let events = vec![provenance_verified_event(), artifact_corrupted_event()];

        assert!(!has_terminal_rejection_event(&events));
        let fold = CondemnationsInForce::from_events(&events);
        assert_eq!(fold.in_force(), &[RejectionReason::Corruption]);
    }

    /// **A CURRENT corruption tombstone** — both events, straight from the
    /// entity — satisfies D6's predicate, and the fold holds the
    /// corruption axis **once**: the two events are one fact recorded
    /// twice.
    #[test]
    fn a_current_corruption_tombstone_is_d6_compliant_and_in_force_once() {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now());
        let mut events = vec![provenance_verified_event()];
        events.extend(
            a.tombstone_from_corruption(a.sha256_checksum.clone(), Utc::now())
                .expect("Quarantined -> TombstoneFromCorruption is allowed"),
        );

        assert!(has_terminal_rejection_event(&events));
        let fold = CondemnationsInForce::from_events(&events);
        assert_eq!(fold.in_force(), &[RejectionReason::Corruption]);
    }

    /// An `ArtifactRejected` on another axis beside a legacy tombstone:
    /// both axes are in force, in stream order — the scanner rejection does
    /// not hide the tombstone beneath it.
    #[test]
    fn a_rejection_beside_a_legacy_tombstone_leaves_both_in_force() {
        let events = vec![
            artifact_corrupted_event(),
            artifact_rejected_event(RejectionReason::Scanner),
        ];
        assert!(has_terminal_rejection_event(&events));
        assert_eq!(
            CondemnationsInForce::from_events(&events).in_force(),
            &[RejectionReason::Corruption, RejectionReason::Scanner]
        );
    }

    // -- repair_provenance_misrejection ------------------------------------

    /// The exact three-conjunct shape: `Rejected`, nothing in force,
    /// `rejection_reason = None` (what the pre-amendment provenance arm
    /// left behind), and an observation-window anchor two hours old.
    fn stranded_artifact() -> Artifact {
        let mut a = sample_artifact();
        a.quarantine_status = QuarantineStatus::Rejected;
        a.rejection_reason = None;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(2));
        a
    }

    #[test]
    fn repair_returns_a_stranded_artifact_to_the_hold_and_preserves_the_anchor() {
        let mut a = stranded_artifact();
        let anchor = a.quarantine_window_start.expect("fixture sets the anchor");
        // After the anchor — see the note in
        // `supersede_absent_verdict_from_scan_indeterminate_returns_to_the_hold`
        // on why that is the only ordering production reaches.
        a.created_at = anchor + chrono::Duration::minutes(30);
        let now = Utc::now();

        let event = a
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&a),
            )
            .expect("the three-conjunct state is exactly what this repairs");

        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(a.rejection_reason, None);
        assert_eq!(event.artifact_id, a.id);
        // Restored, not restarted: the original anchor rides the event,
        // so the ordinary sweep sees an already-elapsed window.
        assert_eq!(event.quarantine_window_start, anchor);
        assert_ne!(event.quarantine_window_start, now);
        assert_ne!(
            event.quarantine_window_start, a.created_at,
            "the mint instant is one candidate inside the derivation, not a \
             replacement for the window already in force"
        );
    }

    /// The `min`'s other direction for the repair — see
    /// `supersede_absent_verdict_takes_an_earlier_derived_anchor`.
    #[test]
    fn repair_takes_an_earlier_derived_anchor() {
        let mut a = stranded_artifact();
        let stored = a.quarantine_window_start.expect("fixture sets the anchor");
        a.created_at = stored;
        let older = Utc::now() - chrono::Duration::days(90);

        let event = a
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::Contradicted,
                derived_at(older),
            )
            .expect("the three-conjunct state is exactly what this repairs");

        assert_eq!(event.quarantine_window_start, older);
        assert_eq!(a.quarantine_window_start, Some(older));
    }

    /// A stranded artifact with no stored anchor still produces a
    /// well-formed event rather than a status change with no window
    /// behind it, and the anchor it is handed is the artifact's own
    /// ingest instant. `RejectFromScan` is admissible from `None`
    /// (permissive mode under `quarantineDuration: 0`), so this
    /// population exists here too; a clock reading would restore the
    /// artifact to the hold with a *fresh* window and withhold it for
    /// another full duration.
    #[test]
    fn repair_anchors_a_window_less_artifact_at_its_ingest_instant() {
        let mut a = stranded_artifact();
        a.quarantine_window_start = None;
        a.created_at = Utc::now() - chrono::Duration::days(30);
        let event = a
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&a),
            )
            .expect("an absent anchor is not a reason to refuse the repair");
        assert_eq!(event.quarantine_window_start, a.created_at);
        // And on the row: this is the population where it matters most —
        // the repair's whole purpose is to hand the artifact back to the
        // release sweep, which would otherwise measure the window from
        // `created_at` rather than from the anchor the event announced.
        assert_eq!(a.quarantine_window_start, Some(a.created_at));
    }

    /// **The negative test that matters.** A genuinely disproven
    /// artifact — present-but-invalid signature — carries both
    /// `ProvenanceRejected` and `ArtifactRejected` since the amendment, so
    /// the provenance axis is in force. It must be untouched, even though
    /// a `ProvenanceVerified` might also sit on its stream (e.g. a
    /// constituent cleared by cascade before the subject's own signature
    /// was disproven).
    #[test]
    fn repair_refuses_a_genuinely_disproven_artifact() {
        let mut a = stranded_artifact();
        a.rejection_reason = None; // the disproof arm leaves the column None too
        let before = a.clone();

        let err = a
            .repair_provenance_misrejection(
                &in_force(&[RejectionReason::Provenance]),
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&a),
            )
            .expect_err("a rejection in force is not repairable");

        assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
        assert!(
            err.to_string().contains("provenance in force"),
            "message must name the axis in force, got: {err}"
        );
        assert_eq!(a, before, "a refused repair must not mutate the artifact");
    }

    /// **A CAS-corruption tombstone is refused**, in the historical shape
    /// that reaches `Rejected` with no `ArtifactRejected` behind it, and
    /// even with a `ProvenanceVerified` on its stream. Its bytes do not
    /// match their content hash; repairing it would hand corrupt content
    /// back to the release sweep. The fold is built from the legacy
    /// stream itself, so this holds only because the fold reads
    /// `ArtifactCorrupted` as the condemnation it is.
    #[test]
    fn repair_refuses_a_corruption_tombstoned_artifact() {
        let mut a = stranded_artifact();
        let before = a.clone();
        let legacy = CondemnationsInForce::from_events(&[
            provenance_verified_event(),
            artifact_corrupted_event(),
        ]);
        let err = a
            .repair_provenance_misrejection(
                &legacy,
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&a),
            )
            .expect_err("corrupt bytes are a genuine terminal condemnation");
        assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
        assert!(
            err.to_string().contains("corruption in force"),
            "message must name the corruption axis, got: {err}"
        );
        assert_eq!(a, before, "a refused repair must not mutate the artifact");
    }

    /// A scan-rejected artifact: the scanner axis is in force, and its
    /// `rejection_reason` column says `Scanner`. Refused on conjunct 2.
    #[test]
    fn repair_refuses_a_scan_rejected_artifact() {
        let mut a = stranded_artifact();
        a.rejection_reason = Some(RejectionReason::Scanner);
        let before = a.clone();
        let err = a
            .repair_provenance_misrejection(
                &recorded_in(&a),
                ProvenanceRejectionEvidence::Contradicted,
                derived_from_mint(&a),
            )
            .expect_err("a scan rejection is a real verdict");
        assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
        assert!(err.to_string().contains("scanner in force"), "got: {err}");
        assert_eq!(a, before);
    }

    /// **A rejection a competent authority has since lifted** is not a
    /// reason to refuse: the stream records an `ArtifactRejected`, the
    /// curator's waive lifted it, and nothing is in force — so the repair
    /// judges the row on its provenance evidence like any other. The
    /// question is what is in force, not what was ever recorded.
    #[test]
    fn repair_judges_a_row_whose_recorded_rejection_was_lifted() {
        let lifted = CondemnationsInForce::from_events(&[
            artifact_rejected_event(RejectionReason::Provenance),
            DomainEvent::ArtifactReleased(ArtifactReleased {
                artifact_id: Uuid::nil(),
                released_by: ReleaseReason::Curator,
                released_by_user_id: Some(Uuid::from_u128(7)),
                justification: Some("fixture".into()),
            }),
        ]);
        assert!(lifted.ever_rejected() && !lifted.any_in_force());

        let mut a = stranded_artifact();
        a.repair_provenance_misrejection(
            &lifted,
            ProvenanceRejectionEvidence::Contradicted,
            derived_from_mint(&a),
        )
        .expect("a lifted rejection is not in force, so the evidence decides");
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);

        // The evidence still decides: the same lifted stream with no
        // provenance verdict is refused by its own arm.
        let mut b = stranded_artifact();
        let err = b
            .repair_provenance_misrejection(
                &lifted,
                ProvenanceRejectionEvidence::NoVerdict,
                derived_from_mint(&b),
            )
            .expect_err("nothing in force is not a proof");
        assert!(
            err.to_string().contains("no provenance verdict at all"),
            "{err}"
        );
    }

    /// **A positive disproof with no companion of its own is refused**,
    /// whatever else the stream carries — the companion-less refusal
    /// outranks a verification, and nothing in force is not evidence that
    /// it was lifted. The message states what the pairing rests on: an
    /// observation, not a proof of one append.
    #[test]
    fn repair_refuses_an_unpaired_disproof_and_says_the_pairing_is_an_observation() {
        let disproofs = [
            ProvenanceRejectReason::UntrustedIdentity,
            ProvenanceRejectReason::RekorNotFound,
            ProvenanceRejectReason::CertChainInvalid,
            ProvenanceRejectReason::BundleMalformed,
            ProvenanceRejectReason::DigestMismatch,
        ];
        for reason in disproofs {
            let mut a = stranded_artifact();
            let before = a.clone();
            let err = a
                .repair_provenance_misrejection(
                    &in_force(&[]),
                    ProvenanceRejectionEvidence::UnpairedDisproof(reason),
                    derived_from_mint(&a),
                )
                .expect_err("an unpaired disproof was never recorded, so never lifted");
            assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
            let msg = err.to_string();
            assert!(msg.contains(&format!("({reason:?})")), "{msg}");
            assert!(msg.contains("no ArtifactRejected{Provenance}"), "{msg}");
            assert!(
                msg.contains("The pairing is an observation, not a proof of one append"),
                "{msg}"
            );
            assert_eq!(a, before, "reason {reason:?} must not mutate");
        }
    }

    /// **The third conjunct's second arm.** A `Rejected` artifact whose
    /// only provenance verdict is a `ProvenanceRejected{Unsigned}` is
    /// repaired on the strength of that reason alone — no
    /// `ProvenanceVerified` is involved, and for this population none can
    /// ever arrive. D1 forbids the verdict from being terminal, so the
    /// status is an illegal state whatever else the stream says.
    #[test]
    fn repair_returns_a_never_terminal_rejection_to_the_hold() {
        let mut a = stranded_artifact();
        let anchor = a.quarantine_window_start.expect("fixture sets the anchor");

        let event = a
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::NeverTerminal,
                derived_from_mint(&a),
            )
            .expect("a verdict that may never be terminal is repairable on its own terms");

        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(a.rejection_reason, None);
        // Restored, not restarted — identical to the contradicted arm:
        // the sweep must see an already-elapsed window either way.
        assert_eq!(event.quarantine_window_start, anchor);
    }

    /// **The counter-assertion the whole decision rests on.** The second
    /// arm keys on the `reason`, never on a `ProvenanceRejected` merely
    /// being present: every other reason is a positive disproof — a
    /// signature that is present and wrong — and D1/D4 permit exactly
    /// those to be terminal.
    ///
    /// Without this the narrowing is gone and the arm becomes a
    /// pass-through that walks a genuinely forged signature back into the
    /// release path. It is reachable, not theoretical: a paired disproof
    /// whose rejection a curator waived has nothing in force, so conjunct
    /// 2 lets it reach here.
    #[test]
    fn repair_refuses_every_positive_disproof_and_keys_on_the_reason() {
        // Every variant of the vocabulary EXCEPT `Unsigned` — listed
        // exhaustively (not filtered from a helper) so a new reject
        // reason has to be classified here by hand.
        let disproofs = [
            ProvenanceRejectReason::UntrustedIdentity,
            ProvenanceRejectReason::RekorNotFound,
            ProvenanceRejectReason::CertChainInvalid,
            ProvenanceRejectReason::BundleMalformed,
            ProvenanceRejectReason::DigestMismatch,
        ];
        for reason in disproofs {
            let mut a = stranded_artifact();
            let before = a.clone();
            let err = a
                .repair_provenance_misrejection(
                    &in_force(&[]),
                    ProvenanceRejectionEvidence::Disproved(reason),
                    derived_from_mint(&a),
                )
                .expect_err("a positive disproof is entitled to be terminal");
            assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
            assert!(
                err.to_string().contains("positive"),
                "message must name what it is refusing, got: {err}"
            );
            assert!(
                err.to_string().contains(&format!("{reason:?}")),
                "message must name the disproof it read, got: {err}"
            );
            assert_eq!(a, before, "reason {reason:?} must not mutate");
        }

        // And the discriminating half: the SAME shape with `Unsigned`
        // resolved instead is repaired. Asserted here rather than in a
        // separate test so the two cannot drift apart — the arm's whole
        // content is the difference between these two calls.
        let mut a = stranded_artifact();
        a.repair_provenance_misrejection(
            &in_force(&[]),
            ProvenanceRejectionEvidence::NeverTerminal,
            derived_from_mint(&a),
        )
        .expect("the Unsigned reason is the one D1 forbids from being terminal");
        assert_eq!(a.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// **The third conjunct's other negative.** A `Rejected` artifact
    /// with no terminal event, no `ProvenanceVerified` and no provenance
    /// verdict at all: nothing establishes that the rejection came from
    /// the provenance axis, let alone that it was never entitled to be
    /// terminal. Refused — and refused with a different message than the
    /// disproof arm, because the two refuse for different reasons.
    #[test]
    fn repair_refuses_a_stream_with_no_provenance_verdict_at_all() {
        let mut a = stranded_artifact();
        let before = a.clone();
        let err = a
            .repair_provenance_misrejection(
                &in_force(&[]),
                ProvenanceRejectionEvidence::NoVerdict,
                derived_from_mint(&a),
            )
            .expect_err("no evidence, no repair");
        assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
        assert!(
            err.to_string().contains("no provenance verdict at all"),
            "message must name the missing evidence, got: {err}"
        );
        assert_eq!(a, before, "a refused repair must not mutate the artifact");
    }

    /// The accepting/refusing split is exactly the two proofs, over every
    /// variant — the predicate the application layer branches on.
    #[test]
    fn provenance_rejection_evidence_disproves_terminality_for_the_two_proofs_only() {
        assert!(ProvenanceRejectionEvidence::Contradicted.disproves_terminality());
        assert!(ProvenanceRejectionEvidence::NeverTerminal.disproves_terminality());
        assert!(!ProvenanceRejectionEvidence::NoVerdict.disproves_terminality());
        assert!(
            !ProvenanceRejectionEvidence::UnpairedDisproof(
                ProvenanceRejectReason::UntrustedIdentity
            )
            .disproves_terminality(),
            "an unpaired disproof must never read as a proof"
        );
        for reason in [
            ProvenanceRejectReason::Unsigned,
            ProvenanceRejectReason::UntrustedIdentity,
            ProvenanceRejectReason::RekorNotFound,
            ProvenanceRejectReason::CertChainInvalid,
            ProvenanceRejectReason::BundleMalformed,
            ProvenanceRejectReason::DigestMismatch,
        ] {
            assert!(
                !ProvenanceRejectionEvidence::Disproved(reason).disproves_terminality(),
                "Disproved({reason:?}) must never read as a proof"
            );
        }
    }

    /// Source-state guard: every non-`Rejected` state refuses, including
    /// `Quarantined` (a never-signed artifact still held — the population
    /// the amendment created on purpose and which must stay exactly
    /// where it is) and
    /// `Released`.
    #[test]
    fn repair_refuses_from_every_non_rejected_state() {
        for status in [
            QuarantineStatus::None,
            QuarantineStatus::Quarantined,
            QuarantineStatus::Released,
            QuarantineStatus::ScanIndeterminate,
        ] {
            let mut a = sample_artifact();
            a.quarantine_status = status;
            a.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(2));
            let before = a.clone();
            let err = a
                .repair_provenance_misrejection(
                    &in_force(&[]),
                    ProvenanceRejectionEvidence::Contradicted,
                    derived_from_mint(&a),
                )
                .unwrap_err();
            assert!(matches!(err, DomainError::Invariant(_)), "got {err:?}");
            assert!(
                err.to_string().contains(&status.to_string()),
                "message must name the refused state, got: {err}"
            );
            assert_eq!(a, before, "state {status} must not mutate");
        }
    }

    /// The repaired artifact is **not** re-eligible for a scan
    /// re-evaluation by accident: with `rejection_reason` cleared and the
    /// status back at `Quarantined`, `re_evaluate` refuses on its own
    /// source-state guard, so the repair cannot double as a covert
    /// scan-clearance path.
    #[test]
    fn a_repaired_artifact_is_not_re_evaluatable() {
        let mut a = stranded_artifact();
        a.repair_provenance_misrejection(
            &in_force(&[]),
            ProvenanceRejectionEvidence::Contradicted,
            derived_from_mint(&a),
        )
        .expect("repair succeeds");
        let err = a
            .re_evaluate(
                Utc::now(),
                ProvenanceClearance::Cleared,
                CurationClearance::Cleared,
                derived_from_mint(&a),
                &recorded_in(&a),
            )
            .expect_err("re_evaluate is Rejected-only");
        assert!(err.to_string().contains("cannot re-evaluate artifact"));
    }
}
