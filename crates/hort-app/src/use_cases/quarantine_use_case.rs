use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use hort_domain::entities::artifact::{
    Artifact, ProvenanceClearance, QuarantineStatus, ReleaseAuthorization, ReleaseOrigin,
};
use hort_domain::entities::scan_policy::{
    ExclusionProjection, ProvenanceMode, ScanEnforcement, ScanPolicyProjection,
};
use hort_domain::error::DomainError;
use hort_domain::events::{system_actor, timer_actor};
use hort_domain::events::{
    Actor, ArtifactBecameVulnerable, DomainEvent, IngestSource, PersistedEvent, PolicyEvaluated,
    PolicyResult, PolicyViolation, ReleaseReason, ScanAssessment, ScanCompleted, SeveritySummary,
    StreamId, NO_POLICY,
};
use hort_domain::policy::scan_delta::compute_added_findings;
use hort_domain::policy::{
    effective_quarantine_deadline, evaluate_scan_result, DefaultPolicy, ScanOutcome,
};
use hort_domain::ports::artifact_lifecycle::ArtifactLifecyclePort;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::content_reference_index::ContentReferenceIndex;
use hort_domain::ports::event_store::{AppendEvents, EventToAppend, ExpectedVersion};
use hort_domain::ports::jobs_repository::JobsRepository;
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::quarantine_release::ReleaseExpiredSummary;
use hort_domain::ports::upstream_index_cache_invalidator::UpstreamIndexCacheInvalidator;

use crate::event_store_publisher::EventStorePublisher;
use crate::use_cases::ingest_use_case::{CLEARANCE_TRIGGER_SOURCE, PROVENANCE_VERIFY_KIND};
use crate::use_cases::policy_resolution::resolve_active_policy_for_repo;
use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::referenced_descendant::is_parent_gated_blob_constituent;
use crate::use_cases::upstream_index_cache_invalidator::invalidate_after_reject;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::scan_findings_repository::ScanFindingsRow;
use hort_domain::ports::storage::StoragePort;
use hort_domain::types::sbom::Sbom;
use hort_domain::types::task_tier::queue_priority;
use hort_domain::types::{
    highest_severity, largest_fitting_prefix, ordered_most_severe_first, severity_label,
    severity_summary_from_findings, ArtifactCoords, CompositionRole, ContentHash, Finding,
};
use tokio::io::AsyncReadExt;

use hort_domain::ports::repo_security_score_repository::ScoreDelta;

use crate::error::{AppError, AppResult};
use crate::metrics::{
    emit_artifact_became_vulnerable, emit_policy_evaluation, emit_policy_violations, emit_release,
    policy_decision_point, values, PolicyEvaluationResult,
};
use crate::projectors::repo_security_score::RepoSecurityScoreProjector;
use crate::use_cases::release_clearance::provenance_clearance_from;
use crate::use_cases::scan_history;
use crate::use_cases::{refuse_append_past_cap, ArtifactAtVersion, OverCapStream};

/// The static authority-kind label for the timer-release
/// `info!` line. Five authorities reach this: the four scan-axis tokens
/// `ScanSucceeded` / `ScanCleared` / `ScanWaived` / `ScanRecorded`, and
/// `PolicyReEvaluation`, which [`scan_axis_release_authority`]'s step 0
/// returns for a [`scan_history::ScanStanding::ReJudged`] standing and
/// which the domain predicate admits paired with `ReleaseReason::Timer`
/// — the timer sweep, or the scan path's inline fast path, completing a
/// re-judgement once its window has elapsed. `CuratorWaiver` never pairs
/// with `ReleaseReason::Timer` (the domain predicate refuses the pair
/// before producing an event) and the resolver never returns it; its arm
/// is an exhaustive-match guard, not a reachable path.
fn release_authority_label(authz: ReleaseAuthorization) -> &'static str {
    match authz {
        ReleaseAuthorization::ScanSucceeded => "scan_succeeded",
        ReleaseAuthorization::ScanCleared => "scan_cleared",
        ReleaseAuthorization::ScanWaived => "scan_waived",
        ReleaseAuthorization::ScanRecorded => "scan_recorded",
        ReleaseAuthorization::PolicyReEvaluation => "policy_re_evaluation",
        // The manual release's label. The
        // `QuarantineUseCase` release paths never construct
        // this token (the manual release is `CurationUseCase::waive`'s
        // surface); the arm is required for exhaustive-match.
        ReleaseAuthorization::CuratorWaiver => "curator_waiver",
    }
}

/// Which scan-axis authority a **clearing** standing justifies — the
/// one place the two release paths split `ScanSucceeded` from
/// `ScanCleared`, so which path got there first can never decide which
/// token the release is audited under.
///
/// The standing itself is [`scan_history::StreamEvidence::standing`]'s
/// answer and is never re-derived here; this only reads the finding bit
/// the clearing answer carries.
///
/// `None` for a standing that does not clear. There is exactly one
/// caller — step 1 of [`scan_axis_release_authority`] — and it is the
/// ladder that continues, not the release path: each path used to walk
/// its own remaining steps from here, which is how the two came to mint
/// different tokens for the same evidence.
fn clearing_scan_authority(standing: scan_history::ScanStanding) -> Option<ReleaseAuthorization> {
    match standing {
        // Nothing was found. `ScanSucceeded` asserts exactly that, and
        // keeps asserting only that.
        scan_history::ScanStanding::Clears {
            findings_present: false,
        } => Some(ReleaseAuthorization::ScanSucceeded),
        // Findings exist and the verdict recorded beside the scan
        // permitted them. `ScanSucceeded` would be a false premise here
        // — it claims an empty finding list — and the release is just
        // as authorized under the token that states what was actually
        // checked.
        scan_history::ScanStanding::Clears {
            findings_present: true,
        } => Some(ReleaseAuthorization::ScanCleared),
        // Spelled out rather than wildcarded: a future `ScanStanding`
        // variant must be a compile error here, not a silent `None`
        // that holds artifacts the gate should have released.
        // `ReJudged` is not a clearing verdict: the fold answers it
        // without reading the latest scan's recorded verdict, which may
        // block, and the re-derived verdict may block too (a
        // `reject → record` loosen). Its authority is answered by the
        // ladder's own step 0, never by a token that asserts a pass.
        scan_history::ScanStanding::Holds
        | scan_history::ScanStanding::Unobserved
        | scan_history::ScanStanding::Superseded
        | scan_history::ScanStanding::ReJudged => None,
    }
}

/// The scan axis of the timer-release gate (ADR 0007) — **the one place
/// either release path selects a [`ReleaseAuthorization`]**.
///
/// Pure, and total over its two facts: the artifact's scan standing
/// ([`scan_history::StreamEvidence::standing`], the single definition of
/// "does the latest scan verdict block?") and its resolved
/// `ScanPolicy`. Nothing else is consulted — in particular not the
/// quarantine window, so expiry can never become a release authority.
///
/// Both release paths reach it with those two facts already in hand,
/// which is the whole reason it is a function and not two ladders:
///
/// - [`QuarantineUseCase::resolve_release_authority`] gathers them for
///   the `release_expired` sweep — the standing from the candidate's
///   complete stream, the policy from the projection repository;
/// - the scan-time inline fast path in
///   [`QuarantineUseCase::record_scan_result`] passes the standing of the
///   stream as it will stand after the batch it is about to append, and
///   the policy that produced the verdict inside it.
///
/// They did each walk their own steps, and it showed: the fast path had
/// no waiver arm at all and ended at `unwrap_or(ScanRecorded)`, while
/// this ladder read the waiver ahead of the `record` arm. One artifact
/// under `scan_backends: []` + `enforcement: record` with a blocking
/// verdict therefore released as `scan_recorded` when its scan landed
/// after its observation window and as `scan_waived` when it landed
/// inside it — the same evidence audited under two tokens, chosen by
/// scan timing.
///
/// # Evidence outranks a declaration
///
/// A release authority must state what was actually checked (ADR
/// 0007's authority enumeration). The ladder's two non-clearing
/// tokens assert different kinds of thing: `ScanRecorded` names
/// evidence that exists ("the scan ran and its verdict is recorded,
/// not gating"), `ScanWaived` names a missing requirement ("nothing
/// was scanned here, and the operator requires nothing"). So where an
/// observation exists the evidence-based statement is the only honest
/// one — and where the evidence blocks with no mode un-gating it,
/// neither token is honest and the ladder answers `None`.
///
/// Steps 2 and 3 are therefore **disjoint by construction**, not
/// merely ordered: step 2 requires
/// [`scan_history::ScanStanding::observation_stands`] and step 3
/// requires the absence of any observation, so no artifact satisfies
/// both and their relative order decides nothing. That is the point —
/// the order is what the two paths above disagreed about, and an
/// invariant nobody has to preserve cannot be broken by the next
/// reader who finds the arms in an order that reads better.
///
/// Steps 1 and 2 CAN both hold — a clearing verdict under
/// `enforcement: record` — and there step 1 wins, by the same rule: a
/// verdict that cleared is audited as what it checked, never as one
/// the operator declined to act on.
///
/// Step 0 is disjoint from all three by construction: it reads the one
/// standing none of them admits.
///
/// 0. A policy re-evaluation RE-JUDGED the latest scan's verdict since
///    it was recorded ([`scan_history::ScanStanding::ReJudged`]) ⇒
///    [`ReleaseAuthorization::PolicyReEvaluation`], under every policy
///    shape. A re-evaluation with a verdict-re-deriving trigger returned
///    the artifact from `Rejected` to the hold while its window was
///    still open, and every condemnation in force when it did was
///    scan-clearable; the timer is candidacy and the re-judgement is the
///    authority — ADR 0041's un-reject authority, completed by a timer
///    release (the sweep's, or the scan path's inline fast path on an
///    unchanged verdict) once the window it deliberately left running
///    has elapsed. Neither clearing token is honest here: the standing
///    is answered without reading the latest scan's recorded verdict,
///    which may still be the `Fail` the rejection acted on, and the
///    re-derived one may still block and merely no longer be enforced.
///    Answered ahead of the `record` arm and the waiver because it is
///    the more specific statement — a decision was taken about this
///    artifact's evidence — and because neither of those could describe
///    it: `ScanRecorded` would claim the verdict was never enforced,
///    `ScanWaived` that nothing was scanned.
/// 1. The latest scan's verdict CLEARS the artifact
///    ([`scan_history::ScanStanding::Clears`]) ⇒ the authority
///    [`clearing_scan_authority`] resolves for it —
///    [`ReleaseAuthorization::ScanSucceeded`] when the scan found
///    nothing, [`ReleaseAuthorization::ScanCleared`] when it found
///    things the verdict permitted. That means: the LATEST
///    `ScanCompleted` on the stream has a `PolicyEvaluated` verdict
///    beside it that did not block, AND no `ArtifactRejected` appears
///    LATER on the stream than that `ScanCompleted`. Mere *presence* of
///    a `ScanCompleted` is NOT sufficient — the rejecting-scan branch
///    of `record_scan_result` ALSO emits `ScanCompleted`, first in its
///    batch, immediately before the `ArtifactRejected` that makes the
///    verdict terminal. A presence-only check would treat that dirty
///    scan's own rejection record as a release authority for the very
///    artifact it just condemned. (Terminal scanner *execution* failure
///    is a different event, `ScanIndeterminate` — that one genuinely
///    never satisfies this predicate, since it isn't a `ScanCompleted`
///    at all.) The two tokens are what keeps `authority =
///    scan_succeeded` meaning a finding-free scan: a release decided on
///    a *permitting verdict* is audited as `scan_cleared` instead, so
///    neither token is ever recorded over evidence it does not
///    describe.
/// 2. Else, if the resolved policy declares `enforcement: record` AND
///    the scan observation still stands
///    ([`scan_history::ScanStanding::observation_stands`] — a
///    `ScanCompleted` exists with no later `ArtifactRejected`) ⇒
///    [`ReleaseAuthorization::ScanRecorded`]. The scan ran and its
///    dirty verdict is recorded rather than gating. This arm reads the
///    SAME standing step 1 does, keyed on the other projection of it:
///    `record` un-gates the *verdict*, never the *observation*, so
///    quarantine invariant 2 (a never-successfully-scanned artifact
///    never releases on the timer alone) stays true under `record` too.
/// 3. Else, if the artifact has NO scan evidence at all
///    ([`scan_history::ScanStanding::Unobserved`] — not one
///    `ScanCompleted` anywhere on its stream) AND the policy exists
///    with `scan_backends == []` (the operator declared this scope
///    unscanned) ⇒ [`ReleaseAuthorization::ScanWaived`]. Both halves
///    are required because the token asserts both: an operator
///    emptying the backend list does not un-scan an artifact that was
///    already scanned, so a waiver authorizes nothing where an
///    observation stands.
/// 4. Else ⇒ `None` — no authority is constructible; the candidate
///    stays quarantined. An *absent* policy is **not** a waiver:
///    `DefaultPolicy` governs an unconfigured repo and it scans (never
///    auto-release a never-successfully-scanned artifact).
///
/// `ScanWaived` therefore means exactly *"no scan evidence exists, and
/// none is required"* — both halves literally, which is what step 3's
/// `Unobserved` requirement buys. Every standing that does carry a
/// `ScanCompleted` is answered elsewhere: a clearing verdict at step
/// 1, a recorded blocking verdict at step 2, and the rest at step 4 —
/// a blocking verdict under `reject`, a legacy verdict that cannot be
/// read ([`scan_history::ScanStanding::Holds`]), a scan superseded by
/// a later rejection ([`scan_history::ScanStanding::Superseded`],
/// which `Artifact::release` refuses on the source state in any
/// case). The waiver widens nothing and no ordering has to hold it
/// narrow.
fn scan_axis_release_authority(
    standing: scan_history::ScanStanding,
    policy: Option<&ScanPolicyProjection>,
) -> Option<ReleaseAuthorization> {
    // Step 0 — a re-judgement since the latest scan. The policy is not
    // consulted: the re-evaluation already applied the policy that
    // governed it, and nothing a later declaration says un-decides it. A
    // later tighten that re-holds the artifact appends an
    // `ArtifactRejected`, which the standing reads as `Superseded`.
    if standing == scan_history::ScanStanding::ReJudged {
        return Some(ReleaseAuthorization::PolicyReEvaluation);
    }

    // Step 1 — the latest verdict does not block. Which of the two
    // clearing authorities applies is `clearing_scan_authority`'s
    // answer.
    if let Some(authz) = clearing_scan_authority(standing) {
        return Some(authz);
    }

    // Step 2 — `enforcement: record`. Step 1 could mint neither
    // clearing authority (the latest verdict blocks, or is a
    // pre-verdict-event dirty scan whose verdict cannot be read); the
    // operator has nonetheless declared that a scan verdict does not
    // gate publication for this scope. `observation_stands()` is the
    // conjunction this arm needs and no more: a `ScanCompleted` must
    // exist on the artifact's own stream (a never-scanned artifact is
    // NEVER released by this arm — quarantine invariant 2 is untouched
    // by the enforcement mode), and no `ArtifactRejected` may appear
    // later than it (a curation- or provenance-rejected artifact is not
    // un-blocked by a scan-axis authority).
    let record_mode = matches!(policy, Some(p) if p.enforcement == ScanEnforcement::Record);
    if record_mode && standing.observation_stands() {
        return Some(ReleaseAuthorization::ScanRecorded);
    }

    // Step 3 — the operator's waiver, and the one standing it may
    // authorize a release for. `ScanWaived` asserts that no scan
    // evidence exists; a declaration cannot make that true of an
    // artifact whose own `ScanCompleted` is on its stream, whatever
    // the operator has since removed from the backend list. So the
    // arm reads the standing as well as the policy, and the standing
    // it requires is the only one with nothing on the stream at all.
    let no_scan_evidence = match standing {
        // The walk answers this exactly when the
        // evidence holds no `ScanCompleted` — the waiver's own
        // premise, and the case it exists for.
        scan_history::ScanStanding::Unobserved => true,
        // All three carry a `ScanCompleted`, so the waiver's premise
        // is false of them: `Clears` was answered at step 1, `Holds`
        // at step 2 wherever `record` applies and at step 4 where it
        // does not (a verdict the gate cannot act on holds the
        // artifact; it does not become a waived one), and
        // `Superseded` is a scan a later rejection overtook — no
        // scan-axis token lifts a rejection from another axis, this
        // one included. Spelled out rather than wildcarded, for the
        // same reason `clearing_scan_authority` is: a future
        // `ScanStanding` variant must be a compile error here, not a
        // silent widening of the waiver over evidence nobody has
        // looked at yet.
        //
        // `ReJudged` was answered at step 0 and carries a
        // `ScanCompleted` as well — the re-judgement is of that scan's
        // findings — so the waiver's premise is false of it too.
        scan_history::ScanStanding::Clears { .. }
        | scan_history::ScanStanding::Holds
        | scan_history::ScanStanding::Superseded
        | scan_history::ScanStanding::ReJudged => false,
    };
    if no_scan_evidence && matches!(policy, Some(p) if p.scan_backends.is_empty()) {
        return Some(ReleaseAuthorization::ScanWaived);
    }

    None
}

/// The effective [`ProvenanceMode`] a resolved policy declares — its
/// own, or the [`ProvenanceMode`] default where no policy applies
/// (provenance never gates an unconfigured repo's release; the scan
/// gate still does).
///
/// One expression, three callers, because all three have to agree:
/// `record_scan_result`'s inline fast path, the `release_expired`
/// sweep's provenance leg, and the read-path candidacy check. A
/// default spelled per caller is a default two of them can drift from.
fn provenance_mode_of(policy: Option<&ScanPolicyProjection>) -> ProvenanceMode {
    policy.map(|p| p.provenance_mode).unwrap_or_default()
}

/// Map per-finding values onto the `scan_findings` projection row
/// shape. `scan_id` correlates the rows with the
/// scan observation. A repeated finding verdict has no new
/// `ScanCompleted`, but still receives fresh projection rows.
fn build_scan_findings_rows(
    findings: &[Finding],
    artifact_id: Uuid,
    scan_id: Uuid,
    detected_at: DateTime<Utc>,
) -> Vec<ScanFindingsRow> {
    findings
        .iter()
        .map(|f| ScanFindingsRow {
            artifact_id,
            scan_id,
            purl: f.purl.clone(),
            vulnerability_id: f.vulnerability_id.clone(),
            severity: f.severity,
            cvss_score: f.cvss_score,
            source_scanner: f.source_scanner.clone(),
            title: f.title.clone(),
            detected_at,
            fixed_versions: f.fixed_versions.clone(),
            informational_class: f.informational_class.clone(),
            advisory_published_at: f.advisory_published_at,
        })
        .collect()
}

/// Cap on the serialised `findings_blob` byte length. This consumer is
/// the single CAS write site for the findings blob, so this cap is the
/// canonical enforcement point. 8 MiB.
///
/// **It bounds the blob; it does not refuse the scan.** A finding set is
/// unbounded, so for a large enough one there is no complete blob — and
/// refusing to write one ended the scan with no verdict at all, worst
/// for precisely the artifacts with the most findings (measured: twelve
/// jobs dead at the attempt cap inside one 71-minute window, blobs of
/// 10.9 to 19.5 MB against this 8 MiB). So
/// [`QuarantineUseCase::persist_findings_blob`] fills the blob with the
/// most severe findings that fit and records how many it kept on
/// `ScanCompleted.findings_blob_retained`; raising the cap would only
/// move the artifact that does not fit it.
const FINDINGS_BLOB_MAX_BYTES: usize = 8 * 1024 * 1024;

/// The on-disk bytes of a findings blob: a JSON array of the
/// already-serialised findings, ordered by their complete JSON value.
///
/// Sorting on the serialised bytes keeps distinct findings distinct and
/// makes the blob hash independent of the scanner's arrival order. It is
/// deliberately **not** the severity order the *selection* uses:
/// *which* findings a bounded blob holds is a severity question
/// ([`hort_domain::types::most_severe_first`]), and what order they then
/// sit in is a determinism one.
///
/// One function, because it is both what the fill measures and what the
/// write stores. An arithmetic estimate beside it — "two brackets plus
/// the separators plus the element lengths" — would be a second voice
/// about the same bytes, and the whole reason the fill measures rather
/// than counts is that a finding's own length is not knowable from its
/// count.
fn findings_blob_bytes(serialised: &[Vec<u8>]) -> Vec<u8> {
    let mut elements: Vec<&[u8]> = serialised.iter().map(Vec::as_slice).collect();
    elements.sort_unstable();
    let mut json = Vec::with_capacity(elements.iter().map(|e| e.len() + 1).sum::<usize>() + 1);
    json.push(b'[');
    for (index, finding) in elements.iter().enumerate() {
        if index > 0 {
            json.push(b',');
        }
        json.extend_from_slice(finding);
    }
    json.push(b']');
    json
}

/// The CAS findings blob one scan recorded, as
/// [`QuarantineUseCase::persist_findings_blob`] wrote it.
///
/// The two halves travel together because they are one fact about one
/// blob, and the half that fails open is the one a caller can forget:
/// a `ContentHash` on its own says nothing about whether the blob behind
/// it is the whole finding set, and a reader handed a short blob as a
/// complete one decides a CVE-level question over a subset. Returning
/// the pair is what makes the `ScanCompleted` field impossible to leave
/// unset at the one site that builds the event.
struct FindingsBlob {
    hash: ContentHash,
    /// `Some(n)` when the blob holds only the `n` most severe findings
    /// of the scan; `None` when it holds all of them. Lands verbatim on
    /// [`ScanCompleted::findings_blob_retained`].
    retained: Option<u32>,
}

/// What the prior `ScanCompleted`'s blob can tell this scan about which
/// of its findings are **new** —
/// [`QuarantineUseCase::hydrate_prior_findings`]'s answer.
///
/// Two variants rather than a `Vec<Finding>`, because a baseline that
/// holds only its most severe findings is not a baseline that found
/// fewer things, and `compute_added_findings` cannot tell those apart:
/// it keys on `(purl, vulnerability_id)` and reports everything in the
/// current scan whose key the baseline does not carry, so a short
/// baseline reports findings as new that the prior scan had. On a set
/// large enough to be bounded that is most of them, on every rescan,
/// forever — and `ArtifactBecameVulnerable.previously_clean_at` asserts
/// the artifact "was provably clean of these specific findings" from
/// that point, which a short baseline cannot prove. An append-only
/// audit record that claims an unproven transition is worse than one
/// with a logged gap, so the gap is what this variant buys.
enum PriorFindings {
    /// Every finding the prior scan recorded: the blob held all of them,
    /// or the prior scan was clean and recorded none.
    Complete(Vec<Finding>),
    /// The prior scan recorded more findings than its blob holds, so
    /// which findings it had cannot be established from it.
    Incomplete,
}

/// Wire string for the `ingest_source` label.
/// Mirrors the `IngestSource` enum (`Direct` / `Proxied`). Returns
/// the `"unknown"` sentinel when the artifact's stream did not carry
/// an `ArtifactIngested` (defensive — every artifact stream begins
/// with one).
fn ingest_source_label(s: Option<IngestSource>) -> &'static str {
    match s {
        Some(IngestSource::Direct) => "direct",
        Some(IngestSource::Proxied) => "proxied",
        None => "unknown",
    }
}

/// Application use case for quarantine lifecycle operations.
pub struct QuarantineUseCase {
    artifacts: Arc<dyn ArtifactRepository>,
    events: Arc<EventStorePublisher>,
    lifecycle: Arc<dyn ArtifactLifecyclePort>,
    repositories: Arc<dyn RepositoryRepository>,
    policy_projections: Arc<dyn PolicyProjectionRepository>,
    /// Refcount projection. The
    /// reject paths (`record_scan_result` Reject branch) sweep every
    /// `content_references` row whose `source_artifact_id` matches the
    /// rejected artifact, mirroring the ingest-path warn-on-fail
    /// posture: a transient PG outage between the lifecycle commit and
    /// the refcount sweep does NOT abort the rejection (the artifact
    /// row is the authoritative state). The
    /// `RefcountReconcileUseCase` sweep heals any drift before
    /// `PurgeUseCase` runs. Stored as the raw port handle (not the
    /// `ContentReferenceUseCase` wrapper) for the same reason as
    /// `IngestUseCase`: composition order — the wrapper is built later.
    content_references: Arc<dyn ContentReferenceIndex>,
    /// The per-finding `Vec<Finding>` is JSON-serialised
    /// and written to CAS via `StoragePort::put`; the returned
    /// `ContentHash` lands on `ScanCompleted.findings_blob`.
    /// This field was previously
    /// `Option<…>` to permit a split constructor that omitted the
    /// scan-result ports; the runtime invariant
    /// `DomainError::Invariant("QuarantineUseCase missing StoragePort
    /// …")` then surfaced as a misconfiguration error from
    /// `persist_findings_blob`. The split is gone — every
    /// composition wires storage up front.
    storage: Arc<dyn StoragePort>,
    /// `METRICS_INCLUDE_REPOSITORY_LABEL` toggle (metrics-catalog
    /// cardinality precedent). When `false`, `hort_artifact_became_vulnerable_total`
    /// emits `repository="_all"` rather than the per-repo key, dropping
    /// the cardinality ceiling from `≤10k × 4 × 2 = 80k` to `4 × 2 =
    /// 8`. Defaults to `true` so existing constructors stay
    /// source-compatible; the composition root flips it via
    /// [`Self::with_include_repository_label`].
    include_repository_label: bool,
    /// Optional invalidator for cached
    /// upstream packument / simple-index entries on `ArtifactRejected`.
    /// `None` keeps the use case constructable without the dependency
    /// (most test harnesses); production wires it via
    /// [`Self::with_upstream_index_cache_invalidator`]. See the curator-
    /// block site's `upstream_index_cache_invalidator` field on
    /// `CurationUseCase` for the design rationale (mirror).
    upstream_index_cache_invalidator: Option<Arc<dyn UpstreamIndexCacheInvalidator>>,
    /// Jobs port for the **expiry backstop** (design §2 S4). At window
    /// expiry, a `provenance_mode: Required` + `ProvenanceClearance::
    /// Pending` candidate can neither release (fail-closed — `Pending`
    /// denies the timer arm) nor stay held forever; the sweep enqueues a
    /// **final** `provenance-verify` for it, which either clears a
    /// just-in-time signature or re-holds the candidate (an unsigned
    /// artifact is held indefinitely — ADR 0039's 2026-09-12 amendment,
    /// D1/D4 — never terminally rejected). The enqueue is
    /// best-effort, non-gating (warn-and-continue) and idempotent per
    /// tick via [`JobsRepository::find_active_provenance_for_artifact`] —
    /// it never blocks the sweep and never releases a `Pending`
    /// candidate. Parent-gated blob constituents are skipped entirely
    /// (see the call site) — for them the enqueued verify is
    /// state-neutral by construction.
    jobs: Arc<dyn JobsRepository>,
    /// The one place a re-entry's quarantine anchor is assembled
    /// ([`QuarantineAnchorResolver`]). Both this use case's hold paths
    /// need it: `handle_non_rejecting_verdict`'s
    /// `supersede_absent_verdict`, and
    /// [`Self::hold_for_unproduced_composition`], which used to take
    /// `paired.artifact().created_at` directly — the mint instant is
    /// *one* candidate inside the derivation, and reading it here was a
    /// second rule for deciding an anchor sitting beside the first.
    anchor_resolver: Arc<QuarantineAnchorResolver>,
}

/// Shared read-only context threaded into the
/// [`QuarantineUseCase::record_scan_result`] per-outcome branches
/// ([`QuarantineUseCase::handle_non_rejecting_verdict`] /
/// [`QuarantineUseCase::handle_reject_verdict`]) — bundled to avoid
/// repeating the same dozen parameters across both call sites. `artifact`
/// stays a separate `&mut` parameter on each branch (they mutate it via
/// `record_clean_scan` / `reject_from_scan`); `violations` and
/// `new_findings` stay separate parameters too since they are read again
/// by the caller after the branch returns.
struct ScanResultContext<'a> {
    artifact_id: Uuid,
    repository_id: Uuid,
    stream_id: StreamId,
    expected_version: ExpectedVersion,
    correlation_id: Uuid,
    actor: Actor,
    now: DateTime<Utc>,
    scan_event: ScanCompleted,
    policy_event: PolicyEvaluated,
    verdict_changed: bool,
    /// The one walk over the complete prior stream this method paired —
    /// its scan standing and the rejections in force — taken at the
    /// pairing and carried here rather than re-derived at the point of
    /// release. The inline release decision observes the batch it is about
    /// to append on top of it, in order, so it decides on the stream as it
    /// will stand after the commit: a fold over the batch alone would lose
    /// every condemnation older than it, a corruption tombstone under a
    /// later rescan included, and a second fold over the stream would be a
    /// second derivation of the same evidence.
    prior_evidence: scan_history::StreamEvidence,
    stream_len: u64,
    scan_findings_rows: Vec<ScanFindingsRow>,
    prior_status: QuarantineStatus,
    prior: Option<(ScanCompleted, DateTime<Utc>)>,
    severity: SeveritySummary,
    enforcement: ScanEnforcement,
    policy: Option<ScanPolicyProjection>,
    sbom: Option<&'a Sbom>,
    /// The provenance leg of the inline fast-path release gate, resolved
    /// from the SAME paired stream `expected_version` came from. Carried
    /// here rather than resolved at the point of release so the gate and
    /// the append that commits it cannot be decided from two different
    /// observations of the stream.
    fast_path_provenance: ProvenanceClearance,
    /// Who last released this artifact, resolved from the same paired
    /// stream — the precondition `Artifact::reject_from_scan` applies to
    /// a `Released` source state. Carried here for the same reason
    /// `fast_path_provenance` is: the fact and the append that acts on
    /// it must come from one observation of the stream, or an
    /// `ArtifactReleased` landing in between would be decided against a
    /// version this append does not carry.
    prior_release: ReleaseOrigin,
}

impl QuarantineUseCase {
    /// Construct a fully-wired `QuarantineUseCase`. Threads the
    /// storage port the dual-write path (`record_scan_result`)
    /// requires; non-scan paths (`quarantine_artifact`,
    /// `release_expired`) don't read it but it must
    /// still be supplied so a composition root can never accidentally
    /// end up on the misuse path that surfaced as
    /// `DomainError::Invariant("QuarantineUseCase missing
    /// StoragePort; …")` (the previous
    /// split-constructor design has been collapsed).
    ///
    /// The per-finding `ScanFindingsRow`
    /// projection is persisted by the lifecycle port's
    /// `commit_scan_result_with_score`; this constructor no longer
    /// holds a separate `ScanFindingsRepository` handle.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifacts: Arc<dyn ArtifactRepository>,
        events: Arc<EventStorePublisher>,
        lifecycle: Arc<dyn ArtifactLifecyclePort>,
        repositories: Arc<dyn RepositoryRepository>,
        policy_projections: Arc<dyn PolicyProjectionRepository>,
        content_references: Arc<dyn ContentReferenceIndex>,
        storage: Arc<dyn StoragePort>,
        jobs: Arc<dyn JobsRepository>,
        anchor_resolver: Arc<QuarantineAnchorResolver>,
    ) -> Self {
        Self {
            artifacts,
            events,
            lifecycle,
            repositories,
            policy_projections,
            content_references,
            storage,
            include_repository_label: true,
            upstream_index_cache_invalidator: None,
            jobs,
            anchor_resolver,
        }
    }

    /// Install the upstream packument /
    /// simple-index cache invalidator. Called from the composition
    /// root after [`Self::new`]; without it, the post-`record_scan_result`
    /// Reject-branch cache-invalidation hook is a no-op. Builder-
    /// shaped exactly like [`Self::with_include_repository_label`].
    #[must_use]
    pub fn with_upstream_index_cache_invalidator(
        mut self,
        invalidator: Arc<dyn UpstreamIndexCacheInvalidator>,
    ) -> Self {
        self.upstream_index_cache_invalidator = Some(invalidator);
        self
    }

    /// Set the `METRICS_INCLUDE_REPOSITORY_LABEL` toggle
    /// (metrics-catalog cardinality precedent). The composition root reads
    /// `Config::include_repository_label` and forwards it via this
    /// builder; when `false`, `hort_artifact_became_vulnerable_total`
    /// emits `repository="_all"`.
    #[must_use]
    pub fn with_include_repository_label(mut self, include: bool) -> Self {
        self.include_repository_label = include;
        self
    }

    /// Place an artifact into quarantine.
    ///
    /// Reads the event stream to check the artifact-stream event cap and
    /// determine the expected version for optimistic concurrency, then transitions the
    /// artifact state machine and persists both the event and the mutated
    /// artifact.
    ///
    /// **Actor type is a placeholder.** Currently accepts `ApiActor`, but
    /// quarantine is not a user action — it is a system-driven reaction
    /// triggered by repository policy (`quarantine_duration_minutes`) during
    /// the ingest pipeline. Resolving the correct actor remains an
    /// open item. Expected outcomes:
    /// - **System-triggered quarantine on upload** → `system_actor()`, no
    ///   actor parameter (same pattern as `record_scan_result`).
    /// - **Admin-initiated quarantine** (manual hold on a suspicious
    ///   artifact) → separate `admin_quarantine` method with `ApiActor` +
    ///   `CallerPrivileges`, following the `CurationUseCase::waive`
    ///   pattern (privilege gate → paired load → domain transition →
    ///   `commit_transition_with_score`).
    #[tracing::instrument(skip(self))]
    pub async fn quarantine_artifact(
        &self,
        artifact_id: Uuid,
        window_start: DateTime<Utc>,
        actor: Actor,
    ) -> AppResult<()> {
        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();

        // Version paired with the load: `Artifact::quarantine`'s
        // source-state guard decides from the state this load observed,
        // so the append has to be ordered against the same observation.
        let mut paired = ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Refuse,
        )
        .await?;
        let expected_version = paired.expected_version();
        // One `ArtifactQuarantined`, and a repeatable one: an artifact
        // the sweep or a curator released is quarantinable again, so this
        // path runs once per quarantine cycle for the artifact's whole
        // life. `OverCapStream::Refuse` above rejects a stream already
        // past the cap; this rejects the append that would take a stream
        // sitting exactly on it past.
        refuse_append_past_cap(paired.stream_id(), paired.stream_len(), 1)?;
        let repository_id = paired.artifact().repository_id;
        let event_payload = paired.artifact_mut().quarantine(window_start)?;
        let artifact = paired.into_artifact();

        // Bump quarantined_count in the same tx.
        let score_delta = RepoSecurityScoreProjector::compute_quarantined_delta();

        // Atomic commit: event + artifact state + score upsert in one transaction
        self.lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![EventToAppend::new(DomainEvent::ArtifactQuarantined(
                        event_payload,
                    ))],
                    correlation_id,
                    causation_id: None,
                    actor,
                },
                None, // metadata is ingest-time-only; quarantine does not overwrite it
                Some((repository_id, score_delta)),
            )
            .await?;

        Ok(())
    }

    /// Non-rejecting verdict path (clean scan, or a `record`-mode
    /// blocking verdict) — see [`Self::record_scan_result`] steps 8+.
    /// Mutates `artifact` via [`Artifact::record_clean_scan`], builds
    /// the `ScanCompleted` + `PolicyEvaluated` (+ optional
    /// `ArtifactBecameVulnerable` / event-driven fast-path
    /// `ArtifactReleased`) batch, commits it, and emits the post-commit
    /// logs/metrics. Returns whether `ArtifactBecameVulnerable` was
    /// pushed (`became_vulnerable_pushed`).
    ///
    /// A changed scan or policy verdict carries `PolicyEvaluated(Fail)`
    /// for a `record`-mode block, or `PolicyEvaluated(Pass)` otherwise.
    /// An unchanged verdict keeps the prior stream evidence.
    ///
    /// `record_clean_scan` is the state guard for a scan observation
    /// that does not transition the artifact — which a clean verdict
    /// and a `record`-mode blocking verdict both are. It does NOT
    /// mutate state — the fast-path below may transition `Quarantined →
    /// Released` inline when the computed deadline has already elapsed;
    /// the window-completes-last case still leaves the artifact
    /// `Quarantined` for the `release_expired` sweep. A clean re-scan of
    /// an artifact this guard refuses (`Rejected` or `Released`) is a
    /// recoverable, idempotent re-scan: refresh the findings projection
    /// and record a `ScanCompleted` only if its findings or policy
    /// verdict changed,
    /// but do NOT mutate state — a clean signal must not un-reject a
    /// terminal artifact (ADR 0007 fail-closed; `record_clean_scan`
    /// rejects the terminal state for exactly that reason). Propagating
    /// the invariant instead fails the job and loops it forever — the
    /// same churn bug the reject branch already fixes.
    ///
    /// **`ScanIndeterminate` is the one state that does transition**
    /// (ADR 0007, "A reached verdict supersedes an absent one"): the
    /// artifact is held for want of a verdict, and this is one, so
    /// [`Artifact::supersede_absent_verdict`] returns it to
    /// `Quarantined` and its `ArtifactQuarantined` rides the same batch
    /// — the status change gets its own event exactly as the reject and
    /// the inline release do. It is a FRESH transition, not an
    /// already-terminal skip, so the score re-count applies. From there
    /// the ordinary release gate decides: the fast path below releases
    /// the artifact in this same batch when its window has already
    /// elapsed and a scan-axis authority is constructible, and otherwise
    /// the `release_expired` sweep decides on a later tick. Which half
    /// of the verdict applies is decided by the caller, exactly as it
    /// already is between here and the reject branch.
    async fn handle_non_rejecting_verdict(
        &self,
        artifact: &mut Artifact,
        ctx: ScanResultContext<'_>,
        violations: Vec<PolicyViolation>,
        new_findings: &[Finding],
    ) -> AppResult<bool> {
        // The hold this verdict lifts, when there is one. An artifact in
        // `ScanIndeterminate` is held because no scanner reached a
        // verdict; this one did and does not block, so it goes back to
        // `Quarantined` and the release gate decides from there (ADR
        // 0007, "A reached verdict supersedes an absent one"). Taken
        // before `record_clean_scan`, which refuses this state by
        // design — the two events are deliberately distinct.
        let returned_to_hold = if artifact.quarantine_status == QuarantineStatus::ScanIndeterminate
        {
            let derived = self.anchor_resolver.derive_for_re_entry(artifact).await;
            let quarantined = artifact.supersede_absent_verdict(derived)?;
            tracing::info!(
                artifact_id = %ctx.artifact_id,
                correlation_id = %ctx.correlation_id,
                "a reached verdict superseded an absent one: artifact returned from \
                 scan_indeterminate to the hold, where the ordinary release gate decides"
            );
            Some(quarantined)
        } else {
            None
        };
        // The state guard for an observation that does not transition the
        // artifact. The transition above has already moved a superseded
        // artifact to `Quarantined`, which this guard accepts, so one
        // call answers for both paths and a superseding verdict is
        // correctly NOT an already-terminal skip.
        let already_terminal = match artifact.record_clean_scan() {
            Ok(()) => false,
            Err(DomainError::Invariant(msg)) => {
                tracing::debug!(
                    artifact_id = %ctx.artifact_id,
                    status = %artifact.quarantine_status,
                    reason = %msg,
                    "clean re-scan of already-terminal artifact: recording \
                     fresh scan, skipping state transition + score re-count"
                );
                true
            }
            Err(e) => return Err(AppError::Domain(e)),
        };

        // A non-rejecting verdict that nonetheless carries violations is
        // the `record` case; an empty list is a genuinely clean scan.
        let findings_recorded = !violations.is_empty();

        let mut events_vec = Vec::with_capacity(4);
        if ctx.verdict_changed {
            events_vec.push(EventToAppend::new(DomainEvent::ScanCompleted(
                ctx.scan_event.clone(),
            )));
        }

        // Step 7 (continued) — append ArtifactBecameVulnerable when a
        // prior scan existed AND the delta is non-empty.
        let became_vulnerable_pushed = self.maybe_push_became_vulnerable(
            &mut events_vec,
            ctx.artifact_id,
            new_findings,
            ctx.prior.as_ref().map(|(_, ts)| *ts),
        )?;

        // A changed verdict writes exactly one PolicyEvaluated beside
        // its ScanCompleted. An unchanged verdict writes
        // neither, preserving the previous pair as the stream's latest
        // evidence while the scan projections record the fresh time and
        // rows. A bare ScanCompleted without its verdict would leave
        // readers unable to tell whether its findings blocked.
        //
        // `Fail` whenever violations were recorded. Under
        // `enforcement: record` the verdict is audited with the SAME
        // `PolicyEvaluated(Fail, violations)` event the reject branch
        // appends — the operator's queryable record of "this artifact
        // violates the policy" must not depend on whether the policy
        // chose to act on it. What is withheld is only the
        // `ArtifactRejected` companion.
        //
        // `Pass` otherwise, carrying the (empty) violation list. The
        // empty-findings case is deliberately NOT special-cased: "the
        // verdict was reached and nothing blocked" is the same
        // statement whether the finding list was empty or merely
        // harmless. This mirrors the promotion path, which has always
        // recorded a passing gate as a `PolicyEvaluated(Pass)` event.
        if ctx.verdict_changed {
            events_vec.push(EventToAppend::new(DomainEvent::PolicyEvaluated(
                ctx.policy_event.clone(),
            )));
        }

        // The `ScanIndeterminate -> Quarantined` transition's own event,
        // after the verdict that justifies it and before any release
        // that follows from it. A status change without an event on the
        // stream is a silent UPDATE: the reject branch appends
        // `ArtifactRejected` and the fast path below appends
        // `ArtifactReleased` for exactly the same reason, and the
        // provenance-misrejection repair appends this same
        // `ArtifactQuarantined` for its own return to the hold.
        if let Some(quarantined) = returned_to_hold {
            events_vec.push(EventToAppend::new(DomainEvent::ArtifactQuarantined(
                quarantined,
            )));
        }

        // Event-driven fast-path release (ADR 0007).
        //
        // When the artifact is still `Quarantined` and its computed
        // deadline (`window_start + effective duration`, resolved from
        // the matched `ScanPolicy.quarantineDuration` or
        // `DefaultPolicy::quarantine_duration_secs()`) is at or before
        // `now`, release it INLINE in the same
        // `commit_scan_result_with_score` batch. The observation window
        // has elapsed; this collapses the latency from "up to one sweep
        // interval" to zero.
        //
        // Uses the EXISTING accepted timer pairs the `release_expired`
        // sweep already uses — `ScanSucceeded` for a finding-free scan,
        // `ScanCleared` for one whose verdict permitted its findings,
        // `ScanRecorded` under `enforcement: record`, and
        // `PolicyReEvaluation` for an artifact a re-evaluation returned
        // to the hold (reachable here only on an unchanged verdict,
        // through the prior stream's standing — a changed verdict's
        // batch carries a newer scan than any re-judgement); no
        // authority is introduced here that the sweep cannot also mint. The atomicity
        // invariant is the batch: a changed verdict and its release are
        // one append, never a clean-but-still-quarantined intermediate.
        // An unchanged verdict uses the prior standing from the paired
        // stream and appends only the release event.
        //
        // When the deadline is still in the future, behaviour is
        // unchanged — the artifact stays `Quarantined` and the
        // `release_expired` sweep releases it after the deadline
        // passes. When the artifact is not `Quarantined` (`None` —
        // permissive mode under `quarantineDuration:0`),
        // `record_clean_scan` is a no-op and the fast-path does not
        // fire (there is nothing to release).
        let effective_duration_secs: i64 = ctx
            .policy
            .as_ref()
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);
        let fast_path_fires = artifact.quarantine_status == QuarantineStatus::Quarantined
            && artifact
                .quarantine_window_start
                .map(|anchor| {
                    effective_quarantine_deadline(
                        anchor,
                        chrono::Duration::seconds(effective_duration_secs),
                    ) <= ctx.now
                })
                .unwrap_or(false);

        // Which authority the inline release ACTUALLY committed under
        // (vs. candidacy alone) — `None` until it fires. The post-commit
        // metric + `info!` below read this, not `fast_path_fires`, so a
        // release suppressed by the provenance gate is not mis-reported,
        // and the logged `authority` is by construction the one the
        // committed `ArtifactReleased` was authorized by.
        let mut fast_path_released: Option<ReleaseAuthorization> = None;
        // Which scan-axis authority applies (ADR 0007), decided by the
        // SAME ladder the `release_expired` sweep uses — asked here of
        // the batch this append is about to commit, which is the tail of
        // the stream the sweep would have read one commit later, and of
        // the resolved policy that produced the verdict inside it. One
        // function, both paths: before it, this path had no waiver arm
        // at all and ended at `unwrap_or(ScanRecorded)` while the
        // sweep's ladder read the waiver ahead of its `record` arm, so
        // the same artifact's release was audited under a token chosen
        // by whether its scan finished after or inside its observation
        // window.
        //
        // Each authority is its own audited statement, so the
        // `authority` log field says which one released the artifact,
        // and all of them carry the same provenance AND-precondition,
        // re-verified inside `release`.
        //
        // `None` is fail-closed. A changed verdict uses its new pair;
        // an unchanged verdict uses the complete prior stream. A
        // `Holds` standing here means the verdict blocked without
        // rejecting, which only `enforcement: record` produces
        // (`evaluate_scan_result` maps a blocking action under
        // `reject`, and under the absent-policy default, to
        // `ScanOutcome::Reject`), so the ladder's `record` arm answers
        // for it.
        //
        // Both the standing and the rejections in force are read off the
        // stream as it will stand after this append: the paired prior
        // stream's walk with the batch observed on top, in order. On a
        // changed verdict the batch carries the newer scan, which replaces
        // whatever the prior stream's latest scan established; on an
        // unchanged one it carries no scan evidence, so the prior
        // standing — a re-judgement included — stands.
        let mut post_commit = ctx.prior_evidence.clone();
        for appended in &events_vec {
            post_commit.observe(&appended.event);
        }
        let standing = post_commit.standing();
        let authority = scan_axis_release_authority(standing, ctx.policy.as_ref());
        if let (true, Some(authority)) = (fast_path_fires, authority) {
            // Release-predicate invariant preserved (ADR 0007 + ADR
            // 0027): the timer arm carries the SAME provenance
            // AND-precondition the `release_expired` sweep applies.
            // The clearance was resolved from the caller's paired stream
            // (see `ScanResultContext::fast_path_provenance`) rather than
            // re-read here. The window-elapsed candidacy check (above) is
            // the sweep's filter, never authorization;
            // `Artifact::release`'s deny-by-default predicate
            // re-verifies the (reason, authority, provenance) triple.
            //
            // The rejections in force are the second conjunct the timer
            // arm cannot skip, from `Quarantined` as from any source
            // state: a row a re-evaluation moved into the hold without
            // lifting its condemnations stays held here, where only an
            // unattended authority is on offer.
            let provenance = ctx.fast_path_provenance;
            match artifact.release(
                ReleaseReason::Timer,
                authority,
                provenance,
                post_commit.condemnations(),
            ) {
                Ok(release_event) => {
                    events_vec.push(EventToAppend::new(DomainEvent::ArtifactReleased(
                        release_event,
                    )));
                    fast_path_released = Some(authority);
                }
                Err(e) => {
                    // Fail-closed (ADR 0007 + ADR 0027): the predicate
                    // denies a `(Timer, <any authority the ladder
                    // answers>)` release from a `Quarantined` candidate
                    // on one of two conjuncts — a `Pending` provenance
                    // clearance (Required mode, not yet verified; every
                    // timer row carries it), or a rejection still in
                    // force on the stream, which no unattended release
                    // lifts. Suppress the inline release — the clean
                    // `ScanCompleted` still commits and the artifact
                    // stays `Quarantined`; the `release_expired` sweep
                    // releases it once the provenance gate clears, and
                    // never while a rejection is in force. The sweep is
                    // where a hold over a rejection in force is reported
                    // (`held_rejection_in_force`, and an `info!` naming
                    // the artifact and its exit): it is the next reader of
                    // every such row, so a second report from here would
                    // say the same thing about the same row once per scan.
                    tracing::debug!(
                        artifact_id = %ctx.artifact_id,
                        error = %e,
                        "fast-path release suppressed by the release predicate"
                    );
                }
            }
        }

        // Compute the score delta AFTER any in-batch release so the
        // (prior → current) transition reflects both the
        // scan-completion (severity counts) and the potential
        // `Quarantined → Released` move. For a clean scan severity
        // counts are all zero; the status delta is non-zero only when
        // the fast-path fired.
        let score_delta = Self::scan_score_delta(&ctx, artifact.quarantine_status);

        // Pass the BOM's subject AND dependencies to the
        // `sbom_components` projection so the artifact-under-scan is
        // queryable (leaf packages were previously absent from the
        // projection because only `components` was forwarded).
        let sbom_components_owned = ctx.sbom.map(Sbom::all_components_owned);
        self.commit_scan_result_dual_write(
            artifact,
            AppendEvents {
                stream_id: ctx.stream_id,
                expected_version: ctx.expected_version,
                events: events_vec,
                correlation_id: ctx.correlation_id,
                causation_id: None,
                actor: ctx.actor,
            },
            &ctx.scan_findings_rows,
            ctx.now,
            ctx.stream_len,
            // A terminal rescan advances time without counting the same
            // status or findings again.
            if already_terminal {
                Some((
                    ctx.repository_id,
                    ScoreDelta {
                        last_scan_at: Some(ctx.now),
                        ..ScoreDelta::default()
                    },
                ))
            } else {
                Some((ctx.repository_id, score_delta))
            },
            sbom_components_owned.as_deref(),
            ctx.prior_status,
        )
        .await?;

        // Post-commit observability for the fast-path release. The
        // sweep's `release_expired` emits
        // `hort_quarantine_released_total{reason=timer}` and a
        // per-release `info!`; mirror that here so dashboards see both
        // release paths under the same counter. The `source` field
        // distinguishes this path from the sweep for log readers.
        // Gated on `fast_path_released` (the release actually fired),
        // NOT `fast_path_fires` (mere candidacy) — a release suppressed
        // by the provenance gate must not increment the counter.
        if let Some(authority) = fast_path_released {
            emit_release(values::REASON_TIMER);
            tracing::info!(
                artifact_id = %ctx.artifact_id,
                correlation_id = %ctx.correlation_id,
                authority = release_authority_label(authority),
                source = "scan_complete_fast_path",
                "released expired artifact"
            );
        }

        // The `outcome` field is the operator's discriminator between
        // "nothing to enforce" and "over-threshold findings recorded
        // but not enforced"; `enforcement` names the mode that produced
        // it so a reader never has to guess which policy setting was
        // in play.
        tracing::info!(
            artifact_id = %ctx.artifact_id,
            correlation_id = %ctx.correlation_id,
            outcome = if findings_recorded { "findings_recorded" } else { "clean" },
            enforcement = %ctx.enforcement,
            violations_count = violations.len(),
            policy_id = ?ctx.policy.as_ref().map(|p| p.policy_id),
            "scan-result evaluated"
        );

        emit_policy_evaluation(
            policy_decision_point::SCAN_RESULT,
            if findings_recorded {
                PolicyEvaluationResult::FindingsRecorded
            } else {
                PolicyEvaluationResult::Pass
            },
        );
        // Recorded violations feed the same per-rule counter a reject
        // does — the rule fired either way, and hiding it would make a
        // `record`-mode scope look violation-free.
        emit_policy_violations(policy_decision_point::SCAN_RESULT, &violations);

        Ok(became_vulnerable_pushed)
    }

    /// Reject verdict path — see [`Self::record_scan_result`] steps 8+.
    /// Mutates `artifact` via [`Artifact::reject_from_scan`], builds the
    /// `ScanCompleted` + `PolicyEvaluated(Fail)` (+ optional
    /// `ArtifactBecameVulnerable` / `ArtifactRejected`) batch, commits
    /// it, runs the post-commit refcount sweep + upstream-index
    /// invalidation on a fresh transition, and emits the post-commit
    /// logs/metrics. Returns whether `ArtifactBecameVulnerable` was
    /// pushed (`became_vulnerable_pushed`).
    ///
    /// A re-scan that re-derives a reject on an artifact the domain
    /// refuses to transition — an already-`Rejected` one, or one an
    /// operator explicitly released
    /// ([`ReleaseOrigin::permits_scan_reblock`]) — is a recoverable,
    /// idempotent re-scan: we still refresh findings and record a fresh
    /// `ScanCompleted` when findings or the policy verdict changed, so
    /// a manual rescan refreshes the stored result, but skip the
    /// `ArtifactRejected` event and the score re-count. Propagating the
    /// invariant instead would fail the job and loop it forever (the
    /// original churn bug).
    ///
    /// A `Timer`- or `PolicyReEvaluation`-released artifact is NOT in
    /// that set: the verdict re-blocks it on the ordinary
    /// fresh-transition path. Neither is a `ScanIndeterminate` one —
    /// an artifact held because no scanner reached a verdict is
    /// condemned by one that blocks, exactly as a held artifact is (ADR
    /// 0007, "A reached verdict supersedes an absent one").
    async fn handle_reject_verdict(
        &self,
        artifact: &mut Artifact,
        ctx: ScanResultContext<'_>,
        violations: Vec<PolicyViolation>,
        new_findings: &[Finding],
    ) -> AppResult<bool> {
        // First-violation message drives the `ArtifactRejected.reason`
        // string (used only on a fresh reject); the full violation list
        // is carried by `PolicyEvaluated.violations` for audit.
        let reason = violations
            .first()
            .map(|v| v.message.clone())
            .unwrap_or_else(|| "policy evaluation rejected scan result".to_string());

        // Transition to `Rejected`. The domain refuses two different
        // things here, and both are recoverable: an artifact already
        // `Rejected` (a recorded verdict this one does not duplicate),
        // and an artifact an operator explicitly released, whose
        // decision outweighs this verdict
        // (`ReleaseOrigin::permits_scan_reblock`). A
        // `ScanIndeterminate` artifact is NOT in that set as of ADR
        // 0007's "A reached verdict supersedes an absent one": it is
        // held for want of a verdict, so a blocking one condemns it on
        // the ordinary fresh-transition path. In both refusal cases we
        // still refresh findings and record a changed `ScanCompleted`
        // below, and skip only the `ArtifactRejected` event and the
        // score re-count. Propagating the invariant instead would fail
        // the job and loop it forever (the original churn bug).
        //
        // A `Released` artifact released by the TIMER or by a policy
        // re-evaluation is no longer refused: the verdict re-blocks it,
        // takes the fresh-transition path below, and sweeps the refcount
        // rows and the upstream index exactly as a first-time reject
        // does — the artifact genuinely stopped being servable.
        let already_terminal;
        let reject_event = match artifact.reject_from_scan(reason, ctx.prior_release) {
            Ok(ev) => {
                already_terminal = false;
                Some(ev)
            }
            Err(DomainError::Invariant(msg)) => {
                already_terminal = true;
                // Which refusal was it? An operator reading this line has
                // to be able to tell "a human released this artifact, so
                // the scan does not get to block it" from "there was
                // nothing left to transition". `Released` is an
                // admissible source state now, so a refusal FROM
                // `Released` can only be the operator protection — and
                // the origin alone is not the discriminator, because an
                // admin-released artifact that a curation rule later
                // blocked is `Rejected`, i.e. already terminal.
                if artifact.quarantine_status == QuarantineStatus::Released {
                    tracing::debug!(
                        artifact_id = %ctx.artifact_id,
                        status = %artifact.quarantine_status,
                        released_by = %ctx.prior_release,
                        reason = %msg,
                        "scan verdict withheld: an explicit operator release outweighs it; \
                         recording fresh findings, skipping reject + score re-count"
                    );
                } else {
                    tracing::debug!(
                        artifact_id = %ctx.artifact_id,
                        status = %artifact.quarantine_status,
                        reason = %msg,
                        "re-scan of already-terminal artifact: recording fresh \
                         findings, skipping duplicate reject + score re-count"
                    );
                }
                None
            }
            Err(e) => return Err(AppError::Domain(e)),
        };

        let violations_count = violations.len();

        let mut events_vec = Vec::with_capacity(4);
        if ctx.verdict_changed {
            events_vec.push(EventToAppend::new(DomainEvent::ScanCompleted(
                ctx.scan_event.clone(),
            )));
        }
        let became_vulnerable_pushed = self.maybe_push_became_vulnerable(
            &mut events_vec,
            ctx.artifact_id,
            new_findings,
            ctx.prior.as_ref().map(|(_, ts)| *ts),
        )?;
        if ctx.verdict_changed {
            events_vec.push(EventToAppend::new(DomainEvent::PolicyEvaluated(
                ctx.policy_event.clone(),
            )));
        }
        if let Some(reject_event) = reject_event {
            events_vec.push(EventToAppend::new(DomainEvent::ArtifactRejected(
                reject_event,
            )));
        }

        // A terminal rescan advances time without counting the same
        // status or findings again.
        let score_update = if already_terminal {
            Some((
                ctx.repository_id,
                ScoreDelta {
                    last_scan_at: Some(ctx.now),
                    ..ScoreDelta::default()
                },
            ))
        } else {
            Some((
                ctx.repository_id,
                Self::scan_score_delta(&ctx, artifact.quarantine_status),
            ))
        };

        // See the matching block above for the clean-path; same reason.
        let sbom_components_owned = ctx.sbom.map(Sbom::all_components_owned);
        self.commit_scan_result_dual_write(
            artifact,
            AppendEvents {
                stream_id: ctx.stream_id,
                expected_version: ctx.expected_version,
                events: events_vec,
                correlation_id: ctx.correlation_id,
                causation_id: None,
                actor: ctx.actor,
            },
            &ctx.scan_findings_rows,
            ctx.now,
            ctx.stream_len,
            score_update,
            sbom_components_owned.as_deref(),
            ctx.prior_status,
        )
        .await?;

        // Post-commit refcount sweep + upstream-index invalidation run
        // only on the FIRST reject (a fresh transition); an
        // already-terminal re-scan already swept these when it was
        // originally rejected.
        if !already_terminal {
            // Refcount sweep on reject (post-commit, warn-on-fail; see
            // prior implementation comment).
            if let Err(e) = self
                .content_references
                .delete_by_source(ctx.artifact_id)
                .await
            {
                tracing::warn!(
                    artifact_id = %ctx.artifact_id,
                    error = %e,
                    stage = "content_references_delete_on_reject",
                    "content_references delete failed on reject; refcount row not deleted \
                     on reject — refcount eventual; \
                     RefcountReconcileUseCase::sweep_drift removes it \
                     (RefcountRepair::DeleteRejectedSourceRows)"
                );
            }

            // Best-effort upstream-index cache invalidation. Same
            // post-commit-warn-on-fail posture as the refcount sweep
            // above: the reject append already committed; the
            // `NonServableStatusFilter` on the next index build is the
            // load-bearing close. No-op when the composition root did
            // not wire an invalidator
            // (`with_upstream_index_cache_invalidator` not called) —
            // TTL-only posture.
            if let Some(invalidator) = self.upstream_index_cache_invalidator.as_ref() {
                invalidate_after_reject(
                    invalidator,
                    ctx.artifact_id,
                    ctx.repository_id,
                    &artifact.name,
                )
                .await;
            }
        }

        tracing::info!(
            artifact_id = %ctx.artifact_id,
            correlation_id = %ctx.correlation_id,
            outcome = "reject",
            enforcement = %ctx.enforcement,
            policy_id = ?ctx.policy.as_ref().map(|p| p.policy_id),
            violations_count,
            "scan-result evaluated"
        );

        emit_policy_evaluation(
            policy_decision_point::SCAN_RESULT,
            PolicyEvaluationResult::Reject,
        );
        emit_policy_violations(policy_decision_point::SCAN_RESULT, &violations);

        Ok(became_vulnerable_pushed)
    }

    /// Record a per-finding scan result for a quarantined artifact.
    ///
    /// **Atomic dual-write**
    /// (`docs/architecture/explanation/scanning-pipeline.md`):
    ///
    /// 1. Validate every finding via [`Finding::validate`].
    /// 2. Compute aggregate `(finding_count, severity_summary)` from
    ///    `findings` — single source of truth, no caller-supplied
    ///    aggregates.
    /// 3. Resolve the active policy + its exclusions; evaluate via
    ///    [`evaluate_scan_result`].
    /// 4. Read the prior `ScanCompleted` (reverse-stream scan) +
    ///    hydrate its findings from CAS.
    /// 5. Compute `new_findings` via
    ///    [`compute_added_findings`] — feeds
    ///    `ArtifactBecameVulnerable.new_findings`. Skipped when the
    ///    prior scan's blob was bounded, which cannot answer it (see
    ///    [`PriorFindings`]).
    /// 6. Serialise `findings` to JSON, fill a blob up to the 8 MiB cap
    ///    most-severe-first, write to CAS via [`StoragePort::put`] →
    ///    `findings_blob` hash + `findings_blob_retained`.
    /// 7. Build the event batch:
    ///    - `ScanCompleted` always.
    ///    - `PolicyEvaluated` always — exactly one per verdict,
    ///      `Fail` (carrying the violations) when the verdict recorded
    ///      violations, `Pass` (empty violations) when it did not.
    ///    - `ArtifactRejected` beside that `Fail` on Reject.
    ///    - `ArtifactBecameVulnerable` when a prior scan existed AND
    ///      the delta is non-empty.
    /// 8. Atomically persist via the lifecycle port's
    ///    `commit_scan_result`: events + per-finding rows + artifact
    ///    state mutation + `artifacts.last_scan_at`. The Postgres
    ///    adapter wraps all four writes in a single transaction
    ///    (orphan projections forbidden).
    ///
    /// No actor parameter — uses [`system_actor`] internally.
    ///
    /// **The previous split-append sequence —
    /// `record_scan_result` appends `ScanCompleted` and the
    /// orchestrator separately appends `ArtifactBecameVulnerable` —
    /// is gone.** Both events now ride the same atomic batch.
    ///
    /// **`sbom` parameter.** When `Some`, the SBOM's
    /// components REPLACE the `sbom_components` projection rows for
    /// `artifact_id` inside the same Postgres transaction as the
    /// scan result (DELETE-then-INSERT for `(artifact_id, purl)`).
    /// When `None`, the projection write is skipped and any existing
    /// rows are preserved — the artifact had no extractable SBOM
    /// (e.g. an opaque format with no manifest), and stale-row
    /// cleanup for retired SBOMs is a future concern.
    ///
    /// **`role` parameter.** The part the artifact plays in a
    /// composition, as its own format's composite capability answered it
    /// — resolved by the scan run that produced `findings` and carried
    /// here on its `ScanRunOutcome`. An assessment input, not an audit
    /// label: [`evaluate_scan_result`] spends it on ADR 0064 D2's role
    /// half, deciding whether a finding's filesystem claim is about this
    /// row or about the composition above it. Taken from the caller
    /// rather than re-resolved here so the role the run gated its
    /// abstentions under and the role the verdict is taken under cannot
    /// differ for one run.
    ///
    /// **`assessment` parameter.** Lands verbatim on
    /// `ScanCompleted.assessment`. [`ScanAssessment::NotApplicable`]
    /// records a completed assessment of an artifact with no package
    /// surface — it opens the release gate exactly as a clean verdict
    /// does, but the trail can tell the two apart. The caller is the
    /// orchestrator's outcome partition; every other path passes
    /// [`ScanAssessment::Analysed`]. A `NotApplicable` paired with a
    /// non-empty `findings` fails `ScanCompleted::validate` before
    /// anything is persisted.
    /// Returns whether the committed scan verdict chose rejection, even when
    /// an already-terminal state or explicit operator release prevents a new
    /// `ArtifactRejected` transition.
    #[tracing::instrument(skip(self, findings, sbom))]
    pub async fn record_scan_result(
        &self,
        artifact_id: Uuid,
        scanner: String,
        findings: Vec<Finding>,
        assessment: ScanAssessment,
        role: CompositionRole,
        sbom: Option<&Sbom>,
    ) -> AppResult<bool> {
        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();
        let actor = system_actor();
        let now = Utc::now();

        // Step 1 — validate every finding.
        for f in &findings {
            f.validate()?;
        }

        // Step 2 — compute aggregate counts from the per-finding list.
        let finding_count: u32 = u32::try_from(findings.len()).map_err(|_| {
            AppError::Domain(DomainError::Validation(format!(
                "scan_result: findings.len() {} exceeds u32::MAX",
                findings.len()
            )))
        })?;
        let severity = severity_summary_from_findings(&findings);
        severity.validate()?;

        // Step 3 — pair the artifact load with its stream version and
        // evidence, then resolve policy + exclusions + coords.
        //
        // Every answer this method derives from the artifact's stream —
        // the prior `ScanCompleted` baseline, the ingest source, the
        // provenance leg of the fast-path release gate — and the version
        // its append carries come from this ONE observation. See
        // `ArtifactAtVersion`'s contract: the policy/exclusion
        // resolution, prior-findings hydration and findings-blob CAS
        // write below are exactly the window a concurrent verdict
        // commits in, and a version read after them would already
        // contain it.
        //
        // `Err` PROPAGATES rather than skipping: this is a
        // single-artifact job, so failing it makes the dispatcher retry
        // instead of silently dropping a scan result (the bulk
        // re-evaluation pass, where one artifact is skippable, logs and
        // continues instead).
        let paired = ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Tolerate,
        )
        .await
        .inspect_err(|e| {
            tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "record_scan_result: artifact/expected-version pairing failed; aborting this \
                 artifact (job retries)",
            );
        })?;
        let expected_version = paired.expected_version();
        // Bound once: every question this method asks of the stream is
        // answered from this slice, and an over-cap stream is refused here
        // rather than at each use.
        let stream = paired.evidence()?;
        let stream_len = stream.len() as u64;
        // The one walk over the paired stream: its scan standing and the
        // rejections in force, carried to the inline release decision.
        let prior_evidence = scan_history::StreamEvidence::fold(stream.iter().map(|e| &e.event));

        // Step 5 (hoisted) — the prior `ScanCompleted` baseline for delta
        // detection, and the ingest-source metric label, both read off
        // the paired stream.
        let prior = Self::prior_scan_completed(stream);
        let ingest_source = Self::ingest_source_from(stream);
        // The prior verdict is the first PolicyEvaluated in the latest
        // ScanCompleted's batch. ArtifactBecameVulnerable can sit between
        // them; a later promotion evaluation cannot stand in for it.
        let prior_policy = stream
            .iter()
            .rposition(|event| matches!(event.event, DomainEvent::ScanCompleted(_)))
            .and_then(|index| {
                stream[index + 1..]
                    .iter()
                    .take_while(|event| event.correlation_id == stream[index].correlation_id)
                    .find_map(|event| match &event.event {
                        DomainEvent::PolicyEvaluated(verdict) => Some(verdict.clone()),
                        _ => None,
                    })
            });

        let policy = resolve_active_policy_for_repo(
            &*self.policy_projections,
            paired.artifact().repository_id,
        )
        .await?;
        let exclusions: Vec<ExclusionProjection> = match &policy {
            Some(p) => {
                self.policy_projections
                    .list_exclusions_for_policy(p.policy_id)
                    .await?
            }
            None => Vec::new(),
        };
        let coords = self.coords_for_artifact(paired.artifact()).await?;

        // The provenance leg of the fast-path release gate (ADR 0027),
        // resolved from the SAME paired stream and the SAME policy the
        // verdict below uses — not from a second read taken at the point
        // of release. A `ProvenanceVerified` landing after the pairing
        // would otherwise clear the gate here while this append still
        // carried the pre-verification version: the release would commit
        // without conflicting, on a clearance its own append contradicts.
        // `NotRequired` for `provenance_mode ∈ {Off, VerifyIfPresent}`;
        // under `Required`, `Cleared` iff a `ProvenanceVerified` is on
        // the stream, else `Pending` (fail-closed).
        let fast_path_provenance =
            provenance_clearance_from(stream, provenance_mode_of(policy.as_ref()));

        // Who last released this artifact — read off the SAME paired
        // stream, for the same reason the provenance leg above is. A
        // `Released` artifact is re-blockable by this verdict iff that
        // release was automatic; an explicit Admin/Curator release
        // outweighs it. The domain applies the rule
        // (`ReleaseOrigin::permits_scan_reblock`); this is only the read.
        let prior_release = scan_history::latest_release_origin(stream);

        let mut artifact = paired.into_artifact();

        // Step 4 — evaluate per-finding outcome.
        let outcome =
            evaluate_scan_result(&coords, role, &findings, policy.as_ref(), &exclusions, now);

        let prior_findings = match prior.as_ref() {
            Some((event, _ts)) => self.hydrate_prior_findings(event).await?,
            None => PriorFindings::Complete(Vec::new()),
        };
        // An empty delta is what a caller downstream reads as "no
        // transition to report": `maybe_push_became_vulnerable` appends
        // nothing and the metric does not fire. That is the right answer
        // for an unestablishable transition as well as for an absent
        // one, and the log line is what tells the two apart — see
        // `PriorFindings::Incomplete` for why the alternative is an
        // audit record that claims the artifact was clean of findings it
        // may well have had.
        let new_findings = match &prior_findings {
            PriorFindings::Complete(prior) => compute_added_findings(prior, &findings),
            PriorFindings::Incomplete => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    "prior scan's findings_blob holds only its most severe findings, so which \
                     findings are new since it cannot be established; no \
                     artifact_became_vulnerable for this scan",
                );
                Vec::new()
            }
        };

        // Step 6 — serialise + bound to the cap + CAS write.
        let blob = self.persist_findings_blob(&findings).await?;

        // Step 7 — assemble ScanCompleted (validate before persist).
        // `finding_count` and `severity_summary` are of the COMPLETE set
        // whatever the blob holds, so the true total rides the event and
        // a threshold walk over the counts is unaffected by a bounded
        // blob; `findings_blob_retained` is the only thing that says the
        // per-finding evidence behind them is short.
        let scan_event = ScanCompleted {
            artifact_id,
            scanner,
            finding_count,
            severity_summary: severity.clone(),
            findings_blob: blob.as_ref().map(|b| b.hash.clone()),
            findings_blob_retained: blob.as_ref().and_then(|b| b.retained),
            assessment,
        };
        scan_event.validate()?;
        // Step 8 — drive the per-outcome path. (`expected_version` came
        // from the step-3 pairing; see its contract for why it may not be
        // re-read here.)
        let scan_id = Uuid::new_v4();
        let scan_findings_rows = build_scan_findings_rows(&findings, artifact_id, scan_id, now);
        // Capture the prior status BEFORE mutation so
        // the projector can compute the (prior → new) bucket delta.
        let prior_status = artifact.quarantine_status;
        let repository_id = artifact.repository_id;

        // Split the verdict into "does it reject?" + the violations it
        // computed. Under `enforcement: record` a BLOCKING verdict takes
        // the SAME non-transitioning path a clean scan takes — the
        // per-finding rows, the findings blob and the
        // `PolicyEvaluated(Fail)` audit are all written exactly as on a
        // reject; only the `ArtifactRejected` transition is withheld. One
        // shared arm is what keeps "recorded" and "clean" from drifting
        // apart on everything they genuinely share (delta detection,
        // SBOM projection, score accounting, the inline release).
        let (verdict_rejects, violations) = match outcome {
            ScanOutcome::Reject(violations) => (true, violations),
            ScanOutcome::FindingsRecorded(violations) => (false, violations),
            ScanOutcome::Clean => (false, Vec::new()),
        };
        let policy_event = PolicyEvaluated {
            artifact_id,
            // The default evaluator has no operator policy ID, but the
            // audit event must still attribute the decision.
            policy_id: policy.as_ref().map(|p| p.policy_id).unwrap_or(NO_POLICY),
            result: if verdict_rejects || !violations.is_empty() {
                PolicyResult::Fail
            } else {
                PolicyResult::Pass
            },
            violations: violations.clone(),
        };
        policy_event.validate()?;
        // The blob hashes deterministically ordered findings, so equal
        // severity counts alone do not prove equality.
        let verdict_changed = prior.as_ref().is_none_or(|(previous, _)| {
            previous.severity_summary != scan_event.severity_summary
                || previous.findings_blob != scan_event.findings_blob
                || prior_policy.as_ref().is_none_or(|previous| {
                    previous.result != policy_event.result
                        || previous.violations != policy_event.violations
                        || previous.policy_id != policy_event.policy_id
                })
        });
        // The resolved enforcement mode, for the operator-facing log
        // field. Read from the same resolved policy the evaluator used
        // (absent policy ⇒ the enforcing default), so the line reports
        // what actually governed this decision.
        let enforcement = policy
            .as_ref()
            .map(|p| p.enforcement)
            .unwrap_or_else(DefaultPolicy::enforcement);

        let ctx = ScanResultContext {
            artifact_id,
            repository_id,
            stream_id,
            expected_version,
            correlation_id,
            actor,
            now,
            scan_event,
            policy_event,
            verdict_changed,
            prior_evidence,
            stream_len,
            scan_findings_rows,
            prior_status,
            prior,
            severity,
            enforcement,
            policy,
            sbom,
            fast_path_provenance,
            prior_release,
        };

        // `became_vulnerable_pushed` mirrors the bool returned by
        // [`Self::maybe_push_became_vulnerable`] in the chosen branch.
        // The metric fires post-commit on this flag —
        // event-and-metric must rise together (emit-where-you-append rule).
        let became_vulnerable_pushed = if verdict_rejects {
            self.handle_reject_verdict(&mut artifact, ctx, violations, &new_findings)
                .await?
        } else {
            self.handle_non_rejecting_verdict(&mut artifact, ctx, violations, &new_findings)
                .await?
        };

        // Emit-where-you-append rule — emit
        // `hort_artifact_became_vulnerable_total` exactly when the
        // matching event was appended (and the commit succeeded —
        // both reachable here only post-`commit_scan_result_dual_write`
        // returning Ok). Severity = highest tier among `new_findings`;
        // ingest_source mirrors the `ArtifactIngested.source`;
        // repository honours the `METRICS_INCLUDE_REPOSITORY_LABEL`
        // toggle.
        if became_vulnerable_pushed {
            let repo_label_owned: String;
            let repo_label: &str = if self.include_repository_label {
                // Resolve the repository key for the per-repo label.
                // A failed repo lookup falls back to the
                // [`values::REPOSITORY_UNKNOWN`] sentinel — matches
                // the convention in
                // `ArtifactUseCase::resolve_repository_label`.
                match self.repositories.find_by_id(repository_id).await {
                    Ok(r) => {
                        repo_label_owned = r.key;
                        repo_label_owned.as_str()
                    }
                    Err(_) => values::REPOSITORY_UNKNOWN,
                }
            } else {
                values::REPOSITORY_ALL
            };
            // `became_vulnerable_pushed` is
            // true only when `maybe_push_became_vulnerable` returned
            // `true`, which requires `new_findings` to be non-empty.
            // `highest_severity` therefore cannot return `None` on
            // this branch; surface the contradiction loudly rather
            // than silently labelling the metric `low`.
            let severity_lbl = match highest_severity(&new_findings) {
                Some(s) => severity_label(s),
                None => unreachable!(
                    "artifact_became_vulnerable emitted without findings; \
                     maybe_push_became_vulnerable returned true but \
                     new_findings.is_empty()"
                ),
            };
            let ingest_lbl = ingest_source_label(ingest_source);
            emit_artifact_became_vulnerable(repo_label, severity_lbl, ingest_lbl);
        }

        Ok(verdict_rejects)
    }

    /// The most recent prior `ScanCompleted` on an artifact's stream —
    /// used by [`Self::record_scan_result`] to detect a clean →
    /// vulnerable transition and to anchor the
    /// `ArtifactBecameVulnerable.previously_clean_at` timestamp.
    ///
    /// Takes the stream rather than reading it: the reverse scan wants
    /// the most recent `ScanCompleted`, and over an oldest-prefix of the
    /// stream that is a superseded one — the clean → vulnerable delta
    /// would then be computed against the wrong baseline. The caller's
    /// pairing is what guarantees the slice is the whole stream.
    fn prior_scan_completed(stream: &[PersistedEvent]) -> Option<(ScanCompleted, DateTime<Utc>)> {
        stream.iter().rev().find_map(|event| match &event.event {
            DomainEvent::ScanCompleted(payload) => Some((payload.clone(), event.stored_at)),
            _ => None,
        })
    }

    /// Hydrate the per-finding `Vec<Finding>` referenced by a prior
    /// `ScanCompleted`. A prior with `findings_blob = None`
    /// (clean scan) returns an empty complete set. A prior with
    /// `findings_blob = Some(_)` reads the blob from CAS and
    /// deserialises. Surfaces a clean Validation error if the blob
    /// is absent or malformed (a `findings_blob = Some(_)`
    /// pointing at missing CAS content is corruption — fail loud).
    ///
    /// A prior whose blob holds only its most severe findings
    /// ([`ScanCompleted::findings_blob_is_complete`]) returns
    /// [`PriorFindings::Incomplete`] **without reading it**: the one
    /// question this hydration serves is "which findings are new since
    /// the prior scan", a short baseline cannot answer it, and the bytes
    /// would only invite an answer over a subset. See
    /// [`PriorFindings`] for what the caller does with that.
    async fn hydrate_prior_findings(&self, prior: &ScanCompleted) -> AppResult<PriorFindings> {
        let Some(blob_hash) = prior.findings_blob.as_ref() else {
            return Ok(PriorFindings::Complete(Vec::new()));
        };
        if !prior.findings_blob_is_complete() {
            return Ok(PriorFindings::Incomplete);
        }
        let mut reader = self.storage.get(blob_hash).await?;
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.map_err(|e| {
            AppError::Storage(format!("read findings_blob {blob_hash} failed: {e}"))
        })?;
        let findings: Vec<Finding> = serde_json::from_slice(&buf).map_err(|e| {
            AppError::Domain(DomainError::Validation(format!(
                "prior findings_blob {blob_hash} malformed: {e}"
            )))
        })?;
        Ok(PriorFindings::Complete(findings))
    }

    /// Write the per-finding blob for `findings` to CAS, holding as many
    /// of them as [`FINDINGS_BLOB_MAX_BYTES`] fits, **most severe
    /// first**. Returns `None` when `findings.is_empty()` (clean scans
    /// never allocate a blob — clean scans have no findings to store).
    ///
    /// **Order before filling**, so that what survives is what matters:
    /// [`ordered_most_severe_first`] is the one order a retained set may
    /// be a prefix of, shared with
    /// [`ArtifactBecameVulnerable::retaining_most_severe`] so the
    /// retained evidence and the retained audit record cannot disagree
    /// about the same scan. Leading with the severity tier is what makes
    /// the short blob answer every *threshold* question the complete set
    /// would — see [`hort_domain::types::most_severe_first`] for why
    /// nothing may be promoted above it.
    ///
    /// **The fill is measured, not estimated**, through
    /// [`largest_fitting_prefix`] against [`findings_blob_bytes`] — the
    /// bytes this function then stores. A cap on the *count* would not
    /// bound the bytes: `title`, `references` and `fixed_versions` are
    /// variable-length, and the blobs measured on a running instance ran
    /// from 1.3x to 2.3x this cap. The probes differ only in how many
    /// findings they carry, which is the monotonicity the bisection
    /// needs: the array's length is its elements' lengths plus one
    /// separator each, so it is strictly increasing in the retained
    /// count whatever order the elements are stored in.
    ///
    /// Returns [`DomainError::Validation`] for the one input shape no
    /// retained set can represent: a single finding that exceeds the cap
    /// on its own. That is a different defect from the one this fill
    /// exists for — `Finding`'s `references` and `fixed_versions`
    /// entries carry no per-entry length cap, so one finding can be
    /// arbitrarily large, and the fix for it is a per-entry cap on
    /// `Finding` rather than a smaller blob here.
    async fn persist_findings_blob(&self, findings: &[Finding]) -> AppResult<Option<FindingsBlob>> {
        if findings.is_empty() {
            return Ok(None);
        }
        let serialised = ordered_most_severe_first(findings)
            .iter()
            .map(serde_json::to_vec)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AppError::Storage(format!("serialise findings_blob failed: {e}")))?;
        let total = serialised.len();
        let retained = largest_fitting_prefix(total, |retained| {
            findings_blob_bytes(&serialised[..retained]).len() <= FINDINGS_BLOB_MAX_BYTES
        });
        if retained == 0 {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "findings_blob: the most severe of {total} findings exceeds the {} byte \
                 cap on its own",
                FINDINGS_BLOB_MAX_BYTES,
            ))));
        }
        let json = findings_blob_bytes(&serialised[..retained]);
        let put_result = self
            .storage
            .put(Box::new(std::io::Cursor::new(json)))
            .await?;
        Ok(Some(FindingsBlob {
            hash: put_result.hash,
            // A complete blob records no retained count: `None` is the
            // only spelling of "all of them", and the event's validator
            // refuses a count that does not describe a short blob.
            retained: (retained < total).then_some(retained as u32),
        }))
    }

    /// Append an `ArtifactBecameVulnerable` event when a prior
    /// `ScanCompleted` existed AND the delta against it is non-empty.
    /// First-ever scans never emit this event ("always
    /// was vulnerable, just discovered now" is not a transition).
    ///
    /// Returns `true` when the event was appended, `false` otherwise.
    /// The boolean drives the metric emission in the
    /// caller — see [`Self::record_scan_result`].
    fn maybe_push_became_vulnerable(
        &self,
        events_vec: &mut Vec<EventToAppend>,
        artifact_id: Uuid,
        new_findings: &[Finding],
        previously_clean_at: Option<DateTime<Utc>>,
    ) -> AppResult<bool> {
        if new_findings.is_empty() {
            return Ok(false);
        }
        let Some(previously_clean_at) = previously_clean_at else {
            return Ok(false);
        };
        // The domain constructor, not a struct literal: `new_findings`
        // is unbounded and the stored envelope is capped, so a literal
        // built here could be an event the append path refuses — which
        // ended the scans of the most vulnerable artifacts in the fleet
        // with no verdict at all. It orders by severity before filling
        // to the budget and records the true total when it drops
        // anything, and it validates what it returns.
        let event = ArtifactBecameVulnerable::retaining_most_severe(
            artifact_id,
            new_findings,
            previously_clean_at,
        )?;
        events_vec.push(EventToAppend::new(DomainEvent::ArtifactBecameVulnerable(
            event,
        )));
        Ok(true)
    }

    /// The artifact's `ArtifactIngested.source` from its stream.
    ///
    /// The `hort_artifact_became_vulnerable_total.ingest_source`
    /// label mirrors `IngestSource`. Returns `None` when the stream
    /// contains no `ArtifactIngested` event at all (defensive — every
    /// artifact stream begins with one, but we surface the absence rather
    /// than panic). The caller folds `None` into the
    /// [`values::FORMAT_UNKNOWN`]-equivalent sentinel
    /// (`"unknown"`) on the metric label.
    ///
    /// This is the one question about an artifact stream whose answer
    /// truncation cannot corrupt — `ArtifactIngested` is the genesis
    /// event, so a forward scan finds it in the first page of any
    /// non-empty stream. It is still answered from the caller's paired
    /// full stream rather than a read of its own, so the file holds no
    /// read that a future reverse-scan could be added to unnoticed.
    fn ingest_source_from(stream: &[PersistedEvent]) -> Option<IngestSource> {
        stream.iter().find_map(|event| match &event.event {
            DomainEvent::ArtifactIngested(payload) => Some(payload.source),
            _ => None,
        })
    }

    /// The `repo_security_scores` delta this scan commits.
    ///
    /// A changed verdict contributes its severity counts; an unchanged
    /// one contributes only the status move and the scan timestamp. The
    /// split is not an optimisation — an unchanged verdict appends no
    /// `ScanCompleted`, so a severity bump taken on that commit would
    /// have no event behind it and the projection would stop being
    /// derivable from the log it projects. See
    /// [`RepoSecurityScoreProjector::compute_unchanged_scan_delta`].
    ///
    /// `new_status` is the artifact's status after the branch has
    /// applied its transition **and** any in-batch fast-path release, so
    /// the status half describes the move this one commit makes.
    fn scan_score_delta(ctx: &ScanResultContext<'_>, new_status: QuarantineStatus) -> ScoreDelta {
        if ctx.verdict_changed {
            RepoSecurityScoreProjector::compute_scan_completed_delta(
                ctx.prior_status,
                new_status,
                &ctx.severity,
                ctx.now,
            )
        } else {
            RepoSecurityScoreProjector::compute_unchanged_scan_delta(
                ctx.prior_status,
                new_status,
                ctx.now,
            )
        }
    }

    /// Drive the lifecycle port's `commit_scan_result_with_score`
    /// dual-write (events + per-finding rows + artifact state +
    /// `last_scan_at` + optional `repo_security_scores` projection
    /// upsert).
    ///
    /// `score_delta` is `Some` whenever the caller
    /// has a non-zero projection bump for the repo. Threaded into the
    /// `_with_score` lifecycle method so the upsert lands in the same
    /// SQL transaction as the event append.
    ///
    /// The previous body pattern-matched
    /// on the magic string `"commit_scan_result not implemented"` to
    /// fall back to a per-row insert + transition path; the trait
    /// default that produced that string is gone, every impl now
    /// implements `commit_scan_result_with_score` directly, and this
    /// dispatch is a single method call.
    ///
    /// `prior_status` is the artifact's `quarantine_status` as LOADED at
    /// the top of [`Self::record_scan_result`], before the domain
    /// transition mutated it. The lifecycle port uses it to skip the
    /// status write entirely when the verdict left the status unchanged,
    /// and to make it conditional otherwise (issue #108 H2b) — see
    /// `ArtifactLifecyclePort::commit_provenance_verdict`'s doc for the
    /// shared contract.
    #[allow(clippy::too_many_arguments)] // trait-defined shape — see the port.
    async fn commit_scan_result_dual_write(
        &self,
        artifact: &Artifact,
        events: AppendEvents,
        scan_findings_rows: &[ScanFindingsRow],
        last_scan_at: DateTime<Utc>,
        stream_len: u64,
        score_delta: Option<(Uuid, ScoreDelta)>,
        sbom_components: Option<&[hort_domain::types::sbom::SbomComponent]>,
        prior_status: QuarantineStatus,
    ) -> AppResult<()> {
        refuse_append_past_cap(&events.stream_id, stream_len, events.events.len() as u64)?;
        self.lifecycle
            .commit_scan_result_with_score(
                artifact,
                events,
                scan_findings_rows,
                last_scan_at,
                score_delta,
                sbom_components,
                prior_status,
            )
            .await
            .map(|_| ())
            .map_err(AppError::Domain)
    }

    /// Build an [`ArtifactCoords`] for the supplied artifact by joining
    /// the repository's format. Used by [`record_scan_result`] to feed
    /// the pure evaluator. The repository-side fetch is one row per
    /// scan-completion — the contention path is the artifact stream
    /// append, not this lookup.
    async fn coords_for_artifact(&self, artifact: &Artifact) -> AppResult<ArtifactCoords> {
        let repo = self.repositories.find_by_id(artifact.repository_id).await?;
        Ok(ArtifactCoords {
            name: artifact.name.clone(),
            name_as_published: artifact.name_as_published.clone(),
            version: artifact.version.clone(),
            path: artifact.path.clone(),
            format: repo.format,
            metadata: serde_json::Value::Null,
        })
    }

    /// Whether `artifact`'s quarantine window has genuinely elapsed,
    /// using the SAME anchor + resolved-policy-duration computation
    /// ([`resolve_active_policy_for_repo`] +
    /// [`effective_quarantine_deadline`]) as the `record_scan_result`
    /// inline fast-path and the `release_expired` sweep's candidacy
    /// filter.
    ///
    /// Deliberately a separate signal from
    /// `ArtifactUseCase::hydrate_quarantine_deadline`, which format
    /// crates read for the `check_quarantine` `Retry-After` computation
    /// — but **not** because the two compute different arithmetic. That
    /// hydration once set `quarantine_deadline = quarantine_window_start`
    /// (the bare ingest-time anchor, no duration added) because
    /// `ArtifactUseCase` held no policy-projection port; it now resolves
    /// the real matched-policy duration through the same
    /// `resolve_active_policy_for_repo` helper and the same
    /// `DefaultPolicy::quarantine_duration_secs` fallback, so both
    /// deadlines agree.
    ///
    /// What keeps them separate is **authority, not arithmetic**: the
    /// hydration is read-path only — it appends no event and is never
    /// consulted by the release predicate — and exists so an
    /// adapter-free `hort-http-<format>` crate, which cannot resolve a
    /// `ScanPolicy` itself, can still emit an honest `Retry-After`
    /// (ADR 0008). This method is the candidacy filter the release
    /// paths share, and resolving the window here is what lets a
    /// bounded-await gate exclude a genuine, still-running,
    /// multi-minute (or longer) hold instead of awaiting it on every
    /// GET. Collapsing the two would put a read-path convenience value
    /// on the release side of ADR 0007's fail-closed line.
    ///
    /// Read-only candidacy check — consults no release authority and
    /// mutates nothing; never itself an authorization to release (ADR
    /// 0007). Returns `false` for a non-`Quarantined` artifact or one
    /// with no window anchor.
    pub async fn is_window_elapsed(&self, artifact: &Artifact) -> AppResult<bool> {
        if !matches!(artifact.quarantine_status, QuarantineStatus::Quarantined) {
            return Ok(false);
        }
        let Some(anchor) = artifact.quarantine_window_start else {
            return Ok(false);
        };
        let policy =
            resolve_active_policy_for_repo(&*self.policy_projections, artifact.repository_id)
                .await?;
        let duration_secs = policy
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);
        let deadline =
            effective_quarantine_deadline(anchor, chrono::Duration::seconds(duration_secs));
        Ok(deadline <= Utc::now())
    }

    /// `true` iff the effective policy for `artifact`'s repository gates
    /// release on provenance (`Required`) AND the artifact's provenance
    /// clearance is still `Pending` — i.e. a release-authority-satisfied
    /// `Quarantined` artifact would STILL be denied release purely on the
    /// provenance leg. Delegates to [`Self::read_path_provenance_clearance`],
    /// the SAME resolution the inline fast-path release suppression in
    /// `record_scan_result` (the `"fast-path release suppressed:
    /// provenance gate not cleared"` arm) and the `release_expired` sweep
    /// both call, so this answer and theirs can never drift — `Pending`
    /// can only ever be produced by `Required` mode (see
    /// [`crate::use_cases::release_clearance::read_path_provenance_clearance`]),
    /// so checking the clearance alone is equivalent to the mode+clearance
    /// conjunction.
    ///
    /// Read-only candidacy check — consults no release authority and
    /// mutates nothing; never itself an authorization to release (ADR
    /// 0007), mirroring [`Self::is_window_elapsed`]'s posture. Intended
    /// caller: the `hort-http-oci` bounded-await guard (backlog 094) — a
    /// candidate that fails this check would burn the full await bound
    /// and 503 anyway, since sign + verify + cascade cannot land inside
    /// it.
    pub async fn release_blocked_on_provenance(&self, artifact: &Artifact) -> AppResult<bool> {
        let clearance = self
            .read_path_provenance_clearance(artifact.id, artifact.repository_id)
            .await?;
        Ok(matches!(clearance, ProvenanceClearance::Pending))
    }

    /// Timer-release authority resolution for the `release_expired`
    /// sweep (ADR 0007) — the **fact-gathering** half of the gate.
    ///
    /// Reads the two facts [`scan_axis_release_authority`] decides from
    /// and hands them to it; the ladder itself, its order and its
    /// fail-closed `None` all live there, shared with the scan-time
    /// inline fast path in [`Self::record_scan_result`]. This method
    /// adds nothing to the decision, which is the point: the candidacy
    /// filter (`quarantine_until <= now()`) is the *caller's* concern
    /// and is NEVER consulted on either side of the split, so expiry can
    /// never become a release authority.
    ///
    /// `evidence` is the caller's one walk over the artifact's
    /// **complete** event stream, read through the pairing's
    /// [`evidence`](crate::use_cases::ArtifactAtVersion::evidence).
    /// Completeness is load-bearing for both halves of the ladder's step
    /// 1: over an oldest-prefix of the stream, "the latest
    /// `ScanCompleted`" is a superseded verdict and the
    /// `ArtifactRejected` that condemned the artifact sits in the part
    /// that was not read, so a stale clean scan would mint
    /// `ScanSucceeded` for a rejected artifact. Taking the walk as a
    /// parameter keeps the sweep at one read and one fold per candidate —
    /// the same walk whose rejections in force the release reads — and
    /// puts the refusal of an unreadable stream at the one place that can
    /// skip the candidate without abandoning the rest of the pass.
    ///
    /// `policy` is the **caller's** resolved active policy, not one
    /// read here: `release_expired` resolves it once per candidate and
    /// hands the same answer to this gate and to the provenance leg,
    /// which is what keeps the sweep at one
    /// [`resolve_active_policy_for_repo`] per candidate — one fewer
    /// than before the two gates shared it, and pinned by
    /// `release_expired_resolves_the_policy_once_per_candidate`.
    ///
    /// What is deliberately NOT done is resolving it lazily, on the
    /// arms that read it. The ladder is a pure function of (standing,
    /// policy); deciding whether one of its inputs will be needed
    /// before calling it means asking a copy of step 1's question
    /// outside the ladder, which is exactly the second decision site
    /// this split exists to remove. Taking the policy as a parameter
    /// is what makes the unconditional read cheap instead of a cost to
    /// be avoided.
    fn resolve_release_authority(
        evidence: &scan_history::StreamEvidence,
        policy: Option<&ScanPolicyProjection>,
    ) -> Option<ReleaseAuthorization> {
        scan_axis_release_authority(evidence.standing(), policy)
    }

    /// Compute the provenance side of the
    /// release gate for a candidate (ADR 0027). Mirrors
    /// [`Self::resolve_release_authority`]'s shape (reads the artifact
    /// stream + resolved policy; never reads the quarantine window).
    ///
    /// - `provenance_mode ∈ {Off, VerifyIfPresent}` ⇒
    ///   [`ProvenanceClearance::NotRequired`]. `VerifyIfPresent` never
    ///   gates release — its protection is
    ///   `complete_provenance(Rejected) -> rejected`, which removes a bad
    ///   artifact from candidacy, not a release-gate.
    /// - `provenance_mode == Required` ⇒ [`ProvenanceClearance::Cleared`]
    ///   iff a [`DomainEvent::ProvenanceVerified`] exists anywhere on the
    ///   artifact stream, else [`ProvenanceClearance::Pending`]
    ///   (fail-closed — a never-verified `Required` artifact does not
    ///   timer-release before verification completes).
    ///
    /// An absent policy resolves to the [`ProvenanceMode`] default
    /// (`VerifyIfPresent`) ⇒ `NotRequired` — provenance never blocks an
    /// unconfigured repo's timer release (the scan gate still applies via
    /// `resolve_release_authority`).
    async fn read_path_provenance_clearance(
        &self,
        artifact_id: Uuid,
        repository_id: Uuid,
    ) -> AppResult<ProvenanceClearance> {
        // Single-source the verdict mapping (ADR 0027 + 0041): the
        // post-exclusion scan re-evaluation pass in `PolicyUseCase` calls
        // the SAME predicate, so the two release-gating provenance
        // computations cannot drift (the MR !39 `negligible_action`
        // drift). This use case owns only the policy-mode resolution.
        crate::use_cases::release_clearance::read_path_provenance_clearance(
            &*self.events,
            artifact_id,
            self.provenance_mode_for(repository_id).await?,
        )
        .await
    }

    /// Same clearance, decided over a stream the caller already paired
    /// with the version its append will carry, and over the policy the
    /// caller already resolved.
    ///
    /// This is the form every release-gating caller in this use case
    /// uses — both of them pure, both fed the same two facts, which is
    /// why neither reads a port;
    /// [`Self::read_path_provenance_clearance`] keeps the reads in
    /// front of it for the read-path candidacy check, which appends
    /// nothing and so has no version to be consistent with.
    fn provenance_clearance_for(
        stream: &[PersistedEvent],
        policy: Option<&ScanPolicyProjection>,
    ) -> ProvenanceClearance {
        provenance_clearance_from(stream, provenance_mode_of(policy))
    }

    /// The repository's effective [`ProvenanceMode`] — the resolved
    /// active policy's, or the default when no policy applies.
    async fn provenance_mode_for(&self, repository_id: Uuid) -> AppResult<ProvenanceMode> {
        Ok(provenance_mode_of(
            resolve_active_policy_for_repo(&*self.policy_projections, repository_id)
                .await?
                .as_ref(),
        ))
    }

    /// Release artifacts whose quarantine period has expired.
    ///
    /// No actor parameter — uses `timer_actor()` internally (C2).
    /// Skips artifacts that fail validation (already released, wrong state).
    /// Returns the successfully released artifact IDs plus the per-cause
    /// skip counts (see [`ReleaseExpiredSummary`]).
    ///
    /// **Skip attribution.** The four counters are mutually exclusive
    /// and order-stable, and they attribute only — they do not reorder
    /// the gates.
    ///
    /// A candidate with a **rejection still in force** on its stream
    /// counts as `held_rejection_in_force`, whatever the provenance and
    /// scan sides say. It is being held — it is still `Quarantined` — by
    /// the one gate no tick can pass: the timer is an unattended
    /// authority and lifts no rejection, so a later clean scan, a landed
    /// signature or a caught-up scanner all leave it exactly where it was.
    /// Its one exit is a curator's waive, and only when every rejection in
    /// force is one the waive reaches; the waive reads neither provenance
    /// nor scan standing, so attributing the candidate to either side would
    /// name a backlog that drains while this one never does. Each such
    /// candidate is also logged at `info!` with its id, the kinds in force
    /// and which exit it has — the summary carries the number, the line
    /// carries what a curator needs to act on it. That is per candidate
    /// rather than once per tick because the summary cannot name the
    /// artifact. Its volume is bounded by the population, not by time: the
    /// shape is residue of a re-evaluation that moved a row into the hold
    /// over a rejection it could not lift, which the re-evaluation now
    /// refuses (`CondemnationsInForce::check_re_judgement`), so the
    /// population does not grow from there; and the attempt cursor serves
    /// each row once per rotation — every tick only while the held
    /// population fits one batch. It is `info!`, not `warn!`, because the
    /// state is stable by construction: an alert at that cadence would
    /// repeat for as long as no curator acts, and the number an alert
    /// needs is the summary's.
    ///
    /// Otherwise, a candidate whose provenance clearance is `Pending`
    /// counts on the provenance side whatever the scan side says,
    /// because the provenance gate denies the timer arm on its own; it
    /// splits by whether anything short of signing the root can move it:
    ///
    /// - a parent-gated blob constituent (config / layer blob whose only
    ///   clearance path is the parent manifest's cascade, ADR 0039)
    ///   counts as `held_parent_gated` — a structural hold that moves
    ///   only when roots get signed;
    /// - any other `Pending` candidate counts as
    ///   `skipped_provenance_pending` — it resolves per artifact, as its
    ///   own signature lands or its final verify decides.
    ///
    /// Only a provenance-cleared candidate with nothing in force for which
    /// no release authority is constructible counts as
    /// `skipped_no_scan_authority`
    /// — the backlog that drains once scanners catch up. A candidate the
    /// domain source-state guard refuses (already released, not in a
    /// releasable state) counts towards none of the four — it is not
    /// being held, it is no longer releasable.
    ///
    /// **Fail-closed release predicate (ADR 0007).**
    /// A timer release is authorized ONLY
    /// when the application layer can prove a release authority for the
    /// candidate:
    ///
    /// - a policy re-evaluation re-derived the latest scan's verdict,
    ///   found it no longer holds the artifact and returned it from a
    ///   scan-axis rejection to the hold, and nothing has rejected it
    ///   since ⇒ [`ReleaseAuthorization::PolicyReEvaluation`], OR
    /// - the artifact's latest `ScanCompleted` found nothing and
    ///   nothing has rejected it since ⇒
    ///   [`ReleaseAuthorization::ScanSucceeded`], OR
    /// - that scan found things and the verdict recorded beside it did
    ///   not block them ⇒ [`ReleaseAuthorization::ScanCleared`], OR
    /// - the scan observation stands and the resolved policy declares
    ///   `enforcement: record` ⇒
    ///   [`ReleaseAuthorization::ScanRecorded`], OR
    /// - the artifact has never been scanned at all AND the resolved
    ///   `ScanPolicy` has `scan_backends == []` (scanning explicitly
    ///   waived by operator policy) ⇒
    ///   [`ReleaseAuthorization::ScanWaived`].
    ///
    /// Listed in [`scan_axis_release_authority`]'s order. The last two
    /// no longer describe any artifact in common — a waiver authorizes
    /// nothing where a scan observation stands — so the token a release
    /// is audited under follows from the evidence alone, never from
    /// which arm a reader happened to put first.
    ///
    /// Otherwise **no authority is constructed and the artifact stays
    /// quarantined** — the candidate is skipped, the sweep continues.
    /// `quarantine_until <= now()` is the *caller's* candidacy filter
    /// and is never read here, so window expiry can never be a release
    /// authority. Consequence: a
    /// never-successfully-scanned, non-waived artifact can NEVER
    /// timer-release. Do NOT "fix" this by minting `ScanSucceeded`
    /// unconditionally — that re-opens the latent-Critical.
    #[tracing::instrument(skip(self))]
    pub async fn release_expired(
        &self,
        artifact_ids: Vec<Uuid>,
    ) -> AppResult<ReleaseExpiredSummary> {
        let actor = timer_actor();
        let mut summary = ReleaseExpiredSummary::default();

        for artifact_id in artifact_ids {
            let stream_id = StreamId::artifact(artifact_id);
            let correlation_id = Uuid::new_v4();

            // The candidate's artifact row, its complete event stream and
            // the version this sweep's append will carry — one
            // observation. The release-authority gate below is decided
            // from that stream, so a verdict committing between the two
            // would have been contained in a version read afterwards and
            // this append would not have conflicted with it.
            //
            // A stream that breached `STREAM_EVENT_CAP` cannot be read to
            // its tail, so no gate can be decided from it: skip this
            // candidate — it stays held, which is the fail-closed
            // answer — and keep sweeping, because one unreadable stream
            // must not stop every other candidate from releasing.
            // `error!`, not `warn!`: the artifact is frozen until an
            // operator intervenes, and nothing else in the system will
            // say so.
            let paired = match ArtifactAtVersion::load(
                &*self.artifacts,
                &*self.events,
                artifact_id,
                OverCapStream::Tolerate,
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(
                        artifact_id = %artifact_id,
                        error = %e,
                        "skipping: the candidate's artifact row and stream version \
                         could not be paired, so no release authority can be derived \
                         from them — artifact stays held at its current status"
                    );
                    continue;
                }
            };
            let expected_version = paired.expected_version();
            // Captured beside the version, from the same read, because
            // the pairing is consumed before the commit below.
            let stream_len = paired.stream_len();
            // Bound once, used by both gates below. An over-cap stream is
            // refused here — not at each use — because every gate in this
            // loop body is decided from these events, and the oldest
            // prefix of a breached stream is not an answer about any of
            // them.
            let persisted = match paired.evidence() {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(
                        artifact_id = %artifact_id,
                        error = %e,
                        "skipping: artifact stream cannot be read completely, so no \
                         release authority can be derived from it — artifact stays held \
                         at its current status and accepts no further lifecycle events"
                    );
                    continue;
                }
            };

            // Capture prior status BEFORE mutation.
            let prior_status = paired.artifact().quarantine_status;
            let repository_id = paired.artifact().repository_id;

            // The candidate's resolved policy, read ONCE and handed to
            // both release gates below. Both are pure functions of
            // (stream, policy) — the provenance leg reads
            // `provenance_mode`, the scan-axis ladder reads
            // `enforcement` and `scan_backends` — so a second read
            // could only ever return the same answer at the cost of
            // another `list_active`, and a policy committing between
            // the two reads would have the gates deciding one
            // candidate under two different policies. Mirrors the
            // inline fast path in `record_scan_result`, which resolves
            // one policy and feeds its verdict, its provenance leg and
            // its ladder from it.
            let policy =
                resolve_active_policy_for_repo(&*self.policy_projections, repository_id).await?;

            // Compute the provenance side of
            // the gate per candidate (ADR 0027), BEFORE the release-authority
            // guard below. `NotRequired` for Off/VerifyIfPresent; `Required`
            // → `Cleared` iff a `ProvenanceVerified` event exists, else
            // `Pending` (fail-closed — denies the timer arm). This
            // computation does not depend on release authority.
            let provenance = Self::provenance_clearance_for(persisted, policy.as_ref());

            // One walk over the candidate's complete stream: the scan
            // standing the authority gate reads, and the rejections in
            // force the domain's release reads below. Taken once so the
            // two cannot be decided from different derivations of the same
            // evidence.
            let evidence = scan_history::StreamEvidence::fold(persisted.iter().map(|e| &e.event));

            // Attribution of a hold by a rejection in force, ahead of the
            // provenance and scan-authority attribution (see this method's
            // "Skip attribution"). Asked of the same predicate the domain's
            // release applies below — the unattended answer, for the row's
            // own status — so the count can never disagree with the
            // refusal. Only for a status the timer releases from: a row
            // that left the hold since candidacy is the source-state
            // guard's refusal, which is counted nowhere.
            let held_by_rejection = matches!(
                prior_status,
                QuarantineStatus::Quarantined | QuarantineStatus::ScanIndeterminate
            ) && evidence
                .condemnations()
                .check_release(prior_status, false)
                .is_err();
            if held_by_rejection {
                summary.held_rejection_in_force = summary.held_rejection_in_force.saturating_add(1);
                let condemnations = evidence.condemnations();
                let unwaivable = condemnations.unwaivable_kinds();
                let exit = if unwaivable.is_empty() {
                    "a curator's waive releases it: every rejection in force is one the \
                     waive reaches"
                } else {
                    "none: no release lifts the unwaivable rejection in force, so it stays \
                     held until the artifact is deleted (corruption: re-ingest the \
                     restored blob)"
                };
                tracing::info!(
                    artifact_id = %artifact_id,
                    status = %prior_status,
                    in_force = ?condemnations.in_force_kinds(),
                    unwaivable = ?unwaivable,
                    exit,
                    "expiry: held by a rejection still in force on its stream — the timer \
                     lifts no rejection, so no tick releases this artifact"
                );
            }

            // S4 — terminal decision at window expiry (design §2 S4).
            //
            // Hoisted ahead of the release-authority guard: a candidate
            // whose release authority is not constructible must still
            // receive its terminal provenance decision — the two are
            // independent gates (ADR 0007 scan authority vs ADR 0027
            // provenance clearance), and the provenance side cannot be
            // allowed to depend on scan-authority constructibility.
            //
            // The candidates handed to this sweep are past the deadline
            // the adapter's candidacy filter computed for them — for a
            // waived `scan_indeterminate` row with no stored anchor, a
            // deadline measured from `created_at`, which is never later
            // than the anchor the domain would derive for it. A
            // `Required` + `Pending` candidate can neither release
            // (fail-closed — `Pending` denies the timer arm below) nor
            // stay held forever. Enqueue a FINAL `provenance-verify` for
            // it: `complete_provenance` either CLEARS a signature that
            // landed just before expiry or re-holds the candidate (an
            // unsigned artifact is held indefinitely — ADR 0039's
            // 2026-09-12 amendment, D1/D4). This is also the backstop if
            // the S3 signature-arrival enqueue was lost. It fires for a
            // waived `scan_indeterminate` candidate too, harmlessly:
            // `complete_provenance` reads no window, so a deadline taken
            // from the `created_at` fallback changes nothing it decides.
            //
            // The enqueue does NOT change the release decision — the
            // sweep still never releases a `Pending` candidate (the domain
            // predicate below refuses it). It is best-effort
            // (warn-and-continue) and idempotent per tick (guarded on an
            // already-in-flight `provenance-verify` job for this
            // artifact), so repeated ticks between the enqueue and the
            // worker running it do not pile up duplicate open rows.
            //
            // **Parent-gated blob constituents are skipped.** A config /
            // layer blob bound by a parent manifest can never carry an
            // attestation of its own (the OCI referrers `subject` is a
            // manifest descriptor; cosign signs manifest digests), so the
            // verify this would enqueue has exactly two reachable
            // outcomes, and BOTH leave the blob exactly where it was: the
            // unsigned HOLD, and — on a proxy scope whose upstream
            // referrer fetch errors — the indeterminate hold
            // `apply_fetch_failure` produces regardless of the descendant
            // flag. Every subsequent tick would re-enqueue the same
            // no-op forever. Neither is a backstop. The blob's terminal
            // state comes from its parent instead: the cascade clears it when
            // the parent verifies (ADR 0039), and if the parent goes away
            // (purge / manifest DELETE both sweep EVERY kind of the
            // source's edges) the predicate below stops firing on the very
            // next tick and the backstop resumes — so a blob whose parent
            // no longer exists still settles terminally.
            //
            // The skip set is deliberately narrower than what the hold
            // itself covers, and "held" is not what distinguishes these
            // rows: an absent attestation holds every shape (ADR 0039
            // D1/D3). What distinguishes them is whether a verify could
            // still change the outcome — an artifact an attestation
            // points at (`oci_subject`) or a child *manifest*
            // (`oci_index_member`) can still be cleared by one, so it
            // keeps the backstop.
            let provenance_pending = matches!(provenance, ProvenanceClearance::Pending);
            if provenance_pending {
                // INVARIANT: this lookup PROPAGATES its error, matching
                // the verdict-side resolve in
                // `ProvenanceOrchestrationUseCase::verify_artifact`.
                // Neither degraded default is safe here: `false` (assume
                // "not a parent-gated blob") re-creates the per-tick
                // enqueue flood this skip exists to remove, and `true`
                // (assume "skip") would suppress the backstop for a
                // candidate that may have no parent at all — the strand
                // direction. A failed read aborts this sweep tick before
                // any hold is counted for this candidate; the sweep is
                // re-driven on the next one.
                let refs = self
                    .content_references
                    .find_by_target(repository_id, &paired.artifact().sha256_checksum, None)
                    .await?;

                // Attribute the hold to the provenance side here, before
                // the authority check runs: the provenance gate denies
                // the timer arm on its own, so a `Pending` candidate is
                // held by provenance whatever the scan side would have
                // said. Counting it on the authority arm instead would
                // report a scanner backlog to an operator whose real
                // problem is an unverified signature — a different
                // remediation. The same edge set that decides the
                // enqueue also decides which provenance bucket the hold
                // belongs to, so the count can never disagree with the
                // reason: a parent-gated blob is a STRUCTURAL hold
                // (only the parent's cascade can lift it), everything
                // else is an actionable pending one.
                // A hold by a rejection in force has already claimed this
                // candidate; the enqueue decision below is the provenance
                // gate's own and is taken regardless.
                if is_parent_gated_blob_constituent(&refs) {
                    if !held_by_rejection {
                        summary.held_parent_gated = summary.held_parent_gated.saturating_add(1);
                    }
                    tracing::debug!(
                        artifact_id = %artifact_id,
                        "expiry backstop: parent-gated blob constituent; no verify enqueued \
                         (its clearance comes from the parent's cascade)"
                    );
                } else {
                    if !held_by_rejection {
                        summary.skipped_provenance_pending =
                            summary.skipped_provenance_pending.saturating_add(1);
                    }
                    self.enqueue_final_provenance_verify(artifact_id).await;
                }
            }

            // Construct the real release
            // authority, fail-closed (ADR 0007). No authority ⇒ skip; the
            // artifact stays held at its current status. quarantine_until is
            // candidacy-only and is never consulted here.
            let Some(authz) = Self::resolve_release_authority(&evidence, policy.as_ref()) else {
                // Counted only when nothing earlier claimed the candidate —
                // a rejection in force, or one of the two provenance
                // buckets — because the four counts are mutually exclusive
                // so their sum never double-counts one held artifact.
                if !held_by_rejection && !provenance_pending {
                    summary.skipped_no_scan_authority =
                        summary.skipped_no_scan_authority.saturating_add(1);
                }
                tracing::debug!(
                    artifact_id = %artifact_id,
                    status = %paired.artifact().quarantine_status,
                    "skipping: no release authority (no successful scan, scanning not waived)"
                );
                continue;
            };
            let authority_kind = release_authority_label(authz);

            let mut artifact = paired.into_artifact();
            // A candidate a re-evaluation moved into the hold without
            // lifting its condemnations is refused here: the timer is an
            // unattended authority and lifts no rejection in force.
            match artifact.release(
                ReleaseReason::Timer,
                authz,
                provenance,
                evidence.condemnations(),
            ) {
                Ok(event_payload) => {
                    // One `ArtifactReleased`, appended once per
                    // quarantine cycle by a sweep that runs on every
                    // tick — repeatable, so it carries the refusal. A
                    // candidate with no room left is skipped and the
                    // sweep continues, exactly as the pairing failure
                    // above is handled: one frozen artifact must not
                    // stop every other candidate from releasing, and
                    // `error!` because nothing else in the system will
                    // say the artifact is stuck.
                    if let Err(e) = refuse_append_past_cap(&stream_id, stream_len, 1) {
                        tracing::error!(
                            artifact_id = %artifact_id,
                            error = %e,
                            "skipping: the candidate's stream has no room for the \
                             ArtifactReleased this release would append — artifact stays \
                             held at its current status"
                        );
                        continue;
                    }
                    let score_delta =
                        RepoSecurityScoreProjector::compute_released_delta(prior_status);
                    self.lifecycle
                        .commit_transition_with_score(
                            &artifact,
                            AppendEvents {
                                stream_id,
                                expected_version,
                                events: vec![EventToAppend::new(DomainEvent::ArtifactReleased(
                                    event_payload,
                                ))],
                                correlation_id,
                                causation_id: None,
                                actor: actor.clone(),
                            },
                            None, // timer release does not overwrite ingest metadata
                            Some((repository_id, score_delta)),
                        )
                        .await?;
                    emit_release(values::REASON_TIMER);
                    summary.released.push(artifact_id);
                    // Security-relevant state change: `info!`
                    // with the resolved authority kind. Tracing-only;
                    // no new metric (the existing
                    // `hort_quarantine_released_total{reason=timer}`
                    // counter already covers the release count).
                    tracing::info!(
                        artifact_id = %artifact_id,
                        correlation_id = %correlation_id,
                        authority = authority_kind,
                        "released expired artifact"
                    );
                }
                Err(e) => {
                    // Authority was constructible but the domain refused:
                    // the candidate is not in a releasable state (e.g.
                    // already Released), or a rejection is still in force
                    // on its stream, which the timer does not lift. The
                    // second was counted and reported at `info!` above;
                    // this line is the refusal's own text, for a reader
                    // already at `debug`.
                    tracing::debug!(
                        artifact_id = %artifact_id,
                        status = %artifact.quarantine_status,
                        error = %e,
                        "skipping: the release predicate refused the candidate"
                    );
                }
            }
        }

        Ok(summary)
    }

    /// Enqueue a FINAL `provenance-verify` for an expired `Required` +
    /// `Pending` candidate (design §2 S4).
    ///
    /// Best-effort, non-gating: any failure logs `warn!` and the sweep
    /// continues. Idempotent per tick — if a `provenance-verify` job is
    /// already in-flight (`pending`/`running`) for this artifact, the
    /// enqueue is skipped so repeated sweep ticks between the enqueue and
    /// the worker running it do not pile up duplicate open rows
    /// (mechanism: [`JobsRepository::find_active_provenance_for_artifact`],
    /// mirroring the manual-rescan in-flight guard). `params.artifact_id`
    /// matches the shape the `provenance-verify` handler parses; the job
    /// runs with `window_open = false` (Item 2) because the candidate is
    /// past its deadline by construction (the sweep's candidacy filter).
    #[tracing::instrument(skip(self))]
    async fn enqueue_final_provenance_verify(&self, artifact_id: Uuid) {
        // Idempotency guard: skip if a verify is already in-flight for
        // this artifact.
        match self
            .jobs
            .find_active_provenance_for_artifact(artifact_id)
            .await
        {
            Ok(Some(existing)) => {
                tracing::debug!(
                    artifact_id = %artifact_id,
                    existing_job_id = %existing,
                    "expiry backstop: provenance-verify already in-flight; skipping re-enqueue"
                );
                return;
            }
            Ok(None) => {}
            Err(e) => {
                // A lookup failure is best-effort — warn and skip this
                // tick rather than risk a duplicate; the next sweep tick
                // re-drives it (the candidate stays Pending).
                tracing::warn!(
                    artifact_id = %artifact_id,
                    error = %e,
                    "expiry backstop: in-flight provenance-verify lookup failed; \
                     skipping re-enqueue this tick"
                );
                return;
            }
        }

        let params = serde_json::json!({ "artifact_id": artifact_id });
        match self
            .jobs
            .enqueue_task(
                PROVENANCE_VERIFY_KIND,
                &params,
                None, // actor_id: system-driven expiry backstop
                // Clearance-gating: this verify is the last thing between
                // a held artifact and a release decision, so the row says
                // so and the ordinal follows from it — preempting the
                // bulk ingest-time verify backlog, which is one row per
                // ingest.
                queue_priority(PROVENANCE_VERIFY_KIND, CLEARANCE_TRIGGER_SOURCE),
                CLEARANCE_TRIGGER_SOURCE,
                None, // no idempotency key — the in-flight guard above is the dedup
            )
            .await
        {
            Ok(outcome) => tracing::info!(
                artifact_id = %artifact_id,
                ?outcome,
                "expiry backstop: enqueued final provenance-verify (window_open=false) \
                 for Required + Pending candidate at deadline"
            ),
            Err(e) => tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "expiry backstop: final provenance-verify enqueue failed \
                 (best-effort — next sweep tick re-drives it)"
            ),
        }
    }

    /// Record a terminal scan failure: the scan job
    /// exhausted its retry budget with every backend errored, so the
    /// scanner could not decide. Transitions the artifact to the
    /// terminal `ScanIndeterminate` state (fail-closed) and appends the
    /// `ScanIndeterminate` event **atomically with the status
    /// transition** via the EXISTING
    /// [`ArtifactLifecyclePort::commit_transition_with_score`] — the
    /// same atomic-append method `record_scan_result` / `release_expired`
    /// use. No new or altered port signature.
    ///
    /// No actor parameter — uses [`system_actor`] internally: a
    /// fail-closed quarantine is a system-driven reaction, not an
    /// operator action (mirrors `record_scan_result`).
    ///
    /// **Idempotent skip.** When the artifact is already terminal
    /// (`ScanIndeterminate` / `Rejected` / `Released`),
    /// [`Artifact::fail_scan_indeterminate`] returns
    /// `Err(DomainError::Invariant)`; this is a *recoverable* "already
    /// terminal" skip — the method returns `Ok(())` and appends no
    /// duplicate event, mirroring the corruption path
    /// (`tombstone_from_corruption`). A non-`Invariant` domain error
    /// (e.g. an oversized scanner/reason failing the event invariant)
    /// propagates.
    ///
    /// **Fail-closed ordering (ADR 0007).** The artifact transition is
    /// committed here, *before* the orchestrator's
    /// `jobs.mark_failed(...)`. The caller
    /// (`scan_orchestration::record_outcome`) runs this step first so a
    /// crash between them leaves the job retryable rather than the
    /// artifact silently un-failed.
    #[tracing::instrument(skip(self, reason))]
    pub async fn record_scan_indeterminate(
        &self,
        artifact_id: Uuid,
        scanner: String,
        reason: String,
        attempts: u32,
    ) -> AppResult<()> {
        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();

        // Version paired with the load: `fail_scan_indeterminate`'s
        // already-terminal guard decides from the state this load
        // observed, so the append has to be ordered against the same
        // observation.
        let mut paired = ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Tolerate,
        )
        .await?;
        let expected_version = paired.expected_version();
        // One `ScanIndeterminate`. Repeatable: the state is terminal for
        // the scan axis but not for the stream — the curator's
        // reevaluate and the provenance-misrejection repair both return
        // the artifact to `Quarantined`, from where a later exhausted
        // scan reaches here again.
        refuse_append_past_cap(paired.stream_id(), paired.stream_len(), 1)?;
        let prior_status = paired.artifact().quarantine_status;
        let repository_id = paired.artifact().repository_id;

        let event_payload = match paired.artifact_mut().fail_scan_indeterminate(
            scanner.clone(),
            reason.clone(),
            attempts,
        ) {
            Ok(ev) => ev,
            // Already-terminal (ScanIndeterminate / Rejected / Released)
            // is an idempotent, recoverable skip — do not append a
            // duplicate event. Mirrors the corruption path's
            // already-rejected branch and the sweep's Err(_) skip arm.
            Err(DomainError::Invariant(msg)) => {
                tracing::debug!(
                    artifact_id = %artifact_id,
                    status = %paired.artifact().quarantine_status,
                    reason = %msg,
                    "skipping scan-indeterminate: artifact already terminal"
                );
                return Ok(());
            }
            // Any other domain error (e.g. oversized scanner/reason
            // failing the event invariant) is a real failure.
            Err(e) => return Err(AppError::Domain(e)),
        };

        // quarantined/none → scan_indeterminate score
        // delta (released/rejected buckets untouched).
        let score_delta =
            RepoSecurityScoreProjector::compute_scan_indeterminate_delta(prior_status);
        let artifact = paired.into_artifact();

        // Atomic: ScanIndeterminate event + the quarantine_status
        // transition (+ score) in one transaction via the EXISTING
        // port method — no new/altered port signature.
        self.lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![EventToAppend::new(DomainEvent::ScanIndeterminate(
                        event_payload,
                    ))],
                    correlation_id,
                    causation_id: None,
                    actor: system_actor(),
                },
                None, // fail-closed transition does not overwrite ingest metadata
                Some((repository_id, score_delta)),
            )
            .await?;

        // A fail-closed quarantine is a
        // security-relevant state change and an *expected* outcome, not
        // an ERROR (audit fact, not ERROR).
        // The dead-scanner `error!` stays at the orchestrator
        // (infra failure); this is the security-transition audit line.
        // No secret/credential material — scanner label + truncated
        // reason only.
        tracing::info!(
            artifact_id = %artifact_id,
            scanner = %scanner,
            attempts,
            reason = %truncate_reason(&reason),
            "artifact transitioned to scan_indeterminate (fail-closed)"
        );

        Ok(())
    }

    /// Put an artifact whose scan reached **no verdict for a condition
    /// that may clear** into the recoverable hold, and leave it there.
    ///
    /// The one caller is
    /// [`ScanOrchestrationUseCase::record_outcome`](crate::use_cases::scan_orchestration::ScanOrchestrationUseCase::record_outcome)'s
    /// `CompositionNotProduced` arm: the manifest's composition — its
    /// unit of filesystem assessment (ADR 0064 D1) — was never produced
    /// inside the job's attempt budget, because a store or an upstream
    /// did not answer.
    ///
    /// # Why this is not [`Self::record_scan_indeterminate`]
    ///
    /// Both withhold the artifact and neither mints release authority,
    /// so fail-closed is satisfied either way; what differs is how the
    /// hold lifts. `ScanIndeterminate` is the one withheld state with
    /// **no ADR 0039 hold-read exemption for any caller, including
    /// write-granted**, and no `Retry-After`. On a pull-through
    /// repository the client's own authenticated pull is one of the two
    /// things that drive the absent constituents into CAS — the other
    /// being hort's own acquisition on the next scan — so that state
    /// closes the half that does not wait on a sweep the chart ships
    /// disabled, and closes it for an operator holding `Write` as firmly
    /// as for an anonymous client. `Quarantined` withholds an ordinary
    /// client just as strictly, carries the exemption, advertises a
    /// `Retry-After`, and is re-asked by
    /// `RescanCandidatesRepository::select_stranded` (whose predicate is
    /// "quarantined, last scan job failed or absent" — and this run's row
    /// is `failed`). ADR 0065 D4: where both directions look restrictive,
    /// recoverability decides.
    ///
    /// # What it does per prior status
    ///
    /// - **`None`** — the permissive ingest default
    ///   (`quarantineDuration: 0`), where the artifact is downloadable
    ///   and has no window to fall back into. One `ArtifactQuarantined`
    ///   is appended and the status transitions, because leaving it alone
    ///   would serve an image whose filesystem nothing assessed. The
    ///   window anchor is **derived**, through the one assembly every
    ///   other hold path uses
    ///   ([`QuarantineAnchorResolver::derive_for_re_entry`]): the row's
    ///   own ingest instant is the unconditional candidate inside that
    ///   derivation, and ADR 0054's content-level evidence may move the
    ///   result earlier. Reading `created_at` here instead — which this
    ///   method used to do — was a second rule for deciding an anchor
    ///   sitting beside the first, and it anchored this population later
    ///   than the evidence warranted. The
    ///   deadline is not a release authority in any case: with no
    ///   `ScanCompleted` on the stream the timer release's fail-closed
    ///   predicate refuses however long ago the window elapsed.
    /// - **`Quarantined`** — already in the hold this method exists to
    ///   reach. Nothing is appended and nothing is written, exactly as
    ///   the retry-exhausted scanner-outage path leaves such an artifact:
    ///   a second `ArtifactQuarantined` would claim a transition that did
    ///   not happen.
    /// - **Terminal (`Released` / `Rejected` / `ScanIndeterminate`)** — a
    ///   recoverable skip. The artifact already carries a verdict (or an
    ///   earlier absent one), and a scan that reached none has no
    ///   standing to overwrite it; `Artifact::quarantine` refuses these
    ///   states by construction and this method does not ask it to.
    ///
    /// No actor parameter — [`system_actor`], because a hold taken for
    /// want of an assessment is a system-driven reaction and not an
    /// operator action (mirrors [`Self::record_scan_indeterminate`]).
    ///
    /// `reason` is the operator-visible text the job row already carries
    /// on `last_error`; it is logged here and deliberately not persisted
    /// on the event, because `ArtifactQuarantined` records a hold and not
    /// a verdict. The durable per-run record of *why* the composition was
    /// absent is the `composite_scan_observations` row the composite path
    /// writes on every run, including this one (ADR 0064 D2).
    #[tracing::instrument(skip(self, reason))]
    pub async fn hold_for_unproduced_composition(
        &self,
        artifact_id: Uuid,
        reason: String,
    ) -> AppResult<()> {
        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();

        // Version paired with the load: `Artifact::quarantine`'s
        // source-state guard — and the status check below it — decide
        // from the state this load observed, so the append has to be
        // ordered against the same observation.
        let mut paired = ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Refuse,
        )
        .await?;
        let expected_version = paired.expected_version();
        let prior_status = paired.artifact().quarantine_status;

        // Already held, or already carrying a verdict: nothing to write.
        // Asked before `Artifact::quarantine` rather than after, because
        // the three terminal states and `Quarantined` all reach the same
        // `Invariant` from that guard and only one of them is the
        // "already where this wanted it" case an operator should read in
        // the log.
        if prior_status != QuarantineStatus::None {
            tracing::debug!(
                artifact_id = %artifact_id,
                status = %prior_status,
                reason = %truncate_reason(&reason),
                "a scan that produced no composition leaves the artifact's existing \
                 state alone — it is already withheld, or already carries a verdict \
                 a verdict-less run may not overwrite"
            );
            return Ok(());
        }

        // One `ArtifactQuarantined`, and a repeatable one: the sweep or a
        // curator can release this artifact and a later exhausted
        // composite scan reaches here again, so the cap is checked at the
        // append rather than assumed away. `OverCapStream::Refuse` above
        // rejects a stream already past the cap; this rejects the append
        // that would take a stream sitting exactly on it past.
        refuse_append_past_cap(paired.stream_id(), paired.stream_len(), 1)?;
        let repository_id = paired.artifact().repository_id;
        // Composed with the artifact's stored window rather than read
        // raw, even though the status check above means there is none (a
        // `None`-status artifact carries no window — see
        // `quarantine_transitions::tests::no_transition_returns_an_artifact_to_the_none_status`
        // and the entity's `every_anchor_write_leaves_the_artifact_quarantined`).
        // The composed form is the one that cannot lengthen a window if
        // that invariant ever stops holding, and it costs nothing.
        let window_start = self
            .anchor_resolver
            .derive_for_re_entry(paired.artifact())
            .await
            .re_entry_anchor(paired.artifact().quarantine_window_start);
        let event_payload = paired.artifact_mut().quarantine(window_start)?;
        let artifact = paired.into_artifact();

        // none → quarantined: the same count bump every other entry into
        // the hold makes.
        let score_delta = RepoSecurityScoreProjector::compute_quarantined_delta();

        self.lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![EventToAppend::new(DomainEvent::ArtifactQuarantined(
                        event_payload,
                    ))],
                    correlation_id,
                    causation_id: None,
                    actor: system_actor(),
                },
                None, // a hold does not overwrite ingest metadata
                Some((repository_id, score_delta)),
            )
            .await?;

        // A withheld artifact is a security-relevant state change and an
        // expected outcome, not an error — the same posture
        // `record_scan_indeterminate`'s audit line takes.
        tracing::info!(
            artifact_id = %artifact_id,
            reason = %truncate_reason(&reason),
            "artifact quarantined: its composed image was never produced within the \
             scan's attempt budget, so no verdict exists to release it on \
             (fail-closed, recoverable)"
        );

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// QuarantineReleasePort
// ---------------------------------------------------------------------------

/// Bridge the application-layer `release_expired`
/// into the trait-only [`QuarantineReleaseSweepHandler`](crate::task_handlers::QuarantineReleaseSweepHandler).
///
/// The handler depends on
/// [`hort_domain::ports::quarantine_release::QuarantineReleasePort`]
/// (a one-method trait — keeps the handler crate-light and testable
/// without a full `QuarantineUseCase` composition); this impl is the
/// only production wiring. Non-domain `AppError` variants (event
/// store, repository) collapse to
/// [`DomainError::Invariant`](hort_domain::error::DomainError::Invariant)
/// so the handler's per-tick retry path treats them as transient.
/// `AppError::Domain` round-trips unwrapped — the `?`-friendly path
/// preserves the variant for the handler's `tracing::warn!` line.
impl hort_domain::ports::quarantine_release::QuarantineReleasePort for QuarantineUseCase {
    fn release_expired<'a>(
        &'a self,
        artifact_ids: Vec<Uuid>,
    ) -> hort_domain::ports::BoxFuture<'a, hort_domain::error::DomainResult<ReleaseExpiredSummary>>
    {
        Box::pin(async move {
            match QuarantineUseCase::release_expired(self, artifact_ids).await {
                Ok(summary) => Ok(summary),
                Err(AppError::Domain(de)) => Err(de),
                Err(other) => Err(DomainError::Invariant(format!(
                    "release_expired: non-domain failure surfaced through port: {other}"
                ))),
            }
        })
    }
}

/// Truncate an operator-readable scanner error for the audit log line.
/// Keeps the log bounded; the full reason is on the persisted
/// `ScanIndeterminate.reason` (capped by the event invariant). No
/// secret material is expected here — the input is the job's last
/// scanner error string.
fn truncate_reason(reason: &str) -> std::borrow::Cow<'_, str> {
    const MAX_LOG_REASON: usize = 256;
    if reason.len() <= MAX_LOG_REASON {
        std::borrow::Cow::Borrowed(reason)
    } else {
        let mut end = MAX_LOG_REASON;
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        std::borrow::Cow::Owned(format!("{}…", &reason[..end]))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;

    use crate::use_cases::STREAM_EVENT_CAP;

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::scan_policy::{
        ExclusionProjection, NegligibleAction, ProvenanceMode, ScanPolicyProjection,
        SeverityThreshold,
    };
    use hort_domain::events::{
        system_actor, Actor, DomainEvent, PersistedEvent, PolicyResult, PolicyScope, ReleaseReason,
        SeveritySummary, StreamId,
    };
    use hort_domain::ports::content_reference_index::ContentReference;
    use hort_domain::ports::event_store::ExpectedVersion;
    use hort_domain::ports::jobs_repository::TriggerSource;
    use hort_domain::types::ComponentRelation;
    use uuid::Uuid;

    use metrics::SharedString;
    use metrics_util::debugging::DebugValue;
    use metrics_util::{CompositeKey, MetricKind};

    use super::*;
    use crate::metrics::capture_metrics;
    use crate::use_cases::test_support::*;

    use crate::use_cases::test_support::MockArtifactLifecycle;

    /// The role every test below records a scan result under unless it is
    /// about ADR 0064 D2's role half: a row that is **not** a composition
    /// constituent, so no stored statement can be what produced the
    /// verdict being asserted.
    const TEST_SCAN_ROLE: CompositionRole = CompositionRole::Neither;

    // -- Metric helpers -------------------------------------------------------

    type MetricEntry = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<SharedString>,
        DebugValue,
    );

    // -- Use-case factory -----------------------------------------------------

    /// Tuple alias keeps the `make_use_case()` signature inside clippy's
    /// `type_complexity` budget without losing the per-mock handle access
    /// that every test relies on.
    type UseCaseFixture = (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
    );

    fn make_use_case() -> UseCaseFixture {
        let (uc, artifacts, events, lifecycle, repositories, projections, _content_refs) =
            make_use_case_with_content_refs();
        (uc, artifacts, events, lifecycle, repositories, projections)
    }

    /// Extended fixture exposing the
    /// `MockContentReferenceIndex` so the reject-sweep tests can
    /// assert on row deletion. Mirrors the ingest-path
    /// `make_use_case_with_content_refs` shape; existing tests keep
    /// the original 6-tuple via [`make_use_case`].
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_content_refs() -> (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockContentReferenceIndex>,
    ) {
        let (uc, artifacts, events, lifecycle, repositories, projections, content_references, _) =
            make_use_case_with_storage();
        (
            uc,
            artifacts,
            events,
            lifecycle,
            repositories,
            projections,
            content_references,
        )
    }

    /// Extension of the standard fixture
    /// that returns the [`MockStoragePort`] handle so tests can seed
    /// failure injection (`fail_next_put`) and assert that the use
    /// case surfaces the CAS write error before any event-store
    /// append happens.
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_storage() -> (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockContentReferenceIndex>,
        Arc<MockStoragePort>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let scan_findings = Arc::new(MockScanFindingsRepository::new());
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_scan_findings_repo(scan_findings.clone()),
        );
        let repositories = Arc::new(MockRepositoryRepository::new());
        let projections = Arc::new(MockPolicyProjectionRepository::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let storage = Arc::new(MockStoragePort::new());
        // M9 — the dedicated ScanFindingsRepository handle is gone;
        // the lifecycle mock owns the per-finding-row write via the
        // paired `commit_scan_result_with_score`. The scan_findings
        // mock is still wired into the lifecycle (see
        // `with_scan_result_paired_mocks`) so tests can assert on
        // `inserted_batches()`.
        let _ = scan_findings;
        let jobs = Arc::new(MockJobsRepository::new());
        let uc = QuarantineUseCase::new(
            artifacts.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            lifecycle.clone(),
            repositories.clone(),
            projections.clone(),
            content_references.clone(),
            storage.clone(),
            jobs,
            Arc::new(QuarantineAnchorResolver::new(
                artifacts.clone(),
                content_references.clone(),
                projections.clone(),
                Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            )),
        );
        (
            uc,
            artifacts,
            events,
            lifecycle,
            repositories,
            projections,
            content_references,
            storage,
        )
    }

    /// Fixture that also exposes the [`MockJobsRepository`] handle so the
    /// S4 expiry-backstop tests can assert on / seed `provenance-verify`
    /// enqueues. Builds the use case with the shared `jobs` mock wired
    /// (rather than routing through [`make_use_case_with_storage`], whose
    /// return tuple deliberately omits `jobs`).
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_jobs() -> (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
    ) {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs, _refs) =
            make_use_case_with_jobs_and_refs();
        (
            uc,
            artifacts,
            events,
            lifecycle,
            repositories,
            projections,
            jobs,
        )
    }

    /// [`make_use_case_with_jobs`] plus the
    /// [`MockContentReferenceIndex`] handle, so the expiry-backstop
    /// skip tests can seed the inbound edge set the S4 site reads (and
    /// arm a lookup failure on it).
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_jobs_and_refs() -> (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockContentReferenceIndex>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let scan_findings = Arc::new(MockScanFindingsRepository::new());
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_scan_findings_repo(scan_findings.clone()),
        );
        let repositories = Arc::new(MockRepositoryRepository::new());
        let projections = Arc::new(MockPolicyProjectionRepository::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let storage = Arc::new(MockStoragePort::new());
        let _ = scan_findings;
        let jobs = Arc::new(MockJobsRepository::new());
        let uc = QuarantineUseCase::new(
            artifacts.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            lifecycle.clone(),
            repositories.clone(),
            projections.clone(),
            content_references.clone(),
            storage.clone(),
            jobs.clone(),
            Arc::new(QuarantineAnchorResolver::new(
                artifacts.clone(),
                content_references.clone(),
                projections.clone(),
                Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            )),
        );
        (
            uc,
            artifacts,
            events,
            lifecycle,
            repositories,
            projections,
            jobs,
            content_references,
        )
    }

    /// Build a `Vec<Finding>` whose per-tier counts match the supplied
    /// [`SeveritySummary`]. Synthesises distinct CVE ids so the
    /// evaluator's exact-id matching is observable in
    /// test output. Negligible (which `Finding.severity` does not
    /// support — that enum is `SeverityThreshold`) is intentionally
    /// dropped: the pre-existing tests passed `negligible: 0` in
    /// every case, so the migration is lossless.
    fn findings_from_summary(severity: &SeveritySummary) -> Vec<Finding> {
        let mut out = Vec::new();
        for i in 0..severity.critical {
            out.push(Finding {
                purl: format!("pkg:npm/c-{i}@1"),
                vulnerability_id: format!("CVE-C-{i}"),
                severity: SeverityThreshold::Critical,
                cvss_score: None,
                title: "t".into(),
                fixed_versions: vec![],
                source_scanner: "trivy".into(),
                references: vec![],
                aliases: vec![],
                informational_class: None,
                severity_basis: hort_domain::types::SeverityBasis::Assessed,
                component_relation: ComponentRelation::NotEstablished,
                statement: hort_domain::types::FindingStatement::Unstated,
                advisory_published_at: None,
            });
        }
        for i in 0..severity.high {
            out.push(Finding {
                purl: format!("pkg:npm/h-{i}@1"),
                vulnerability_id: format!("CVE-H-{i}"),
                severity: SeverityThreshold::High,
                cvss_score: None,
                title: "t".into(),
                fixed_versions: vec![],
                source_scanner: "trivy".into(),
                references: vec![],
                aliases: vec![],
                informational_class: None,
                severity_basis: hort_domain::types::SeverityBasis::Assessed,
                component_relation: ComponentRelation::NotEstablished,
                statement: hort_domain::types::FindingStatement::Unstated,
                advisory_published_at: None,
            });
        }
        for i in 0..severity.medium {
            out.push(Finding {
                purl: format!("pkg:npm/m-{i}@1"),
                vulnerability_id: format!("CVE-M-{i}"),
                severity: SeverityThreshold::Medium,
                cvss_score: None,
                title: "t".into(),
                fixed_versions: vec![],
                source_scanner: "trivy".into(),
                references: vec![],
                aliases: vec![],
                informational_class: None,
                severity_basis: hort_domain::types::SeverityBasis::Assessed,
                component_relation: ComponentRelation::NotEstablished,
                statement: hort_domain::types::FindingStatement::Unstated,
                advisory_published_at: None,
            });
        }
        for i in 0..severity.low {
            out.push(Finding {
                purl: format!("pkg:npm/l-{i}@1"),
                vulnerability_id: format!("CVE-L-{i}"),
                severity: SeverityThreshold::Low,
                cvss_score: None,
                title: "t".into(),
                fixed_versions: vec![],
                source_scanner: "trivy".into(),
                references: vec![],
                aliases: vec![],
                informational_class: None,
                severity_basis: hort_domain::types::SeverityBasis::Assessed,
                component_relation: ComponentRelation::NotEstablished,
                statement: hort_domain::types::FindingStatement::Unstated,
                advisory_published_at: None,
            });
        }
        out
    }

    /// The advisory publication date has to reach the projection row or
    /// it never reaches the persisted column, and the retention
    /// finding-age anchor loses the only source that dates the
    /// vulnerability rather than our own scanning of it.
    #[test]
    fn scan_findings_rows_preserve_the_advisory_publication_date() {
        let mut findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 2,
            medium: 0,
            low: 0,
            negligible: 0,
        });
        let published = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("ts");
        findings[0].advisory_published_at = Some(published);
        findings[1].advisory_published_at = None;
        let rows = build_scan_findings_rows(&findings, Uuid::new_v4(), Uuid::new_v4(), Utc::now());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].advisory_published_at, Some(published));
        assert_eq!(
            rows[1].advisory_published_at, None,
            "an undated finding must not inherit a sibling's date, nor the \
             scan's own `detected_at`"
        );
    }

    #[test]
    fn scan_findings_rows_preserve_fixed_versions() {
        let mut findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        });
        findings[0].fixed_versions = vec!["1.2.3".into(), "2.0.0".into()];
        let rows = build_scan_findings_rows(&findings, Uuid::new_v4(), Uuid::new_v4(), Utc::now());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].fixed_versions, findings[0].fixed_versions);
    }

    /// Seed an artifact + its repository in one shot. The default
    /// repository's format is irrelevant for the v1 evaluator (the
    /// `coords.name` glob path doesn't depend on format) but it must
    /// exist so the repo lookup in `record_scan_result` succeeds.
    fn seed_artifact_with_repo(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        status: QuarantineStatus,
    ) -> Uuid {
        let artifact = sample_artifact(status);
        let mut repo = sample_repository();
        // Align the repository's id with the artifact's repository_id so
        // the use case's `repositories.find_by_id(artifact.repository_id)`
        // resolves the seeded row.
        repo.id = artifact.repository_id;
        let id = artifact.id;
        artifacts.insert(artifact);
        repositories.insert(repo);
        id
    }

    /// Seed an artifact stream whose tail carries a
    /// successful `ScanCompleted` (clean: zero findings, no blob — the
    /// invariant for a finding-free scan). `release_expired` reads
    /// the stream and, finding any `ScanCompleted`, constructs
    /// `ReleaseAuthorization::ScanSucceeded`. A position-0
    /// `ArtifactQuarantined` precedes it so `read_unpaired_append_version`
    /// resolves a non-`NoStream` version, mirroring a real lifecycle.
    fn seed_stream_with_scan_completed(events: &Arc<MockEventStore>, artifact_id: Uuid) {
        let stream_id = StreamId::artifact(artifact_id);
        let quarantined = dummy_persisted_event(&stream_id, artifact_id, 0);
        let scan_completed = PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: 1,
            global_position: 2,
            event: DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count: 0,
                severity_summary: SeveritySummary {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: None,
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        };
        events.set_stream(&stream_id, vec![quarantined, scan_completed]);
    }

    /// Build a `ScanCompleted` [`PersistedEvent`] at `position`
    /// carrying `severity` — a zero summary is the clean/successful
    /// shape, anything else is the dirty shape a rejecting scan ALSO
    /// emits (first in its batch, before the paired `ArtifactRejected`).
    /// Shared by the authority-derivation matrix tests below, which
    /// (unlike [`seed_stream_with_scan_completed`]) need full control
    /// over which events land at which position.
    ///
    /// **The per-tier counts are the input and `finding_count` is their
    /// sum**, which is what [`ScanCompleted::validate`] requires and
    /// what makes "three findings" and "three CRITICAL findings"
    /// different statements. This fixture used to take a bare count and
    /// set `critical: u32::from(count > 0)`: every non-zero call site
    /// therefore described a BLOCKING scan — so "findings present, none
    /// above the threshold" had no representation in the corpus at all
    /// — and the event it built claimed `finding_count: 3` over a
    /// one-finding summary, a `ScanCompleted` no producer in the system
    /// could ever append.
    fn scan_completed_event(
        artifact_id: Uuid,
        position: u64,
        severity: SeveritySummary,
    ) -> PersistedEvent {
        let stream_id = StreamId::artifact(artifact_id);
        // The sum, not a separately-supplied count: `ScanCompleted`
        // rejects any event where the two disagree, so deriving it is
        // what keeps this fixture inside the shapes production can
        // actually append.
        let finding_count = severity.critical
            + severity.high
            + severity.medium
            + severity.low
            + severity.negligible;
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id,
            stream_position: position,
            global_position: position + 1,
            event: DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count,
                severity_summary: severity,
                findings_blob: if finding_count > 0 {
                    Some("f".repeat(64).parse().unwrap())
                } else {
                    None
                },
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// Build an `ArtifactRejected{rejected_by: Scanner}`
    /// [`PersistedEvent`] at `position` — the event a dirty-verdict scan
    /// appends immediately after its own `ScanCompleted`.
    fn rejected_event(artifact_id: Uuid, position: u64) -> PersistedEvent {
        let stream_id = StreamId::artifact(artifact_id);
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id,
            stream_position: position,
            global_position: position + 1,
            event: DomainEvent::ArtifactRejected(hort_domain::events::ArtifactRejected {
                artifact_id,
                rejected_by: hort_domain::events::RejectionReason::Scanner,
                reason: "critical severity finding".into(),
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// The sweep's scan-axis answer for one stream, resolved the way
    /// [`QuarantineUseCase::release_expired`] resolves it: the active
    /// policy for the repository, then the ladder. Both inputs are
    /// stated here rather than hidden behind a method that reads the
    /// port, because the sweep no longer has one — its loop body
    /// resolves the policy once and feeds both release gates from it.
    async fn sweep_release_authority(
        projections: &Arc<MockPolicyProjectionRepository>,
        stream: &[PersistedEvent],
        repository_id: Uuid,
    ) -> Option<ReleaseAuthorization> {
        let policy = resolve_active_policy_for_repo(&**projections, repository_id)
            .await
            .expect("the mock projection repository resolves");
        QuarantineUseCase::resolve_release_authority(
            &scan_history::StreamEvidence::fold(stream.iter().map(|e| &e.event)),
            policy.as_ref(),
        )
    }

    /// Seed an active repo-scoped policy whose
    /// `scan_backends` is empty: the operator declared this repo
    /// un-scanned by design. `release_expired` resolves this policy and
    /// constructs `ReleaseAuthorization::ScanWaived` — for a candidate
    /// with no `ScanCompleted` on its stream. The waiver is half of
    /// that token's premise, never all of it, so a test that also seeds
    /// a scan is seeding a candidate this policy does NOT release.
    fn seed_scan_waived_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
    ) {
        let mut p = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        p.scan_backends = vec![];
        projections.insert(p);
    }

    /// Seed an active repo-scoped policy whose quarantine window is the
    /// **permissive zero** (`quarantine_duration_secs = 0`). Returned so
    /// a test can assert the premise it depends on rather than inherit it
    /// silently from [`projection`]'s defaults: permissive is an opt-in
    /// on the observation window only, and the tests that use this exist
    /// to pin that it changes nothing about the release gates.
    fn seed_permissive_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
    ) -> ScanPolicyProjection {
        let p = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        projections.insert(p.clone());
        p
    }

    /// Seed a repo-scoped policy in `enforcement: record` mode. Scanning
    /// stays ON (`scan_backends: ["trivy"]`) — `record` is orthogonal to
    /// the waiver.
    fn seed_record_enforcement_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
        threshold: SeverityThreshold,
    ) -> Uuid {
        let mut p = projection(PolicyScope::Repository(repository_id), threshold);
        p.enforcement = ScanEnforcement::Record;
        let policy_id = p.policy_id;
        projections.insert(p);
        policy_id
    }

    fn projection(scope: PolicyScope, threshold: SeverityThreshold) -> ScanPolicyProjection {
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("test-policy-{}", Uuid::new_v4()),
            scope,
            severity_threshold: threshold,
            quarantine_duration_secs: 0,
            require_approval: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: None,
            license_policy: serde_json::Value::Null,
            archived: false,
            scan_backends: vec!["trivy".to_string()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn exclusion_for(policy_id: Uuid, cve_id: &str) -> ExclusionProjection {
        ExclusionProjection {
            exclusion_id: Uuid::new_v4(),
            policy_id,
            cve_id: cve_id.to_string(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "test".into(),
            added_by_actor_id: None,
            expires_at: None,
        }
    }

    /// Assert the leading pair of a non-rejecting verdict's batch:
    /// `ScanCompleted` first, then the one `PolicyEvaluated(Pass)` the
    /// verdict produced. The two always ride the SAME append — a reader
    /// rebuilding the projection never sees a scan whose verdict has
    /// not landed. Returns whatever follows (the fast-path
    /// `ArtifactReleased`, when it fired) so the caller asserts its own
    /// tail; an empty slice means the verdict pair was the whole batch.
    ///
    /// Not for a RE-scan that delta-detected new findings: there an
    /// `ArtifactBecameVulnerable` is pushed between the two and the
    /// pair is no longer adjacent. Every caller below is a first scan.
    fn assert_passing_verdict_prefix(events: &[EventToAppend]) -> &[EventToAppend] {
        let shape = || {
            events
                .iter()
                .map(|e| e.event.event_type())
                .collect::<Vec<_>>()
        };
        assert!(
            events.len() >= 2,
            "expected at least ScanCompleted + PolicyEvaluated(Pass), got {:?}",
            shape()
        );
        assert!(
            matches!(&events[0].event, DomainEvent::ScanCompleted(_)),
            "ScanCompleted must be the batch's first event, got {:?}",
            shape()
        );
        let DomainEvent::PolicyEvaluated(p) = &events[1].event else {
            panic!(
                "a non-rejecting verdict appends its PolicyEvaluated beside the \
                 ScanCompleted it was reached on, got {:?}",
                shape()
            );
        };
        assert_eq!(
            p.result,
            PolicyResult::Pass,
            "a verdict that recorded no violations passed"
        );
        assert!(
            p.violations.is_empty(),
            "a passing verdict records no violations"
        );
        &events[2..]
    }

    // -- Tests ----------------------------------------------------------------

    /// issue #90 facet 2, AMENDED BY issue #108 (H2b) — the scan-path
    /// mirror of
    /// `provenance_verdict_commit_does_not_clobber_concurrently_written_status_or_anchor`
    /// in `provenance_orchestration_tests.rs`.
    ///
    /// **This test previously asserted the opposite of what it asserts
    /// now, and the flip is the point.** As written for #90 it ended with
    /// "the verdict's own status change must land" — codifying the status
    /// clobber as the contract, protecting only `quarantine_window_start`.
    /// #90 scoped the write to the status column, hardening every OTHER
    /// column against the stale snapshot but leaving the
    /// security-load-bearing one written unconditionally from it. The
    /// scenario is now oriented the way the real defect runs: the
    /// concurrent writer commits `Rejected`, and the stale scan verdict is
    /// a CLEAN mid-window scan, which leaves the status `Quarantined` —
    /// exactly equal to what it loaded. Under skip-unchanged that is no
    /// status write at all, so the concurrent `Rejected` survives. The #90
    /// anchor-survival assertion is kept verbatim alongside it.
    #[tokio::test]
    async fn scan_verdict_commit_does_not_clobber_concurrently_written_status_or_anchor() {
        let (_uc, artifacts, _events, lifecycle, _repositories, _projections) = make_use_case();

        let artifact_id =
            seed_artifact_with_repo(&artifacts, &_repositories, QuarantineStatus::Quarantined);

        // A STALE in-memory snapshot — as if `record_scan_result` loaded
        // the artifact BEFORE the concurrent verdict below landed:
        // `Quarantined`, no anchor yet.
        let mut stale = artifacts.get(artifact_id).unwrap();
        stale.quarantine_status = QuarantineStatus::Quarantined;
        stale.quarantine_window_start = None;
        // What the scan path loaded — the guard the conditional write
        // keys on (`record_scan_result` captures exactly this, before the
        // domain transition mutates the artifact).
        let prior_status = stale.quarantine_status;

        // The concurrent verdict commits `Rejected` AND sets the anchor —
        // AFTER the stale snapshot above was captured.
        let anchor = Utc::now();
        let mut current = artifacts.get(artifact_id).unwrap();
        current.quarantine_status = QuarantineStatus::Rejected;
        current.quarantine_window_start = Some(anchor);
        artifacts.insert(current);

        // The (stale) scan-verdict commit now runs with a CLEAN result
        // mid-window: `ScanCompleted{finding_count: 0}` and the artifact
        // stays `Quarantined` (the timer, not this scan, releases it), so
        // the status is unchanged from `prior_status`.
        let event = DomainEvent::ScanCompleted(ScanCompleted {
            artifact_id,
            scanner: "trivy".to_string(),
            finding_count: 0,
            severity_summary: SeveritySummary {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            findings_blob: None,
            findings_blob_retained: None,
            assessment: ScanAssessment::Analysed,
        });
        lifecycle
            .commit_scan_result_with_score(
                &stale,
                AppendEvents {
                    stream_id: StreamId::artifact(artifact_id),
                    expected_version: ExpectedVersion::Any,
                    events: vec![EventToAppend::new(event)],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: system_actor(),
                },
                &[],
                Utc::now(),
                None,
                None,
                prior_status,
            )
            .await
            .expect("commit_scan_result_with_score");

        let saved = artifacts.get(artifact_id).unwrap();
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Rejected,
            "issue #108: the concurrently-committed Rejected must SURVIVE — a clean mid-window \
             scan leaves the status unchanged from what it loaded, so it must write no status \
             at all. Reverting it to Quarantined here is the resurrect-then-timer-release defect."
        );
        assert_eq!(
            saved.quarantine_window_start,
            Some(anchor),
            "the concurrently-committed anchor must survive — a column-scoped verdict commit \
             must not clobber it with the stale snapshot's None"
        );
    }

    /// issue #108 H2b, the OTHER arm on the scan path — when the scan
    /// verdict DOES change the status (a dirty scan rejecting) and the
    /// persisted row has meanwhile moved off the loaded status, the
    /// conditional write must fail `Conflict` rather than overwrite.
    /// Mirrors `provenance_verdict_commit_conflicts_when_status_moved_under_it`.
    #[tokio::test]
    async fn scan_verdict_commit_conflicts_when_status_moved_under_it() {
        let (_uc, artifacts, _events, lifecycle, _repositories, _projections) = make_use_case();

        let artifact_id =
            seed_artifact_with_repo(&artifacts, &_repositories, QuarantineStatus::Quarantined);

        let mut stale = artifacts.get(artifact_id).unwrap();
        stale.quarantine_status = QuarantineStatus::Quarantined;
        let prior_status = stale.quarantine_status;

        // Concurrent writer moves the row off `prior_status`.
        let mut current = artifacts.get(artifact_id).unwrap();
        current.quarantine_status = QuarantineStatus::Released;
        artifacts.insert(current);

        // The stale verdict decides `Rejected` — a real status CHANGE, so
        // skip-unchanged does not apply and the conditional write fires.
        stale.quarantine_status = QuarantineStatus::Rejected;
        let event = DomainEvent::ScanCompleted(ScanCompleted {
            artifact_id,
            scanner: "trivy".to_string(),
            finding_count: 1,
            severity_summary: SeveritySummary {
                critical: 1,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            // A findings blob because the count is non-zero:
            // `ScanCompleted::validate` requires the pair, so without it
            // this is an event no scan path can produce and the commit
            // would be refused before it ever reached the conditional
            // status write this test is about.
            findings_blob: Some(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()
                    .expect("static valid SHA-256 hex"),
            ),
            findings_blob_retained: None,
            assessment: ScanAssessment::Analysed,
        });
        let err = lifecycle
            .commit_scan_result_with_score(
                &stale,
                AppendEvents {
                    stream_id: StreamId::artifact(artifact_id),
                    expected_version: ExpectedVersion::Any,
                    events: vec![EventToAppend::new(event)],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: system_actor(),
                },
                &[],
                Utc::now(),
                None,
                None,
                prior_status,
            )
            .await
            .expect_err("a status that moved under the verdict must Conflict, not be overwritten");
        assert!(
            matches!(err, DomainError::Conflict(_)),
            "expected Conflict (distinct from NotFound, which stays reserved for an absent id); \
             got {err:?}"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released,
            "the concurrent writer's status must be left exactly as it was"
        );
    }

    #[tokio::test]
    async fn quarantine_artifact_success() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);

        let window_start = Utc::now() - chrono::Duration::hours(24);
        uc.quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap();

        // Atomic commit_transition should have been called (not separate append + save)
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );
        assert_eq!(saved_artifact.quarantine_window_start, Some(window_start));
        assert_eq!(batch.events.len(), 1);
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ArtifactQuarantined(_)
        ));
    }

    #[tokio::test]
    async fn quarantine_artifact_already_quarantined_fails() {
        let (uc, artifacts, _events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let window_start = Utc::now() - chrono::Duration::hours(24);
        let err = uc
            .quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cannot quarantine"));
    }

    #[tokio::test]
    async fn quarantine_artifact_stream_cap_rejects() {
        let (uc, artifacts, events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let stream_id = StreamId::artifact(artifact_id);

        // Populate stream with one event past the cap
        let dummy_events: Vec<_> = (0..STREAM_EVENT_CAP + 1)
            .map(|i| dummy_persisted_event(&stream_id, artifact_id, i))
            .collect();
        events.set_stream(&stream_id, dummy_events);

        let window_start = Utc::now() - chrono::Duration::hours(24);
        let err = uc
            .quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap_err();
        let AppError::Domain(DomainError::InvalidState(msg)) = &err else {
            panic!("expected the over-cap refusal (InvalidState, 409), got {err:?}");
        };
        assert!(msg.contains(&format!("exceeds the {STREAM_EVENT_CAP}-event cap")));
    }

    #[tokio::test]
    async fn quarantine_artifact_existing_stream_uses_exact() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let stream_id = StreamId::artifact(artifact_id);

        // Stream has 2 events at positions 0 and 1
        let dummy_events: Vec<_> = (0..2)
            .map(|i| dummy_persisted_event(&stream_id, artifact_id, i))
            .collect();
        events.set_stream(&stream_id, dummy_events);

        let window_start = Utc::now() - chrono::Duration::hours(24);
        uc.quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].1.expected_version, ExpectedVersion::Exact(1));
    }

    #[tokio::test]
    async fn quarantine_artifact_generates_fresh_correlation_id() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);

        let window_start = Utc::now() - chrono::Duration::hours(24);
        uc.quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert!(!transitions[0].1.correlation_id.is_nil());
    }

    // -- record_scan_result tests --------------------------------------------

    /// #46 Item 2 acceptance #3: a referenced-tree descendant whose
    /// window has already collapsed to zero (`quarantine_window_start`
    /// backdated by a full `quarantineDuration`, exactly what the
    /// `IngestUseCase` target-check produces) still rejects on a dirty
    /// scan — fail-closed intact. The `ScanOutcome::Reject` branch never
    /// reads `quarantine_window_start` / the event-driven fast-path at
    /// all (it is a structurally separate branch from
    /// `ScanOutcome::Clean`'s fast-path release), so an already-elapsed
    /// window must NOT be mistaken for a release authority — the
    /// artifact still needs `reject_from_scan` to run its own course.
    #[tokio::test]
    async fn record_scan_result_zero_window_descendant_with_findings_still_rejects() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();

        let mut artifact = sample_artifact(QuarantineStatus::Quarantined);
        // Backdate the anchor by a full default-policy duration (24h) —
        // the exact shape `IngestUseCase`'s referenced-tree-descendant
        // target-check produces: `anchor + duration == ingested_at`,
        // i.e. the window has already elapsed at scan time.
        artifact.quarantine_window_start =
            Some(Utc::now() - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs()));
        let artifact_id = artifact.id;
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        artifacts.insert(artifact);
        repositories.insert(repo);

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        assert!(matches!(
            &batch.events[1].event,
            DomainEvent::PolicyEvaluated(_)
        ));
        assert!(
            matches!(&batch.events[2].event, DomainEvent::ArtifactRejected(_)),
            "an already-elapsed window must not substitute for a release authority: \
             a dirty scan on a zero-window descendant must still reject"
        );
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Rejected,
            "fail-closed intact: findings reject a zero-window descendant exactly \
             like a full-window artifact — no ArtifactReleased anywhere in the batch"
        );
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))),
            "no unscanned/timer-only release: the batch must carry no ArtifactReleased event"
        );
    }

    // -----------------------------------------------------------------
    // An automatic release is re-blockable; an explicit one is not.
    //
    // The scan axis may re-block an artifact the TIMER (or a policy
    // re-evaluation) released, and may never re-block one an Admin or
    // Curator released on purpose. `record_scan_result` resolves who
    // released the artifact from the same paired stream its append is
    // versioned against; `Artifact::reject_from_scan` applies the rule.
    // -----------------------------------------------------------------

    /// Build an `ArtifactReleased` [`PersistedEvent`] at `position`,
    /// honouring the event's variant invariant (an operator release
    /// carries attribution; a system-driven one must not).
    fn released_event(artifact_id: Uuid, position: u64, reason: ReleaseReason) -> PersistedEvent {
        let operator = matches!(reason, ReleaseReason::Admin | ReleaseReason::Curator);
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: StreamId::artifact(artifact_id),
            stream_position: position,
            global_position: position + 1,
            event: DomainEvent::ArtifactReleased(hort_domain::events::ArtifactReleased {
                artifact_id,
                released_by: reason,
                released_by_user_id: operator.then(Uuid::new_v4),
                justification: operator.then(|| "operator override".to_string()),
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// Seed a `Released` artifact + its repo + an enforcing repo-scoped
    /// policy (threshold `High`, so a single CRITICAL finding breaches
    /// it), and a stream whose tail is the `ArtifactReleased{reason}`
    /// that put it there. The shape every artifact in a released
    /// population has.
    fn seed_released_artifact(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        projections: &Arc<MockPolicyProjectionRepository>,
        events: &Arc<MockEventStore>,
        reason: ReleaseReason,
    ) -> Uuid {
        let artifact_id =
            seed_artifact_with_repo(artifacts, repositories, QuarantineStatus::Released);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                released_event(artifact_id, 1, reason),
            ],
        );
        artifact_id
    }

    /// One CRITICAL finding — over the seeded `High` threshold.
    fn one_critical_finding() -> Vec<Finding> {
        findings_from_summary(&SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        })
    }

    /// Acceptance: a `Timer`-released artifact whose next scan breaches
    /// the threshold is BLOCKED. Nobody reviewed this artifact — the
    /// window merely elapsed — so the first blocking verdict reached on
    /// it is the first judgement anyone has made, and it stands.
    #[tokio::test]
    async fn record_scan_result_re_blocks_a_timer_released_artifact() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_released_artifact(
            &artifacts,
            &repositories,
            &projections,
            &events,
            ReleaseReason::Timer,
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Rejected,
            "a timer-released artifact must be re-blocked by an over-threshold verdict"
        );
        assert_eq!(
            saved_artifact.rejection_reason,
            Some(hort_domain::events::RejectionReason::Scanner)
        );
        let rejected = batch
            .events
            .iter()
            .find_map(|e| match &e.event {
                DomainEvent::ArtifactRejected(r) => Some(r),
                _ => None,
            })
            .expect("the re-block must append the scan axis's own ArtifactRejected");
        assert_eq!(
            rejected.rejected_by,
            hort_domain::events::RejectionReason::Scanner,
            "the re-block is a scan-axis rejection, carrying the scanner reason"
        );
        assert!(
            !rejected.reason.is_empty(),
            "the event must carry the violation message the verdict produced"
        );
    }

    /// Acceptance: a `PolicyReEvaluation`-released artifact is blocked.
    /// The deliberate reading — the pass re-judged the artifact under
    /// the evidence of its day, it did not absolve it.
    #[tokio::test]
    async fn record_scan_result_re_blocks_a_policy_reevaluation_released_artifact() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_released_artifact(
            &artifacts,
            &repositories,
            &projections,
            &events,
            ReleaseReason::PolicyReEvaluation,
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Rejected);
        assert!(batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))));
    }

    /// Acceptance: an `Admin`-released artifact is NOT blocked by the
    /// same scan — the explicit operator decision outweighs the verdict.
    /// The fresh evidence is still recorded: the `ScanCompleted` and the
    /// `PolicyEvaluated(Fail)` commit exactly as on a reject, and only
    /// the transition is withheld.
    #[tokio::test]
    async fn record_scan_result_does_not_re_block_an_artifact_released_by_admin() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_released_artifact(
            &artifacts,
            &repositories,
            &projections,
            &events,
            ReleaseReason::Admin,
        );

        let rejects = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                one_critical_finding(),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();

        assert!(
            rejects,
            "the blocking verdict remains a rejecting scan decision"
        );

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Released,
            "an explicit admin release outweighs every later scan verdict"
        );
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))),
            "no ArtifactRejected may be appended for a protected artifact"
        );
        // The evidence is recorded regardless — the verdict is withheld,
        // not the scan result.
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event else {
            panic!("expected PolicyEvaluated as the second event");
        };
        assert_eq!(p.result, PolicyResult::Fail);
        assert!(!p.violations.is_empty());
    }

    /// Acceptance: a `Curator`-released artifact is NOT blocked either —
    /// `Permission::Curate` is the other explicit human release.
    #[tokio::test]
    async fn record_scan_result_does_not_re_block_a_curator_released_artifact() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_released_artifact(
            &artifacts,
            &repositories,
            &projections,
            &events,
            ReleaseReason::Curator,
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Released);
        assert!(!batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))));
    }

    /// A `Released` artifact whose stream carries NO `ArtifactReleased`
    /// records no operator decision to honour, so the verdict blocks it.
    /// (The release-side mirror of D6's illegal state; blocking is also
    /// the fail-closed direction on a serving gate.)
    #[tokio::test]
    async fn record_scan_result_re_blocks_a_released_artifact_with_no_release_event() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Released);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![dummy_persisted_event(&stream_id, artifact_id, 0)],
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let (saved_artifact, batch, _metadata) = &lifecycle.committed_transitions()[0];
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Rejected);
        assert!(batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))));
    }

    /// The protection follows the LATEST release: an artifact the timer
    /// released, a curation rule re-blocked and an admin then released
    /// again is protected by the admin's decision.
    #[tokio::test]
    async fn record_scan_result_honours_the_latest_release_not_the_first() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Released);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                released_event(artifact_id, 1, ReleaseReason::Timer),
                rejected_event(artifact_id, 2),
                released_event(artifact_id, 3, ReleaseReason::Admin),
            ],
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let (saved_artifact, batch, _metadata) = &lifecycle.committed_transitions()[0];
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Released,
            "the admin release that came after the timer release is the one that governs"
        );
        assert!(!batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))));
    }

    /// A `Rejected` artifact is still refused whatever its stream says
    /// about an earlier automatic release: the state row forbids it, the
    /// fresh findings are recorded, and no duplicate `ArtifactRejected`
    /// is appended.
    #[tokio::test]
    async fn record_scan_result_still_refuses_an_already_rejected_artifact() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Rejected);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                released_event(artifact_id, 1, ReleaseReason::Timer),
                rejected_event(artifact_id, 2),
            ],
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            one_critical_finding(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let (saved_artifact, batch, _metadata) = &lifecycle.committed_transitions()[0];
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Rejected);
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))),
            "an already-terminal re-scan records the findings and skips the duplicate reject"
        );
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
    }

    // -----------------------------------------------------------------
    // `enforcement: record` — the scan-result path.
    //
    // Same evidence, same verdict, same audit event; only the
    // `ArtifactRejected` transition is withheld.
    // -----------------------------------------------------------------

    /// Under `enforcement: record` an over-threshold verdict appends
    /// `ScanCompleted` + `PolicyEvaluated(Fail, violations)` and NO
    /// `ArtifactRejected`; the artifact's quarantine status is untouched.
    /// The window here is still open, so nothing releases either — this
    /// isolates "the verdict does not transition the artifact".
    #[tokio::test]
    async fn record_scan_result_record_enforcement_records_without_rejecting() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(PolicyScope::Repository(repo_id), SeverityThreshold::High);
        policy.enforcement = ScanEnforcement::Record;
        // A live observation window, so the inline release cannot fire
        // and the only thing under test is the verdict's (non-)effect.
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            batch.events.len(),
            2,
            "expected ScanCompleted + PolicyEvaluated only, got {:?}",
            batch.events.iter().map(|e| &e.event).collect::<Vec<_>>()
        );
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event else {
            panic!("expected PolicyEvaluated as the second event");
        };
        // The verdict is audited identically to a reject: same policy
        // attribution, same Fail result, same violations.
        assert_eq!(p.policy_id, policy_id);
        assert_eq!(p.result, PolicyResult::Fail);
        assert!(!p.violations.is_empty());
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))),
            "enforcement:record must never emit ArtifactRejected"
        );
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Quarantined,
            "the artifact's status must be untouched by a recorded verdict"
        );
    }

    /// An over-cap stream refuses the whole call. Every answer
    /// `record_scan_result` derives from the artifact's stream — the
    /// prior-scan baseline for the clean → vulnerable delta, the ingest
    /// source, the provenance leg of the inline release gate — comes off
    /// the paired evidence, and the oldest prefix of a breached stream is
    /// an answer about none of them. Nothing is committed.
    #[tokio::test]
    async fn record_scan_result_refuses_a_stream_past_the_event_cap() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            filler_events(&stream_id, artifact_id, 0..STREAM_EVENT_CAP + 1),
        );

        let err = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                Vec::new(),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap_err();

        assert!(
            err.to_string()
                .contains(&format!("{STREAM_EVENT_CAP}-event cap")),
            "the refusal must name the cap it is enforcing; got {err}"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no scan result is committed from evidence that cannot be read to its tail"
        );
    }

    #[tokio::test]
    async fn unchanged_findings_do_not_spend_stream_events_but_refresh_scan_projections() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy);
        let stream_id = StreamId::artifact(artifact_id);
        let findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 2,
            medium: 0,
            low: 0,
            negligible: 0,
        });

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let first = lifecycle.committed_transitions()[0].1.clone();
        assert_eq!(first.events.len(), 2);
        let before = events.stream_snapshot(&stream_id).len();

        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.into_iter().rev().collect(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let commits = lifecycle.committed_transitions();
        assert!(commits[1].1.events.is_empty());
        assert_eq!(events.stream_snapshot(&stream_id).len(), before);
        let scans = lifecycle.scan_result_commits();
        assert_eq!(scans.len(), 2);
        assert_eq!(scans[0].1.len(), 2);
        assert_eq!(scans[1].1.len(), 2);
        assert!(scans[1].0 > scans[0].0);
        assert_eq!(lifecycle.last_scan_at_writes().len(), 2);
    }

    #[tokio::test]
    async fn policy_only_rejection_appends_scan_and_justifying_verdict() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy.clone());
        let stream_id = StreamId::artifact(artifact_id);
        let findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        });

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let first = lifecycle.committed_transitions()[0].1.clone();
        assert_eq!(events.stream_snapshot(&stream_id).len(), 2);
        let DomainEvent::PolicyEvaluated(previous) = &first.events[1].event else {
            panic!("first scan must carry its policy verdict");
        };
        assert_eq!(previous.result, PolicyResult::Pass);

        policy.severity_threshold = SeverityThreshold::High;
        projections.insert(policy);
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let second = lifecycle.committed_transitions()[1].1.clone();
        assert_eq!(second.events.len(), 3);
        assert!(matches!(
            second.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(verdict) = &second.events[1].event else {
            panic!("policy-only rejection must carry its structured verdict");
        };
        assert_eq!(verdict.policy_id, policy_id);
        assert_eq!(verdict.result, PolicyResult::Fail);
        assert!(!verdict.violations.is_empty());
        assert!(matches!(
            second.events[2].event,
            DomainEvent::ArtifactRejected(_)
        ));
        assert_eq!(events.stream_snapshot(&stream_id).len(), 5);
    }

    #[tokio::test]
    async fn changed_policy_id_alone_appends_a_new_scan_verdict_pair() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy.clone());
        let stream_id = StreamId::artifact(artifact_id);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        policy.archived = true;
        projections.insert(policy.clone());
        policy.policy_id = Uuid::new_v4();
        policy.name = format!("replacement-{}", policy.policy_id);
        policy.archived = false;
        let replacement_id = policy.policy_id;
        projections.insert(policy);
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let second = lifecycle.committed_transitions()[1].1.clone();
        assert_eq!(second.events.len(), 2);
        assert!(matches!(
            second.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(verdict) = &second.events[1].event else {
            panic!("replacement policy must be recorded beside the scan");
        };
        assert_eq!(verdict.policy_id, replacement_id);
        assert_eq!(verdict.result, PolicyResult::Pass);
        assert!(verdict.violations.is_empty());
        assert_eq!(events.stream_snapshot(&stream_id).len(), 4);
    }

    #[tokio::test]
    async fn changed_policy_violations_alone_append_a_new_scan_verdict_pair() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        projections.insert(policy.clone());
        let stream_id = StreamId::artifact(artifact_id);
        let findings = findings_from_summary(&SeveritySummary {
            critical: 1,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        });

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let first = lifecycle.committed_transitions()[0].1.clone();
        let DomainEvent::PolicyEvaluated(previous) = &first.events[1].event else {
            panic!("first scan must carry its policy verdict");
        };
        assert_eq!(previous.result, PolicyResult::Fail);

        policy.severity_threshold = SeverityThreshold::High;
        projections.insert(policy);
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let second = lifecycle.committed_transitions()[1].1.clone();
        assert_eq!(second.events.len(), 2);
        assert!(matches!(
            second.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(verdict) = &second.events[1].event else {
            panic!("changed violations must be recorded beside the scan");
        };
        assert_eq!(verdict.result, PolicyResult::Fail);
        assert_eq!(verdict.policy_id, previous.policy_id);
        assert_ne!(verdict.violations, previous.violations);
        assert_eq!(events.stream_snapshot(&stream_id).len(), 5);
    }

    #[tokio::test]
    async fn changed_findings_with_the_same_summary_append_a_scan_verdict() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy);
        let stream_id = StreamId::artifact(artifact_id);
        let mut findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        });

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let first = lifecycle.committed_transitions()[0].1.clone();
        let before = events.stream_snapshot(&stream_id).len();
        findings[0].vulnerability_id = "CVE-DIFFERENT".into();

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let second = &lifecycle.committed_transitions()[1].1;
        assert!(matches!(
            second.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        assert_eq!(second.events.len(), 3);
        assert_eq!(before + second.events.len(), 5);
        let DomainEvent::ScanCompleted(previous) = &first.events[0].event else {
            unreachable!()
        };
        let DomainEvent::ScanCompleted(current) = &second.events[0].event else {
            unreachable!()
        };
        assert_eq!(previous.severity_summary, current.severity_summary);
        assert_ne!(previous.findings_blob, current.findings_blob);
    }

    #[tokio::test]
    async fn scan_refuses_before_its_batch_breaches_the_event_cap() {
        for initial_len in [STREAM_EVENT_CAP - 1, STREAM_EVENT_CAP] {
            let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
            let artifact_id =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
            let mut policy = projection(
                PolicyScope::Repository(repo_id),
                SeverityThreshold::Critical,
            );
            policy.quarantine_duration_secs = 24 * 3600;
            projections.insert(policy);
            let stream_id = StreamId::artifact(artifact_id);
            events.set_stream(
                &stream_id,
                filler_events(&stream_id, artifact_id, 0..initial_len),
            );

            let err = uc
                .record_scan_result(
                    artifact_id,
                    "trivy".into(),
                    Vec::new(),
                    ScanAssessment::Analysed,
                    TEST_SCAN_ROLE,
                    None,
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains(&stream_id.to_string()));
            assert!(err
                .to_string()
                .contains(&format!("{STREAM_EVENT_CAP}-event cap")));
            assert!(lifecycle.committed_transitions().is_empty());
            assert_eq!(events.stream_snapshot(&stream_id).len() as u64, initial_len);
        }
    }

    /// The quarantine transition refuses before its own event crosses
    /// the cap. `OverCapStream::Refuse` on the pairing covers a stream
    /// already past; this is the boundary case it admits, where the
    /// version check would have succeeded and left the stream frozen.
    #[tokio::test]
    async fn quarantine_artifact_refuses_before_its_event_crosses_the_cap() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            filler_events(&stream_id, artifact_id, 0..STREAM_EVENT_CAP),
        );

        let err = uc
            .quarantine_artifact(artifact_id, Utc::now(), system_actor())
            .await
            .unwrap_err();

        assert!(err.to_string().contains(&stream_id.to_string()));
        assert!(err
            .to_string()
            .contains(&format!("{STREAM_EVENT_CAP}-event cap")));
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "nothing is committed once the refusal fires"
        );
    }

    /// One short of the cap there IS room, so the same fixture
    /// quarantines normally — without this counter-factual the assertion
    /// above would also hold for a fixture that simply never transitioned.
    #[tokio::test]
    async fn quarantine_artifact_still_lands_one_event_short_of_the_cap() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            filler_events(&stream_id, artifact_id, 0..STREAM_EVENT_CAP - 1),
        );

        uc.quarantine_artifact(artifact_id, Utc::now(), system_actor())
            .await
            .expect("one event still fits");

        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// The terminal scan-failure transition carries the same refusal. It
    /// is terminal for the scan axis but not for the stream — the curator
    /// reevaluate and the misrejection repair both return the artifact to
    /// `Quarantined` — so the path is repeatable and pays for it.
    #[tokio::test]
    async fn record_scan_indeterminate_refuses_before_its_event_crosses_the_cap() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            filler_events(&stream_id, artifact_id, 0..STREAM_EVENT_CAP),
        );

        let err = uc
            .record_scan_indeterminate(artifact_id, "trivy".into(), "exhausted".into(), 3)
            .await
            .unwrap_err();

        assert!(err
            .to_string()
            .contains(&format!("{STREAM_EVENT_CAP}-event cap")));
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// The release sweep skips a candidate whose stream has no room and
    /// keeps going. One frozen artifact must not stop every other
    /// candidate from releasing — the same posture the pairing failure
    /// above it takes.
    #[tokio::test]
    async fn release_expired_skips_a_candidate_with_no_room_and_keeps_sweeping() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let full =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let roomy =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_stream_with_scan_completed(&events, roomy);

        // The full candidate's stream sits exactly on the cap and still
        // carries the successful scan the release authority needs, so the
        // ONLY thing that can stop it is the append refusal.
        let full_stream = StreamId::artifact(full);
        seed_stream_with_scan_completed(&events, full);
        let mut stream = events.stream_snapshot(&full_stream);
        let seeded = stream.len() as u64;
        stream.extend(filler_events(&full_stream, full, seeded..STREAM_EVENT_CAP));
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP);
        events.set_stream(&full_stream, stream);

        let summary = uc
            .release_expired(vec![full, roomy])
            .await
            .expect("the sweep completes");

        assert_eq!(
            summary.released,
            vec![roomy],
            "the candidate with room releases; the full one is skipped, not erroring the pass"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "exactly one release committed"
        );
        assert_eq!(
            events.stream_snapshot(&full_stream).len() as u64,
            STREAM_EVENT_CAP,
            "the full candidate's stream is left exactly where it was"
        );
    }

    /// Residue of the unchanged-verdict skip: an unchanged rescan appends
    /// no `ScanCompleted`, so it must contribute no severity counts
    /// either. Adding them again would count the same findings on every
    /// rescan tick, and — since the commit carries no event — would leave
    /// the `repo_security_scores` projection un-derivable from the log it
    /// projects.
    #[tokio::test]
    async fn an_unchanged_rescan_contributes_no_severity_delta() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy);
        let findings = findings_from_summary(&SeveritySummary {
            critical: 0,
            high: 2,
            medium: 0,
            low: 0,
            negligible: 0,
        });

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let stream_id = StreamId::artifact(artifact_id);
        assert!(
            lifecycle.committed_transitions()[1].1.events.is_empty(),
            "the premise: the second scan's verdict is unchanged, so it appends nothing"
        );
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 2);
        assert_eq!(
            deltas[0].1.high_delta, 2,
            "the first, changed verdict contributes its severity counts"
        );
        assert_eq!(
            deltas[1].1.high_delta, 0,
            "the unchanged rescan contributes none — every severity count in the \
             projection has a ScanCompleted behind it"
        );
        assert!(
            deltas[1].1.last_scan_at.is_some(),
            "the scan timestamp still refreshes: a timestamp is not a count, and \
             refreshing the scan projections is what an unchanged rescan is for"
        );
        assert_eq!(
            events.stream_snapshot(&stream_id).len(),
            2,
            "and the stream still holds only the first verdict's pair"
        );
    }

    #[tokio::test]
    async fn unchanged_scan_at_the_cap_still_refreshes_the_projection() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy);
        let stream_id = StreamId::artifact(artifact_id);
        let mut stream = filler_events(&stream_id, artifact_id, 0..STREAM_EVENT_CAP - 2);
        stream.push(scan_completed_event(
            artifact_id,
            STREAM_EVENT_CAP - 2,
            no_findings(),
        ));
        let mut verdict =
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, STREAM_EVENT_CAP - 1);
        verdict.correlation_id = stream.last().expect("scan event").correlation_id;
        let DomainEvent::PolicyEvaluated(payload) = &mut verdict.event else {
            unreachable!()
        };
        payload.policy_id = policy_id;
        stream.push(verdict);
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP);
        events.set_stream(&stream_id, stream);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        assert!(lifecycle.committed_transitions()[0].1.events.is_empty());
        assert_eq!(
            events.stream_snapshot(&stream_id).len() as u64,
            STREAM_EVENT_CAP
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
        assert_eq!(lifecycle.scan_result_commits().len(), 1);
    }

    #[tokio::test]
    async fn unchanged_rejecting_rescan_refreshes_findings_without_an_event() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        let findings = one_critical_finding();

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();
        let before = events.stream_snapshot(&stream_id).len();

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        assert!(lifecycle.committed_transitions()[1].1.events.is_empty());
        assert_eq!(events.stream_snapshot(&stream_id).len(), before);
        assert_eq!(lifecycle.scan_result_commits()[1].1.len(), 1);
        assert_eq!(lifecycle.last_scan_at_writes().len(), 2);
    }

    /// The findings themselves are persisted exactly as on a reject —
    /// `record` withholds the transition, never the evidence.
    #[tokio::test]
    async fn record_scan_result_record_enforcement_persists_the_findings_rows() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(PolicyScope::Repository(repo_id), SeverityThreshold::High);
        policy.enforcement = ScanEnforcement::Record;
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 2,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        let DomainEvent::ScanCompleted(sc) = &transitions[0].1.events[0].event else {
            panic!("expected ScanCompleted");
        };
        assert_eq!(
            sc.finding_count, 3,
            "every finding is counted on the ScanCompleted under record"
        );
        assert!(
            sc.findings_blob.is_some(),
            "the findings blob is written under record exactly as on a reject"
        );
    }

    /// With the observation window already elapsed, the inline fast-path
    /// releases a `record`-mode artifact — and does so under the
    /// `ScanRecorded` authority, not `ScanSucceeded`. (The authority is
    /// not observable on the event; what IS observable is that a release
    /// happened at all, which `ScanSucceeded` could not have produced
    /// for a dirty verdict — `Artifact::release` would have denied it.)
    #[tokio::test]
    async fn record_scan_result_record_enforcement_fast_path_releases() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // `projection()` carries `quarantine_duration_secs: 0`, so the
        // computed deadline collapses onto the anchor and the window has
        // already elapsed by the time the scan result lands.
        seed_record_enforcement_policy(&projections, repo_id, SeverityThreshold::High);

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Released);
        let released: Vec<_> = batch
            .events
            .iter()
            .filter(|e| matches!(e.event, DomainEvent::ArtifactReleased(_)))
            .collect();
        assert_eq!(released.len(), 1, "exactly one inline release");
        let DomainEvent::ArtifactReleased(ev) = &released[0].event else {
            unreachable!("filtered above");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
        assert!(!batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))),);
    }

    /// A scan with findings none of which breach the threshold, under
    /// `enforcement: record`: the verdict carries no violations, so the
    /// batch is `ScanCompleted` + `PolicyEvaluated(Pass)` — the same
    /// verdict event the `Fail` path appends, with the same policy
    /// attribution and an empty violation list.
    ///
    /// This test previously asserted the OPPOSITE — that a clean verdict
    /// appends no `PolicyEvaluated` "so `record` does not spam the audit
    /// trail on the happy path". That absence was the defect, not the
    /// behaviour: a reader of the stream could not tell a scan whose
    /// verdict passed from a scan whose verdict was never reached, which
    /// is what forced the release gate to re-derive the decision from
    /// `ScanCompleted.finding_count`.
    #[tokio::test]
    async fn record_scan_result_record_enforcement_clean_scan_emits_policy_evaluated_pass() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        policy.enforcement = ScanEnforcement::Record;
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy);

        // A `high` finding under a Critical threshold — below the bar,
        // so the verdict is Clean regardless of enforcement.
        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        // The verdict rides the SAME batch as the `ScanCompleted` it
        // was reached on — a reader rebuilding the projection never
        // sees a scan whose verdict has not landed yet.
        assert_eq!(
            batch.events.len(),
            2,
            "expected ScanCompleted + PolicyEvaluated(Pass), got {:?}",
            batch.events.iter().map(|e| &e.event).collect::<Vec<_>>()
        );
        // `ScanCompleted` is untouched by the verdict record: it still
        // counts ALL findings, including the ones that did not block.
        // The verdict sits beside the count, it does not reinterpret it.
        let DomainEvent::ScanCompleted(scan) = &batch.events[0].event else {
            panic!("expected ScanCompleted as the first event");
        };
        assert_eq!(scan.finding_count, 1);
        assert_eq!(scan.severity_summary.high, 1);
        let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event else {
            panic!("expected PolicyEvaluated as the second event");
        };
        assert_eq!(p.artifact_id, artifact_id);
        assert_eq!(
            p.result,
            PolicyResult::Pass,
            "findings below the threshold mean the verdict passed"
        );
        assert!(
            p.violations.is_empty(),
            "a passing verdict records no violations"
        );
        // Same policy attribution the `Fail` path carries: the policy
        // that actually governed the decision, not a sentinel.
        assert_eq!(p.policy_id, policy_id);
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );
    }

    /// A scan with NO findings at all also appends
    /// `PolicyEvaluated(Pass)`. "The verdict was reached and nothing
    /// blocked" is the same statement whether the finding list was
    /// empty or merely harmless, so the empty list is not special-cased
    /// — and the release gate therefore reads one verdict shape rather
    /// than inferring one from an absence.
    ///
    /// No operator policy resolves here, which also pins the `Pass`
    /// path's attribution on the fallback: `NO_POLICY`, the same
    /// sentinel the reject path writes when the evaluator fell back to
    /// `DefaultPolicy`.
    #[tokio::test]
    async fn record_scan_result_clean_scan_emits_policy_evaluated_pass() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            batch.events.len(),
            2,
            "expected ScanCompleted + PolicyEvaluated(Pass), got {:?}",
            batch.events.iter().map(|e| &e.event).collect::<Vec<_>>()
        );
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event else {
            panic!("expected PolicyEvaluated as the second event");
        };
        assert_eq!(p.artifact_id, artifact_id);
        assert_eq!(p.result, PolicyResult::Pass);
        assert!(p.violations.is_empty());
        assert_eq!(p.policy_id, NO_POLICY);
        // `ScanCompleted` is untouched by this verdict record: the
        // finding count still counts findings and nothing else.
        let DomainEvent::ScanCompleted(scan) = &batch.events[0].event else {
            unreachable!("asserted above");
        };
        assert_eq!(scan.finding_count, 0);
        // A passing verdict does not transition the artifact; the
        // observation window is still open (default 24h against a
        // just-now anchor), so the inline release does not fire either.
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );
    }

    /// The changed-verdict event pair, asserted across the whole
    /// verdict space in one place: each first scan outcome —
    /// `Clean` / `FindingsRecorded` / `Reject` — commits EXACTLY one
    /// `PolicyEvaluated`, never zero and never two. Items downstream of
    /// this (the release-authority derivation) read that event as the
    /// record of the decision, so a path that skips it or doubles it is
    /// a defect regardless of what the rest of the batch looks like.
    #[tokio::test]
    async fn record_scan_result_appends_exactly_one_policy_evaluated_per_verdict() {
        // (threshold, enforcement, severity, expected verdict) — one row
        // per `ScanOutcome` variant the evaluator can produce.
        let cases = [
            // No findings → Clean → Pass.
            (
                SeverityThreshold::Critical,
                ScanEnforcement::Reject,
                0,
                PolicyResult::Pass,
            ),
            // One critical under a Critical threshold, `record` mode →
            // FindingsRecorded → Fail, no ArtifactRejected.
            (
                SeverityThreshold::Critical,
                ScanEnforcement::Record,
                1,
                PolicyResult::Fail,
            ),
            // Same evidence under `reject` mode → Reject → Fail.
            (
                SeverityThreshold::Critical,
                ScanEnforcement::Reject,
                1,
                PolicyResult::Fail,
            ),
        ];

        for (threshold, enforcement, criticals, expected) in cases {
            let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
            let artifact_id =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
            let mut policy = projection(PolicyScope::Repository(repo_id), threshold);
            policy.enforcement = enforcement;
            // A live window, so the inline release cannot add an event
            // and the count under test stays about the verdict.
            policy.quarantine_duration_secs = 24 * 3600;
            let policy_id = policy.policy_id;
            projections.insert(policy);

            let severity = SeveritySummary {
                critical: criticals,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            };
            uc.record_scan_result(
                artifact_id,
                "trivy".into(),
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (_saved, batch, _metadata) = &transitions[0];
            let verdicts: Vec<_> = batch
                .events
                .iter()
                .filter_map(|e| match &e.event {
                    DomainEvent::PolicyEvaluated(p) => Some(p),
                    _ => None,
                })
                .collect();
            assert_eq!(
                verdicts.len(),
                1,
                "exactly one PolicyEvaluated per verdict \
                 ({threshold:?}/{enforcement:?}/{criticals} criticals), got {:?}",
                batch.events.iter().map(|e| &e.event).collect::<Vec<_>>()
            );
            assert_eq!(verdicts[0].result, expected);
            assert_eq!(verdicts[0].policy_id, policy_id);
        }
    }

    /// One critical CVE with no policy → DefaultPolicy::block_on_critical
    /// rejects. ScanCompleted + PolicyEvaluated(Fail) + ArtifactRejected
    /// must land in a single atomic commit_transition.
    #[tokio::test]
    async fn record_scan_result_default_policy_blocks_on_critical() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        // Three events appended atomically: ScanCompleted, PolicyEvaluated, ArtifactRejected.
        assert_eq!(batch.events.len(), 3);
        assert!(matches!(
            &batch.events[0].event,
            DomainEvent::ScanCompleted(_)
        ));
        assert!(matches!(
            &batch.events[1].event,
            DomainEvent::PolicyEvaluated(_)
        ));
        assert!(matches!(
            &batch.events[2].event,
            DomainEvent::ArtifactRejected(_)
        ));

        // PolicyEvaluated.policy_id is nil (no operator policy) and
        // result is Fail with at least one violation. Destructured
        // rather than `if let`-tested: a shape change must fail this
        // test, not skip its assertions.
        let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event else {
            panic!("expected PolicyEvaluated as the second event");
        };
        assert_eq!(p.policy_id, Uuid::nil());
        assert_eq!(p.result, PolicyResult::Fail);
        assert!(!p.violations.is_empty());
        // One verdict, one event — the `Pass` the non-rejecting path
        // appends must never accompany this `Fail`.
        assert_eq!(
            batch
                .events
                .iter()
                .filter(|e| matches!(e.event, DomainEvent::PolicyEvaluated(_)))
                .count(),
            1,
            "a rejecting verdict appends exactly one PolicyEvaluated"
        );

        // Actor is system; artifact ends in Rejected.
        assert_eq!(batch.actor, system_actor());
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Rejected);
    }

    /// When the storage port's `put` call
    /// fails (e.g. transient PG / S3 outage), `record_scan_result`
    /// must surface the error verbatim and abort *before* any event
    /// is appended. Mirrors the production adapter's all-or-nothing
    /// posture: the per-finding rows live behind a `findings_blob`
    /// hash that does not yet exist on disk; appending
    /// `ScanCompleted.findings_blob = Some(<missing_hash>)` would
    /// leave the audit trail pointing at a corrupt CAS reference.
    #[tokio::test]
    async fn record_scan_result_aborts_when_storage_put_fails() {
        let (uc, artifacts, events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // Seed a one-shot put failure. Use a Storage error so the
        // surfaced AppError variant is unambiguous (storage failures
        // wrap into `AppError::Domain(DomainError::*)` per the
        // ?-coercion in `persist_findings_blob`).
        storage.fail_next_put(DomainError::Invariant(
            "simulated CAS write failure (test fixture)".into(),
        ));

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        let result = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await;

        // The use case surfaces the storage failure as an
        // AppError::Domain wrapping the seeded Invariant.
        let err = result.expect_err("record_scan_result must fail when storage.put errors");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("simulated CAS write failure"),
            "expected the seeded storage error to be surfaced verbatim, got {msg}"
        );

        // Crucially, no events were appended and no transitions were
        // committed: the use case bailed before the lifecycle write
        // path. `put` is the gate that catches storage failures
        // before any persistence side-effect lands.
        assert_eq!(
            lifecycle.committed_transitions().len(),
            0,
            "no transitions should commit on storage failure"
        );
        assert_eq!(
            events.appended_batches().len(),
            0,
            "no events should append on storage failure"
        );
        assert_eq!(
            storage.put_call_count(),
            1,
            "exactly one put attempt should have been made"
        );
    }

    /// `high` finding under the default Critical threshold passes
    /// through cleanly — only `critical` blocks under the default. The
    /// artifact stays Quarantined and only ScanCompleted is appended.
    #[tokio::test]
    async fn record_scan_result_below_threshold_clean_default_policy() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let severity = SeveritySummary {
            critical: 0,
            high: 5,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            assert_passing_verdict_prefix(&batches[0].events).is_empty(),
            "a passing verdict commits ScanCompleted + PolicyEvaluated(Pass) and nothing else"
        );
        // Clean path uses the events port directly — no commit_transition.
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
        // Artifact stays Quarantined per invariant 2.
        let saved = artifacts.get(artifact_id).unwrap();
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// Repo-scoped policy with `severity_threshold = High` rejects on a
    /// `high` finding (the default threshold of Critical would have let
    /// it through). Verifies the use case threads the resolved policy
    /// into the evaluator.
    #[tokio::test]
    async fn record_scan_result_repo_scoped_policy_threshold_rejects() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;

        let policy = projection(PolicyScope::Repository(repo_id), SeverityThreshold::High);
        let policy_id = policy.policy_id;
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (_saved, batch, _metadata) = &transitions[0];
        assert_eq!(batch.events.len(), 3);
        if let DomainEvent::PolicyEvaluated(p) = &batch.events[1].event {
            assert_eq!(p.policy_id, policy_id);
        } else {
            panic!("expected PolicyEvaluated as second event");
        }
    }

    /// Every per-finding row a scan commits carries `detected_at` equal
    /// to the `last_scan_at` that SAME commit writes — on the
    /// non-rejecting path.
    ///
    /// The two values land in one Postgres transaction
    /// (`PgArtifactLifecycle::commit_scan_result_with_score` writes
    /// `artifacts.last_scan_at` and inserts the rows), and three SQL
    /// readers select an artifact's last scan by comparing the two
    /// columns: the curation queue's finding summary, the patch-candidate
    /// listing it orders by, and the retention evaluator's findings read.
    /// That equality is minted HERE — one `now` feeds both
    /// `build_scan_findings_rows`' `detected_at` and the lifecycle call's
    /// `last_scan_at`. Split it into two clocks and those readers stop
    /// matching any row at all: every artifact would read as clean,
    /// including a rejected one.
    #[tokio::test]
    async fn scan_rows_carry_the_last_scan_at_they_commit_with_non_rejecting() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // `high` under the default Critical threshold: findings are
        // recorded, no rejection — the `handle_non_rejecting_verdict`
        // commit site.
        let severity = SeveritySummary {
            critical: 0,
            high: 2,
            medium: 1,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let commits = lifecycle.scan_result_commits();
        assert_eq!(commits.len(), 1, "one scan, one commit");
        let (last_scan_at, rows) = &commits[0];
        assert_eq!(rows.len(), 3, "three findings, three projection rows");
        for row in rows {
            assert_eq!(
                row.detected_at, *last_scan_at,
                "a row whose detected_at differs from the commit's                  last_scan_at is unreachable by every last-scan-scoped read"
            );
        }
        // And one scan is one `scan_id` across its rows.
        let scan_ids: std::collections::BTreeSet<_> = rows.iter().map(|r| r.scan_id).collect();
        assert_eq!(scan_ids.len(), 1);
    }

    /// The rejecting path's commit site makes the same pairing. Two
    /// separate call sites pass the timestamp
    /// (`handle_reject_verdict` and `handle_non_rejecting_verdict`), so
    /// one test per site: a regression in either one silently empties the
    /// last-scan reads for the artifacts that reached it.
    #[tokio::test]
    async fn scan_rows_carry_the_last_scan_at_they_commit_with_rejecting() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::High,
        ));

        let severity = SeveritySummary {
            critical: 1,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "fixture must actually take the rejecting branch"
        );
        let commits = lifecycle.scan_result_commits();
        assert_eq!(commits.len(), 1);
        let (last_scan_at, rows) = &commits[0];
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.detected_at, *last_scan_at);
        }
    }

    /// A clean scan commits no projection row and still advances
    /// `last_scan_at`.
    ///
    /// This is the half of the pairing that makes the SQL anchor
    /// answerable: the anchor cannot live inside `scan_findings`, because
    /// a scan that found nothing leaves nothing there to anchor on. The
    /// timestamp advancing on an empty batch is what lets a reader tell
    /// "this artifact came clean" from "this artifact has not been
    /// rescanned".
    #[tokio::test]
    async fn a_clean_scan_advances_last_scan_at_with_no_rows() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let commits = lifecycle.scan_result_commits();
        assert_eq!(commits.len(), 1);
        let (_last_scan_at, rows) = &commits[0];
        assert!(rows.is_empty(), "a clean scan writes no per-finding row");
        assert_eq!(
            lifecycle.last_scan_at_writes().len(),
            1,
            "and still advances the anchor"
        );
    }

    /// Repo-scoped policy wins over a global policy with conflicting
    /// thresholds. Repo-scoped sets High → reject; global sets Low.
    /// We expect the High threshold to apply (repo-scoped wins).
    /// Verifies the resolution helper picks repo-scoped over global.
    #[tokio::test]
    async fn record_scan_result_repo_scoped_overrides_global() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;

        let global = projection(PolicyScope::Global, SeverityThreshold::Low);
        let repo_scoped = projection(PolicyScope::Repository(repo_id), SeverityThreshold::High);
        let repo_policy_id = repo_scoped.policy_id;
        projections.insert(global);
        projections.insert(repo_scoped);

        // High finding → blocks under repo-scoped's High threshold and
        // would also block under global's Low. The PolicyEvaluated
        // event's policy_id witnesses which one was active.
        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        if let DomainEvent::PolicyEvaluated(p) = &transitions[0].1.events[1].event {
            assert_eq!(p.policy_id, repo_policy_id);
        } else {
            panic!("expected PolicyEvaluated event");
        }
    }

    /// Repo-scoped policy that targets a different repository is
    /// IGNORED. Verifies the resolution helper's `_` match arm
    /// (PolicyScope::Repository(id) where id != repo_id). With no
    /// matching policy and no global, the default policy applies — a
    /// `high` finding is below `Critical` so the scan stays Clean.
    #[tokio::test]
    async fn record_scan_result_unrelated_repo_scoped_policy_ignored() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // Repo-scoped policy bound to a *different* repository.
        let other_repo_id = Uuid::new_v4();
        let policy = projection(
            PolicyScope::Repository(other_repo_id),
            SeverityThreshold::Low,
        );
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // No policy resolved → DefaultPolicy::block_on_critical →
        // `high` finding is below threshold → Clean.
        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            assert_passing_verdict_prefix(&batches[0].events).is_empty(),
            "a passing verdict commits ScanCompleted + PolicyEvaluated(Pass) and nothing else"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
    }

    /// Archived projections are excluded by `list_active`. Verifies the
    /// projection's archived flag short-circuits resolution — an
    /// archived repo-scoped policy with `severity_threshold = Low`
    /// must not block a `high` finding.
    #[tokio::test]
    async fn record_scan_result_archived_policy_is_skipped() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;

        let mut policy = projection(PolicyScope::Repository(repo_id), SeverityThreshold::Low);
        policy.archived = true;
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // Archived policy ignored → DefaultPolicy → high < Critical → Clean.
        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
    }

    /// Two global policies — the resolution helper's `if global.is_none()`
    /// guard keeps the first one. Demonstrates determinism even though
    /// the apply pipeline forbids two active globals at the same time
    /// today.
    #[tokio::test]
    async fn record_scan_result_first_global_policy_wins() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // Two globals; both with thresholds that would block a high
        // finding. We can't assert WHICH global wins (HashMap iteration
        // order is non-deterministic) — only that exactly one
        // PolicyEvaluated event lands and references one of the seeded
        // policy_ids.
        let g1 = projection(PolicyScope::Global, SeverityThreshold::High);
        let g2 = projection(PolicyScope::Global, SeverityThreshold::High);
        let g1_id = g1.policy_id;
        let g2_id = g2.policy_id;
        projections.insert(g1);
        projections.insert(g2);

        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        if let DomainEvent::PolicyEvaluated(p) = &transitions[0].1.events[1].event {
            assert!(
                p.policy_id == g1_id || p.policy_id == g2_id,
                "policy_id must match one of the seeded globals"
            );
        } else {
            panic!("expected PolicyEvaluated event");
        }
    }

    /// Global policy applies when no repo-scoped policy is active.
    /// Uses a `high` finding so the severity-escalation primitive
    /// produces `Block` (and thus a Reject outcome) — `medium` / `low`
    /// only escalate to `Warn`, which the v1 scan path treats as Clean.
    #[tokio::test]
    async fn record_scan_result_global_policy_applies_without_repo_scoped() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let global = projection(PolicyScope::Global, SeverityThreshold::Low);
        let global_policy_id = global.policy_id;
        projections.insert(global);

        let severity = SeveritySummary {
            critical: 0,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        if let DomainEvent::PolicyEvaluated(p) = &transitions[0].1.events[1].event {
            assert_eq!(p.policy_id, global_policy_id);
        } else {
            panic!("expected PolicyEvaluated event");
        }
    }

    /// Findings excluded by an active exclusion → outcome flips to Clean
    /// (only ScanCompleted lands; no rejection). Verifies the use case
    /// loads exclusions for the resolved policy and threads them into
    /// the evaluator.
    #[tokio::test]
    async fn record_scan_result_excluded_finding_returns_clean() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // Pin the resolved policy to a non-zero
        // `quarantine_duration_secs` so the artifact's deadline is in
        // the future and the fast-path stays dormant. This test
        // exercises the exclusion-list ⇒ Clean outcome, not the
        // window-deadline release; the default `projection()` helper
        // carries `quarantine_duration_secs: 0` (permissive), which
        // would trip the fast-path on the
        // `Utc::now()`-anchored seed and conflate the two concerns.
        let mut policy = projection(PolicyScope::Global, SeverityThreshold::Critical);
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy);
        // Active exclusion drops the one critical finding by exact CVE-id
        // match (per-finding evaluator).
        projections.insert_exclusion(exclusion_for(policy_id, "CVE-A"));

        let findings = vec![Finding {
            purl: "pkg:npm/foo@1".into(),
            vulnerability_id: "CVE-A".into(),
            severity: SeverityThreshold::Critical,
            cvss_score: None,
            title: "t".into(),
            fixed_versions: vec![],
            source_scanner: "trivy".into(),
            references: vec![],
            aliases: vec![],
            informational_class: None,
            severity_basis: hort_domain::types::SeverityBasis::Assessed,
            component_relation: ComponentRelation::NotEstablished,
            statement: hort_domain::types::FindingStatement::Unstated,
            advisory_published_at: None,
        }];
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings,
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // Clean path: ScanCompleted only — no Reject events. The
        // clean dual-write routes through the lifecycle
        // port, so a single commit_scan_result lands.
        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            assert_passing_verdict_prefix(&batches[0].events).is_empty(),
            "a passing verdict commits ScanCompleted + PolicyEvaluated(Pass) and nothing else"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
        let saved = artifacts.get(artifact_id).unwrap();
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// A `licensePolicy` that declares licence rules is **refused at
    /// apply**, and this test asserts that refusal first.
    ///
    /// It used to assert only the second half below — that a Block
    /// policy over an empty licence list produces a clean
    /// `ScanCompleted` — and called that the documented v1 behaviour.
    /// It is not: the licence list the scan path passes is hard-coded
    /// empty, so every rule in such a policy matches nothing and the
    /// artifact releases whatever it is licensed under, while the
    /// operator who wrote `action: Block` believes the opposite. That
    /// is the ADR 0015 accepted-but-inert block, and
    /// `validate_scan_policy_license_policy_not_implemented` closes it.
    ///
    /// The runtime leg stays, with its claim inverted: it is what the
    /// refused configuration *would* do, which is why the refusal
    /// exists — and it is still reachable for a projection stored
    /// before the rule shipped, since nothing rewrites those rows.
    #[tokio::test]
    async fn record_scan_result_license_policy_without_licence_input_is_refused_at_apply() {
        let declared = serde_json::json!({
            "denied_licenses": ["GPL-3.0"],
            "action": "Block",
        });

        // The apply-time half: a ScanPolicy carrying exactly this value
        // does not reach a projection at all.
        let mut env = hort_config::scan_policy::parse_scan_policy(
            std::path::Path::new("p.yaml"),
            b"apiVersion: project-hort.de/v1
kind: ScanPolicy
metadata:
  name: block-gpl
spec:
  scope: global
  severityThreshold: critical
  quarantineDuration: 24h
  requireApproval: false
",
        )
        .expect("the fixture policy must parse");
        env.spec.license_policy = declared.clone();
        let desired = hort_config::DesiredState {
            scan_policies: vec![env],
            ..Default::default()
        };
        let rejections =
            hort_config::desired::validate_scan_policy_license_policy_not_implemented(&desired);
        assert_eq!(
            rejections.len(),
            1,
            "a declared licensePolicy must be refused at apply: {rejections:?}"
        );
        assert!(
            rejections[0].to_string().contains("block-gpl")
                && rejections[0].to_string().contains("licensePolicy"),
            "the refusal must name the policy and the field: {}",
            rejections[0]
        );

        // The runtime half: what that refused policy would have decided.
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let mut policy = projection(PolicyScope::Global, SeverityThreshold::Critical);
        policy.license_policy = declared;
        projections.insert(policy);

        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            matches!(&batches[0].events[0].event, DomainEvent::ScanCompleted(_)),
            "a Block licence policy over no licence input decides nothing — which is \
             what the apply-time refusal above exists to stop an operator relying on"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
    }

    /// No findings + no policy → Clean; ScanCompleted only.
    #[tokio::test]
    async fn record_scan_result_clean_no_policy() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert!(
            assert_passing_verdict_prefix(&batches[0].events).is_empty(),
            "a passing verdict commits ScanCompleted + PolicyEvaluated(Pass) and nothing else"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "clean record_scan_result still commits the dual-write"
        );
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);
        let saved = artifacts.get(artifact_id).unwrap();
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    }

    /// Validation failures (oversized scanner name) short-circuit before
    /// any port call.
    #[tokio::test]
    async fn record_scan_result_oversized_scanner_name() {
        let (uc, artifacts, _events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let big_scanner = "x".repeat(300);
        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        let err = uc
            .record_scan_result(
                artifact_id,
                big_scanner,
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("validation"));
    }

    #[tokio::test]
    async fn record_scan_result_uses_system_actor() {
        let (uc, artifacts, events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches[0].actor, system_actor());
    }

    /// Repository lookup failure during coords resolution propagates as
    /// an error before any event lands. Covers the error path on
    /// `repositories.find_by_id`.
    #[tokio::test]
    async fn record_scan_result_missing_repository_errors() {
        let (uc, artifacts, events, lifecycle, _repositories, _projections) = make_use_case();
        // Insert artifact WITHOUT seeding a repository row — the coords
        // resolution path will fail.
        let artifact = sample_artifact(QuarantineStatus::Quarantined);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);

        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        let err = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not found") || msg.contains("Repository"),
            "expected repository-not-found error, got: {msg}"
        );
        // No events appended, no commit — the failure surfaces before
        // any side effect lands.
        assert!(events.appended_batches().is_empty());
        assert!(lifecycle.committed_transitions().is_empty());
        assert!(lifecycle.last_scan_at_writes().is_empty());
    }

    /// Exclusion-list lookup failure propagates and prevents emission.
    #[tokio::test]
    async fn record_scan_result_exclusion_lookup_failure_propagates() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let policy = projection(PolicyScope::Global, SeverityThreshold::Critical);
        projections.insert(policy);
        projections.fail_next_list_exclusions(DomainError::Invariant("injected".into()));

        let severity = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        let err = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("injected"));
        assert!(events.appended_batches().is_empty());
        assert!(lifecycle.committed_transitions().is_empty());
        assert!(lifecycle.last_scan_at_writes().is_empty());
    }

    // -- event-driven fast-path release on clean scan -------------------------

    /// Seed a quarantined artifact + its repository where the
    /// observation-window anchor is `now - window_age_back`. Used by
    /// the fast-path tests to construct the
    /// deadline-elapsed / deadline-future cases under the 24h
    /// `DefaultPolicy` window without touching the seeded policy.
    fn seed_quarantined_with_anchor(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        window_age_back: chrono::Duration,
    ) -> Uuid {
        let mut artifact = sample_artifact(QuarantineStatus::Quarantined);
        artifact.quarantine_window_start = Some(Utc::now() - window_age_back);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let id = artifact.id;
        artifacts.insert(artifact);
        repositories.insert(repo);
        id
    }

    /// Fast-path fires.
    ///
    /// Artifact is `Quarantined` with `quarantine_window_start = now - 25h`;
    /// no operator `ScanPolicy` resolves, so the effective duration is
    /// `DefaultPolicy::quarantine_duration_secs()` (24h). The computed
    /// deadline (`anchor + 24h`) is ~1h in the past at scan-completion
    /// time, so the use case releases the artifact INLINE in the same
    /// batch as `ScanCompleted` rather than waiting for the
    /// `release_expired` sweep. The release uses the accepted pair
    /// `(ReleaseReason::Timer, ReleaseAuthorization::ScanSucceeded)` —
    /// the same pair the sweep already uses; no new authorization.
    #[tokio::test]
    async fn clean_scan_deadline_elapsed_releases_inline() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        // Anchor 25h in the past; default policy = 24h; deadline elapsed by ~1h.
        let artifact_id =
            seed_quarantined_with_anchor(&artifacts, &repositories, chrono::Duration::hours(25));

        // Clean scan — no findings.
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // Exactly one transactional commit, carrying ALL THREE events.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            batch.events.len(),
            3,
            "fast-path: ScanCompleted + PolicyEvaluated(Pass) + ArtifactReleased commit in ONE \
             batch (atomicity invariant)"
        );
        // The verdict precedes the release it authorizes, in the same
        // append — so no reader can observe the release without the
        // verdict that permitted it.
        let tail = assert_passing_verdict_prefix(&batch.events);
        let released = match &tail[0].event {
            DomainEvent::ArtifactReleased(r) => r,
            other => panic!("expected ArtifactReleased after the verdict pair; got {other:?}"),
        };
        // Accepted pair: Timer + ScanSucceeded (the same pair the timer
        // sweep uses for elapsed-deadline-with-clean-scan releases).
        // released_by_user_id / justification stay None — this is a
        // system-driven timer release, not an admin override.
        assert_eq!(released.released_by, ReleaseReason::Timer);
        assert!(released.released_by_user_id.is_none());
        assert!(released.justification.is_none());

        // In-memory artifact state mutated to Released.
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Released);

        // The scan dual-write path was used (last_scan_at written).
        assert_eq!(lifecycle.last_scan_at_writes().len(), 1);

        // Score projection delta reflects the combined transition:
        // scan-completion (last_scan_at) + Quarantined → Released
        // (quarantined_delta = -1, released_delta = +1).
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let (_, delta) = &deltas[0];
        assert_eq!(delta.quarantined_delta, -1);
        assert_eq!(delta.released_delta, 1);
        assert!(delta.last_scan_at.is_some());

        // `hort_quarantine_released_total{reason=timer}` is incremented
        // inline by `emit_release(REASON_TIMER)` — reused for both the
        // sweep and the fast-path. The
        // event-batch assertion above is the structural witness;
        // counter-emission is exercised end-to-end by the sweep's
        // existing metric tests (`release_expired_*`).
    }

    /// Fast-path provenance gate (ADR 0007 + ADR 0027).
    ///
    /// Under `provenance_mode = Required`, a clean scan that lands after the
    /// quarantine deadline but BEFORE a `ProvenanceVerified` event exists
    /// resolves to `ProvenanceClearance::Pending`, which denies the timer
    /// arm of `Artifact::release`. The inline fast-path release is therefore
    /// SUPPRESSED: only `ScanCompleted` commits, the artifact stays
    /// `Quarantined`, and `hort_quarantine_released_total{reason=timer}` does
    /// NOT fire. The `release_expired` sweep releases it later, once
    /// provenance verifies. This pins the fix for the scan-completion
    /// fast-path that previously hardcoded `ProvenanceClearance::NotRequired`
    /// and bypassed the `Required`-mode gate.
    #[test]
    fn clean_scan_deadline_elapsed_required_without_provenance_does_not_release_inline() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, lifecycle, repositories, projections) =
                    make_use_case();
                // Quarantined, anchor 25h back; the Required policy's
                // quarantine_duration is 0 ⇒ deadline (anchor + 0) is in
                // the past ⇒ the fast-path is a candidate.
                let artifact_id = seed_quarantined_with_anchor(
                    &artifacts,
                    &repositories,
                    chrono::Duration::hours(25),
                );
                let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
                // Required provenance, but NO `ProvenanceVerified` on the
                // stream ⇒ clearance resolves to `Pending`.
                seed_required_provenance_policy(&projections, repo_id);

                uc.record_scan_result(
                    artifact_id,
                    "trivy".into(),
                    Vec::new(),
                    ScanAssessment::Analysed,
                    TEST_SCAN_ROLE,
                    None,
                )
                .await
                .unwrap();

                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
                let (saved_artifact, batch, _metadata) = &transitions[0];
                assert_eq!(
                    batch.events.len(),
                    2,
                    "fail-closed: only the verdict pair commits; the inline release is \
                     suppressed because provenance is Pending (Required, not yet verified)"
                );
                // The scan's verdict still lands — provenance gates the
                // RELEASE, not the record of what the scan decided.
                assert!(
                    assert_passing_verdict_prefix(&batch.events).is_empty(),
                    "no ArtifactReleased accompanies the suppressed fast path"
                );
                assert_eq!(
                    saved_artifact.quarantine_status,
                    QuarantineStatus::Quarantined,
                    "artifact stays quarantined until provenance verifies"
                );
            });
        });

        // A suppressed fast-path must not increment the timer release counter.
        let entries = snap.into_vec();
        assert!(
            find_counter(
                &entries,
                "hort_quarantine_released_total",
                "reason",
                "timer"
            )
            .is_none(),
            "suppressed fast-path must NOT emit hort_quarantine_released_total{{reason=timer}}"
        );
    }

    /// Fast-path provenance gate, cleared (ADR 0027).
    ///
    /// Under `provenance_mode = Required` with a `ProvenanceVerified` event
    /// already on the stream, the clearance resolves to `Cleared`, which
    /// satisfies the timer-arm AND-precondition. A clean scan after the
    /// deadline therefore DOES release inline. When the clean verdict is
    /// unchanged, the batch contains only `ArtifactReleased`.
    #[tokio::test]
    async fn clean_scan_deadline_elapsed_required_with_provenance_releases_inline() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_quarantined_with_anchor(&artifacts, &repositories, chrono::Duration::hours(25));
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let policy = seed_required_provenance_policy(&projections, repo_id);
        // Stream carries a `ProvenanceVerified` ⇒ clearance `Cleared`.
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);
        let stream_id = StreamId::artifact(artifact_id);
        let mut stream = events.stream_snapshot(&stream_id);
        let mut verified = stream.pop().expect("provenance event");
        verified.stream_position += 1;
        verified.global_position += 1;
        let mut verdict = persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 2);
        verdict.correlation_id = stream[1].correlation_id;
        let DomainEvent::PolicyEvaluated(payload) = &mut verdict.event else {
            unreachable!()
        };
        payload.policy_id = policy.policy_id;
        stream.push(verdict);
        stream.push(verified);
        events.set_stream(&stream_id, stream);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(batch.events.len(), 1);
        let released = match &batch.events[0].event {
            DomainEvent::ArtifactReleased(r) => r,
            other => panic!("expected ArtifactReleased; got {other:?}"),
        };
        assert_eq!(released.released_by, ReleaseReason::Timer);
        assert_eq!(saved_artifact.quarantine_status, QuarantineStatus::Released);
    }

    /// Fast-path does NOT fire when the deadline is
    /// still in the future.
    ///
    /// Artifact is `Quarantined` with `quarantine_window_start = now - 1h`
    /// and the default 24h window; the computed deadline (~23h in the
    /// future) has not elapsed, so the artifact stays `Quarantined`.
    /// Only the verdict pair is appended — no `ArtifactReleased`. The
    /// `release_expired` sweep handles release after the deadline passes.
    #[tokio::test]
    async fn clean_scan_deadline_future_stays_quarantined() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        // Anchor 1h ago; default policy = 24h; deadline ~23h in the future.
        let artifact_id =
            seed_quarantined_with_anchor(&artifacts, &repositories, chrono::Duration::hours(1));

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // Exactly one transactional commit, carrying ONLY the verdict pair.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved_artifact, batch, _metadata) = &transitions[0];
        assert_eq!(
            batch.events.len(),
            2,
            "deadline still future ⇒ NO ArtifactReleased in the batch; sweep handles it later"
        );
        assert!(
            assert_passing_verdict_prefix(&batch.events).is_empty(),
            "deadline-future clean path: ScanCompleted + PolicyEvaluated(Pass) only"
        );
        for ev in &batch.events {
            assert!(
                !matches!(&ev.event, DomainEvent::ArtifactReleased(_)),
                "ArtifactReleased MUST NOT appear when the deadline is still in the future"
            );
        }

        // Artifact still Quarantined — the `release_expired` sweep is
        // the release path on this branch.
        assert_eq!(
            saved_artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );

        // Score-delta: no status change (no Quarantined → Released bump).
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let (_, delta) = &deltas[0];
        assert_eq!(delta.quarantined_delta, 0);
        assert_eq!(delta.released_delta, 0);
    }

    // -- sbom_components projection threading ---------------------------------

    /// When `record_scan_result` is invoked with
    /// `Some(&Sbom)`, the lifecycle port receives the components
    /// slice on the new `sbom_components` arg. The mock records the
    /// pair so we assert the slice is the same components vector
    /// (not None, not empty) — proving the SBOM-replace surface is
    /// actually exercised.
    #[tokio::test]
    async fn record_scan_result_threads_some_sbom_to_lifecycle() {
        use hort_domain::types::sbom::{Ecosystem, Sbom, SbomComponent};

        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let sbom = Sbom {
            subject: None,
            components: vec![
                SbomComponent {
                    purl: "pkg:npm/foo@1.0.0".into(),
                    name: "foo".into(),
                    version: Some("1.0.0".into()),
                    ecosystem: Ecosystem::Npm,
                    licenses: vec![],
                    direct_dependency: true,
                },
                SbomComponent {
                    purl: "pkg:npm/bar@2.0.0".into(),
                    name: "bar".into(),
                    version: Some("2.0.0".into()),
                    ecosystem: Ecosystem::Npm,
                    licenses: vec![],
                    direct_dependency: false,
                },
            ],
        };

        // Clean scan — no findings — so the dual-write commits cleanly
        // through the lifecycle mock (no policy interaction).
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            Some(&sbom),
        )
        .await
        .unwrap();

        let calls = lifecycle.sbom_replace_calls();
        assert_eq!(calls.len(), 1, "expected one lifecycle call");
        assert_eq!(calls[0].0, artifact_id, "artifact_id mismatch");
        let captured = calls[0].1.as_ref().expect(
            "lifecycle must receive Some(components) when record_scan_result got Some(sbom)",
        );
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].purl, "pkg:npm/foo@1.0.0");
        assert_eq!(captured[1].purl, "pkg:npm/bar@2.0.0");
    }

    /// When `record_scan_result` is invoked with
    /// `None` (no SBOM extracted), the lifecycle port receives `None`
    /// on the SBOM arg. The projection write is then skipped by the
    /// adapter and any pre-existing `sbom_components` rows for the
    /// artifact stay ("None → skip" contract).
    #[tokio::test]
    async fn record_scan_result_threads_none_sbom_to_lifecycle() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let calls = lifecycle.sbom_replace_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, artifact_id);
        assert!(
            calls[0].1.is_none(),
            "lifecycle must receive None when record_scan_result got None — \
             the adapter then skips the projection write entirely"
        );
    }

    /// `Some(&Sbom { subject: None, components: vec![] })` (the
    /// "format had a manifest but listed no dependencies" case) is
    /// observably distinct from `None`: the lifecycle still gets
    /// `Some(&[])`, which the adapter interprets as "REPLACE with
    /// nothing" (DELETE existing rows, INSERT none). This pins the
    /// behaviour so an adapter that conflated the two cases would
    /// fail this test.
    #[tokio::test]
    async fn record_scan_result_threads_some_empty_sbom_to_lifecycle() {
        use hort_domain::types::sbom::Sbom;

        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let sbom = Sbom {
            subject: None,
            components: vec![],
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            Some(&sbom),
        )
        .await
        .unwrap();

        let calls = lifecycle.sbom_replace_calls();
        assert_eq!(calls.len(), 1);
        let captured = calls[0].1.as_ref().expect(
            "Some(&Sbom) must surface as Some(_) on the lifecycle, even if components empty",
        );
        assert!(
            captured.is_empty(),
            "empty-components SBOM must arrive as an empty slice on the lifecycle"
        );
    }

    // -- reject path sweeps content_references --------------------------------

    /// Acceptance:
    /// "ingest with metadata blob → assert two rows → reject → assert
    /// both gone." A scan-driven rejection MUST sweep every
    /// `content_references` row whose `source_artifact_id` matches the
    /// rejected artifact, regardless of `kind`. Without this, the
    /// `ArtifactRejected` row stays alive (rejection is sticky — the
    /// artifact is evidence and is not hard-deleted) and the
    /// surviving refcount rows would mislead a future
    /// `PurgeUseCase::process_expired` into treating the blobs as
    /// live references.
    #[tokio::test]
    async fn quarantine_reject_sweeps_content_references() {
        use hort_domain::ports::content_reference_index::ContentReference;
        let (uc, artifacts, _events, _lifecycle, repositories, _projections, content_refs) =
            make_use_case_with_content_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        let repo_id = artifact.repository_id;
        // Seed both refcount rows that the ingest path would have
        // produced for an artifact that took the HashReference
        // metadata-blob split: one primary_content row + one
        // metadata_blob row, sharing the source_artifact_id.
        let primary_hash = artifact.sha256_checksum.clone();
        let blob_hash: ContentHash =
            "1111111111111111111111111111111111111111111111111111111111111111"
                .parse()
                .unwrap();
        content_refs
            .insert(ContentReference {
                source_artifact_id: artifact_id,
                target_content_hash: primary_hash.clone(),
                kind: "primary_content".into(),
                metadata: serde_json::Value::Object(serde_json::Map::new()),
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();
        content_refs
            .insert(ContentReference {
                source_artifact_id: artifact_id,
                target_content_hash: blob_hash.clone(),
                kind: "metadata_blob".into(),
                metadata: serde_json::Value::Object(serde_json::Map::new()),
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();
        assert_eq!(
            content_refs.entry_count(),
            2,
            "fixture: two refcount rows seeded for the artifact-about-to-reject"
        );

        // Trigger the Reject path: critical finding under the default
        // policy → block_on_critical fires.
        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // After reject, every refcount row keyed by this source must
        // be gone — both primary_content and metadata_blob, regardless
        // of kind. The artifact row itself stays alive (Rejected is
        // sticky), so this gone-ness can only be the explicit
        // `delete_by_source` sweep — there is no FK CASCADE to mask it.
        assert_eq!(
            content_refs.entry_count(),
            0,
            "ArtifactRejected must sweep every content_references row for the source"
        );
        let primary_rows = content_refs
            .find_by_target(repo_id, &primary_hash, Some("primary_content"))
            .await
            .unwrap();
        assert_eq!(primary_rows.len(), 0, "primary_content row gone");
        let blob_rows = content_refs
            .find_by_target(repo_id, &blob_hash, Some("metadata_blob"))
            .await
            .unwrap();
        assert_eq!(blob_rows.len(), 0, "metadata_blob row gone");
    }

    /// Branch coverage for the
    /// warn-on-fail arm at `record_scan_result` after `reject_from_scan`.
    /// The refcount sweep is post-commit eventual
    /// — when `delete_by_source` fails, the outer
    /// `record_scan_result` MUST still return `Ok` because the
    /// `ArtifactRejected` event has already been appended and the
    /// rejection is the authoritative state change. The refcount row
    /// is left in place and is repaired by the
    /// `RefcountReconcileUseCase` sweep. The test would fail if a
    /// future change aborts on delete-failure.
    #[tokio::test]
    async fn quarantine_reject_refcount_delete_failure_is_warn_only() {
        use hort_domain::ports::content_reference_index::ContentReference;
        let (uc, artifacts, _events, lifecycle, repositories, _projections, content_refs) =
            make_use_case_with_content_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        let repo_id = artifact.repository_id;

        // Seed one refcount row so the post-reject `delete_by_source`
        // has something to (try to) delete. The test would still
        // exercise the warn arm with zero seeded rows, but the
        // assertion "row remained" is sharper than "still empty".
        let primary_hash = artifact.sha256_checksum.clone();
        content_refs
            .insert(ContentReference {
                source_artifact_id: artifact_id,
                target_content_hash: primary_hash.clone(),
                kind: "primary_content".into(),
                metadata: serde_json::Value::Object(serde_json::Map::new()),
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();
        assert_eq!(content_refs.entry_count(), 1, "fixture seeded");

        // Arm the failure on the next delete_by_source call.
        content_refs.fail_next_delete(DomainError::Invariant(
            "synthetic failure: delete_by_source on reject".into(),
        ));

        // Trigger the Reject path. The reject event must commit and
        // the outer call must return Ok despite the refcount sweep
        // failure.
        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("record_scan_result must succeed even when refcount sweep fails");

        // The reject event committed — exactly one ArtifactRejected
        // transition recorded by the lifecycle mock. A future change
        // that aborts the use case on delete-failure would either
        // produce zero transitions (commit happened first, was then
        // unwound — but the mock doesn't unwind, so the count stays
        // 1 either way) or surface the error to the caller above
        // and fail the `.expect`.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "ArtifactRejected must still commit when refcount delete_by_source fails"
        );

        // The seeded refcount row remained — the failed sweep was
        // warned and skipped, exactly the drift Item B3.5 is
        // designed to repair.
        assert_eq!(
            content_refs.entry_count(),
            1,
            "warn-on-fail must leave the seeded row in place; the row is repaired by \
             RefcountRepair::DeleteRejectedSourceRows, not by a retry here"
        );
        let rows = content_refs
            .find_by_target(repo_id, &primary_hash, Some("primary_content"))
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            1,
            "primary_content row still present after the warn arm fired"
        );
    }

    /// Reject path: `ArtifactRejected.reason` carries the first
    /// violation's message verbatim. PolicyEvaluated.violations holds
    /// all of them.
    #[tokio::test]
    async fn record_scan_result_reject_reason_uses_first_violation_message() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let severity = SeveritySummary {
            critical: 1,
            high: 1,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        let batch = &transitions[0].1;
        let DomainEvent::PolicyEvaluated(policy_event) = &batch.events[1].event else {
            panic!("PolicyEvaluated expected");
        };
        let DomainEvent::ArtifactRejected(reject_event) = &batch.events[2].event else {
            panic!("ArtifactRejected expected");
        };
        // Default Critical threshold means `critical` is the first
        // tier above threshold; cve.rs accumulates one violation per
        // non-zero tier above threshold.
        assert_eq!(reject_event.reason, policy_event.violations[0].message);
    }

    // -- release_expired tests (real release authority, ADR 0007) -------------

    /// The MANDATORY fail-closed regression (ADR 0007).
    /// A `Quarantined` artifact whose window has expired (candidacy
    /// satisfied) with **no** successful `ScanCompleted` on its stream
    /// AND **no** `scan_backends:[]` waiver is **NOT** released by
    /// `release_expired` — it stays quarantined. The app layer can
    /// construct neither `ScanSucceeded` (no `ScanCompleted`) nor
    /// `ScanWaived` (the seeded policy has `scan_backends:["trivy"]`),
    /// so no authority is passed to `Artifact::release` and the
    /// candidate falls through the "skipping: not in releasable state"
    /// arm. This is the latent-Critical guard. Do NOT "fix"
    /// this by unconditionally minting `ScanSucceeded` — that re-opens
    /// the never-successfully-scanned auto-release.
    #[test]
    fn release_expired_fail_closed_does_not_release_unscanned() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, lifecycle, repositories, projections) =
                    make_use_case();

                let id1 = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );
                let id2 = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );
                // Seed a *scanning* policy (scan_backends:["trivy"]) for
                // each repo so the only path to release would be a
                // successful ScanCompleted — which we deliberately do
                // NOT seed. No ScanCompleted ∧ no waiver ⇒ fail-closed.
                for id in [id1, id2] {
                    let repo_id = artifacts.get(id).unwrap().repository_id;
                    projections.insert(projection(
                        PolicyScope::Repository(repo_id),
                        SeverityThreshold::Critical,
                    ));
                }
                // already released — not a releasable state regardless.
                let id3 =
                    seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Released);
                let ids = vec![id1, id2, id3];

                let released = uc.release_expired(ids).await.unwrap().released;

                // Nothing is released — no authority is constructible
                // for any candidate.
                assert!(
                    released.is_empty(),
                    "fail-closed: a never-successfully-scanned, non-waived \
                     artifact must NOT timer-release on window expiry"
                );

                // No atomic transitions committed at all.
                let transitions = lifecycle.committed_transitions();
                assert!(transitions.is_empty());
            });
        });

        // No release → the timer counter never fires.
        let entries = snap.into_vec();
        assert!(
            find_counter(
                &entries,
                "hort_quarantine_released_total",
                "reason",
                "timer"
            )
            .is_none(),
            "fail-closed: hort_quarantine_released_total{{reason=timer}} must not fire"
        );
    }

    /// A candidate with a successful `ScanCompleted` on its
    /// stream is released via `ReleaseAuthorization::ScanSucceeded`. The
    /// atomic transition lands `ArtifactReleased` with the timer actor
    /// and `ReleaseReason::Timer`.
    #[tokio::test]
    async fn release_expired_releases_via_scan_succeeded() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_stream_with_scan_completed(&events, artifact_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(released, vec![artifact_id]);
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        assert_eq!(batch.events.len(), 1);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
        // Timer release is system-driven attribution, never admin.
        assert!(ev.released_by_user_id.is_none());
        assert!(ev.justification.is_none());
        assert_eq!(batch.actor, timer_actor());
    }

    /// **One policy read per candidate**, pinned at the port.
    ///
    /// Both of the sweep's release gates are pure functions of (stream,
    /// policy) — the provenance leg (ADR 0027) and the scan-axis ladder
    /// (ADR 0007) — so `release_expired` resolves the policy once at the
    /// top of its loop body and hands the same answer to both. Nothing
    /// downstream of that read can disagree about which policy applied,
    /// and nothing re-reads it.
    ///
    /// Two candidates, deliberately on opposite sides of the ladder: a
    /// clean scan answered at step 1 (which reads no policy field at
    /// all) and a never-scanned artifact answered at step 4. Each must
    /// cost exactly one `list_active`, which is what rules out both
    /// regressions at once — a per-leg resolve bills the clean
    /// candidate twice, and a lazy resolve that skips the read when it
    /// guesses the ladder will not need it bills it zero, by asking a
    /// copy of step 1's question outside the ladder.
    #[tokio::test]
    async fn release_expired_resolves_the_policy_once_per_candidate() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let scanned =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_stream_with_scan_completed(&events, scanned);
        projections.insert(projection(
            PolicyScope::Repository(artifacts.get(scanned).unwrap().repository_id),
            SeverityThreshold::Critical,
        ));
        let unscanned =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        projections.insert(projection(
            PolicyScope::Repository(artifacts.get(unscanned).unwrap().repository_id),
            SeverityThreshold::Critical,
        ));

        let summary = uc.release_expired(vec![scanned, unscanned]).await.unwrap();

        // The premise: both legs of the gate really ran for both
        // candidates — one released, one was held fail-closed. A count
        // taken over a sweep that skipped a candidate would prove
        // nothing about that candidate's reads.
        assert_eq!(
            summary.released,
            vec![scanned],
            "the clean scan releases and the never-scanned artifact does not — otherwise \
             this test is counting the reads of a sweep that did not decide anything"
        );
        assert_eq!(
            summary.skipped_no_scan_authority, 1,
            "the held candidate reached the scan-axis gate"
        );
        assert_eq!(
            projections.list_active_call_count(),
            2,
            "one resolved policy per candidate, shared by the provenance leg and the \
             scan-axis ladder"
        );
    }

    // -----------------------------------------------------------------
    // issue #108 H3 — release authority derives from the LATEST verdict,
    // not the mere presence of a ScanCompleted. The rejecting-scan branch
    // of `record_scan_result` ALSO emits `ScanCompleted` (finding_count >
    // 0), immediately before the `ArtifactRejected` that makes the
    // verdict terminal; a presence-only check treated that record as a
    // release authority for the very artifact it just condemned.
    // -----------------------------------------------------------------

    /// The latest (and only) `ScanCompleted` is DIRTY (`finding_count >
    /// 0`), immediately followed by `ArtifactRejected` — exactly the
    /// batch shape `record_scan_result`'s reject branch commits. Must NOT
    /// construct `ScanSucceeded`: no authority is resolvable (no waiver
    /// policy seeded either), so the candidate stays quarantined.
    #[tokio::test]
    async fn release_expired_denies_release_when_latest_scan_is_dirty() {
        let (uc, artifacts, events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(3, SeverityThreshold::Critical),
                ),
                rejected_event(artifact_id, 2),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "a dirty latest ScanCompleted must never authorize release, even though a \
             ScanCompleted IS present on the stream — issue #108 H3"
        );
    }

    /// The latest `ScanCompleted` is CLEAN, but an `ArtifactRejected`
    /// appears LATER on the stream than it (e.g. an admin/curation reject
    /// landed after a clean scan). Must NOT construct `ScanSucceeded` —
    /// the clean scan is stale with respect to the subsequent rejection.
    #[tokio::test]
    async fn release_expired_denies_release_when_clean_scan_followed_by_later_reject() {
        let (uc, artifacts, events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(artifact_id, 1, no_findings()),
                rejected_event(artifact_id, 2),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "a clean ScanCompleted followed by a LATER ArtifactRejected must not authorize \
             release — issue #108 H3"
        );
    }

    // -----------------------------------------------------------------
    // Truncation is not completeness.
    //
    // The authority above is derived from the LATEST `ScanCompleted` and
    // the suffix after it. Both halves are answers about the whole
    // stream, and a capped `ReadFrom::Start` read only supplies the whole
    // stream while the stream fits inside `STREAM_EVENT_CAP`. Past the
    // cap the reverse scan finds the latest scan *among the oldest `STREAM_EVENT_CAP`*
    // and the suffix check runs over events that are not the suffix — so
    // a stale clean scan reads as current and the rejection that
    // superseded it is invisible. `read_artifact_stream` refuses such a
    // read instead; the candidate stays quarantined, which is the
    // fail-closed answer.
    // -----------------------------------------------------------------

    /// Pad `stream` out to `total` events with `ArtifactQuarantined`
    /// filler, renumbering nothing: callers place the meaningful events
    /// and say where the filler goes.
    fn filler_events(
        stream_id: &StreamId,
        artifact_id: Uuid,
        positions: std::ops::Range<u64>,
    ) -> Vec<PersistedEvent> {
        positions
            .map(|p| dummy_persisted_event(stream_id, artifact_id, p))
            .collect()
    }

    /// A clean scan early on the stream, a rejection PAST the cap, and
    /// enough events between them that a capped read sees the first and
    /// not the second. The release authorization must not decide at all.
    ///
    /// This is the shape the retention-expiry bypass produced: nothing but
    /// that append could grow an artifact stream this far, and the moment
    /// one did, this sweep would release a rejected artifact on the
    /// strength of a superseded clean scan.
    #[tokio::test]
    async fn release_expired_refuses_to_decide_on_a_stream_past_the_event_cap() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);

        let mut stream = vec![
            dummy_persisted_event(&stream_id, artifact_id, 0),
            // The stale clean verdict — inside any capped read.
            scan_completed_event(artifact_id, 1, no_findings()),
        ];
        stream.extend(filler_events(
            &stream_id,
            artifact_id,
            2..STREAM_EVENT_CAP + 1,
        ));
        // The rejection that supersedes it — outside a capped read.
        stream.push(rejected_event(artifact_id, STREAM_EVENT_CAP + 1));
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP + 2);
        events.set_stream(&stream_id, stream);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(
            summary.released.is_empty(),
            "an over-cap stream must not authorize release: the clean scan a truncated \
             read finds is superseded by an ArtifactRejected the read never reaches"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no transition at all — the candidate is skipped, not released and not \
             re-quarantined"
        );
    }

    /// The counter-factual for the test above: the SAME event shape, with
    /// the rejection inside the cap. Without it the assertion above would
    /// also hold for a fixture that never had a release authority to begin
    /// with.
    #[tokio::test]
    async fn release_expired_reads_a_rejection_that_sits_at_the_cap_boundary() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);

        let mut stream = vec![
            dummy_persisted_event(&stream_id, artifact_id, 0),
            scan_completed_event(artifact_id, 1, no_findings()),
        ];
        stream.extend(filler_events(
            &stream_id,
            artifact_id,
            2..STREAM_EVENT_CAP - 1,
        ));
        // Last event of a stream that sits exactly ON the cap: still read.
        stream.push(rejected_event(artifact_id, STREAM_EVENT_CAP - 1));
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP);
        events.set_stream(&stream_id, stream);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(
            summary.released.is_empty(),
            "a stream exactly at the cap IS read completely, so the trailing rejection \
             is seen and denies the authority"
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// One frozen candidate must not stop the pass: the over-cap artifact
    /// is skipped and the healthy candidate behind it still releases.
    /// Propagating the refusal instead would let a single unreadable
    /// stream stall every release in the fleet, tick after tick.
    #[tokio::test]
    async fn release_expired_skips_an_over_cap_candidate_and_keeps_sweeping() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let frozen =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let healthy =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let frozen_stream = StreamId::artifact(frozen);
        let mut stream = vec![dummy_persisted_event(&frozen_stream, frozen, 0)];
        stream.extend(filler_events(
            &frozen_stream,
            frozen,
            1..STREAM_EVENT_CAP + 1,
        ));
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP + 1);
        events.set_stream(&frozen_stream, stream);

        seed_stream_with_scan_completed(&events, healthy);

        let summary = uc
            .release_expired(vec![frozen, healthy])
            .await
            .expect("an unreadable candidate must not fail the whole sweep");

        assert_eq!(
            summary.released,
            vec![healthy],
            "the healthy candidate behind the frozen one must still release"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// An EARLIER dirty scan + reject — re-judged by a policy loosen that
    /// returned the artifact to the hold — then a LATER clean rescan with
    /// no further reject after it: the latest `ScanCompleted` (clean) has
    /// no `ArtifactRejected` after it on the stream, so `ScanSucceeded`
    /// DOES apply — the predicate is about the latest verdict, not "was
    /// there ever a rejection anywhere on the stream".
    ///
    /// The re-judgement is part of the premise, not decoration: it is the
    /// only way a scan-rejected artifact reaches the hold again, and the
    /// event that lifts the rejection. Without it the row is a `Quarantined`
    /// one with a rejection still in force — see
    /// `release_expired_holds_a_row_moved_into_the_hold_over_a_rejection_in_force`.
    #[tokio::test]
    async fn release_expired_releases_via_scan_succeeded_after_a_later_clean_rescan() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        let [re_evaluated, re_quarantined] = persisted_in_window_re_judgement(artifact_id, 3);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(3, SeverityThreshold::Critical),
                ),
                rejected_event(artifact_id, 2),
                re_evaluated,
                re_quarantined,
                scan_completed_event(artifact_id, 5, no_findings()),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "the LATEST ScanCompleted is clean and nothing rejects after it — issue #108 H3 \
             looks at the latest verdict, not stream-wide presence of any rejection"
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// **The delayed path.** A row a re-evaluation moved back into the
    /// hold over a rejection it did not lift — a reason that is not
    /// scan-clearable first, a scanner rejection over it, and a
    /// re-judgement that read only the latest one — is `Quarantined`, and a
    /// later clean rescan makes its latest scan verdict a pass. The timer
    /// still does not release it: the rejections in force bind every source
    /// state, and an unattended release lifts none of them — not the
    /// unwaivable corruption and admin rejections, and not the curator,
    /// curation and provenance ones only a curator's waive lifts.
    #[tokio::test]
    async fn release_expired_holds_a_row_moved_into_the_hold_over_a_rejection_in_force() {
        use hort_domain::events::RejectionReason as R;
        for beneath in [
            R::Corruption,
            R::Admin,
            R::Provenance,
            R::Curator {
                curator_id: Uuid::from_u128(0xB10C),
            },
            R::CurationRetroactive {
                rule_id: Uuid::from_u128(0xEE),
            },
        ] {
            let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
            let artifact_id =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            let stream_id = StreamId::artifact(artifact_id);
            let mut stream = persisted_moved_into_hold_over(artifact_id, beneath.clone());
            stream.push(scan_completed_event(artifact_id, 5, no_findings()));
            events.set_stream(&stream_id, stream);

            let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

            assert!(
                summary.released.is_empty(),
                "{beneath:?} is in force: a clean latest scan does not lift it"
            );
            assert!(lifecycle.committed_transitions().is_empty());
            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::Quarantined
            );
            assert_eq!(
                summary,
                ReleaseExpiredSummary {
                    held_rejection_in_force: 1,
                    ..Default::default()
                },
                "{beneath:?}: the hold is counted as the rejection's, and as nothing else"
            );
        }
    }

    /// **The hold by a rejection in force is attributed to itself before
    /// the other gates claim it.** A row held over a rejection in force is
    /// still `Quarantined`; with no later clearing scan it used to land in
    /// `skipped_no_scan_authority` — a backlog that drains when scanners
    /// catch up, which this one never does — and with its provenance
    /// pending it would read as a signature on its way. Neither describes
    /// a row whose one exit is a curator's waive, which reads neither.
    #[tokio::test]
    async fn release_expired_attributes_a_hold_by_a_rejection_in_force_before_the_other_gates() {
        use hort_domain::events::RejectionReason;

        // No clearing scan after the re-judgement: no scan authority.
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        events.set_stream(
            &StreamId::artifact(artifact_id),
            persisted_moved_into_hold_over(artifact_id, RejectionReason::Corruption),
        );
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(
            summary,
            ReleaseExpiredSummary {
                held_rejection_in_force: 1,
                ..Default::default()
            },
            "not a scanner backlog"
        );
        assert!(lifecycle.committed_transitions().is_empty());

        // Provenance pending as well: still the rejection's hold.
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_required_provenance_policy(&projections, repo_id);
        let mut stream = persisted_moved_into_hold_over(artifact_id, RejectionReason::Provenance);
        stream.push(scan_completed_event(artifact_id, 5, no_findings()));
        events.set_stream(&StreamId::artifact(artifact_id), stream);
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(
            summary,
            ReleaseExpiredSummary {
                held_rejection_in_force: 1,
                ..Default::default()
            },
            "not a pending signature"
        );
        assert!(lifecycle.committed_transitions().is_empty());

        // The counterweight: the same row with the rejection lifted by an
        // accepted re-judgement is an ordinary scan-authority backlog.
        let (uc, artifacts, events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        events.set_stream(
            &StreamId::artifact(artifact_id),
            persisted_moved_into_hold_over(artifact_id, RejectionReason::ScanPolicyRetroactive),
        );
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(summary.held_rejection_in_force, 0, "nothing is in force");
    }

    /// The same delayed case on the **inline** path: a clean scan landing
    /// past the deadline on a row held over a rejection in force commits
    /// its verdict and no release. The inline decision folds the complete
    /// prior stream and the batch on top of it — the batch alone holds no
    /// `ArtifactRejected` at all, so a fold over it would release.
    #[tokio::test]
    async fn a_clean_scan_does_not_release_inline_over_a_rejection_in_force() {
        for unwaivable in [
            hort_domain::events::RejectionReason::Corruption,
            hort_domain::events::RejectionReason::Admin,
        ] {
            let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
            let artifact_id = seed_quarantined_with_anchor(
                &artifacts,
                &repositories,
                chrono::Duration::hours(25),
            );
            events.set_stream(
                &StreamId::artifact(artifact_id),
                persisted_moved_into_hold_over(artifact_id, unwaivable.clone()),
            );

            uc.record_scan_result(
                artifact_id,
                "trivy".into(),
                Vec::new(),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{unwaivable:?}: the verdict commits");
            let (saved, batch, _metadata) = &transitions[0];
            assert!(
                !batch
                    .events
                    .iter()
                    .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))),
                "{unwaivable:?} is in force: no inline release"
            );
            assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
        }
    }

    /// **A valid earlier waive is not a permanent block** on the timer
    /// path. A provenance rejection a curator waived, a later scan-policy
    /// rejection over the released artifact, and a policy loosen that
    /// re-judged that one and returned the artifact to the hold: every
    /// rejection was lifted by the authority that reaches it, so the timer
    /// releases on the clean scan after them.
    #[tokio::test]
    async fn release_expired_releases_after_an_earlier_waive_and_a_later_re_judgement() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        let [re_evaluated, re_quarantined] = persisted_in_window_re_judgement(artifact_id, 4);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                persisted_artifact_rejected(
                    artifact_id,
                    hort_domain::events::RejectionReason::Provenance,
                    1,
                ),
                persisted_artifact_released(artifact_id, ReleaseReason::Curator, 2),
                persisted_artifact_rejected(
                    artifact_id,
                    hort_domain::events::RejectionReason::ScanPolicyRetroactive,
                    3,
                ),
                re_evaluated,
                re_quarantined,
                scan_completed_event(artifact_id, 6, no_findings()),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(released, vec![artifact_id]);
        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// A candidate whose resolved `ScanPolicy` has
    /// `scan_backends == []` (scanning waived by operator policy) is
    /// released via `ReleaseAuthorization::ScanWaived` even with **no**
    /// `ScanCompleted` on its stream.
    #[tokio::test]
    async fn release_expired_releases_via_scan_waived() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_scan_waived_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(released, vec![artifact_id]);
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
    }

    /// The same waiver, over a candidate whose own `ScanCompleted` is
    /// on its stream carrying a verdict the gate cannot read — and it
    /// authorizes nothing.
    ///
    /// The waiver is a statement about what the operator REQUIRES,
    /// never about what the scanner DID: `scan_backends: []` says this
    /// scope is un-scanned by design, which is false of an artifact
    /// that has been scanned. `ScanWaived` claims "no scan evidence
    /// exists, and none is required"; here the first half is false, so
    /// no authority is constructible and the candidate stays
    /// quarantined until a rescan records a verdict the gate can read.
    ///
    /// Reachable today, two ways, which is why this is a test and not
    /// a note: a dirty `ScanCompleted` written before the scan path
    /// appended its verdict unconditionally (the stream below), or a
    /// scan that ran under `enforcement: record` before the policy
    /// changed to `reject` with the backend list emptied. Either way
    /// the artifact is still `quarantined`, so the sweep sees it.
    #[tokio::test]
    async fn release_expired_waiver_does_not_release_a_blocking_observation() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_scan_waived_policy(&projections, repo_id);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(13, SeverityThreshold::High),
                ),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "a declaration that nothing is scanned cannot release an artifact that was \
             scanned — the observation on its stream is what the gate must answer about"
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }

    // -----------------------------------------------------------------
    // `enforcement: record` — the `ScanRecorded` release authority.
    //
    // A record-mode artifact's own latest `ScanCompleted` is DIRTY, so
    // `ScanSucceeded` is by construction unavailable to it. These pin
    // that `ScanRecorded` fills exactly that gap and nothing wider.
    // -----------------------------------------------------------------

    /// A dirty latest `ScanCompleted` with NO later `ArtifactRejected`
    /// (the shape a `record`-mode scan commits) under an
    /// `enforcement: record` policy releases via `ScanRecorded`.
    #[tokio::test]
    async fn release_expired_releases_via_scan_recorded_under_record_enforcement() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_record_enforcement_policy(&projections, repo_id, SeverityThreshold::Critical);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(3, SeverityThreshold::Critical),
                ),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "under enforcement:record a scanned artifact releases despite its dirty verdict"
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
    }

    /// The SAME stream under the default `enforcement: reject` does not
    /// release — the authority comes from the policy, not from the
    /// stream shape alone. This is the control for the test above.
    #[tokio::test]
    async fn release_expired_dirty_scan_under_reject_enforcement_stays_held() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(3, SeverityThreshold::Critical),
                ),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(released.is_empty());
    }

    /// `record` un-gates the VERDICT, never the OBSERVATION: an artifact
    /// with no `ScanCompleted` at all on its stream is NOT released, even
    /// under `enforcement: record`. Quarantine invariant 2 (a
    /// never-successfully-scanned artifact never releases on the timer
    /// alone) is untouched by the enforcement mode.
    #[tokio::test]
    async fn release_expired_record_enforcement_never_releases_an_unscanned_artifact() {
        let (uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_record_enforcement_policy(&projections, repo_id, SeverityThreshold::Critical);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "enforcement:record must not become a waiver — with no ScanCompleted there is \
             no observation to record, and the fail-closed predicate holds the artifact"
        );
    }

    /// A LATER `ArtifactRejected` (a curation / admin / provenance
    /// rejection landing after the scan) suppresses `ScanRecorded` too —
    /// a scan-axis authority must never un-block a rejection from
    /// another axis.
    #[tokio::test]
    async fn release_expired_record_enforcement_denied_when_rejected_after_the_scan() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_record_enforcement_policy(&projections, repo_id, SeverityThreshold::Critical);
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(3, SeverityThreshold::Critical),
                ),
                rejected_event(artifact_id, 2),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(released.is_empty());
    }

    // -----------------------------------------------------------------
    // One predicate decides the scan axis — both release paths, in one
    // place.
    //
    // The sweep and the scan-time inline fast path release the SAME
    // artifact, and which of them decides depends only on whether the
    // observation window had elapsed when the scan landed. They used to
    // answer from two different facts: the sweep from the raw
    // `ScanCompleted.finding_count`, the fast path from its own policy
    // verdict. So an artifact whose findings did not breach the
    // threshold released when its scan finished after the window and
    // hung forever when it finished inside it — the measured production
    // case, and a behaviour no document described, because it was not a
    // rule but the arithmetic of a divergence.
    //
    // Both paths now read `scan_history::latest_scan_standing`. These
    // tests sit together, rather than each beside its own path's
    // siblings, so the agreement is visible at one place instead of
    // inferred from two.
    // -----------------------------------------------------------------

    /// **The production case, as a test (sweep half).** Thirteen
    /// findings, no CRITICAL, in a repository with the default
    /// `enforcement: reject` and a `Critical` threshold: the verdict
    /// recorded beside the scan passed, so the window's expiry releases
    /// the artifact. The raw count the sweep used to read is 13, and it
    /// refused this artifact on every cycle for as long as it ran.
    ///
    /// The authority is `ScanCleared` — the token for "the scan found
    /// things and the verdict permitted them", asserted directly on the
    /// resolver's return by
    /// [`resolve_release_authority_names_scan_cleared_for_permitted_findings`]
    /// below (the release event does not carry the authority, so there
    /// is nothing to assert here beyond the release itself).
    #[tokio::test]
    async fn release_expired_releases_a_passing_verdict_with_findings() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // `projection()` is `enforcement: Reject` — so this release can
        // only come from step 1, never from the `record` arm.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(13, SeverityThreshold::High),
                ),
                persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 2),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "findings that did not breach the threshold must not hold an artifact past its \
             window — the gate reads the recorded verdict, not the finding count"
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
    }

    /// **The same artifact, scanned after its window had elapsed
    /// (fast-path half).** Identical policy and identical findings; the
    /// only difference is that the scan lands late, so the inline
    /// release decides instead of the sweep. It must reach the same
    /// answer — that agreement is the whole point of the shared
    /// predicate, and its absence was the defect.
    #[tokio::test]
    async fn scan_fast_path_releases_a_passing_verdict_with_findings() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // `projection()` carries `quarantine_duration_secs: 0`, so the
        // computed deadline collapses onto the anchor and the window has
        // already elapsed when this scan result lands.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        let severity = SeveritySummary {
            critical: 0,
            high: 13,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _metadata) = &transitions[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Released,
            "the same findings, the same policy — only the scan's timing differs, and that \
             must not decide whether the artifact is reachable"
        );
        // `ScanCompleted(13 findings)` + `PolicyEvaluated(Pass)` +
        // `ArtifactReleased`, in that order and in one append: the
        // verdict precedes the release it authorizes.
        let tail = assert_passing_verdict_prefix(&batch.events);
        let DomainEvent::ArtifactReleased(ev) = &tail[0].event else {
            panic!("expected ArtifactReleased after the verdict pair");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
        let DomainEvent::ScanCompleted(scan) = &batch.events[0].event else {
            panic!("expected ScanCompleted first");
        };
        assert_eq!(
            scan.finding_count, 13,
            "the count is untouched — it is simply not what the gate reads"
        );
    }

    // -----------------------------------------------------------------
    // ... and the authority it releases under says what was checked.
    //
    // Both paths above release the SAME artifact for the SAME reason: a
    // verdict that permitted the findings it saw. Neither releases it
    // under `ScanSucceeded`, whose own contract is "the latest
    // `ScanCompleted` carries `finding_count == 0`" — a premise this
    // artifact has never satisfied. `ScanCleared` is that case's own
    // authority; a finding-free scan keeps `ScanSucceeded`.
    //
    // The authority is asserted where it EXISTS, which is different on
    // the two paths and on neither of them the event: the sweep returns
    // it from `resolve_release_authority`, the fast path only ever
    // surfaces it on the release `info!` line. The durable answer to
    // "what was checked?" is the stream triple, pinned by
    // `scan_cleared_release_leaves_the_verdict_triple_on_the_stream`.
    // -----------------------------------------------------------------

    /// Sweep half, at the resolver's return: a passing verdict over a
    /// non-empty finding list resolves to `ScanCleared`.
    #[tokio::test]
    async fn resolve_release_authority_names_scan_cleared_for_permitted_findings() {
        let (_uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // `enforcement: Reject` — so this can only be step 1's answer,
        // never the `record` arm's.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![
            dummy_persisted_event(&stream_id, artifact_id, 0),
            scan_completed_event(
                artifact_id,
                1,
                findings_in_tier(13, SeverityThreshold::High),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 2),
        ];

        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::ScanCleared),
            "findings the verdict permitted must not be audited as a finding-free scan"
        );
    }

    /// The control, same resolver: a finding-free scan still resolves to
    /// `ScanSucceeded`. `ScanCleared` must cover its own case and not
    /// one inch more — the token's value is that each of the two says
    /// something the other does not.
    #[tokio::test]
    async fn resolve_release_authority_still_names_scan_succeeded_for_a_clean_scan() {
        let (_uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![
            dummy_persisted_event(&stream_id, artifact_id, 0),
            scan_completed_event(artifact_id, 1, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 2),
        ];

        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::ScanSucceeded),
            "a scan that found nothing is exactly what ScanSucceeded claims"
        );
    }

    /// Fast-path half. The inline release returns no authority to a
    /// caller and the event does not carry one, so the `authority`
    /// field of the release `info!` line is where the minted token
    /// exists on this path — and it is also what an operator reads.
    /// Both cases ride one subscriber: the artifact with permitted
    /// findings must log `scan_cleared`, the clean one `scan_succeeded`.
    #[test]
    fn scan_fast_path_info_log_names_the_authority_it_minted() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();

            // `projection()` carries `quarantine_duration_secs: 0`, so
            // both windows have already elapsed when the scan lands and
            // the inline release decides for both artifacts.
            let with_findings =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            projections.insert(projection(
                PolicyScope::Repository(artifacts.get(with_findings).unwrap().repository_id),
                SeverityThreshold::Critical,
            ));
            let clean =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            projections.insert(projection(
                PolicyScope::Repository(artifacts.get(clean).unwrap().repository_id),
                SeverityThreshold::Critical,
            ));

            let high_only = SeveritySummary {
                critical: 0,
                high: 13,
                medium: 0,
                low: 0,
                negligible: 0,
            };
            uc.record_scan_result(
                with_findings,
                "trivy".into(),
                findings_from_summary(&high_only),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();
            uc.record_scan_result(
                clean,
                "trivy".into(),
                Vec::new(),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();
        });

        let records = captured.lock().unwrap();
        let release_lines: Vec<&String> = records
            .iter()
            .filter(|(lvl, msg)| {
                *lvl == tracing::Level::INFO
                    && msg.contains("released expired artifact")
                    && msg.contains("scan_complete_fast_path")
            })
            .map(|(_, msg)| msg)
            .collect();
        assert_eq!(
            release_lines.len(),
            2,
            "both artifacts release inline; saw {records:?}"
        );
        assert!(
            release_lines
                .iter()
                .any(|msg| msg.contains("authority=scan_cleared")),
            "the permitted-findings release must be audited as scan_cleared; \
             saw {release_lines:?}"
        );
        assert!(
            release_lines
                .iter()
                .any(|msg| msg.contains("authority=scan_succeeded")),
            "the clean release keeps scan_succeeded; saw {release_lines:?}"
        );
    }

    /// **The durable audit answer, as a test.** An operator asking
    /// "what was checked before this artifact became reachable?" six
    /// months later has no log line left to read — the answer has to be
    /// recoverable from the stream, and it is: `ScanCompleted` (with its
    /// finding count) → `PolicyEvaluated{Pass}` → `ArtifactReleased`
    /// with `released_by: Timer`, in that order and in ONE append.
    ///
    /// Read off the batches the event store was handed for this
    /// artifact's stream, which for a freshly-seeded artifact IS its
    /// whole stream: the mock records appends rather than folding them
    /// into the map `read_stream` serves, so `appended_batches()` is the
    /// durable record here and `read_stream` would answer about the
    /// seeded prefix only.
    ///
    /// Deliberately NOT asserted on the event's fields: `ArtifactReleased`
    /// carries `artifact_id` / `released_by` / `released_by_user_id` /
    /// `justification` and no authority, and must not start carrying one
    /// — the ordered triple is the record, and the `authority` token is
    /// the live signal beside it.
    #[tokio::test]
    async fn scan_cleared_release_leaves_the_verdict_triple_on_the_stream() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        let high_only = SeveritySummary {
            critical: 0,
            high: 13,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&high_only),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let stream_id = StreamId::artifact(artifact_id);
        let stream: Vec<DomainEvent> = events
            .appended_batches()
            .into_iter()
            .filter(|batch| batch.stream_id == stream_id)
            .flat_map(|batch| batch.events.into_iter().map(|e| e.event))
            .collect();
        let shape: Vec<&str> = stream.iter().map(DomainEvent::event_type).collect();
        assert_eq!(
            shape,
            vec!["ScanCompleted", "PolicyEvaluated", "ArtifactReleased"],
            "the stream must answer 'what was checked' without a log line"
        );
        let DomainEvent::ScanCompleted(scan) = &stream[0] else {
            panic!("expected ScanCompleted first");
        };
        assert_eq!(
            scan.finding_count, 13,
            "the durable record keeps the finding count the authority no longer over-claims"
        );
        let DomainEvent::PolicyEvaluated(verdict) = &stream[1] else {
            panic!("expected PolicyEvaluated second");
        };
        assert_eq!(
            verdict.result,
            PolicyResult::Pass,
            "the verdict that authorized the release is the one recorded beside the scan"
        );
        let DomainEvent::ArtifactReleased(release) = &stream[2] else {
            panic!("expected ArtifactReleased third");
        };
        assert_eq!(release.artifact_id, artifact_id);
        assert_eq!(release.released_by, ReleaseReason::Timer);
    }

    /// A latest verdict that BLOCKS releases under neither path. Sweep
    /// half: a `PolicyEvaluated(Fail)` beside the latest scan, no later
    /// rejection, `enforcement: reject` — no authority is constructible
    /// and the candidate stays quarantined.
    #[tokio::test]
    async fn release_expired_denies_a_blocking_latest_verdict() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(13, SeverityThreshold::High),
                ),
                persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 2),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "a blocking verdict is a blocking verdict whatever the finding count says"
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// Fast-path half of the same property: a verdict that blocks under
    /// `enforcement: reject` takes the rejecting branch, which appends
    /// no inline release at all — even though the window had already
    /// elapsed when the scan landed.
    #[tokio::test]
    async fn scan_fast_path_denies_a_blocking_latest_verdict() {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _metadata) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))),
            "an elapsed window must not release a blocking verdict inline"
        );
    }

    /// Neither does an artifact with no `ScanCompleted` at all — and a
    /// `PolicyEvaluated(Pass)` on its own is NOT a substitute. The
    /// promotion gate writes exactly that event to the artifact's own
    /// stream, so "a passing verdict exists" and "a scan was observed"
    /// have to stay separate questions: `enforcement: reject` here, and
    /// quarantine invariant 2 holds regardless of the mode.
    ///
    /// The fast path has no counterpart case: it reaches the authority
    /// decision only from a batch that opens with the `ScanCompleted` it
    /// is committing.
    #[tokio::test]
    async fn release_expired_denies_a_verdict_with_no_scan_completed() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 1),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "a passing verdict with nothing scanned is not a release authority — the gate \
             needs the observation, not just a policy decision"
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// The legacy satisfier, pinned. A `ScanCompleted{finding_count: 0}`
    /// with **no** `PolicyEvaluated` beside it is an artifact scanned
    /// before the scan path appended its verdict unconditionally. It
    /// still releases: a zero finding count is the only evidence left
    /// that nothing blocked, and it is sufficient — no threshold in any
    /// policy blocks on an empty finding list. There is no backfill;
    /// the leg retires itself as those artifacts are rescanned.
    #[tokio::test]
    async fn release_expired_releases_a_legacy_clean_scan_with_no_recorded_verdict() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(artifact_id, 1, no_findings()),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "a clean scan written before the verdict event existed must keep releasing"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// The other half of the legacy population, and the cost of having
    /// no backfill stated as a test: findings, no verdict, `enforcement:
    /// reject`. The count cannot say whether they blocked, so the gate
    /// holds the artifact — the pre-change behaviour for this stream
    /// shape, unchanged. It releases on its next rescan, which records a
    /// verdict.
    #[tokio::test]
    async fn release_expired_holds_a_legacy_dirty_scan_with_no_recorded_verdict() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        let stream_id = StreamId::artifact(artifact_id);
        events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, artifact_id, 0),
                scan_completed_event(
                    artifact_id,
                    1,
                    findings_in_tier(13, SeverityThreshold::High),
                ),
            ],
        );

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "an unreadable verdict is one the gate must not act on; the rescan that records \
             one is what releases this artifact"
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }
    // -----------------------------------------------------------------
    // The scan-axis cross-table.
    //
    // The tests above pin the two paths one case at a time. This is the
    // same question asked of every combination at once — (finding count
    // × severity relative to the threshold × `enforcement` mode ×
    // window elapsed or not when the scan landed) — with the two paths'
    // answers compared to EACH OTHER rather than only to an expected
    // value. That comparison is the property worth having: it fails on
    // a future re-divergence, not merely on today's symptom, and it
    // cannot be satisfied by two implementations that agree today.
    //
    // Two things the earlier corpus could not do, and this table does:
    //
    // 1. **The fixture states the tier at the call site.** "Thirteen
    //    findings, none above the threshold" is a row here, written as
    //    one. The `ScanCompleted` fixture used to take a bare count and
    //    derive `critical: u32::from(count > 0)`, so every non-zero
    //    call site described a CRITICAL and the clearing branch's
    //    `finding_count` condition only ever ran in the false
    //    direction; reaching the true direction then took a second
    //    fixture that rewrote the first one's summary after the fact,
    //    which is a shape no call site can read a decision out of.
    // 2. **The sweep half reads what the scan path wrote.** Each row
    //    runs `record_scan_result` with the observation window still
    //    open, settles the batch it committed onto the artifact's
    //    stream (`settle_appended_events_into_stream`), and only then
    //    sweeps. There is no hand-built stream in the sweep half, so no
    //    fixture stands between the two paths to make them agree.
    //
    // 3. **`scan_backends: []` is crossed too**, and it is the
    //    dimension the table was written without. The waiver and the
    //    `enforcement: record` arm are the pair the two release paths
    //    disagreed about while each walked its own steps: the sweep
    //    read the waiver first, the fast path had no waiver arm at all
    //    and ended at `unwrap_or(ScanRecorded)`. A `Quarantined`
    //    artifact under `enforcement: record` AND `scan_backends: []`
    //    whose verdict blocks therefore released under `scan_waived`
    //    when its scan landed inside its observation window and under
    //    `scan_recorded` when it landed after — both paths released it,
    //    so only the audited token diverged, but it was chosen by scan
    //    timing, which is the property this table exists to forbid. The
    //    row below pins the answer: `scan_recorded` on both paths,
    //    because a token must state what was actually checked and the
    //    scan ran. The two arms no longer overlap at all — the waiver
    //    requires that nothing was scanned — so the row now records a
    //    settled question rather than a preference between two
    //    applicable answers.
    // -----------------------------------------------------------------

    /// What one release path concluded about the scan axis for one row.
    ///
    /// Read from the path's own output — the batch it committed and the
    /// release `info!` line it emitted — never recomputed from the
    /// production expression under test.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ScanAxisVerdict {
        /// Did this path release the artifact?
        released: bool,
        /// The `authority` token on the release line. That line is the
        /// only place EITHER path surfaces the minted authority (the
        /// `ArtifactReleased` event deliberately carries none), and it
        /// is what an operator reads. `None` ⇔ nothing was released.
        authority: Option<String>,
    }

    /// One row: the evidence, the policy, and the verdict BOTH paths
    /// must reach.
    struct ScanAxisRow {
        /// Row name — printed in every failure message.
        name: &'static str,
        /// The decision boundary this row crosses. Prose, because the
        /// value of the row is which side of which boundary it sits on.
        boundary: &'static str,
        /// The scanner's output. Every row seeds a `Critical`
        /// threshold, so the tier here IS "severity relative to the
        /// threshold".
        findings: SeveritySummary,
        enforcement: ScanEnforcement,
        /// Did the operator declare this scope un-scanned
        /// (`scan_backends: []`)? The dimension the two release paths
        /// read in opposite orders against the `enforcement: record`
        /// arm, and so the one that decided which token a release was
        /// audited under.
        scan_waived: bool,
        /// The authority the sweep's resolver must return for this row.
        /// Asserted at the enum, where the sweep actually produces it.
        authority: Option<ReleaseAuthorization>,
        /// The audited token both paths' release line must carry.
        /// Stated independently of [`Self::authority`] rather than
        /// derived through `release_authority_label`: a test that
        /// borrows production's mapping cannot see two labels swapped.
        authority_label: Option<&'static str>,
    }

    /// Every reachable combination of the four dimensions, against a
    /// `Critical` threshold — plus a second below-threshold tier, so
    /// "the verdict cleared" is not read off one severity bucket.
    /// `None` authority ⇔ the row must not release.
    fn scan_axis_rows() -> Vec<ScanAxisRow> {
        vec![
            ScanAxisRow {
                name: "clean / reject",
                boundary: "finding_count == 0 — the clearing arm's finding bit is FALSE, so \
                           the authority asserts an empty finding list",
                findings: no_findings(),
                enforcement: ScanEnforcement::Reject,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanSucceeded),
                authority_label: Some("scan_succeeded"),
            },
            ScanAxisRow {
                name: "clean / record",
                boundary: "the clearing arm precedes the `record` arm: a verdict that cleared \
                           is audited as what it checked, never as an un-gated one",
                findings: no_findings(),
                enforcement: ScanEnforcement::Record,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanSucceeded),
                authority_label: Some("scan_succeeded"),
            },
            ScanAxisRow {
                name: "13 high / reject",
                boundary: "finding_count > 0 with a CLEARING verdict — the other direction \
                           of the condition inside the `if let`, and the case a bare-count \
                           fixture cannot state",
                findings: findings_in_tier(13, SeverityThreshold::High),
                enforcement: ScanEnforcement::Reject,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanCleared),
                authority_label: Some("scan_cleared"),
            },
            ScanAxisRow {
                name: "13 high / record",
                boundary: "the same clearing verdict under the other enforcement mode: \
                           `record` must not relabel a release the verdict already authorized",
                findings: findings_in_tier(13, SeverityThreshold::High),
                enforcement: ScanEnforcement::Record,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanCleared),
                authority_label: Some("scan_cleared"),
            },
            ScanAxisRow {
                name: "4 medium / reject",
                boundary: "the same side of the threshold reached from a second tier: what \
                           clears is the recorded verdict, not a particular severity bucket",
                findings: findings_in_tier(4, SeverityThreshold::Medium),
                enforcement: ScanEnforcement::Reject,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanCleared),
                authority_label: Some("scan_cleared"),
            },
            ScanAxisRow {
                name: "1 critical / reject",
                boundary: "the threshold itself: a verdict that BLOCKS constructs no \
                           authority on either path",
                findings: findings_in_tier(1, SeverityThreshold::Critical),
                enforcement: ScanEnforcement::Reject,
                scan_waived: false,
                authority: None,
                authority_label: None,
            },
            ScanAxisRow {
                name: "1 critical / record",
                boundary: "the enforcement boundary: the same blocking verdict, un-gated by \
                           `record` and audited as the recorded verdict it is",
                findings: findings_in_tier(1, SeverityThreshold::Critical),
                enforcement: ScanEnforcement::Record,
                scan_waived: false,
                authority: Some(ReleaseAuthorization::ScanRecorded),
                authority_label: Some("scan_recorded"),
            },
            ScanAxisRow {
                name: "1 critical / record / scan_backends:[]",
                boundary: "a recorded blocking verdict inside a scope the operator \
                           declared un-scanned — the row the two paths disagreed about \
                           for as long as each walked its own steps. `scan_recorded` is \
                           the only honest token: `scan_waived` would claim no scan \
                           evidence exists for an artifact whose scan is on its own \
                           stream, which is also why the waiver arm no longer reaches \
                           this row at all",
                findings: findings_in_tier(1, SeverityThreshold::Critical),
                enforcement: ScanEnforcement::Record,
                scan_waived: true,
                authority: Some(ReleaseAuthorization::ScanRecorded),
                authority_label: Some("scan_recorded"),
            },
        ]
    }

    /// Seed the row's policy: a `Critical` threshold (so the tier of
    /// the findings decides whether the verdict blocks), the row's
    /// enforcement mode, and an observation window that either has
    /// already elapsed when the scan lands or has not.
    /// `window_elapsed_at_scan_time` argument for the fast-path half:
    /// the deadline is already behind the scan, so the inline release
    /// decides.
    const WINDOW_ELAPSED: bool = true;
    /// ... and for the sweep half: the deadline is still ahead, so the
    /// scan commits no release and `release_expired` decides later.
    const WINDOW_OPEN: bool = false;

    fn seed_cross_table_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
        row: &ScanAxisRow,
        window_elapsed_at_scan_time: bool,
    ) {
        let mut p = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        p.enforcement = row.enforcement;
        // The waiver is a statement about what the operator requires,
        // never about what the scanner did: a waived scope whose scan
        // nonetheless completed (a backend removed from the policy
        // after the job was enqueued, a manual rescan) still has its
        // verdict on the stream — which is why every row here that
        // waives scanning is still a row ABOUT a scan, and why the
        // waiver arm answers for none of them.
        if row.scan_waived {
            p.scan_backends = vec![];
        }
        // `sample_artifact` anchors the window at `now`, so a zero
        // duration collapses the deadline onto the anchor (already
        // elapsed) and an hour puts it out of reach of this test.
        p.quarantine_duration_secs = if window_elapsed_at_scan_time { 0 } else { 3600 };
        projections.insert(p);
    }

    /// Fold the batches the event store was handed for `artifact_id`'s
    /// stream onto the end of that stream, and return the result.
    ///
    /// `MockEventStore::append` records a batch without folding it into
    /// the map `read_stream` serves, so "the scan committed, then the
    /// sweep read the stream one tick later" is a sequence a test has
    /// to settle explicitly. Settling it — rather than hand-building
    /// the post-scan stream — is what makes the sweep half of the
    /// cross-table read the scan path's OWN output: the two halves
    /// share evidence, not a fixture's idea of it.
    fn settle_appended_events_into_stream(
        events: &Arc<MockEventStore>,
        artifact_id: Uuid,
    ) -> Vec<PersistedEvent> {
        let stream_id = StreamId::artifact(artifact_id);
        let mut settled = events.stream_snapshot(&stream_id);
        for batch in events
            .appended_batches()
            .into_iter()
            .filter(|b| b.stream_id == stream_id)
        {
            for event in batch.events {
                let position = u64::try_from(settled.len()).expect("fixture stream fits u64");
                settled.push(PersistedEvent {
                    event_id: event.event_id,
                    stream_id: stream_id.clone(),
                    stream_position: position,
                    global_position: position + 1,
                    event: event.event,
                    correlation_id: batch.correlation_id,
                    causation_id: None,
                    actor: batch.actor.clone(),
                    event_version: 1,
                    stored_at: Utc::now(),
                });
            }
        }
        events.set_stream(&stream_id, settled.clone());
        settled
    }

    /// Captured `(level, rendered fields)` pairs — the
    /// [`AuditCapturingLayer`]'s buffer.
    type CapturedRecords = Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>;

    /// The `authority` token on the release `info!` line emitted for
    /// `artifact_id`, or `None` when no release was logged for it.
    ///
    /// Both paths emit the same message with the same `artifact_id`
    /// field (the fast-path line adds `source=scan_complete_fast_path`
    /// beside it), which is what lets one buffer answer for both: each
    /// half of a row drives its own freshly-seeded artifact, so the id
    /// alone says which path a line came from. The uniqueness
    /// assertion is a second claim rather than part of that one —
    /// either path commits at most one release per artifact, so two
    /// lines for one id would mean a release was decided twice.
    fn captured_release_authority(records: &CapturedRecords, artifact_id: Uuid) -> Option<String> {
        let needle = format!("artifact_id={artifact_id}");
        let lines: Vec<String> = records
            .lock()
            .unwrap()
            .iter()
            .filter(|(level, msg)| {
                *level == tracing::Level::INFO
                    && msg.contains("released expired artifact")
                    && msg.contains(&needle)
            })
            .map(|(_, msg)| msg.clone())
            .collect();
        assert!(
            lines.len() <= 1,
            "one artifact, at most one release: saw {lines:?}"
        );
        lines.first().map(|line| {
            line.split_whitespace()
                .find_map(|field| field.strip_prefix("authority="))
                .unwrap_or_else(|| panic!("a release line must name its authority: {line}"))
                .to_string()
        })
    }

    /// Drive one row's **fast-path** half: the observation window has
    /// already elapsed when the scan result lands, so the inline
    /// release in `record_scan_result` decides.
    async fn fast_path_half(row: &ScanAxisRow, records: &CapturedRecords) -> ScanAxisVerdict {
        let (uc, artifacts, _events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_cross_table_policy(&projections, repo_id, row, WINDOW_ELAPSED);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&row.findings),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "row {}: a scan result commits exactly one batch",
            row.name
        );
        let (saved, batch, _meta) = &transitions[0];
        let released = batch
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_)));
        assert_eq!(
            released,
            saved.quarantine_status == QuarantineStatus::Released,
            "row {}: the committed status and the committed events must tell the same \
             story — an `ArtifactReleased` without the transition (or the reverse) is a \
             projection a reader could not rebuild",
            row.name
        );
        ScanAxisVerdict {
            released,
            authority: captured_release_authority(records, artifact_id),
        }
    }

    /// Drive one row's **sweep** half: the same evidence, written while
    /// the observation window was still open, so nothing releases
    /// inline and `release_expired` decides one tick later — over the
    /// events the scan path itself committed.
    ///
    /// Also asserts the authority at the sweep's resolver, which is the
    /// one place either path returns it to a caller.
    async fn sweep_half(row: &ScanAxisRow, records: &CapturedRecords) -> ScanAxisVerdict {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_cross_table_policy(&projections, repo_id, row, WINDOW_OPEN);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&row.findings),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // The premise of this half, asserted rather than assumed: with
        // the window still open the scan commits no release, so every
        // release observed below is the sweep's.
        let stream = settle_appended_events_into_stream(&events, artifact_id);
        assert!(
            !stream
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))),
            "row {}: an open window must not release inline — this half would then be \
             measuring the fast path twice",
            row.name
        );

        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            row.authority,
            "row {} ({}): the sweep's resolver",
            row.name,
            row.boundary
        );

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        ScanAxisVerdict {
            released: summary.released.contains(&artifact_id),
            authority: captured_release_authority(records, artifact_id),
        }
    }

    /// **The cross-table.** Every row, both paths, compared to each
    /// other and to the row's expectation.
    ///
    /// One test rather than one per cell because the authority exists
    /// on the fast path only as a field of its release `info!` line,
    /// and capturing that needs a thread-local subscriber the whole
    /// table can share.
    #[test]
    fn scan_axis_cross_table_both_paths_agree() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let records = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let rows = scan_axis_rows();
        let observed = rt.block_on(async {
            let mut observed = Vec::with_capacity(rows.len());
            for row in &rows {
                let fast = fast_path_half(row, &records).await;
                let sweep = sweep_half(row, &records).await;
                observed.push((fast, sweep));
            }
            observed
        });

        for (row, (fast, sweep)) in rows.iter().zip(observed) {
            // The property: which path decided must not change the
            // answer. Asserted BEFORE the expectation, because this is
            // the half that survives someone "fixing" the table.
            assert_eq!(
                fast, sweep,
                "row {} ({}): the two release paths disagree — the same artifact would \
                 release or hang depending only on whether its scan finished after or \
                 inside its observation window",
                row.name, row.boundary
            );
            // Release-ness is derived from the expected label rather
            // than stated twice: both paths log the authority on every
            // release and on nothing else, so "released under no
            // authority" and "held under some authority" are not
            // states a row could legitimately expect.
            let expected = ScanAxisVerdict {
                released: row.authority_label.is_some(),
                authority: row.authority_label.map(str::to_string),
            };
            assert_eq!(
                fast, expected,
                "row {} ({}): wrong verdict on the scan axis",
                row.name, row.boundary
            );
        }
    }

    /// The release-origin partition, in the same table's terms — "an
    /// automatic release is re-blockable, an explicit one is not" meets
    /// "and neither one is a scan-axis release authority afterwards".
    ///
    /// A rescan ABOVE the threshold against an already-`Released`
    /// artifact:
    ///
    /// - `Timer`-released ⇒ re-blocked. Nobody reviewed the artifact;
    ///   the window merely elapsed, so the first blocking verdict
    ///   reached on it is the first judgement anyone has made.
    /// - `Admin`-released ⇒ NOT re-blocked. The explicit operator
    ///   decision outweighs the verdict, and the fresh evidence is
    ///   recorded without the transition.
    ///
    /// Both halves then agree on the scan axis, which is the part the
    /// per-case tests above do not assert and the part a reader of the
    /// authority matrix needs: **"not re-blocked" is not "released on
    /// the scan axis"**. For the admin-released artifact the verdict
    /// blocks, so neither clearing token is constructible and
    /// `enforcement: reject` offers no other; for the timer-released
    /// one its own `ArtifactRejected` supersedes its own scan. Neither
    /// is a candidate the sweep will release.
    #[tokio::test]
    async fn rescan_above_threshold_against_a_released_artifact_authorizes_no_release() {
        for (origin, expected_status, expect_reject_event) in [
            (ReleaseReason::Timer, QuarantineStatus::Rejected, true),
            (ReleaseReason::Admin, QuarantineStatus::Released, false),
        ] {
            let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
            let artifact_id =
                seed_released_artifact(&artifacts, &repositories, &projections, &events, origin);
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;

            uc.record_scan_result(
                artifact_id,
                "trivy".into(),
                one_critical_finding(),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{origin:?}: one commit per scan");
            let (saved, batch, _meta) = &transitions[0];
            assert_eq!(
                saved.quarantine_status, expected_status,
                "{origin:?}: the release-origin partition decides the re-block"
            );
            assert_eq!(
                batch
                    .events
                    .iter()
                    .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_))),
                expect_reject_event,
                "{origin:?}: the ArtifactRejected must follow the transition it records"
            );
            assert!(
                !batch
                    .events
                    .iter()
                    .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))),
                "{origin:?}: a blocking verdict releases nothing inline, whoever released \
                 the artifact before it"
            );

            let stream = settle_appended_events_into_stream(&events, artifact_id);
            assert_eq!(
                sweep_release_authority(&projections, &stream, repo_id).await,
                None,
                "{origin:?}: a blocking verdict is not a scan-axis release authority — \
                 'the scan did not re-block it' must never read as 'the scan released it'"
            );
            assert!(
                uc.release_expired(vec![artifact_id])
                    .await
                    .unwrap()
                    .released
                    .is_empty(),
                "{origin:?}: and the sweep agrees"
            );
        }
    }

    /// Item 4 (issue #15) — an image-INDEX artifact rides the generic
    /// quarantine/release sweep. The release path (`release_expired`) keys on
    /// the artifact id + the stream's `ScanCompleted`, never on manifest
    /// shape: an index's degenerate scan (it has no layers of its own — the
    /// scanner scans its harmless routing JSON) produces a clean
    /// `ScanCompleted` exactly like a single-image manifest, so the timer arm
    /// releases it identically. Design §2 D4: the index rides the generic
    /// manifest lifecycle unchanged; releasing it releases no runnable bytes.
    #[tokio::test]
    async fn release_expired_releases_an_image_index_via_scan_succeeded() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        // Seed a quarantined artifact whose declared content_type is the OCI
        // image-index media-type — i.e. this artifact IS a stored index.
        let mut artifact = sample_artifact(QuarantineStatus::Quarantined);
        artifact.content_type = hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string();
        let mut repo = sample_repository();
        repo.format = hort_domain::entities::repository::RepositoryFormat::Oci;
        repo.id = artifact.repository_id;
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        repositories.insert(repo);
        // Degenerate clean scan on the index's own bytes → ScanCompleted.
        seed_stream_with_scan_completed(&events, artifact_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "a clean-scanned index must release on the generic timer/scan sweep"
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Released,
            "the index rides the same Quarantined → Released transition as any manifest"
        );
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
    }

    /// Seed a repo-scoped policy with
    /// `provenance_mode = Required` (+ a valid identity so the apply-time
    /// linter would accept it; the projection
    /// shape mirrors a valid one). `scan_backends` stays non-empty so the
    /// scan gate still requires a `ScanCompleted` — the sweep tests pair
    /// this with `seed_stream_with_scan_completed` so the scan authority is
    /// satisfied and the provenance gate is the variable under test.
    fn seed_required_provenance_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
    ) -> ScanPolicyProjection {
        let mut p = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        p.provenance_mode = ProvenanceMode::Required;
        p.provenance_backends = vec!["cosign".to_string()];
        p.provenance_identities = vec![
            hort_domain::entities::scan_policy::SignerIdentityPattern::new(
                "https://token.actions.githubusercontent.com",
                "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main",
            )
            .expect("valid identity pattern"),
        ];
        projections.insert(p.clone());
        p
    }

    /// Seed an artifact stream carrying
    /// `ArtifactQuarantined` + `ScanCompleted` (so the scan gate passes)
    /// **plus** a `ProvenanceVerified` event (so the provenance gate
    /// clears). Used by the `Required` + cleared sweep test. Built as one
    /// full stream (the `MockEventStore` has no append-on-existing getter;
    /// `set_stream` replaces wholesale).
    fn seed_stream_scanned_and_provenance_verified(
        events: &Arc<MockEventStore>,
        artifact_id: Uuid,
    ) {
        seed_stream_scanned_and_cleared(events, artifact_id, None);
    }

    /// [`seed_stream_scanned_and_provenance_verified`] with the clearance's
    /// attribution parameterized: `Some(subject)` models a CASCADED
    /// clearance — the shape a late-joining constituent carries after it
    /// self-clears against an already-verified subject at ingest.
    fn seed_stream_scanned_and_cleared(
        events: &Arc<MockEventStore>,
        artifact_id: Uuid,
        cascaded_from: Option<ContentHash>,
    ) {
        let stream_id = StreamId::artifact(artifact_id);
        let quarantined = dummy_persisted_event(&stream_id, artifact_id, 0);
        let scan_completed = PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: 1,
            global_position: 2,
            event: DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count: 0,
                severity_summary: SeveritySummary {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: None,
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        };
        let verified = provenance_verified_event(&stream_id, artifact_id, 2, cascaded_from);
        events.set_stream(&stream_id, vec![quarantined, scan_completed, verified]);
    }

    /// A `ProvenanceVerified` [`PersistedEvent`] at `position` from the
    /// identity [`seed_required_provenance_policy`] admits.
    /// `cascaded_from: Some(subject)` models a cascaded clearance.
    fn provenance_verified_event(
        stream_id: &StreamId,
        artifact_id: Uuid,
        position: u64,
        cascaded_from: Option<ContentHash>,
    ) -> PersistedEvent {
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: position,
            global_position: position + 1,
            event: DomainEvent::ProvenanceVerified(hort_domain::events::ProvenanceVerified {
                artifact_id,
                content_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()
                    .unwrap(),
                backend: "cosign".into(),
                signer: hort_domain::ports::provenance::SignerIdentity {
                    issuer: "https://token.actions.githubusercontent.com".into(),
                    san:
                        "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
                            .into(),
                },
                predicate_type: None,
                cascaded_from,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// A `Required`-mode artifact with NO
    /// `ProvenanceVerified` event does NOT timer-release even when the scan
    /// gate (`ScanCompleted`) passes. The provenance clearance computes to
    /// `Pending`, which denies the timer arm (fail-closed).
    #[tokio::test]
    async fn release_expired_required_without_provenance_verified_does_not_release() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Scan gate passes (ScanCompleted on stream) ...
        seed_stream_with_scan_completed(&events, artifact_id);
        // ... but the policy is Required and there is NO ProvenanceVerified.
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "Required + no ProvenanceVerified ⇒ Pending ⇒ NOT released, \
             even though the scan gate passes"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "fail-closed: no release transition committed"
        );
    }

    /// **An indefinitely-held artifact must never stop being a
    /// candidate.** Under ADR 0039's 2026-09-12 amendment (D4) an
    /// unsigned `Required` artifact holds forever rather than
    /// terminalising, so the sweep re-examines it on every rotation. The
    /// candidacy query selects on `quarantine_status = 'quarantined' AND
    /// COALESCE(quarantine_window_start, created_at) <= now - duration
    /// AND deleted_at IS NULL` — and a held tick writes **none** of
    /// those four, which is what makes the hold self-healing: the moment
    /// a `ProvenanceVerified` lands, the very next tick releases the
    /// same row.
    ///
    /// This is the property any candidate-query skip for the held
    /// population has to preserve, and the reason the sweep's per-tick
    /// re-examination is load-bearing rather than waste (the final
    /// `provenance-verify` it enqueues is the only backstop for a lost
    /// signature-arrival enqueue — ADR 0027's "doubles as the backstop"
    /// clause).
    #[tokio::test]
    async fn a_held_candidate_stays_selectable_and_releases_once_verified() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);
        let before = artifacts.get(artifact_id).unwrap();

        // Tick 1 — the signature has not arrived; the artifact holds.
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert!(summary.released.is_empty());
        assert_eq!(summary.skipped_provenance_pending, 1);
        assert!(lifecycle.committed_transitions().is_empty());

        // Every input the candidacy predicate reads is untouched, so the
        // same row is served again on the next rotation.
        let after = artifacts.get(artifact_id).unwrap();
        assert_eq!(after.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(
            after.quarantine_window_start, before.quarantine_window_start,
            "a held tick must not move the anchor — the candidacy range scan keys on it"
        );
        assert!(after.deleted_at.is_none());

        // The signature lands.
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);

        // Tick 2 — the same candidate releases.
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(
            summary.released,
            vec![artifact_id],
            "an artifact that was held indefinitely must still release the tick after \
             its signature arrives"
        );
    }

    // =====================================================================
    // Permissive window (`quarantine_duration_secs = 0`) — what the sweep
    // does with an artifact stranded by a mid-window switch to permissive.
    //
    // Candidacy is the adapter's half and is pinned there
    // (`hort-adapters-postgres`'s
    // `select_expired_zero_window_repo_still_selects_artifacts_held_under_a_prior_window`
    // and `..._selects_a_provenance_required_candidate`): a zero-length
    // window puts the cutoff at `now`, so every held artifact is past its
    // deadline. These two pin the other half — that becoming a candidate
    // buys no authority it did not already have.
    // =====================================================================

    /// A permissive repository's stranded artifact releases on the
    /// ORDINARY scan-axis authority once the sweep reaches it: the
    /// existing `(ReleaseReason::Timer,
    /// ReleaseAuthorization::ScanSucceeded)` pair, minted from its own
    /// clean `ScanCompleted`. The permissive window is not the reason it
    /// releases — it is only the reason it is a candidate.
    #[tokio::test]
    async fn release_expired_releases_an_artifact_stranded_by_a_switch_to_a_zero_window() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let policy = seed_permissive_policy(&projections, repo_id);
        assert_eq!(
            policy.quarantine_duration_secs, 0,
            "premise: the repository's live window is the permissive zero"
        );
        seed_stream_with_scan_completed(&events, artifact_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(released, vec![artifact_id]);
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(
            ev.released_by,
            ReleaseReason::Timer,
            "the timer arm, not a new permissive-mode authority"
        );
        assert!(ev.released_by_user_id.is_none());
    }

    /// **Permissive is an opt-in on the quarantine window, never an
    /// opt-out of ADR 0027.** The same repository under `provenance_mode:
    /// Required` with no `ProvenanceVerified`: the candidate is refused
    /// fail-closed and receives its final `provenance-verify` instead.
    ///
    /// This is the security property the deadline-only candidacy query
    /// must not collapse — an implementation that read "the repository is
    /// permissive" as "release these artifacts" would hand out an
    /// unverified artifact here.
    #[tokio::test]
    async fn release_expired_zero_window_repo_holds_a_provenance_required_candidate() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // The scan gate passes; only provenance is outstanding.
        seed_stream_with_scan_completed(&events, artifact_id);
        let policy = seed_required_provenance_policy(&projections, repo_id);
        assert_eq!(
            policy.quarantine_duration_secs, 0,
            "premise: the repository's live window is the permissive zero"
        );
        assert_eq!(policy.provenance_mode, ProvenanceMode::Required);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(
            summary.released.is_empty(),
            "a Required + Pending candidate is never released, permissive window or not"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "fail-closed: no release transition committed"
        );
        assert_eq!(
            summary.skipped_provenance_pending, 1,
            "the hold is attributed to the provenance gate"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
            "the artifact stays held"
        );

        // …and the terminal decision is still pursued: one final
        // provenance-verify for this artifact.
        let calls = jobs.enqueue_calls();
        assert_eq!(calls.len(), 1);
        let (kind, params, actor_id) = &calls[0];
        assert_eq!(kind, "provenance-verify");
        assert_eq!(
            params.get("artifact_id").and_then(|v| v.as_str()),
            Some(artifact_id.to_string().as_str())
        );
        assert!(actor_id.is_none(), "expiry backstop is system-driven");
    }

    // -- release_expired per-cause skip attribution ---------------------------
    //
    // The counts are what an operator reads off a non-draining backlog,
    // so they must name the gate that is actually holding each
    // candidate. `candidates - released` cannot: it conflates the two
    // gates with each other AND with candidates that are simply no
    // longer releasable.

    /// A candidate with no scan authority and nothing to clear on the
    /// provenance side is attributed to the scan counter.
    #[tokio::test]
    async fn release_expired_attributes_a_missing_authority_to_the_scan_counter() {
        let (uc, artifacts, _events, _lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(summary.released.is_empty());
        assert_eq!(summary.skipped_no_scan_authority, 1);
        assert_eq!(summary.skipped_provenance_pending, 0);
        assert_eq!(summary.held_parent_gated, 0);
    }

    /// Mutual exclusivity: a candidate that fails BOTH gates is
    /// attributed to provenance only. The provenance gate denies the
    /// timer arm on its own, so reporting it as a scan-authority skip
    /// would point the operator at a scanner backlog that is not the
    /// thing holding the artifact.
    #[tokio::test]
    async fn release_expired_attributes_a_pending_provenance_to_provenance_even_without_authority()
    {
        let (uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Required provenance with nothing verified ⇒ Pending, and no
        // ScanCompleted on the stream ⇒ no release authority either.
        seed_required_provenance_policy(&projections, repo_id);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(summary.released.is_empty());
        assert_eq!(
            summary.skipped_provenance_pending, 1,
            "provenance claims the candidate — it blocks the timer arm on its own",
        );
        assert_eq!(
            summary.skipped_no_scan_authority, 0,
            "the counters are mutually exclusive: one held artifact is counted once",
        );
        assert_eq!(
            summary.held_parent_gated, 0,
            "no inbound blob edge is seeded — this is the actionable-pending bucket, \
             not the structural one",
        );
    }

    /// A `Pending` candidate that IS a parent-gated blob constituent
    /// (its only inbound edge is a parent manifest's `oci_layer`/
    /// `oci_config`) counts as `held_parent_gated` — never as
    /// `skipped_provenance_pending`, whatever the scan side says. The
    /// same predicate that decides the S4 enqueue skip decides this
    /// count, so the two can never disagree.
    #[tokio::test]
    async fn release_expired_attributes_a_parent_gated_pending_to_the_structural_bucket() {
        let (uc, artifacts, events, _lifecycle, repositories, projections, refs) =
            make_use_case_with_content_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(
            summary.released.is_empty(),
            "still not released — Pending denies the timer arm"
        );
        assert_eq!(
            summary.held_parent_gated, 1,
            "a parent-gated blob constituent is a structural hold, not an actionable one",
        );
        assert_eq!(
            summary.skipped_provenance_pending, 0,
            "the actionable-pending bucket must not also claim this candidate",
        );
        assert_eq!(summary.skipped_no_scan_authority, 0);
    }

    /// A candidate the domain source-state guard refuses counts towards
    /// NONE of the three holds: it is not waiting on a gate, it is no
    /// longer releasable. This is why the counts deliberately do not sum
    /// to `candidates - released`.
    #[tokio::test]
    async fn release_expired_counts_no_hold_for_an_already_released_candidate() {
        let (uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Released);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Authority IS constructible (scanning waived by policy); the
        // release fails on the source-state guard instead.
        seed_scan_waived_policy(&projections, repo_id);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(summary.released.is_empty());
        assert_eq!(summary.skipped_no_scan_authority, 0);
        assert_eq!(summary.skipped_provenance_pending, 0);
        assert_eq!(summary.held_parent_gated, 0);
    }

    /// Over a mixed batch the counters accumulate per candidate and the
    /// released list stays exactly the authorized ones. The three-way
    /// split — a release, a scan-authority skip, an actionable pending
    /// hold, and a structural parent-gated hold — pins that all three
    /// counters surface independently in the same tick.
    #[tokio::test]
    async fn release_expired_accumulates_per_cause_counts_across_a_mixed_batch() {
        let (uc, artifacts, events, _lifecycle, repositories, projections, refs) =
            make_use_case_with_content_refs();

        let releasable =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_stream_with_scan_completed(&events, releasable);

        let no_authority =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let pending =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let pending_repo = artifacts.get(pending).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, pending);
        seed_required_provenance_policy(&projections, pending_repo);

        let parent_gated =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let parent_gated_repo = artifacts.get(parent_gated).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, parent_gated);
        seed_required_provenance_policy(&projections, parent_gated_repo);
        seed_inbound_edge(&refs, &artifacts, parent_gated, "oci_config").await;

        let summary = uc
            .release_expired(vec![releasable, no_authority, pending, parent_gated])
            .await
            .unwrap();

        assert_eq!(summary.released, vec![releasable]);
        assert_eq!(summary.skipped_no_scan_authority, 1);
        assert_eq!(summary.skipped_provenance_pending, 1);
        assert_eq!(
            summary.held_parent_gated, 1,
            "the structural hold must accumulate independently of the other two",
        );
    }

    /// A `Required`-mode artifact WITH a
    /// `ProvenanceVerified` event DOES timer-release (the scan gate also
    /// passing). The provenance clearance computes to `Cleared`, which
    /// satisfies the AND-precondition on the timer arm.
    #[tokio::test]
    async fn release_expired_required_with_provenance_verified_releases() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Stream carries ScanCompleted (scan gate) + ProvenanceVerified
        // (provenance gate).
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "Required + ProvenanceVerified ⇒ Cleared ⇒ released (scan gate passing)"
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
            panic!("ArtifactReleased expected");
        };
        assert_eq!(ev.released_by, ReleaseReason::Timer);
    }

    // =====================================================================
    // `release_blocked_on_provenance` (backlog 094) — the bounded-await
    // guard's predicate. Reuses `read_path_provenance_clearance`, so these
    // tests pin the same arms the `release_expired` Required-mode tests
    // above already cover, but through the new public entry point.
    // =====================================================================

    /// `Required` + no `ProvenanceVerified` on the stream ⇒ `Pending` ⇒
    /// blocked. This is the exact case the bounded-await guard exists to
    /// short-circuit: the fast-path release is suppressed for it, so
    /// awaiting the bound would only ever end in a 503.
    #[tokio::test]
    async fn release_blocked_on_provenance_required_pending_returns_true() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        seed_required_provenance_policy(&projections, artifact.repository_id);
        seed_stream_with_scan_completed(&events, artifact_id);

        let blocked = uc.release_blocked_on_provenance(&artifact).await.unwrap();

        assert!(
            blocked,
            "Required + no ProvenanceVerified ⇒ Pending ⇒ blocked"
        );
    }

    /// `Required` + a `ProvenanceVerified` event on the stream ⇒ `Cleared`
    /// ⇒ NOT blocked — the provenance leg is satisfied, so a bounded await
    /// is worth attempting (subject to the scan leg, which this predicate
    /// does not evaluate).
    #[tokio::test]
    async fn release_blocked_on_provenance_required_cleared_returns_false() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        seed_required_provenance_policy(&projections, artifact.repository_id);
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);

        let blocked = uc.release_blocked_on_provenance(&artifact).await.unwrap();

        assert!(
            !blocked,
            "Required + ProvenanceVerified ⇒ Cleared ⇒ not blocked"
        );
    }

    /// `provenance_mode == VerifyIfPresent` (the default) never gates
    /// release ⇒ `NotRequired` ⇒ NOT blocked, regardless of stream
    /// contents.
    #[tokio::test]
    async fn release_blocked_on_provenance_verify_if_present_returns_false() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        let repo_id = artifact.repository_id;
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));
        seed_stream_with_scan_completed(&events, artifact_id);

        let blocked = uc.release_blocked_on_provenance(&artifact).await.unwrap();

        assert!(
            !blocked,
            "VerifyIfPresent never gates release ⇒ not blocked"
        );
    }

    /// `provenance_mode == Off` ⇒ `NotRequired` ⇒ NOT blocked.
    #[tokio::test]
    async fn release_blocked_on_provenance_off_returns_false() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        let repo_id = artifact.repository_id;
        let mut p = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        p.provenance_mode = ProvenanceMode::Off;
        projections.insert(p);
        seed_stream_with_scan_completed(&events, artifact_id);

        let blocked = uc.release_blocked_on_provenance(&artifact).await.unwrap();

        assert!(!blocked, "Off never gates release ⇒ not blocked");
    }

    /// A policy-resolution failure (the same failure mode
    /// `is_window_elapsed` and `resolve_release_authority` can hit)
    /// propagates as `Err` rather than being swallowed into `false`. The
    /// caller (`maybe_bounded_await_release`) owns the fail-safe
    /// (`unwrap_or(false)`), not this predicate.
    #[tokio::test]
    async fn release_blocked_on_provenance_propagates_resolution_error() {
        let (uc, artifacts, _events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let artifact = artifacts.get(artifact_id).unwrap();
        projections.fail_next_list_active(DomainError::Invariant("policy read failed".into()));

        let result = uc.release_blocked_on_provenance(&artifact).await;

        assert!(result.is_err(), "policy resolution failure must propagate");
    }

    // =====================================================================
    // S4 — the final verify at window expiry (design §2 S4). A Required +
    // Pending + past-deadline candidate enqueues a FINAL provenance-verify
    // that either clears a just-in-time signature or re-holds the
    // candidate. The sweep STILL never releases a Pending candidate; the
    // enqueue is idempotent per tick.
    // =====================================================================

    /// S4: a `Required` + `Pending` (scan gate passing, NO
    /// `ProvenanceVerified`) + past-deadline candidate enqueues exactly
    /// one final `provenance-verify` for itself — and is STILL not
    /// released (Pending denies the timer arm; the enqueue is additive,
    /// not a release).
    #[tokio::test]
    async fn release_expired_required_pending_enqueues_final_provenance_verify() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Scan gate passes (ScanCompleted on stream) but there is NO
        // ProvenanceVerified → clearance is Pending.
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        // The sweep NEVER releases a Pending candidate.
        assert!(
            released.is_empty(),
            "S4: a Pending candidate is never released by the sweep"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "S4: no release transition committed for a Pending candidate"
        );

        // Exactly one final provenance-verify enqueued, carrying THIS
        // artifact's id, system-driven, no idempotency key.
        let calls = jobs.enqueue_calls();
        assert_eq!(
            calls.len(),
            1,
            "S4 enqueues exactly one final provenance-verify at expiry"
        );
        let (kind, params, actor_id) = &calls[0];
        assert_eq!(kind, "provenance-verify");
        assert_eq!(
            params.get("artifact_id").and_then(|v| v.as_str()),
            Some(artifact_id.to_string().as_str())
        );
        assert!(actor_id.is_none(), "expiry backstop is system-driven");
        assert_eq!(jobs.enqueue_idem_keys(), vec![None]);
        // What the backstop's row says about itself. It is one row per
        // held artifact reaching its window, and it used to carry the
        // literal of the one-per-ingest backlog, so an audit of the
        // queue could not tell the two apart. The ordinal is the one the
        // table decides for this pair, and the relation beneath it is
        // the claim worth making: this row outranks that backlog.
        assert_eq!(
            jobs.enqueue_trigger_sources(),
            vec![TriggerSource::Clearance.as_str().to_string()],
            "the expiry backstop must stamp its own trigger source, not borrow the \
             ingest-time verify's"
        );
        assert_eq!(
            jobs.enqueue_priorities(),
            vec![queue_priority(
                PROVENANCE_VERIFY_KIND,
                CLEARANCE_TRIGGER_SOURCE
            )],
            "expiry-backstop provenance-verify must enqueue at the ordinal the table \
             decides for its own trigger source"
        );
        assert!(
            jobs.enqueue_priorities()[0]
                > queue_priority(PROVENANCE_VERIFY_KIND, TriggerSource::Ingest.as_str()),
            "it must outrank the ingest-time verify backlog, or a held artifact waits for \
             the backlog rather than for its own verify"
        );
    }

    /// S4 idempotency: a second sweep tick, while a `provenance-verify`
    /// is already in-flight for the same Pending candidate, does NOT
    /// re-enqueue (guarded on `find_active_provenance_for_artifact`).
    #[tokio::test]
    async fn release_expired_required_pending_idempotent_when_verify_already_in_flight() {
        let (uc, artifacts, events, _lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);

        // Simulate a first-tick enqueue that is now in-flight.
        jobs.seed_active_provenance(artifact_id, Uuid::new_v4());

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(released.is_empty(), "Pending candidate still not released");
        assert!(
            jobs.enqueue_calls().is_empty(),
            "S4 is idempotent per tick: no re-enqueue while a verify is in-flight"
        );
    }

    /// S4 negative: a `Required` + `Cleared` (a `ProvenanceVerified` on
    /// the stream) candidate releases normally and enqueues NO final
    /// verify (the S4 arm fires only for `Pending`).
    #[tokio::test]
    async fn release_expired_required_cleared_does_not_enqueue_final_verify() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "Required + Cleared ⇒ released (no S4 backstop needed)"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        assert!(
            jobs.enqueue_calls().is_empty(),
            "S4 fires only for Pending — a Cleared candidate enqueues nothing"
        );
    }

    /// S4 negative: a non-`Required` (`VerifyIfPresent`) candidate
    /// releases normally (clearance `NotRequired`) and enqueues NO final
    /// verify — the S4 arm never fires outside `Required` + `Pending`.
    #[tokio::test]
    async fn release_expired_verify_if_present_does_not_enqueue_final_verify() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        // Default projection() carries provenance_mode = VerifyIfPresent →
        // clearance NotRequired.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(released, vec![artifact_id]);
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        assert!(
            jobs.enqueue_calls().is_empty(),
            "VerifyIfPresent (NotRequired) never triggers the S4 backstop"
        );
    }

    // =====================================================================
    // S4 skip — parent-gated blob constituents. The final verify is
    // enqueued for every Required + Pending candidate EXCEPT a config /
    // layer blob whose only inbound edges are its parent manifest's:
    // for those the job is state-neutral by construction (the verdict is
    // the descendant hold), so re-enqueueing it every tick is pure churn.
    // The skip is decided per tick against the LIVE edge set, which is
    // what keeps it from stranding anything.
    // =====================================================================

    /// Seed one inbound `content_references` edge of `kind` targeting
    /// `artifact_id`'s content hash — i.e. "some other artifact
    /// references this one this way".
    async fn seed_inbound_edge(
        refs: &Arc<MockContentReferenceIndex>,
        artifacts: &Arc<MockArtifactRepository>,
        artifact_id: Uuid,
        kind: &str,
    ) {
        let artifact = artifacts.get(artifact_id).expect("seeded artifact");
        let reference = ContentReference {
            source_artifact_id: Uuid::new_v4(),
            target_content_hash: artifact.sha256_checksum.clone(),
            kind: kind.to_string(),
            metadata: serde_json::Value::Object(serde_json::Map::new()),
            repository_id: artifact.repository_id,
            recorded_at: Utc::now(),
        };
        refs.insert(reference).await.expect("seed inbound edge");
    }

    /// Build the standard `Required` + `Pending` + past-deadline S4
    /// candidate and return `(fixture handles, artifact_id)`.
    #[allow(clippy::type_complexity)]
    fn s4_pending_candidate() -> (
        QuarantineUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockJobsRepository>,
        Arc<MockContentReferenceIndex>,
        Uuid,
    ) {
        let (uc, artifacts, events, _lifecycle, repositories, projections, jobs, refs) =
            make_use_case_with_jobs_and_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);
        (uc, artifacts, jobs, refs, artifact_id)
    }

    /// The churn close: a layer blob bound by a parent manifest gets NO
    /// final verify. The job it would enqueue always completes as the
    /// referenced-tree-descendant hold, so every tick re-enqueued a
    /// job that could not change the artifact's state.
    #[tokio::test]
    async fn release_expired_skips_the_backstop_for_a_parent_gated_layer_blob() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "primary_content").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(released.is_empty(), "a Pending candidate is never released");
        assert!(
            jobs.enqueue_calls().is_empty(),
            "a parent-gated layer blob must not re-enqueue a verify that can only hold"
        );
    }

    /// Same for a config blob — the other manifest→blob edge kind.
    #[tokio::test]
    async fn release_expired_skips_the_backstop_for_a_parent_gated_config_blob() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_config").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(jobs.enqueue_calls().is_empty());
    }

    /// Mixed tree, shared blob: two parent manifests reference the same
    /// layer. Held is correct while ANY live parent is unresolved, and
    /// the skip holds regardless of how many parents there are.
    #[tokio::test]
    async fn release_expired_skips_the_backstop_for_a_blob_shared_by_two_parents() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(jobs.enqueue_calls().is_empty());
    }

    /// The purged-parent fallback, pinned. Purge and manifest DELETE
    /// both sweep EVERY kind of the source artifact's edges, so once the
    /// parent is gone the candidate's inbound set is its own refcount
    /// rows only — the skip stops applying on the very next tick and the
    /// backstop resumes, which is what lets the orphan settle terminally
    /// instead of stranding as `Pending` forever.
    #[tokio::test]
    async fn release_expired_reenqueues_the_backstop_once_the_parent_edges_are_gone() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        // Only the artifact's own refcount row survives the parent's purge.
        seed_inbound_edge(&refs, &artifacts, artifact_id, "primary_content").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(
            jobs.enqueue_calls().len(),
            1,
            "with no live parent edge the candidate must get its terminal verify"
        );
        assert_eq!(jobs.enqueue_calls()[0].0, "provenance-verify");
    }

    /// The strand case the narrow skip set exists to prevent: an
    /// artifact an attestation points at is one verify away from being
    /// CLEARED, so it keeps the backstop even though the hold arm's
    /// broader descendant predicate also fires for it. Skipping here
    /// would brick a signed image whose signature-arrival enqueue was
    /// lost — exactly the failure S4 exists to backstop.
    #[tokio::test]
    async fn release_expired_keeps_the_backstop_for_an_attestation_subject() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "primary_content").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_subject").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(
            jobs.enqueue_calls().len(),
            1,
            "an artifact with attestation material must still get its final verify"
        );
    }

    /// A blob that is ALSO an attestation subject keeps the backstop —
    /// one attestation-bearing edge disqualifies the whole skip.
    #[tokio::test]
    async fn release_expired_keeps_the_backstop_for_a_blob_that_is_also_a_subject() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_subject").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(jobs.enqueue_calls().len(), 1);
    }

    /// A child manifest of an index is a manifest: it can be signed in
    /// its own right, and on a proxy scope its verify is what fetches
    /// upstream referrers. It keeps the backstop.
    #[tokio::test]
    async fn release_expired_keeps_the_backstop_for_a_child_manifest() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_index_member").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(jobs.enqueue_calls().len(), 1);
    }

    /// **Churn quiescing (ADR 0039 §11, late-joiner end).** A child
    /// manifest that self-cleared at ingest — a CASCADED
    /// `ProvenanceVerified` on its stream — resolves `Cleared`, so the
    /// expiry backstop stops enqueueing a verify for it on every tick.
    ///
    /// This is the shape the backstop churned on before the late-joiner
    /// end existed: `release_expired_keeps_the_backstop_for_a_child_manifest`
    /// pins the identical edge set STILL enqueueing while the constituent
    /// is `Pending` — the only difference here is the clearance, so this
    /// pair isolates exactly what quiesced the churn.
    #[tokio::test]
    async fn release_expired_stops_re_enqueueing_a_late_joiner_cleared_manifest() {
        let (uc, artifacts, events, _lifecycle, repositories, projections, jobs, refs) =
            make_use_case_with_jobs_and_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_required_provenance_policy(&projections, repo_id);
        // The late-joiner clearance: cascaded, attributed to the signed
        // index. A child manifest is NOT a parent-gated blob, so the
        // backstop's own skip does not apply — only the clearance can
        // quiesce it.
        seed_stream_scanned_and_cleared(
            &events,
            artifact_id,
            Some(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()
                    .unwrap(),
            ),
        );
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_index_member").await;

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;
        // A second tick: the backstop is driven per tick, so quiescing
        // must hold across ticks, not just on the first one.
        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(
            released,
            vec![artifact_id],
            "Cleared + scan authority ⇒ the constituent releases instead of stranding"
        );
        assert!(
            jobs.enqueue_calls().is_empty(),
            "a late-joiner-cleared manifest must not be re-enqueued by the expiry backstop"
        );
    }

    /// An unknown/future edge kind disqualifies the skip — the inverse
    /// conservatism to the hold arm, where an unknown kind counts AS a
    /// descendant. Both directions refuse to terminally decide.
    #[tokio::test]
    async fn release_expired_keeps_the_backstop_for_an_unknown_edge_kind() {
        let (uc, artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "future_kind").await;

        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert_eq!(jobs.enqueue_calls().len(), 1);
    }

    /// Error direction: the edge lookup PROPAGATES. Degrading to
    /// "not parent-gated" would re-create the churn; degrading to
    /// "parent-gated" would suppress the backstop for a candidate that
    /// may have no parent at all. The tick aborts and is re-driven.
    #[tokio::test]
    async fn release_expired_propagates_a_failed_backstop_edge_lookup() {
        let (uc, _artifacts, jobs, refs, artifact_id) = s4_pending_candidate();
        refs.fail_next_find_by_target(DomainError::Invariant("content_references down".into()));

        let result = uc.release_expired(vec![artifact_id]).await;

        assert!(
            result.is_err(),
            "a failed edge lookup must fail the sweep tick, not pick a default"
        );
        assert!(
            jobs.enqueue_calls().is_empty(),
            "no enqueue decision may be made on an unreadable edge set"
        );
    }

    /// The skip is scoped to the S4 arm only: a `Cleared` candidate
    /// never reaches the edge lookup, so a blob whose parent already
    /// cascaded still releases normally.
    #[tokio::test]
    async fn release_expired_releases_a_cascade_cleared_blob_constituent() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs, refs) =
            make_use_case_with_jobs_and_refs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_scanned_and_provenance_verified(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "a cascade-cleared blob constituent releases exactly as before"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        assert!(jobs.enqueue_calls().is_empty());
    }

    // =====================================================================
    // S4 hoisted ahead of the release-authority guard: the terminal
    // provenance decision must not depend on release-authority
    // constructibility (design §2 S4 + ADR 0007/ADR 0027 independence).
    // =====================================================================

    /// A `Required` + `Pending` candidate with NO constructible release
    /// `provenance-verify` enqueued — the S4 arm fires before the
    /// authority-guard `continue`, not after it. The candidate is (as
    /// always) not released, for the authority reason this time rather
    /// than the provenance one.
    #[tokio::test]
    async fn release_expired_s4_fires_even_when_release_authority_is_unconstructible() {
        let (uc, artifacts, _events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // Deliberately NOT seeding ScanCompleted: no release authority is
        // constructible. Required provenance policy, no ProvenanceVerified
        // either: provenance clearance is Pending.
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "no release authority ⇒ never released, regardless of provenance"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no release transition committed when authority is unconstructible"
        );
        let calls = jobs.enqueue_calls();
        assert_eq!(
            calls.len(),
            1,
            "S4 must enqueue the final provenance-verify even though release \
             authority could not be constructed — the terminal provenance \
             decision does not depend on scan authority"
        );
        let (kind, params, _actor_id) = &calls[0];
        assert_eq!(kind, "provenance-verify");
        assert_eq!(
            params.get("artifact_id").and_then(|v| v.as_str()),
            Some(artifact_id.to_string().as_str())
        );
    }

    /// Unchanged-behavior pin: when release authority IS
    /// constructible, S4 behavior is exactly as before the hoist — a
    /// `Required` + `Pending` candidate with a passing scan gate still
    /// enqueues exactly one final verify and is not released. Guards
    /// against the hoist accidentally double-firing S4 or changing the
    /// authority-present path.
    #[tokio::test]
    async fn release_expired_s4_unchanged_when_release_authority_is_constructible() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs) =
            make_use_case_with_jobs();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        seed_required_provenance_policy(&projections, repo_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(
            released.is_empty(),
            "Pending provenance still denies the timer arm even with authority present"
        );
        assert!(lifecycle.committed_transitions().is_empty());
        assert_eq!(
            jobs.enqueue_calls().len(),
            1,
            "authority-present path enqueues exactly one final verify, unchanged by the hoist"
        );
    }

    /// A `VerifyIfPresent`-mode artifact timer-releases
    /// normally (provenance never gates release in that mode — the
    /// clearance is `NotRequired`), with the scan gate passing.
    #[tokio::test]
    async fn release_expired_verify_if_present_releases_normally() {
        let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_stream_with_scan_completed(&events, artifact_id);
        // Default projection() carries provenance_mode = VerifyIfPresent.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert_eq!(
            released,
            vec![artifact_id],
            "VerifyIfPresent never gates release — clearance is NotRequired"
        );
    }

    /// `quarantine_until` is the sweep's
    /// *candidacy* filter only, NEVER a release authority. This test
    /// proves the converse of authority: an artifact whose
    /// `quarantine_until` is still in the future but which has a
    /// successful `ScanCompleted` IS released (authority, not the
    /// clock, drives release). `release_expired` takes a pre-filtered
    /// candidate list — it never inspects `quarantine_until` itself; the
    /// release decision is purely the `ScanSucceeded`/`ScanWaived`
    /// authority. Symmetrically, the
    /// `release_expired_fail_closed_does_not_release_unscanned` test
    /// proves an *expired* window with no authority does NOT release —
    /// together they pin "expiry is candidacy, authority is release".
    #[tokio::test]
    async fn release_expired_quarantine_window_is_candidacy_only_not_authority() {
        let (uc, artifacts, events, lifecycle, repositories, _projections) = make_use_case();
        // Artifact whose stored window anchor is set; the candidacy
        // computation lives in the adapter's query, never in
        // `release_expired` itself.
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let pre = artifacts.get(artifact_id).unwrap().quarantine_window_start;
        assert!(
            pre.is_some(),
            "fixture precondition: a quarantined artifact carries a window anchor"
        );
        // The authority — a successful ScanCompleted — exists.
        seed_stream_with_scan_completed(&events, artifact_id);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        // Released because authority exists, NOT because of the clock:
        // `release_expired` never reads the window.
        assert_eq!(
            released,
            vec![artifact_id],
            "release is driven by ScanSucceeded authority, not the window"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// Mixed batch: only the authorized candidates release;
    /// the fail-closed one does NOT, and the sweep continues past it
    /// (the skip arm does not abort the loop). Three artifacts:
    /// (a) ScanCompleted → released; (b) scan_backends:[] → released;
    /// (c) no scan, no waiver → stays quarantined.
    #[tokio::test]
    async fn release_expired_mixed_batch_only_authorized_release_sweep_continues() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();

        let a_succeeded =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_stream_with_scan_completed(&events, a_succeeded);

        let b_waived =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let b_repo = artifacts.get(b_waived).unwrap().repository_id;
        seed_scan_waived_policy(&projections, b_repo);

        let c_failclosed =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let c_repo = artifacts.get(c_failclosed).unwrap().repository_id;
        // Scanning policy, no ScanCompleted ⇒ no authority.
        projections.insert(projection(
            PolicyScope::Repository(c_repo),
            SeverityThreshold::Critical,
        ));

        // Order the fail-closed one in the MIDDLE so we prove the skip
        // does not abort the remaining iterations.
        let released = uc
            .release_expired(vec![a_succeeded, c_failclosed, b_waived])
            .await
            .unwrap()
            .released;

        assert_eq!(released.len(), 2, "exactly the two authorized release");
        assert!(released.contains(&a_succeeded));
        assert!(released.contains(&b_waived));
        assert!(
            !released.contains(&c_failclosed),
            "fail-closed: the unscanned, non-waived artifact must NOT release"
        );
        assert_eq!(
            lifecycle.committed_transitions().len(),
            2,
            "sweep continues past the skipped candidate"
        );
    }

    /// The resolved `info!` line on an actual timer release
    /// carries the authority kind: `scan_succeeded` for a ScanCompleted
    /// release, `scan_waived` for a `scan_backends:[]` release. Tracing-
    /// only (no new metric).
    #[test]
    fn release_expired_info_log_carries_resolved_authority_kind() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();

            let a_succeeded =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            seed_stream_with_scan_completed(&events, a_succeeded);

            let b_waived =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            let b_repo = artifacts.get(b_waived).unwrap().repository_id;
            seed_scan_waived_policy(&projections, b_repo);

            uc.release_expired(vec![a_succeeded, b_waived])
                .await
                .unwrap();
        });

        let records = captured.lock().unwrap();
        assert!(
            records.iter().any(|(lvl, msg)| *lvl == tracing::Level::INFO
                && msg.contains("released expired artifact")
                && msg.contains("scan_succeeded")),
            "B11: info! release line must carry authority=scan_succeeded; saw {records:?}"
        );
        assert!(
            records.iter().any(|(lvl, msg)| *lvl == tracing::Level::INFO
                && msg.contains("released expired artifact")
                && msg.contains("scan_waived")),
            "B11: info! release line must carry authority=scan_waived; saw {records:?}"
        );
    }

    #[tokio::test]
    async fn release_expired_empty_list() {
        let (uc, _artifacts, _events, _lifecycle, _repositories, _projections) = make_use_case();
        let released = uc.release_expired(vec![]).await.unwrap().released;
        assert!(released.is_empty());
    }

    /// `release_authority_label` maps every
    /// [`ReleaseAuthorization`] arm. The five timer authorities
    /// (`ScanSucceeded` / `ScanCleared` / `ScanWaived` /
    /// `ScanRecorded`, and `PolicyReEvaluation` completing a
    /// re-judgement) are the live mapping; the `CuratorWaiver` arm is an
    /// exhaustive-match guard (never reached on the timer path) and is
    /// pinned here so the 100%-coverage `hort-app` requirement holds
    /// without a reachable production caller for it.
    ///
    /// The list is the whole point of the test name, so it is the whole
    /// enum: `ScanRecorded` and `CuratorWaiver` were absent from it
    /// while the function already mapped them, which made "every arm" a
    /// claim nothing checked.
    #[test]
    fn release_authority_label_maps_every_arm() {
        assert_eq!(
            release_authority_label(ReleaseAuthorization::ScanSucceeded),
            "scan_succeeded"
        );
        assert_eq!(
            release_authority_label(ReleaseAuthorization::ScanCleared),
            "scan_cleared"
        );
        assert_eq!(
            release_authority_label(ReleaseAuthorization::ScanWaived),
            "scan_waived"
        );
        assert_eq!(
            release_authority_label(ReleaseAuthorization::ScanRecorded),
            "scan_recorded"
        );
        assert_eq!(
            release_authority_label(ReleaseAuthorization::PolicyReEvaluation),
            "policy_re_evaluation"
        );
        assert_eq!(
            release_authority_label(ReleaseAuthorization::CuratorWaiver),
            "curator_waiver"
        );
    }

    /// `clearing_scan_authority` over every [`scan_history::ScanStanding`]
    /// — the one place the two release paths split `ScanSucceeded` from
    /// `ScanCleared`, so the split is pinned once here rather than twice
    /// through the paths that call it.
    ///
    /// The four non-clearing standings resolve to `None`: a blocking
    /// verdict, a never-scanned artifact, a superseded scan and a
    /// re-judged one are all cases the clearing authorities must never
    /// cover, and the rest of
    /// [`scan_axis_release_authority`]'s ladder decides what happens
    /// next.
    #[test]
    fn clearing_scan_authority_maps_every_standing() {
        assert_eq!(
            clearing_scan_authority(scan_history::ScanStanding::Clears {
                findings_present: false
            }),
            Some(ReleaseAuthorization::ScanSucceeded),
            "a finding-free clearing scan is the narrow claim ScanSucceeded makes"
        );
        assert_eq!(
            clearing_scan_authority(scan_history::ScanStanding::Clears {
                findings_present: true
            }),
            Some(ReleaseAuthorization::ScanCleared),
            "findings the verdict permitted must not be audited as scan_succeeded"
        );
        for standing in [
            scan_history::ScanStanding::Holds,
            scan_history::ScanStanding::Unobserved,
            scan_history::ScanStanding::Superseded,
            // A re-judgement is not a clearing verdict: neither token
            // that asserts one may describe it.
            scan_history::ScanStanding::ReJudged,
        ] {
            assert_eq!(
                clearing_scan_authority(standing),
                None,
                "{standing:?} does not clear, so it justifies neither clearing authority"
            );
        }
    }

    /// The ladder's **whole** decision surface, at the enum: every
    /// [`scan_history::ScanStanding`] against every reachable shape of
    /// the resolved policy. The cross-table asserts the same answers
    /// through two use-case paths and a tracing subscriber; this
    /// asserts them where they are made, and as a grid rather than a
    /// list of interesting cases so a reader can see that nothing was
    /// left out.
    ///
    /// Read down the two **waived** columns — where the declaration
    /// "this scope is un-scanned" meets what the stream actually says:
    ///
    /// - a **clearing** verdict is answered at step 1 (rows 1-2), the
    ///   waiver never consulted: the token names the evidence, and a
    ///   waiver cannot relabel a release the verdict itself authorized.
    /// - a **blocking or unreadable** verdict (`Holds`, row 3) takes
    ///   `ScanRecorded` under `record` and **nothing at all** under
    ///   `reject`. `ScanWaived` would claim no scan evidence exists,
    ///   which is false of an artifact whose own `ScanCompleted` is on
    ///   its stream; an operator emptying the backend list does not
    ///   un-scan what was already scanned.
    /// - a **superseded** observation (row 5) is the same answer for
    ///   the same reason, with a rejection in place of the verdict: no
    ///   scan-axis token lifts a rejection from another axis, and the
    ///   waiver is a scan-axis token.
    /// - a **missing** observation (row 4) is the waiver's own case and
    ///   the only one it has: nothing was scanned, nothing is required.
    ///
    /// So the two waived columns differ from each other on exactly one
    /// row — row 3, where `record` has a verdict to un-gate — and the
    /// waiver fires on exactly one row of the grid. Restoring an
    /// unconditional step 3 (the waiver reading the policy alone, as it
    /// did) turns three cells red: `Holds` × `reject+waived` and both
    /// of `Superseded`'s waived cells. Reversing steps 2 and 3 turns
    /// none red, because the two arms are disjoint — step 2 needs an
    /// observation that stands and step 3 needs no observation at all.
    #[test]
    fn scan_axis_release_authority_is_exhaustive_and_prefers_evidence() {
        use scan_history::ScanStanding;

        /// A resolved policy carrying the two fields the ladder reads.
        /// Every other field is irrelevant by construction — the ladder
        /// takes no other input — which is the claim this fixture makes
        /// by varying only these two.
        fn policy_with(
            enforcement: ScanEnforcement,
            scan_backends: Vec<String>,
        ) -> ScanPolicyProjection {
            let mut p = projection(
                PolicyScope::Repository(Uuid::new_v4()),
                SeverityThreshold::Critical,
            );
            p.enforcement = enforcement;
            p.scan_backends = scan_backends;
            p
        }
        let scanning = || vec!["trivy".to_string()];
        let reject_scanning = policy_with(ScanEnforcement::Reject, scanning());
        let record_scanning = policy_with(ScanEnforcement::Record, scanning());
        let reject_waived = policy_with(ScanEnforcement::Reject, vec![]);
        let record_waived = policy_with(ScanEnforcement::Record, vec![]);

        // Grid rows.
        let standings = [
            (
                "Clears{clean}",
                ScanStanding::Clears {
                    findings_present: false,
                },
            ),
            (
                "Clears{findings}",
                ScanStanding::Clears {
                    findings_present: true,
                },
            ),
            ("Holds", ScanStanding::Holds),
            ("Unobserved", ScanStanding::Unobserved),
            ("Superseded", ScanStanding::Superseded),
            ("ReJudged", ScanStanding::ReJudged),
        ];
        // Grid columns. "absent" is the unconfigured repo, which
        // `DefaultPolicy` governs and which scans — never a waiver.
        let policies = [
            ("absent", None),
            ("reject+scanning", Some(&reject_scanning)),
            ("record+scanning", Some(&record_scanning)),
            ("reject+waived", Some(&reject_waived)),
            ("record+waived", Some(&record_waived)),
        ];

        const SUCCEEDED: Option<ReleaseAuthorization> = Some(ReleaseAuthorization::ScanSucceeded);
        const CLEARED: Option<ReleaseAuthorization> = Some(ReleaseAuthorization::ScanCleared);
        const RECORDED: Option<ReleaseAuthorization> = Some(ReleaseAuthorization::ScanRecorded);
        const WAIVED: Option<ReleaseAuthorization> = Some(ReleaseAuthorization::ScanWaived);
        const RE_JUDGED: Option<ReleaseAuthorization> =
            Some(ReleaseAuthorization::PolicyReEvaluation);
        const HELD: Option<ReleaseAuthorization> = None;

        // One cell per (standing, policy); no cell derived from another.
        let expected: [[Option<ReleaseAuthorization>; 5]; 6] = [
            // Clears{clean}    — step 1, whatever the policy says.
            [SUCCEEDED, SUCCEEDED, SUCCEEDED, SUCCEEDED, SUCCEEDED],
            // Clears{findings} — step 1's other token, likewise.
            [CLEARED, CLEARED, CLEARED, CLEARED, CLEARED],
            // Holds            — the verdict blocks (or cannot be read).
            //                    `record` un-gates it; a waiver does
            //                    not, because the scan still happened.
            [HELD, HELD, RECORDED, HELD, RECORDED],
            // Unobserved       — never scanned; `record` has nothing to
            //                    un-gate, so quarantine invariant 2
            //                    holds, and the waiver's own premise
            //                    ("no scan evidence exists") is true of
            //                    this standing and of no other.
            [HELD, HELD, HELD, WAIVED, WAIVED],
            // Superseded      — a rejection landed after the scan; no
            //                    scan-axis token lifts another axis,
            //                    the waiver's included.
            [HELD, HELD, HELD, HELD, HELD],
            // ReJudged        — a re-evaluation re-derived the latest
            //                    scan's verdict and lifted a scan-axis
            //                    rejection; the re-judgement is the
            //                    authority under every policy shape,
            //                    ahead of `record` (which would claim the
            //                    verdict was never enforced) and of the
            //                    waiver (which would claim nothing was
            //                    scanned).
            [RE_JUDGED, RE_JUDGED, RE_JUDGED, RE_JUDGED, RE_JUDGED],
        ];

        // Counter-assertion: the grid is not vacuous. All four
        // scan-axis tokens, the re-judgement's AND the fail-closed answer
        // appear in it, so
        // a ladder that collapsed to one answer could not pass.
        for token in [SUCCEEDED, CLEARED, RECORDED, WAIVED, RE_JUDGED, HELD] {
            assert!(
                expected.iter().flatten().any(|cell| *cell == token),
                "the grid must exercise {token:?}, or it proves nothing about it"
            );
        }

        for ((standing_name, standing), row) in standings.iter().zip(expected) {
            for ((policy_name, policy), cell) in policies.iter().zip(row) {
                assert_eq!(
                    scan_axis_release_authority(*standing, *policy),
                    cell,
                    "{standing_name} × {policy_name}"
                );
            }
        }
    }

    // -- record_scan_indeterminate tests --------------------------------------

    /// Strict mode: a `Quarantined` artifact whose scan job exhausted
    /// retries transitions to `ScanIndeterminate`. The event +
    /// status transition commit atomically via the EXISTING
    /// `commit_transition_with_score` (one transition recorded).
    #[tokio::test]
    async fn record_scan_indeterminate_from_quarantined_commits_transition() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        uc.record_scan_indeterminate(
            artifact_id,
            "trivy,osv".into(),
            "all backends down".into(),
            5,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
        assert_eq!(batch.events.len(), 1);
        let DomainEvent::ScanIndeterminate(ev) = &batch.events[0].event else {
            panic!("expected ScanIndeterminate event")
        };
        assert_eq!(ev.artifact_id, artifact_id);
        assert_eq!(ev.scanner, "trivy,osv");
        assert_eq!(ev.reason, "all backends down");
        assert_eq!(ev.attempts, 5);
        // System actor — no operator attribution on a fail-closed
        // system transition (mirrors record_scan_result).
        assert_eq!(batch.actor, system_actor());
    }

    /// Permissive mode (quarantineDuration:0): a `None` artifact (still
    /// downloadable today — fail-open until first scan) transitions
    /// to `ScanIndeterminate`, retroactively blocking downloads.
    #[tokio::test]
    async fn record_scan_indeterminate_from_none_permissive_hard_blocks() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);

        uc.record_scan_indeterminate(artifact_id, "trivy".into(), "scanner crashed".into(), 5)
            .await
            .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let saved = &transitions[0].0;
        assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
        assert!(!saved.is_downloadable());
    }

    /// Idempotent skip: an artifact already in a terminal state
    /// (`ScanIndeterminate`/`Rejected`/`Released`) returns Ok (recoverable
    /// skip) and commits NO transition — mirrors the corruption path's
    /// already-terminal branch.
    #[tokio::test]
    async fn record_scan_indeterminate_already_terminal_is_recoverable_skip() {
        for status in [
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
            QuarantineStatus::Released,
        ] {
            let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
            let artifact_id = seed_artifact_with_repo(&artifacts, &repositories, status);

            // Returns Ok — the orchestrator treats it as a recoverable
            // "already terminal" skip, not a hard error.
            uc.record_scan_indeterminate(artifact_id, "trivy".into(), "down".into(), 5)
                .await
                .unwrap();

            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no duplicate event/transition for already-{status} artifact"
            );
        }
    }

    // -- the recoverable hold for an unproduced composition ---------------
    //
    // `hold_for_unproduced_composition`'s counterpart to the three
    // `record_scan_indeterminate` tests above, and the contrast is the
    // whole point: both withhold the artifact and neither mints release
    // authority, but only one of them leaves a state a write-granted
    // read and a later scan can both still reach (ADR 0065 D4).

    /// Permissive mode (`quarantineDuration: 0`): the artifact is
    /// downloadable with no window to fall back into, so the hold is
    /// *taken* — anything else would serve an image whose filesystem
    /// nothing assessed. It is the recoverable hold, not the terminal
    /// one, and its window is anchored at the ingest instant.
    #[tokio::test]
    async fn hold_for_unproduced_composition_takes_a_hold_from_the_permissive_default() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let ingested_at = artifacts.get(artifact_id).expect("artifact").created_at;

        uc.hold_for_unproduced_composition(artifact_id, "upstream:timeout".into())
            .await
            .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, metadata) = &transitions[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Quarantined,
            "the recoverable hold, never the terminal one — the condition that \
             refused the composition may clear"
        );
        assert!(
            !saved.is_downloadable(),
            "and it is a hold: nothing is served unassessed"
        );
        assert_eq!(saved.quarantine_window_start, Some(ingested_at));
        assert_eq!(batch.events.len(), 1);
        // The whole event rather than two of its fields: the payload has
        // exactly those two, so equality pins the variant and both of
        // them in one assertion — and leaves no unexercised
        // wrong-variant arm behind.
        assert_eq!(
            batch.events[0].event,
            DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: ingested_at,
            }),
        );
        // System actor — a hold taken for want of an assessment is a
        // system reaction, not an operator action (mirrors
        // `record_scan_indeterminate`).
        assert_eq!(batch.actor, system_actor());
        assert!(
            metadata.is_none(),
            "a hold does not overwrite ingest metadata"
        );
        assert_eq!(
            lifecycle.score_deltas().len(),
            1,
            "none → quarantined is the same count bump every other entry into the \
             hold makes"
        );
    }

    /// **The anchor is derived, not read off `created_at`.** This site
    /// used to take `paired.artifact().created_at` directly — a second
    /// rule for deciding an anchor, standing beside
    /// `derive_quarantine_anchor` and blind to every source but one. With
    /// an earlier observation of the same bytes in another repository,
    /// ADR 0054's content-level evidence moves the anchor there, and the
    /// hold this method takes is already elapsed instead of starting a
    /// fresh full window on content hort has held for months.
    #[tokio::test]
    async fn hold_for_unproduced_composition_anchors_on_the_content_age_evidence() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let artifact = artifacts.get(artifact_id).expect("artifact");
        // The same content, held in another repository since long before
        // this row was minted.
        let mut older = artifact.clone();
        older.id = Uuid::new_v4();
        older.repository_id = Uuid::new_v4();
        older.created_at = artifact.created_at - chrono::Duration::days(90);
        artifacts.insert(older.clone());

        uc.hold_for_unproduced_composition(artifact_id, "upstream:timeout".into())
            .await
            .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _metadata) = &transitions[0];
        assert_eq!(
            saved.quarantine_window_start,
            Some(older.created_at),
            "the window begins where hort can prove the bytes were already              published, not at the instant this row happened to be minted"
        );
        assert_eq!(
            batch.events[0].event,
            DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: older.created_at,
            }),
            "and the event announcing the hold carries the same anchor the row does"
        );
    }

    /// No `ScanCompleted` is written, which is what keeps the release
    /// gate closed however long the observation window has been elapsed:
    /// the timer release is authorized by a scan-axis authority and the
    /// hold supplies none.
    #[tokio::test]
    async fn hold_for_unproduced_composition_mints_no_release_authority() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);

        uc.hold_for_unproduced_composition(artifact_id, "storage did not answer".into())
            .await
            .unwrap();

        let committed: Vec<DomainEvent> = lifecycle
            .committed_transitions()
            .into_iter()
            .flat_map(|(_, batch, _)| batch.events.into_iter().map(|e| e.event))
            .collect();
        assert!(
            !committed
                .iter()
                .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
            "a run that produced no composition records no verdict: {committed:?}"
        );
        assert!(
            !committed
                .iter()
                .any(|e| matches!(e, DomainEvent::ArtifactReleased(_))),
            "and releases nothing: {committed:?}"
        );
    }

    /// An artifact already in the hold is already where this method
    /// wants it: nothing is appended and the observation window is not
    /// restarted. A second `ArtifactQuarantined` would claim a transition
    /// that did not happen.
    #[tokio::test]
    async fn hold_for_unproduced_composition_leaves_an_existing_hold_untouched() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let before = artifacts.get(artifact_id).expect("artifact");

        uc.hold_for_unproduced_composition(artifact_id, "upstream:timeout".into())
            .await
            .unwrap();

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no second hold on an artifact that is already held"
        );
        let after = artifacts.get(artifact_id).expect("artifact");
        assert_eq!(after.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(
            after.quarantine_window_start,
            before.quarantine_window_start
        );
    }

    /// An artifact that already carries a verdict — including an earlier
    /// absent one — is a recoverable skip. A scan that reached no verdict
    /// has no standing to overwrite one that was reached, and
    /// `scan_indeterminate` specifically has its own exits (the curator's
    /// re-evaluation, the provenance-misrejection repair, a later scan
    /// that supersedes it); this is not one of them.
    #[tokio::test]
    async fn hold_for_unproduced_composition_leaves_a_terminal_artifact_alone() {
        for status in [
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
            QuarantineStatus::Released,
        ] {
            let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
            let artifact_id = seed_artifact_with_repo(&artifacts, &repositories, status);

            uc.hold_for_unproduced_composition(artifact_id, "upstream:timeout".into())
                .await
                .unwrap();

            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no transition on an already-{status} artifact"
            );
            assert_eq!(
                artifacts
                    .get(artifact_id)
                    .expect("artifact")
                    .quarantine_status,
                status,
            );
        }
    }

    /// A missing artifact propagates, exactly as the terminal path's load
    /// failure does: the orchestrator reports a retryable failure rather
    /// than recording a hold that never landed.
    #[tokio::test]
    async fn hold_for_unproduced_composition_load_failure_propagates() {
        let (uc, _artifacts, _events, lifecycle, _repositories, _projections) = make_use_case();

        let err = uc
            .hold_for_unproduced_composition(Uuid::new_v4(), "upstream:timeout".into())
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("artifact"));
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// Load failure (artifact not found) propagates as an error — the
    /// orchestrator must not silently swallow a missing artifact.
    #[tokio::test]
    async fn record_scan_indeterminate_load_failure_propagates() {
        let (uc, _artifacts, _events, lifecycle, _repositories, _projections) = make_use_case();
        let missing = Uuid::new_v4();

        let err = uc
            .record_scan_indeterminate(missing, "trivy".into(), "down".into(), 5)
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("artifact"));
        assert!(lifecycle.committed_transitions().is_empty());
    }

    // -- A reached verdict supersedes an absent one (ADR 0007) ---------------
    //
    // `scan_indeterminate` is a hold: a later verdict that blocks
    // condemns the artifact, one that does not returns it to
    // `quarantined`, and the ordinary release gate decides from there.

    /// Seed an artifact held `scan_indeterminate` together with the
    /// stream that put it there — the `ArtifactQuarantined` its hold was
    /// taken on, then the `ScanIndeterminate` that ended its scan
    /// without a verdict. `anchor` is the observation-window anchor, so
    /// a caller decides whether the window is open or elapsed.
    ///
    /// The stream matters as much as the row: the release gate derives
    /// its authority from the stream, and a `ScanIndeterminate` is not a
    /// `ScanCompleted`, so before the rescan lands there is no
    /// scan-axis authority to be had.
    fn seed_scan_indeterminate_artifact(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        events: &Arc<MockEventStore>,
        anchor: DateTime<Utc>,
    ) -> Uuid {
        let mut artifact = sample_artifact(QuarantineStatus::ScanIndeterminate);
        artifact.quarantine_window_start = Some(anchor);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        repositories.insert(repo);

        let stream_id = StreamId::artifact(artifact_id);
        let mut quarantined = dummy_persisted_event(&stream_id, artifact_id, 0);
        quarantined.event =
            DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: anchor,
            });
        let mut indeterminate = dummy_persisted_event(&stream_id, artifact_id, 1);
        indeterminate.event =
            DomainEvent::ScanIndeterminate(hort_domain::events::ScanIndeterminate {
                artifact_id,
                scanner: "trivy".into(),
                reason: "trivy=no_analyzer_matched_fs_empty_report".into(),
                attempts: 5,
            });
        events.set_stream(&stream_id, vec![quarantined, indeterminate]);
        artifact_id
    }

    /// A repo-scoped policy with a real, non-zero observation window, so
    /// a freshly-anchored artifact is genuinely mid-window and the
    /// inline fast-path release cannot fire.
    fn seed_windowed_policy(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
    ) -> Uuid {
        let mut policy = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        policy.quarantine_duration_secs = 24 * 3600;
        let policy_id = policy.policy_id;
        projections.insert(policy);
        policy_id
    }

    /// The non-blocking half: the artifact returns to the hold, and the
    /// `ArtifactQuarantined` that records the move rides the same batch
    /// as the verdict that justified it. The window is still open here,
    /// so nothing is released — which is the point of targeting the
    /// hold rather than `released`.
    #[tokio::test]
    async fn record_scan_result_non_blocking_verdict_returns_scan_indeterminate_to_the_hold() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let anchor = Utc::now();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, anchor);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_windowed_policy(&projections, repo_id);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Quarantined,
            "a reached non-blocking verdict returns the artifact to the hold"
        );
        assert!(!saved.is_downloadable(), "a hold is not downloadable");
        let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            kinds,
            vec!["ScanCompleted", "PolicyEvaluated", "ArtifactQuarantined"],
            "the status change gets its own event, after the verdict that justifies it"
        );
        let DomainEvent::ArtifactQuarantined(ev) = &batch.events[2].event else {
            panic!("expected ArtifactQuarantined third");
        };
        assert_eq!(
            ev.quarantine_window_start, anchor,
            "the window is restored, not restarted"
        );
        // A fresh transition, not an already-terminal skip: the score
        // projection is told the artifact became quarantined.
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].1.quarantined_delta, 1);
    }

    /// The row a superseding verdict leaves behind carries the anchor it
    /// stamps, not only the batch it commits. An artifact that reached
    /// `scan_indeterminate` with no window, under a window still open, is
    /// returned to the hold and stays there — and the queryable row the
    /// release decisions later read holds the anchor its
    /// `ArtifactQuarantined` announced. `MockArtifactLifecycle` applies
    /// the verdict write with the adapter's semantics, which fill an
    /// absent anchor; a row left anchor-less here is one no window
    /// measurement can ever call elapsed.
    #[tokio::test]
    async fn record_scan_result_superseding_verdict_leaves_its_anchor_on_the_row() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, Utc::now());
        artifacts.insert({
            let mut a = artifacts.get(artifact_id).unwrap();
            a.quarantine_window_start = None;
            a
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_windowed_policy(&projections, repo_id);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let DomainEvent::ArtifactQuarantined(ev) = &transitions[0].1.events[2].event else {
            panic!("expected ArtifactQuarantined third");
        };
        let row = artifacts.get(artifact_id).unwrap();
        assert_eq!(
            row.quarantine_status,
            QuarantineStatus::Quarantined,
            "premise: the window is open, so the artifact stays held"
        );
        assert_eq!(
            row.quarantine_window_start,
            Some(ev.quarantine_window_start),
            "the held row carries the anchor its ArtifactQuarantined announced"
        );
    }

    /// The blocking half: a verdict that blocks condemns a
    /// `scan_indeterminate` artifact exactly as it condemns a held one,
    /// through the ordinary fresh-transition path.
    #[tokio::test]
    async fn record_scan_result_blocking_verdict_condemns_a_scan_indeterminate_artifact() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, Utc::now());
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_windowed_policy(&projections, repo_id);

        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(
            saved.rejection_reason,
            Some(hort_domain::events::RejectionReason::Scanner)
        );
        assert_eq!(
            batch
                .events
                .iter()
                .filter(|e| matches!(e.event, DomainEvent::ArtifactRejected(_)))
                .count(),
            1,
            "the reject is a fresh transition, not an already-terminal skip"
        );
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ArtifactQuarantined(_))),
            "a blocking verdict never routes through the hold"
        );
    }

    /// **Unattended healing, over the whole chain.** The exemplar: a
    /// layer blob held `scan_indeterminate` because every backend
    /// abstained about it, whose next sweep rescan returns
    /// `Completed { assessment: NotApplicable }` once the cause of the
    /// abstention goes away. The verdict lands, the artifact leaves the
    /// state, and the release gate releases it — with no `waive` and no
    /// operator step anywhere in the sequence.
    ///
    /// Three assertions, because the chain has three links and the
    /// middle one is the only one this change adds:
    ///
    /// 1. **Before** the verdict the ordinary sweep releases nothing —
    ///    the stream carries a `ScanIndeterminate` and no
    ///    `ScanCompleted`, so no scan-axis authority is constructible.
    ///    Without this the test would pass against an artifact that was
    ///    releasable all along.
    /// 2. The verdict moves the artifact out of the state and into the
    ///    hold.
    /// 3. The release follows from the gate, under
    ///    `ReleaseReason::Timer` and an enumerated scan-axis authority —
    ///    not `CuratorWaiver`, which is the exit this change exists to
    ///    stop being the only one. The artifact's window elapsed long
    ///    ago, so the gate is applied inline in the same batch; where it
    ///    has not, the `release_expired` sweep applies the identical
    ///    ladder on a later tick (the sibling test below).
    #[tokio::test]
    async fn scan_indeterminate_heals_unattended_over_the_whole_chain() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        // The hold was taken three days ago under a one-day window, so
        // the observation window is long over — only the missing verdict
        // was holding the artifact.
        let anchor = Utc::now() - chrono::Duration::days(3);
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, anchor);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_windowed_policy(&projections, repo_id);

        // (1) The sweep has nothing to do with it yet.
        let before = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert!(
            before.released.is_empty(),
            "an artifact held for want of a verdict is not releasable before one arrives"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::ScanIndeterminate
        );

        // The rescan the ordinary sweep enqueues, landing its verdict.
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // (2) + (3) — one commit, the two transitions in order.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            kinds,
            vec![
                "ScanCompleted",
                "PolicyEvaluated",
                "ArtifactQuarantined",
                "ArtifactReleased"
            ],
            "the artifact passes through the hold and is then released by the gate"
        );
        let DomainEvent::ArtifactReleased(release) = &batch.events[3].event else {
            panic!("expected ArtifactReleased last");
        };
        assert_eq!(
            release.released_by,
            ReleaseReason::Timer,
            "the release is the ordinary unattended one, not a curator's waiver"
        );
        assert!(release.released_by_user_id.is_none(), "no operator decided");
        assert_eq!(batch.actor, system_actor());
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        assert!(saved.is_downloadable());
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released,
            "the row a reader sees afterwards"
        );

        // And the sweep is idempotent over the healed artifact — the
        // chain completed, so a later tick finds nothing to release.
        let after = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert!(after.released.is_empty());
    }

    /// The one population that has no observation-window anchor: it
    /// reached `scan_indeterminate` from `None` under
    /// `quarantineDuration: 0`, so it was never time-held. It heals in
    /// the same commit, because the hold it returns to is a window of
    /// zero length rather than an absent one — the same "a zero window
    /// is a window of zero length" property the provenance-misrejection
    /// repair's permissive-strand test pins.
    ///
    /// The anchor is the artifact's own ingest instant and not a clock
    /// reading taken at the hold: a quarantine window begins where hort
    /// can prove the artifact was already published, so the anchor is a
    /// property of the artifact rather than of the run that happened to
    /// look at it, and `created_at` is the evidence hort always holds.
    /// Under a zero window the two agree; under a non-zero one the
    /// difference is the whole duration, which
    /// [`scan_indeterminate_with_an_elapsed_ingest_window_heals_in_the_same_batch`]
    /// pins.
    #[tokio::test]
    async fn scan_indeterminate_with_no_window_anchor_heals_in_a_permissive_repository() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let started = Utc::now();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, started);
        // The permissive posture these artifacts come from: no window,
        // and a policy whose window is zero seconds long.
        artifacts.insert({
            let mut a = artifacts.get(artifact_id).unwrap();
            a.quarantine_window_start = None;
            a
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // `projection()` carries `quarantine_duration_secs: 0`.
        projections.insert(projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        ));

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            kinds,
            vec![
                "ScanCompleted",
                "PolicyEvaluated",
                "ArtifactQuarantined",
                "ArtifactReleased"
            ]
        );
        let DomainEvent::ArtifactQuarantined(ev) = &batch.events[2].event else {
            panic!("expected ArtifactQuarantined third");
        };
        assert_eq!(
            ev.quarantine_window_start,
            artifacts.get(artifact_id).unwrap().created_at,
            "an artifact that never had a window is anchored at its ingest instant"
        );
        assert!(
            ev.quarantine_window_start >= started,
            "this fixture's ingest instant is itself after `started`, so the \
             assertion above is the one carrying the anchor's identity"
        );
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
    }

    /// **The availability claim.** An artifact whose ingest instant is
    /// long past the matched policy's `quarantineDuration`, held in
    /// `scan_indeterminate` with no window of its own, is released
    /// **inline in the same batch** as the non-rejecting verdict that
    /// lifts the hold: anchored at `created_at`, its deadline has
    /// already elapsed, so the fast path's candidacy check passes and a
    /// scan-axis authority is constructible from the verdict beside it.
    ///
    /// This is the case a wall-clock anchor got wrong, and it is not a
    /// corner: the population is every artifact that was downloadable
    /// under `quarantineDuration: 0` and whose repository later carries
    /// a real window — anchored at the moment of the hold it answers
    /// `503` for a full duration, and because a fresh fallback is taken
    /// on every pass, each rescan tick restarts it. Here the window is
    /// an entire month elapsed and the artifact has served for that
    /// long, so withholding it is the wrong answer by any reading.
    #[tokio::test]
    async fn scan_indeterminate_with_an_elapsed_ingest_window_heals_in_the_same_batch() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, Utc::now());
        // The permissive-ingest population: never time-held, so no
        // window of its own — and ingested long before the window its
        // repository now carries.
        let ingested_at = Utc::now() - chrono::Duration::days(30);
        artifacts.insert({
            let mut a = artifacts.get(artifact_id).unwrap();
            a.quarantine_window_start = None;
            a.created_at = ingested_at;
            a
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        // A real, non-zero observation window — 24 h, against an
        // artifact ingested 30 days ago.
        seed_windowed_policy(&projections, repo_id);

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (saved, batch, _meta) = &transitions[0];
        let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            kinds,
            vec![
                "ScanCompleted",
                "PolicyEvaluated",
                "ArtifactQuarantined",
                "ArtifactReleased"
            ],
            "the hold is lifted and the elapsed window decided in one append — a \
             wall-clock anchor leaves this at three events and the artifact \
             `Quarantined` for another full duration"
        );
        let DomainEvent::ArtifactQuarantined(ev) = &batch.events[2].event else {
            panic!("expected ArtifactQuarantined third");
        };
        assert_eq!(
            ev.quarantine_window_start, ingested_at,
            "the anchor is the artifact's own ingest instant"
        );
        let DomainEvent::ArtifactReleased(released) = &batch.events[3].event else {
            panic!("expected ArtifactReleased fourth");
        };
        assert_eq!(released.released_by, ReleaseReason::Timer);
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        assert!(
            saved.is_downloadable(),
            "the artifact an operator has been serving for a month is servable again"
        );
    }

    /// The same chain where the window is still open: the verdict leaves
    /// the artifact in the hold and the release decision with the
    /// ordinary sweep's gate, which is what "returns the artifact to
    /// `quarantined`, never directly to `released`" buys.
    ///
    /// What the verdict changed is asserted through the sweep's own
    /// authority resolution: `None` before (a `ScanIndeterminate` is not
    /// a `ScanCompleted`), `ScanSucceeded` after. The candidacy half is
    /// asserted beside it through
    /// [`QuarantineUseCase::is_window_elapsed`], the anchor +
    /// resolved-duration computation the sweep's candidate query shares
    /// — still `false` here, so the sweep correctly has not picked the
    /// artifact up yet and will on the tick after its window ends.
    #[tokio::test]
    async fn scan_indeterminate_verdict_hands_the_release_decision_to_the_sweep() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, Utc::now());
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_windowed_policy(&projections, repo_id);
        let stream_id = StreamId::artifact(artifact_id);
        let policy = resolve_active_policy_for_repo(&*projections, repo_id)
            .await
            .unwrap();

        assert_eq!(
            QuarantineUseCase::resolve_release_authority(
                &scan_history::StreamEvidence::fold(
                    events.stream_snapshot(&stream_id).iter().map(|e| &e.event)
                ),
                policy.as_ref()
            ),
            None,
            "no scan-axis authority exists while the verdict is absent"
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            Vec::new(),
            ScanAssessment::NotApplicable,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let healed = artifacts.get(artifact_id).unwrap();
        assert_eq!(
            healed.quarantine_status,
            QuarantineStatus::Quarantined,
            "the window is still running, so the artifact stays held"
        );
        assert!(
            !uc.is_window_elapsed(&healed).await.unwrap(),
            "the sweep's candidacy filter has not reached this artifact yet"
        );
        assert!(!lifecycle.committed_transitions()[0]
            .1
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::ArtifactReleased(_))));

        assert_eq!(
            QuarantineUseCase::resolve_release_authority(
                &scan_history::StreamEvidence::fold(
                    events.stream_snapshot(&stream_id).iter().map(|e| &e.event)
                ),
                policy.as_ref()
            ),
            Some(ReleaseAuthorization::ScanSucceeded),
            "what the verdict changed: the authority the sweep will release under"
        );
    }

    // -- A waived scope releases its undecided holds (ADR 0007) --------------
    //
    // The release sweep's candidate query admits a `scan_indeterminate`
    // artifact only where its resolved policy waives scanning, and the
    // ladder then answers from what the stream already holds. Nothing in
    // `release_expired` filters on status, so these tests drive it
    // directly with such a candidate; the candidacy half is the Postgres
    // adapter's (`quarantine_release_candidates`).

    /// A repo-scoped policy that waives scanning (`scan_backends: []`)
    /// under the given enforcement mode.
    fn seed_waived_policy_with_enforcement(
        projections: &Arc<MockPolicyProjectionRepository>,
        repository_id: Uuid,
        enforcement: ScanEnforcement,
    ) {
        let mut p = projection(
            PolicyScope::Repository(repository_id),
            SeverityThreshold::Critical,
        );
        p.scan_backends = vec![];
        p.enforcement = enforcement;
        projections.insert(p);
    }

    /// Seed a `scan_indeterminate` artifact whose stream is the
    /// `ArtifactQuarantined` it was first held on, then `history`, then
    /// the `ScanIndeterminate` that put it where it is. Positions are
    /// assigned in order.
    fn seed_indeterminate_with_history(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        events: &Arc<MockEventStore>,
        history: impl FnOnce(Uuid) -> Vec<DomainEvent>,
    ) -> Uuid {
        let anchor = Utc::now() - chrono::Duration::days(3);
        let artifact_id = seed_scan_indeterminate_artifact(artifacts, repositories, events, anchor);
        let stream_id = StreamId::artifact(artifact_id);
        let seeded = events.stream_snapshot(&stream_id);
        let (first, indeterminate) = (seeded[0].clone(), seeded[1].event.clone());
        let mut stream = vec![first];
        for event in history(artifact_id)
            .into_iter()
            .chain(std::iter::once(indeterminate))
        {
            let mut persisted = dummy_persisted_event(&stream_id, artifact_id, stream.len() as u64);
            persisted.event = event;
            stream.push(persisted);
        }
        events.set_stream(&stream_id, stream);
        artifact_id
    }

    /// **Pins, not tests of the candidacy change.** For a
    /// `scan_indeterminate` artifact whose stream carries a
    /// `ScanCompleted`, under a **waived** policy, the ladder answers
    /// exactly as it does for a `quarantined` one: a clearing verdict
    /// releases on `ScanSucceeded` / `ScanCleared`, a blocking verdict
    /// releases on `ScanRecorded` under `record`, and a blocking verdict
    /// under `reject` or a scan a later rejection superseded is skipped.
    /// Every row passes on code that predates the waived arm of the
    /// candidate query; they stand against a later change to the ladder.
    ///
    /// Seeded under a waived policy on purpose. Under a scanning one the
    /// clearing rows would pin a release the candidate query exists to
    /// prevent — the verdict is older than the abstention that caused the
    /// hold, and a scanning scope still owes the artifact a newer one —
    /// so the waiver is part of each row's premise, not incidental to it.
    /// A waived scope will never produce that newer verdict, and the
    /// ladder honours what is known in both directions.
    ///
    /// The `Superseded` row is reachable at this status: `Rejected` →
    /// `ReEvaluate` in-window → `Quarantined` → `FailScanIndeterminate`,
    /// with the re-evaluation appending no `ScanCompleted`.
    #[tokio::test]
    async fn release_expired_waived_scan_indeterminate_ladder_answers_are_unchanged() {
        let clean = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        let below_threshold = SeveritySummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 2,
            negligible: 0,
        };
        let blocking = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        type History = Box<dyn FnOnce(Uuid) -> Vec<DomainEvent>>;
        let verdict = |severity: SeveritySummary, result: PolicyResult| -> History {
            Box::new(move |id| {
                vec![
                    scan_completed_event(id, 1, severity).event,
                    persisted_policy_evaluated(id, result, 2).event,
                ]
            })
        };
        let superseded_scan = blocking.clone();
        let superseded: History = Box::new(move |id| {
            vec![
                scan_completed_event(id, 1, superseded_scan).event,
                persisted_policy_evaluated(id, PolicyResult::Fail, 2).event,
                rejected_event(id, 3).event,
                DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                    artifact_id: id,
                    quarantine_window_start: Utc::now(),
                }),
            ]
        });

        let cases: Vec<(&str, ScanEnforcement, History, Option<ReleaseAuthorization>)> = vec![
            (
                "Clears, finding-free",
                ScanEnforcement::Reject,
                verdict(clean, PolicyResult::Pass),
                Some(ReleaseAuthorization::ScanSucceeded),
            ),
            (
                "Clears, permitted findings",
                ScanEnforcement::Reject,
                verdict(below_threshold, PolicyResult::Pass),
                Some(ReleaseAuthorization::ScanCleared),
            ),
            (
                "Holds under record",
                ScanEnforcement::Record,
                verdict(blocking.clone(), PolicyResult::Fail),
                Some(ReleaseAuthorization::ScanRecorded),
            ),
            (
                "Holds under reject",
                ScanEnforcement::Reject,
                verdict(blocking, PolicyResult::Fail),
                None,
            ),
            ("Superseded", ScanEnforcement::Record, superseded, None),
        ];

        for (name, enforcement, history, expected) in cases {
            let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
            let artifact_id =
                seed_indeterminate_with_history(&artifacts, &repositories, &events, history);
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
            seed_waived_policy_with_enforcement(&projections, repo_id, enforcement);
            let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));

            assert_eq!(
                sweep_release_authority(&projections, &stream, repo_id).await,
                expected,
                "{name}: the ladder's answer under a waived policy",
            );

            let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
            let status = artifacts.get(artifact_id).unwrap().quarantine_status;
            if expected.is_some() {
                assert_eq!(summary.released, vec![artifact_id], "{name}: released");
                assert_eq!(status, QuarantineStatus::Released, "{name}");
            } else {
                assert!(summary.released.is_empty(), "{name}: skipped");
                // The superseded row still carries its scan rejection in
                // force — nothing lifted it — so the hold is the
                // rejection's; the blocking verdict under `reject` has
                // nothing in force and is a scan-authority hold.
                let expected_hold = if name == "Superseded" {
                    ReleaseExpiredSummary {
                        held_rejection_in_force: 1,
                        ..Default::default()
                    }
                } else {
                    ReleaseExpiredSummary {
                        skipped_no_scan_authority: 1,
                        ..Default::default()
                    }
                };
                assert_eq!(summary, expected_hold, "{name}");
                assert_eq!(status, QuarantineStatus::ScanIndeterminate, "{name}");
                assert!(lifecycle.committed_transitions().is_empty(), "{name}");
            }
        }
    }

    /// **The parent-gated stuck shape, pinned — not fixed.** A layer blob
    /// held `scan_indeterminate` in a waived scope under `provenance_mode:
    /// Required`, whose parent manifest has not verified. The waiver gives
    /// it its scan-axis authority, and the provenance gate holds it:
    /// `cascade_provenance_clearance` is forbidden from
    /// `ScanIndeterminate`, so the parent's cascade skips it, and a blob
    /// can carry no attestation of its own, so no verify is enqueued
    /// either. Every rotation selects it, counts it `held_parent_gated`,
    /// and releases nothing.
    ///
    /// The counter-case shows what holds it: the same artifact with a
    /// `ProvenanceVerified` on its own stream releases on the next tick.
    /// If the cascade is ever admitted from `ScanIndeterminate`, the
    /// first half of this test is the one to revise.
    #[tokio::test]
    async fn release_expired_holds_a_parent_gated_waived_scan_indeterminate_blob_every_tick() {
        let (uc, artifacts, events, lifecycle, repositories, projections, jobs, refs) =
            make_use_case_with_jobs_and_refs();
        let anchor = Utc::now() - chrono::Duration::days(3);
        let artifact_id =
            seed_scan_indeterminate_artifact(&artifacts, &repositories, &events, anchor);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = seed_required_provenance_policy(&projections, repo_id);
        policy.scan_backends = vec![];
        projections.insert(policy);
        seed_inbound_edge(&refs, &artifacts, artifact_id, "primary_content").await;
        seed_inbound_edge(&refs, &artifacts, artifact_id, "oci_layer").await;
        let stream_id = StreamId::artifact(artifact_id);

        assert_eq!(
            sweep_release_authority(&projections, &events.stream_snapshot(&stream_id), repo_id)
                .await,
            Some(ReleaseAuthorization::ScanWaived),
            "premise: the scan axis is not what holds it",
        );

        for tick in 0..3 {
            let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
            assert!(summary.released.is_empty(), "tick {tick}: never released");
            assert_eq!(summary.held_parent_gated, 1, "tick {tick}");
            assert_eq!(summary.skipped_provenance_pending, 0, "tick {tick}");
            assert_eq!(summary.skipped_no_scan_authority, 0, "tick {tick}");
            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::ScanIndeterminate,
                "tick {tick}",
            );
        }
        assert!(
            jobs.enqueue_calls().is_empty(),
            "no verify is ever enqueued"
        );
        assert!(lifecycle.committed_transitions().is_empty());

        let mut stream = events.stream_snapshot(&stream_id);
        stream.push(provenance_verified_event(
            &stream_id,
            artifact_id,
            stream.len() as u64,
            None,
        ));
        events.set_stream(&stream_id, stream);

        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(
            summary.released,
            vec![artifact_id],
            "with its own clearance the same artifact releases on the waiver",
        );
    }

    /// **The headline case, end to end through the sweep.** An artifact
    /// held `scan_indeterminate` straight from ingest: no stored window
    /// anchor, no `ArtifactQuarantined` anywhere on its stream — only the
    /// `ArtifactIngested` it was minted with and the `ScanIndeterminate`
    /// that held it — never scanned to a verdict, in a scope whose policy
    /// waives scanning and requires no provenance. Once the candidate
    /// query hands it over, the sweep releases it by timer on the waiver.
    ///
    /// Every other fixture in this section is anchored and carries an
    /// `ArtifactQuarantined`; this one is the shape the waived arm of the
    /// candidate query exists for, so nothing in the release path may
    /// depend on either.
    #[test]
    fn release_expired_releases_an_anchorless_waived_scan_indeterminate_on_the_waiver() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (artifact_id, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
                let artifact = sample_artifact(QuarantineStatus::ScanIndeterminate);
                let (artifact_id, repo_id) = (artifact.id, artifact.repository_id);
                assert_eq!(
                    artifact.quarantine_window_start, None,
                    "premise: no stored anchor"
                );
                let sha256 = artifact.sha256_checksum.clone();
                artifacts.insert(artifact);
                let mut repo = sample_repository();
                repo.id = repo_id;
                repositories.insert(repo);

                let stream_id = StreamId::artifact(artifact_id);
                let mut ingested = dummy_persisted_event(&stream_id, artifact_id, 0);
                ingested.event =
                    DomainEvent::ArtifactIngested(hort_domain::events::ArtifactIngested {
                        artifact_id,
                        repository_id: repo_id,
                        name: "my-pkg".into(),
                        version: Some("1.0.0".into()),
                        sha256,
                        size_bytes: 2048,
                        source: IngestSource::Direct,
                        metadata: serde_json::Value::Null,
                        metadata_blob: None,
                        upstream_published_at: None,
                    });
                let mut indeterminate = dummy_persisted_event(&stream_id, artifact_id, 1);
                indeterminate.event =
                    DomainEvent::ScanIndeterminate(hort_domain::events::ScanIndeterminate {
                        artifact_id,
                        scanner: "trivy".into(),
                        reason: "trivy=no_analyzer_matched_fs_empty_report".into(),
                        attempts: 5,
                    });
                events.set_stream(&stream_id, vec![ingested, indeterminate]);
                seed_scan_waived_policy(&projections, repo_id);

                let stream = events.stream_snapshot(&stream_id);
                assert!(
                    !stream
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ArtifactQuarantined(_))),
                    "premise: the None-origin stream records no window"
                );
                let policy = resolve_active_policy_for_repo(&*projections, repo_id)
                    .await
                    .unwrap();
                assert_eq!(
                    QuarantineUseCase::provenance_clearance_for(&stream, policy.as_ref()),
                    ProvenanceClearance::NotRequired,
                    "premise: no provenance requirement"
                );

                let summary = uc.release_expired(vec![artifact_id]).await.unwrap();

                assert_eq!(summary.released, vec![artifact_id]);
                assert_eq!(summary.skipped_no_scan_authority, 0);
                assert_eq!(summary.skipped_provenance_pending, 0);
                assert_eq!(summary.held_parent_gated, 0);
                assert_eq!(
                    artifacts.get(artifact_id).unwrap().quarantine_status,
                    QuarantineStatus::Released
                );
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1, "one candidate, one append");
                let (saved, batch, _meta) = &transitions[0];
                assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
                assert_eq!(batch.events.len(), 1);
                let DomainEvent::ArtifactReleased(ev) = &batch.events[0].event else {
                    panic!("ArtifactReleased expected, got {:?}", batch.events[0].event);
                };
                assert_eq!(ev.released_by, ReleaseReason::Timer);
                artifact_id
            })
        });

        // The authority the sweep actually released on, read from its own
        // success line rather than re-derived beside it.
        let success: Vec<_> = captured
            .iter()
            .filter(|e| {
                e.level == tracing::Level::INFO
                    && e.message() == "released expired artifact"
                    && e.target
                        .starts_with("hort_app::use_cases::quarantine_use_case")
            })
            .collect();
        assert_eq!(
            success.len(),
            1,
            "exactly the sweep's success line; captured {captured:#?}"
        );
        let expected_id = artifact_id.to_string();
        assert_eq!(success[0].field("artifact_id"), Some(expected_id.as_str()));
        assert_eq!(
            success[0].field("authority"),
            Some(release_authority_label(ReleaseAuthorization::ScanWaived)),
            "released on the waiver: no scan evidence, none required; saw {:#?}",
            success[0]
        );
    }

    // -- A re-judgement is the authority the timer completes (ADR 0041) ------
    //
    // A loosen landing inside the observation window returns a
    // scan-rejected artifact to the hold instead of releasing it, and
    // leaves the release to this sweep. The cases below drive the sweep
    // over the stream shapes around that one: the ones it must still hold,
    // and the `scan_indeterminate` reach every clearing authority shares.
    // The combined path — the policy pass committing the re-quarantine,
    // then this sweep releasing — is driven end to end beside the pass,
    // in `policy_use_case`'s tests.

    /// A `PolicyUpdated` trigger — a re-evaluation that re-derived a
    /// verdict.
    fn re_deriving_trigger() -> hort_domain::events::ReEvaluationTrigger {
        hort_domain::events::ReEvaluationTrigger::PolicyUpdated {
            policy_id: Uuid::new_v4(),
        }
    }

    /// Seed a `quarantined` artifact (and its repository) whose stream is
    /// `history(artifact_id)`, positions assigned in order.
    fn seed_quarantined_with_history(
        artifacts: &Arc<MockArtifactRepository>,
        repositories: &Arc<MockRepositoryRepository>,
        events: &Arc<MockEventStore>,
        history: impl FnOnce(Uuid) -> Vec<DomainEvent>,
    ) -> Uuid {
        let artifact_id =
            seed_artifact_with_repo(artifacts, repositories, QuarantineStatus::Quarantined);
        let stream_id = StreamId::artifact(artifact_id);
        let stream = history(artifact_id)
            .into_iter()
            .enumerate()
            .map(|(position, event)| {
                let mut persisted = dummy_persisted_event(&stream_id, artifact_id, position as u64);
                persisted.event = event;
                persisted
            })
            .collect();
        events.set_stream(&stream_id, stream);
        artifact_id
    }

    /// Run one sweep over `artifact_id` and assert it was held by the
    /// rejection still in force on its stream: nothing released, nothing
    /// committed, and the hold counted as `held_rejection_in_force` —
    /// never as `skipped_no_scan_authority`, a backlog that drains once
    /// scanners catch up, which this hold never does whatever the scan
    /// standing says.
    async fn assert_sweep_holds_on_a_rejection_in_force(
        uc: &QuarantineUseCase,
        artifacts: &Arc<MockArtifactRepository>,
        lifecycle: &Arc<MockArtifactLifecycle>,
        artifact_id: Uuid,
        case: &str,
    ) {
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert!(summary.released.is_empty(), "{case}: must not release");
        assert_eq!(
            summary,
            ReleaseExpiredSummary {
                held_rejection_in_force: 1,
                ..Default::default()
            },
            "{case}"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
            "{case}"
        );
        assert!(lifecycle.committed_transitions().is_empty(), "{case}");
    }

    /// **The class both refuted repairs belonged to.** A curator-rejected
    /// artifact whose stream carries an `ArtifactReEvaluated` claiming to
    /// have lifted that rejection is NOT released by the sweep.
    ///
    /// The scan before the rejection was clean, so any repair that reads
    /// the re-evaluation as "the rejection no longer counts" — clearing
    /// the superseded bit, or synthesising a passing verdict — hands this
    /// artifact `ScanSucceeded` and releases it past a curator's block.
    /// What keeps it held is the fold's own eligibility check on the
    /// condemnation the re-judgement would have reversed, which does not
    /// trust the producer of the event: `Artifact::re_evaluate` refuses
    /// this transition, and the fold refuses to read it even so.
    #[tokio::test]
    async fn release_expired_does_not_release_a_curator_rejected_artifact_carrying_a_re_evaluation()
    {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_quarantined_with_history(&artifacts, &repositories, &events, |id| {
            vec![
                scan_completed_event(id, 0, no_findings()).event,
                persisted_policy_evaluated(id, PolicyResult::Pass, 1).event,
                persisted_artifact_rejected(
                    id,
                    hort_domain::events::RejectionReason::Curator {
                        curator_id: Uuid::new_v4(),
                    },
                    0,
                )
                .event,
                persisted_artifact_re_evaluated(
                    id,
                    hort_domain::events::ReEvaluationTrigger::CuratorRequested,
                    QuarantineStatus::Rejected,
                    QuarantineStatus::Quarantined,
                    0,
                )
                .event,
                persisted_artifact_requarantined(id, 0).event,
            ]
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));

        assert_eq!(
            scan_history::latest_scan_standing(stream.iter().map(|e| &e.event)),
            scan_history::ScanStanding::Superseded,
        );
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            None,
            "no authority lifts a curator's block"
        );
        assert_sweep_holds_on_a_rejection_in_force(
            &uc,
            &artifacts,
            &lifecycle,
            artifact_id,
            "curator-rejected",
        )
        .await;
    }

    /// **A scan-axis rejection on top of a block from another axis.** A
    /// tighten pass that paired a stale row can re-hold an artifact a
    /// curator has already blocked and append a scan-axis rejection on
    /// top of the block; an in-window loosen then reverses that one, the
    /// only one it reads. The most recent `ArtifactRejected` is
    /// scan-clearable — and the sweep still holds the artifact, because
    /// the block underneath is in force and nothing entitled to lift it
    /// has.
    ///
    /// The stream is the one the producers write, event for event: the
    /// scan's verdict passed under the policy then in force (a Critical
    /// finding that policy permitted, which is what a later tighten
    /// re-derives as failing); the block is a curator's lone
    /// `ArtifactRejected`, or a disproving verification's
    /// `ProvenanceRejected` and its companion; the stale tighten writes
    /// `ArtifactReEvaluated(Quarantined → Rejected)` ahead of its
    /// `ArtifactRejected`, and the loosen
    /// `ArtifactReEvaluated(Rejected → Quarantined)` ahead of its
    /// `ArtifactQuarantined`. How it got written is not what the fold
    /// trusts.
    #[tokio::test]
    async fn release_expired_does_not_release_a_block_under_a_later_scan_axis_rejection() {
        for underneath in [
            hort_domain::events::RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            },
            hort_domain::events::RejectionReason::Provenance,
        ] {
            let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
            let block = underneath.clone();
            let artifact_id = seed_quarantined_with_history(
                &artifacts,
                &repositories,
                &events,
                |id| {
                    let mut history = vec![
                        scan_completed_event(
                            id,
                            0,
                            findings_in_tier(1, SeverityThreshold::Critical),
                        )
                        .event,
                        persisted_policy_evaluated(id, PolicyResult::Pass, 1).event,
                    ];
                    if block == hort_domain::events::RejectionReason::Provenance {
                        history.push(DomainEvent::ProvenanceRejected(
                            hort_domain::events::ProvenanceRejected {
                                artifact_id: id,
                                content_hash: artifacts.get(id).unwrap().sha256_checksum,
                                backend: "cosign".into(),
                                reason: hort_domain::ports::provenance::ProvenanceRejectReason::UntrustedIdentity,
                            },
                        ));
                    }
                    history.extend([
                        persisted_artifact_rejected(id, block, 0).event,
                        persisted_artifact_re_evaluated(
                            id,
                            re_deriving_trigger(),
                            QuarantineStatus::Quarantined,
                            QuarantineStatus::Rejected,
                            0,
                        )
                        .event,
                        persisted_artifact_rejected(
                            id,
                            hort_domain::events::RejectionReason::ScanPolicyRetroactive,
                            0,
                        )
                        .event,
                        persisted_artifact_re_evaluated(
                            id,
                            re_deriving_trigger(),
                            QuarantineStatus::Rejected,
                            QuarantineStatus::Quarantined,
                            0,
                        )
                        .event,
                        persisted_artifact_requarantined(id, 0).event,
                    ]);
                    history
                },
            );
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
            let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
            assert_eq!(
                scan_history::latest_scan_standing(stream.iter().map(|e| &e.event)),
                scan_history::ScanStanding::Superseded,
                "{underneath:?} is still in force"
            );
            assert_eq!(
                sweep_release_authority(&projections, &stream, repo_id).await,
                None,
                "{underneath:?}: no authority lifts it"
            );
            assert_sweep_holds_on_a_rejection_in_force(
                &uc,
                &artifacts,
                &lifecycle,
                artifact_id,
                &format!("{underneath:?} under a scan-axis rejection"),
            )
            .await;
        }
    }

    /// **The audit token of a re-judgement after a passing rescan.** A
    /// clean rescan of a `Rejected` artifact records `ScanCompleted` +
    /// `PolicyEvaluated(Pass)` and withholds the transition; the next
    /// loosen un-rejects it in-window. The sweep releases it on the
    /// re-judgement — `PolicyReEvaluation`, not the `ScanSucceeded` the
    /// passing verdict alone would have justified: the decision that
    /// returned the artifact to the hold is the re-judgement's.
    #[tokio::test]
    async fn release_expired_releases_a_re_judgement_after_a_passing_rescan_on_the_re_judgement() {
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_quarantined_with_history(&artifacts, &repositories, &events, |id| {
            vec![
                scan_completed_event(id, 0, findings_in_tier(1, SeverityThreshold::Critical)).event,
                persisted_policy_evaluated(id, PolicyResult::Fail, 1).event,
                persisted_artifact_rejected(id, hort_domain::events::RejectionReason::Scanner, 0)
                    .event,
                scan_completed_event(id, 3, no_findings()).event,
                persisted_policy_evaluated(id, PolicyResult::Pass, 4).event,
                persisted_artifact_re_evaluated(
                    id,
                    re_deriving_trigger(),
                    QuarantineStatus::Rejected,
                    QuarantineStatus::Quarantined,
                    0,
                )
                .event,
                persisted_artifact_requarantined(id, 0).event,
            ]
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::PolicyReEvaluation),
        );
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(summary.released, vec![artifact_id]);
        assert_eq!(lifecycle.committed_transitions().len(), 1);
    }

    /// **The inline fast path completes a re-judgement too.** A
    /// `reject → record` loosen returned a scan-rejected artifact to the
    /// hold in-window; by its next rescan the window has elapsed. The
    /// rescan's verdict is unchanged — same findings, same policy, same
    /// `Fail` — so `record_scan_result` appends no new scan evidence and
    /// asks the release ladder of the prior stream's standing, which is
    /// `ReJudged`. The artifact is released inline, by the timer, on
    /// `PolicyReEvaluation`, exactly as the sweep would have released it
    /// one tick later.
    #[test]
    fn an_unchanged_rescan_releases_a_re_judged_artifact_inline_on_the_re_judgement() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut policy = projection(PolicyScope::Repository(repo_id), SeverityThreshold::High);
        policy.quarantine_duration_secs = 24 * 3600;
        projections.insert(policy.clone());
        let findings = findings_from_summary(&findings_in_tier(1, SeverityThreshold::Critical));
        let stream_id = StreamId::artifact(artifact_id);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // The scan rejects it, its window still open.
        rt.block_on(uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        ))
        .unwrap();
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "premise: the scan rejected it"
        );

        // The policy stops enforcing, and the loosen returns the artifact
        // to the hold in-window — the pair the pass commits, and the row
        // it leaves. Then the window elapses.
        policy.enforcement = ScanEnforcement::Record;
        projections.insert(policy);
        let mut stream = events.stream_snapshot(&stream_id);
        let next = stream.len() as u64;
        stream.push(persisted_artifact_re_evaluated(
            artifact_id,
            re_deriving_trigger(),
            QuarantineStatus::Rejected,
            QuarantineStatus::Quarantined,
            next,
        ));
        stream.push(persisted_artifact_requarantined(artifact_id, next + 1));
        events.set_stream(&stream_id, stream);
        let mut artifact = artifacts.get(artifact_id).unwrap();
        artifact.quarantine_status = QuarantineStatus::Quarantined;
        artifact.rejection_reason = None;
        artifact.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(3));
        artifacts.insert(artifact);
        let commits_before = lifecycle.committed_transitions().len();

        // The rescan.
        let ((), captured) = capture_audit_events(|| {
            rt.block_on(uc.record_scan_result(
                artifact_id,
                "trivy".into(),
                findings,
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            ))
            .unwrap();
        });

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), commits_before + 1);
        let (saved, batch, _) = &transitions[commits_before];
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::ScanCompleted(_))),
            "premise: the verdict is unchanged, so no new scan evidence is appended"
        );
        assert_eq!(saved.quarantine_status, QuarantineStatus::Released);
        assert!(
            batch.events.iter().any(|e| matches!(
                &e.event,
                DomainEvent::ArtifactReleased(r) if r.released_by == ReleaseReason::Timer
            )),
            "an inline timer release: {:?}",
            batch.events
        );
        let release_lines: Vec<_> = captured
            .iter()
            .filter(|e| e.message() == "released expired artifact")
            .collect();
        assert_eq!(release_lines.len(), 1);
        assert_eq!(
            release_lines[0].field("source"),
            Some("scan_complete_fast_path")
        );
        assert_eq!(
            release_lines[0].field("authority"),
            Some("policy_re_evaluation")
        );
    }

    /// An `ArtifactRejected` after the re-evaluation still supersedes it,
    /// and the sweep does not release — whatever the later rejection's
    /// axis. Fail-closed is untouched by the re-judgement: it is not
    /// sticky, and the latest decision about the artifact is the one the
    /// gate reads.
    #[tokio::test]
    async fn release_expired_does_not_release_a_re_judged_artifact_rejected_again() {
        for later in [
            hort_domain::events::RejectionReason::ScanPolicyRetroactive,
            hort_domain::events::RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
        ] {
            let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
            let later_reason = later.clone();
            let artifact_id =
                seed_quarantined_with_history(&artifacts, &repositories, &events, |id| {
                    vec![
                        scan_completed_event(
                            id,
                            0,
                            findings_in_tier(1, SeverityThreshold::Critical),
                        )
                        .event,
                        persisted_policy_evaluated(id, PolicyResult::Fail, 1).event,
                        persisted_artifact_rejected(
                            id,
                            hort_domain::events::RejectionReason::Scanner,
                            0,
                        )
                        .event,
                        persisted_artifact_re_evaluated(
                            id,
                            re_deriving_trigger(),
                            QuarantineStatus::Rejected,
                            QuarantineStatus::Quarantined,
                            0,
                        )
                        .event,
                        persisted_artifact_requarantined(id, 0).event,
                        persisted_artifact_rejected(id, later_reason, 0).event,
                    ]
                });
            let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
            let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
            assert_eq!(
                sweep_release_authority(&projections, &stream, repo_id).await,
                None,
                "{later:?} after the re-judgement"
            );
            assert_sweep_holds_on_a_rejection_in_force(
                &uc,
                &artifacts,
                &lifecycle,
                artifact_id,
                &format!("{later:?} after the re-judgement"),
            )
            .await;
        }
    }

    /// The provenance-misrejection repair appends the same
    /// `ArtifactReEvaluated` + `ArtifactQuarantined` pair a loosen does,
    /// and is never a re-judgement: the artifact's release outcome is
    /// what it was before re-judgements were read.
    ///
    /// The realistic repair stream has no `ArtifactRejected` behind the
    /// `Rejected` status — that absence is the repair's precondition — so
    /// its scan stands and it releases on the scan's own authority,
    /// `ScanSucceeded`, exactly as before. The adversarial stream carries
    /// a scan-axis rejection the repair trigger would otherwise reverse;
    /// it stays held, exactly as before.
    #[tokio::test]
    async fn release_expired_outcome_after_a_provenance_misrejection_repair_is_unchanged() {
        let repair = || {
            persisted_artifact_re_evaluated(
                Uuid::nil(),
                hort_domain::events::ReEvaluationTrigger::ProvenanceMisrejectionRepair,
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                0,
            )
            .event
        };

        // Realistic: no condemnation on the stream.
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_quarantined_with_history(&artifacts, &repositories, &events, |id| {
            vec![
                scan_completed_event(id, 0, no_findings()).event,
                persisted_policy_evaluated(id, PolicyResult::Pass, 1).event,
                repair(),
                persisted_artifact_requarantined(id, 0).event,
            ]
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::ScanSucceeded),
            "the repair leaves the scan's own authority in place"
        );
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(summary.released, vec![artifact_id]);
        assert_eq!(lifecycle.committed_transitions().len(), 1);

        // Adversarial: a scan-axis condemnation the repair does not reverse.
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id = seed_quarantined_with_history(&artifacts, &repositories, &events, |id| {
            vec![
                scan_completed_event(id, 0, findings_in_tier(1, SeverityThreshold::Critical)).event,
                persisted_policy_evaluated(id, PolicyResult::Fail, 1).event,
                persisted_artifact_rejected(id, hort_domain::events::RejectionReason::Scanner, 0)
                    .event,
                repair(),
                persisted_artifact_requarantined(id, 0).event,
            ]
        });
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            None,
            "the repair is not a re-judgement of the scan it follows"
        );
        assert_sweep_holds_on_a_rejection_in_force(
            &uc,
            &artifacts,
            &lifecycle,
            artifact_id,
            "scan-rejected, then repaired",
        )
        .await;
    }

    /// **Reach from `scan_indeterminate` — parity, one test, two halves.**
    /// A re-judged artifact whose later rescan abstained sits at
    /// `scan_indeterminate`, and the fold ignores the `ScanIndeterminate`
    /// event, so its standing is still `ReJudged`.
    ///
    /// - In a **waived** scope the sweep's candidate query selects it,
    ///   and the sweep releases it on `PolicyReEvaluation` — the same
    ///   reach every clearing authority has from this state.
    /// - In a **scanning** scope it is not selected at all. That half is
    ///   the candidate query's alone, and it reads no stream: the
    ///   Postgres adapter's
    ///   `select_expired_does_not_select_scan_indeterminate_in_a_scanning_scope`
    ///   pins it for every stream shape, this one included. What this
    ///   test pins instead is that the ladder gives the scanning scope's
    ///   artifact the same answer — the re-judgement is a decision about
    ///   evidence, and no policy shape un-decides it — so the
    ///   confinement is selection's and nothing else's, exactly as it is
    ///   for a clearing verdict.
    #[tokio::test]
    async fn release_expired_re_judged_scan_indeterminate_has_the_reach_every_clearing_authority_has(
    ) {
        let history = |id: Uuid| {
            vec![
                scan_completed_event(id, 1, findings_in_tier(1, SeverityThreshold::Critical)).event,
                persisted_policy_evaluated(id, PolicyResult::Fail, 2).event,
                persisted_artifact_rejected(id, hort_domain::events::RejectionReason::Scanner, 0)
                    .event,
                persisted_artifact_re_evaluated(
                    id,
                    re_deriving_trigger(),
                    QuarantineStatus::Rejected,
                    QuarantineStatus::Quarantined,
                    0,
                )
                .event,
                persisted_artifact_requarantined(id, 0).event,
            ]
        };

        // Waived: selected, released on the re-judgement.
        let (uc, artifacts, events, lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_indeterminate_with_history(&artifacts, &repositories, &events, history);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        seed_waived_policy_with_enforcement(&projections, repo_id, ScanEnforcement::Reject);
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
        assert!(
            matches!(
                stream.last().map(|e| &e.event),
                Some(DomainEvent::ScanIndeterminate(_))
            ),
            "premise: the abstention is the latest event"
        );
        assert_eq!(
            scan_history::latest_scan_standing(stream.iter().map(|e| &e.event)),
            scan_history::ScanStanding::ReJudged,
        );
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::PolicyReEvaluation),
        );
        let summary = uc.release_expired(vec![artifact_id]).await.unwrap();
        assert_eq!(summary.released, vec![artifact_id], "waived: released");
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert!(
            matches!(
                &transitions[0].1.events[0].event,
                DomainEvent::ArtifactReleased(released) if released.released_by == ReleaseReason::Timer
            ),
            "a timer release: {:?}",
            transitions[0].1.events[0].event
        );

        // Scanning: the same stream, the same ladder answer — so the only
        // thing standing between this artifact and a release is that the
        // candidate query does not hand it over.
        let (_uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();
        let artifact_id =
            seed_indeterminate_with_history(&artifacts, &repositories, &events, history);
        let repo_id = artifacts.get(artifact_id).unwrap().repository_id;
        let mut scanning = projection(
            PolicyScope::Repository(repo_id),
            SeverityThreshold::Critical,
        );
        scanning.scan_backends = vec!["trivy".to_string()];
        projections.insert(scanning);
        let stream = events.stream_snapshot(&StreamId::artifact(artifact_id));
        assert_eq!(
            sweep_release_authority(&projections, &stream, repo_id).await,
            Some(ReleaseAuthorization::PolicyReEvaluation),
            "scanning: the ladder answers as it does for a clearing verdict; selection confines it"
        );
    }

    /// Commit failure propagates (the atomic event+state append failed).
    #[tokio::test]
    async fn record_scan_indeterminate_commit_failure_propagates() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        lifecycle.fail_next_commit(DomainError::Invariant("boom".into()));

        let err = uc
            .record_scan_indeterminate(artifact_id, "trivy".into(), "down".into(), 5)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("boom"));
    }

    /// The `hort_scan_terminal_total{result}` metric
    /// is NOT emitted by this use case (it is emitted at exactly one
    /// layer: `scan_orchestration::record_outcome`). Asserting absence
    /// here pins the one-metric-one-layer rule.
    #[test]
    fn record_scan_indeterminate_does_not_emit_terminal_metric() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, _lifecycle, repositories, _projections) =
                    make_use_case();
                let artifact_id = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );
                uc.record_scan_indeterminate(artifact_id, "trivy".into(), "down".into(), 5)
                    .await
                    .unwrap();
            });
        });
        let entries = snap.into_vec();
        assert!(
            !entries
                .iter()
                .any(|(ck, _, _, _)| ck.key().name() == "hort_scan_terminal_total"),
            "hort_scan_terminal_total must be emitted only by scan_orchestration::record_outcome"
        );
    }

    // -- truncate_reason unit tests --------------------------------------------

    /// Short reason (≤256 bytes) is returned as-is (Borrowed variant —
    /// no allocation, no `…` suffix).
    #[test]
    fn truncate_reason_short_returns_unchanged() {
        let input = "scanner timeout";
        let got = truncate_reason(input);
        assert_eq!(
            got.as_ref(),
            input,
            "short reason must pass through unchanged"
        );
        // Borrow means no copy — verify the pointer equality as a proxy.
        assert!(
            matches!(got, std::borrow::Cow::Borrowed(_)),
            "short reason must be Cow::Borrowed (no allocation)"
        );
    }

    /// Reason exactly 256 bytes is still short — boundary must not
    /// truncate.
    #[test]
    fn truncate_reason_exactly_256_bytes_returns_unchanged() {
        // 256 ASCII 'a' chars = 256 bytes.
        let input = "a".repeat(256);
        let got = truncate_reason(&input);
        assert_eq!(got.as_ref(), input.as_str());
    }

    /// Reason longer than 256 bytes is truncated with a `…` suffix and
    /// the result is shorter than the input. This exercises lines
    /// 1102-1106 (the Owned / format branch).
    #[test]
    fn truncate_reason_long_ascii_is_truncated_with_ellipsis() {
        // 300 ASCII 'x' chars — well above the 256-byte threshold.
        let input = "x".repeat(300);
        let got = truncate_reason(&input);
        assert!(
            got.ends_with('…'),
            "truncated reason must end with the ellipsis character"
        );
        assert!(
            got.len() < input.len(),
            "truncated reason must be shorter than the input"
        );
        // The result must be valid UTF-8 (String/&str are always UTF-8
        // in Rust, but this assertion documents the contract explicitly).
        assert!(std::str::from_utf8(got.as_bytes()).is_ok());
    }

    /// Reason whose 256-byte boundary falls *inside* a multi-byte UTF-8
    /// character exercises the `while !reason.is_char_boundary(end) { end -= 1 }`
    /// loop (lines 1103-1104). The loop must back up to a valid boundary
    /// so the slice is sound and the result is valid UTF-8.
    ///
    /// Construction: fill 255 ASCII bytes, then append a 2-byte UTF-8
    /// character (`é` = U+00E9, encoded as `\xc3\xa9`). The boundary
    /// between the 255th and 256th byte is the first byte of `é` — a
    /// non-char-boundary — so the loop fires.
    #[test]
    fn truncate_reason_multibyte_boundary_does_not_panic_and_produces_valid_utf8() {
        // 255 ASCII 'a' chars + 'é' (2 bytes) + enough 'b' chars to push
        // total well past 256 bytes.  The naive 256-byte cut lands inside
        // 'é' — the char-boundary loop must retreat one byte to 255.
        let mut input = "a".repeat(255);
        input.push('é'); // 2 bytes: 0xc3 0xa9 — straddles the cut
        input.push_str(&"b".repeat(50)); // ensure total > 256
        assert!(
            input.len() > 256,
            "input must exceed 256 bytes for the long branch to fire"
        );

        // Must not panic.
        let got = truncate_reason(&input);

        // Result must be valid UTF-8.
        assert!(
            std::str::from_utf8(got.as_bytes()).is_ok(),
            "truncated string must be valid UTF-8"
        );
        // Must carry the ellipsis suffix.
        assert!(
            got.ends_with('…'),
            "must end with ellipsis after multibyte trim"
        );
        // Must be shorter than the input.
        assert!(got.len() < input.len(), "must be shorter than the input");
    }

    // -- policy-evaluation metric emission tests -------------------------------

    fn find_counter(entries: &[MetricEntry], name: &str, label: &str, value: &str) -> Option<u64> {
        entries.iter().find_map(|(ck, _, _, v)| {
            if ck.kind() == MetricKind::Counter
                && ck.key().name() == name
                && ck
                    .key()
                    .labels()
                    .any(|l| l.key() == label && l.value() == value)
            {
                match v {
                    DebugValue::Counter(c) => Some(*c),
                    _ => None,
                }
            } else {
                None
            }
        })
    }

    /// Reject path emits `decision_point=scan_result, result=reject` and
    /// at least one violations counter (catalog rule: emission per
    /// distinct rule, not per violation).
    #[test]
    fn record_scan_result_reject_emits_evaluation_and_violations_metrics() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, _lifecycle, repositories, _projections) =
                    make_use_case();
                let artifact_id = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );

                let severity = SeveritySummary {
                    critical: 1,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                };
                uc.record_scan_result(
                    artifact_id,
                    "trivy".into(),
                    findings_from_summary(&severity),
                    ScanAssessment::Analysed,
                    TEST_SCAN_ROLE,
                    None,
                )
                .await
                .unwrap();
            });
        });

        let entries = snap.into_vec();
        assert_eq!(
            find_counter(
                &entries,
                "hort_policy_evaluation_total",
                "decision_point",
                "scan_result",
            ),
            Some(1),
            "scan_result evaluation counter must fire on reject"
        );
        assert_eq!(
            find_counter(&entries, "hort_policy_evaluation_total", "result", "reject"),
            Some(1),
            "result=reject must be emitted"
        );
        // At least one violation rule must be reported.
        assert!(
            entries
                .iter()
                .any(|(ck, _, _, _)| ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_violations_total"),
            "violations counter must fire on reject"
        );
    }

    /// Clean path emits `decision_point=scan_result, result=pass` and NO
    /// violations counter.
    #[test]
    fn record_scan_result_clean_emits_pass_no_violations() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, _lifecycle, repositories, _projections) =
                    make_use_case();
                let artifact_id = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );

                let severity = SeveritySummary {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                };
                uc.record_scan_result(
                    artifact_id,
                    "trivy".into(),
                    findings_from_summary(&severity),
                    ScanAssessment::Analysed,
                    TEST_SCAN_ROLE,
                    None,
                )
                .await
                .unwrap();
            });
        });

        let entries = snap.into_vec();
        assert_eq!(
            find_counter(&entries, "hort_policy_evaluation_total", "result", "pass"),
            Some(1),
            "result=pass must be emitted on Clean outcome"
        );
        assert!(
            !entries
                .iter()
                .any(|(ck, _, _, _)| ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_violations_total"),
            "no violations counter on Clean"
        );
    }

    /// Fail-closed regression: a `Quarantined`
    /// artifact with no `ScanCompleted` on its stream and no resolvable
    /// policy at all (so neither `ScanSucceeded` nor a `scan_backends:[]`
    /// `ScanWaived` can be constructed — absent policy is governed by
    /// `DefaultPolicy`, which scans, not a waiver) commits **no**
    /// transition. The released-event shape (timer actor, no admin
    /// attribution) is covered by
    /// `release_expired_releases_via_scan_succeeded`.
    #[tokio::test]
    async fn release_expired_fail_closed_commits_no_transition() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let released = uc
            .release_expired(vec![artifact_id])
            .await
            .unwrap()
            .released;

        assert!(released.is_empty());
        assert!(lifecycle.committed_transitions().is_empty());
    }

    // -- audit-log completeness ------------------------------------------------
    //
    // AUDIT-info-2: `record_scan_result` (system_actor path) and
    //   `release_expired` (timer_actor path) log lines must include
    //   `correlation_id` — the value is already minted on the event, the
    //   log line was missing it.
    //
    // One holding test per half. This list is the index a reviewer trusts,
    // so it states how strong each assertion is, not merely that one
    // exists:
    //
    //   - `record_scan_result`'s "scan-result evaluated" line —
    //     `record_scan_result_log_carries_correlation_id`, below. A
    //     **presence** check against the flattened line this module's
    //     `(Level, String)` capture produces, not an equality on the field.
    //   - `release_expired`'s "released expired artifact" success line —
    //     `audit_info_2_release_expired_success_log_carries_the_appended_correlation_id`,
    //     below. An **equality**: the field holds the correlation id that
    //     candidate's append carried. It runs on
    //     `test_support::tracing_capture`, whose per-field capture is what
    //     makes the equality expressible at all.
    //
    // Held by neither: `record_scan_result`'s fast-path release re-emits
    // the same "released expired artifact" message (distinguished by
    // `source = "scan_complete_fast_path"`) and carries `correlation_id` in
    // code, but no test asserts that line's field.
    //
    // The capture infrastructure below mirrors `repository_access.rs`'s
    // `Write-grant denial log assertion` block — see the comments there
    // for why `Interest::sometimes()`, the global passthrough subscriber,
    // and the serialising mutex are all required. The shared harness is the
    // same machinery keyed by field name; it is reached by path, because
    // this module defines its own `install_audit_passthrough_subscriber`
    // and the bare name resolves here.

    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Registry;

    #[derive(Clone, Default)]
    struct AuditCapturingLayer {
        records: Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for AuditCapturingLayer
    where
        S: tracing::Subscriber,
    {
        fn register_callsite(
            &self,
            _meta: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(
            &self,
            _meta: &tracing::Metadata<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            true
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut visitor = AuditMessageVisitor::default();
            event.record(&mut visitor);
            self.records
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.combined));
        }
    }

    #[derive(Default)]
    struct AuditMessageVisitor {
        combined: String,
    }
    impl tracing::field::Visit for AuditMessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.combined
                .push_str(&format!("{}={:?} ", field.name(), value));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.combined
                .push_str(&format!("{}={} ", field.name(), value));
        }
    }

    static AUDIT_TRACING_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn install_audit_passthrough_subscriber() {
        use std::sync::OnceLock;
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let global_layer = AuditCapturingLayer::default();
            let global_subscriber = Registry::default().with(global_layer);
            let _ = tracing::subscriber::set_global_default(global_subscriber);
        });
    }

    /// Acceptance: **the log says which of the two reasons applied.** The
    /// scan path withholds its `ArtifactRejected` for two unrelated
    /// reasons, and an operator reading the line has to be able to tell
    /// them apart: "a human released this artifact, so the scan does not
    /// get to block it" is a policy outcome someone may want to revisit;
    /// "there was nothing left to transition" is a no-op. The protected
    /// line also names WHICH authority released it, so the operator knows
    /// who to go ask.
    ///
    /// Three artifacts, one subscriber, the same breaching verdict for
    /// each: admin-released, curator-released, and already-`Rejected`.
    #[test]
    fn withheld_reject_debug_log_distinguishes_its_two_reasons() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (uc, artifacts, events, _lifecycle, repositories, projections) = make_use_case();

            let released_by_admin = seed_released_artifact(
                &artifacts,
                &repositories,
                &projections,
                &events,
                ReleaseReason::Admin,
            );
            let curator_released = seed_released_artifact(
                &artifacts,
                &repositories,
                &projections,
                &events,
                ReleaseReason::Curator,
            );
            // Already terminal on the other axis-independent ground: the
            // state row forbids it regardless of any release on the
            // stream.
            let already_rejected =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Rejected);
            projections.insert(projection(
                PolicyScope::Repository(artifacts.get(already_rejected).unwrap().repository_id),
                SeverityThreshold::High,
            ));

            for artifact_id in [released_by_admin, curator_released, already_rejected] {
                uc.record_scan_result(
                    artifact_id,
                    "trivy".into(),
                    one_critical_finding(),
                    ScanAssessment::Analysed,
                    TEST_SCAN_ROLE,
                    None,
                )
                .await
                .unwrap();
            }
        });

        let records = captured.lock().unwrap();
        let debug_lines: Vec<&String> = records
            .iter()
            .filter(|(lvl, _)| *lvl == tracing::Level::DEBUG)
            .map(|(_, msg)| msg)
            .collect();

        let protected: Vec<&&String> = debug_lines
            .iter()
            .filter(|msg| msg.contains("an explicit operator release outweighs it"))
            .collect();
        assert_eq!(
            protected.len(),
            2,
            "both operator-released artifacts must log the protection line; saw {debug_lines:?}"
        );
        assert!(
            protected
                .iter()
                .any(|msg| msg.contains("released_by=admin")),
            "the protection line must name the authority that released it; saw {protected:?}"
        );
        assert!(
            protected
                .iter()
                .any(|msg| msg.contains("released_by=curator")),
            "the protection line must name the authority that released it; saw {protected:?}"
        );

        let terminal: Vec<&&String> = debug_lines
            .iter()
            .filter(|msg| msg.contains("re-scan of already-terminal artifact"))
            .collect();
        assert_eq!(
            terminal.len(),
            1,
            "the already-Rejected artifact must log the already-terminal line, and the \
             protected ones must NOT; saw {debug_lines:?}"
        );
        assert!(
            !terminal[0].contains("released_by="),
            "the already-terminal line carries no release attribution — there is no \
             operator decision in play; saw {:?}",
            terminal[0]
        );
    }

    /// AUDIT-info-2 (system_actor path): `record_scan_result`'s info log
    /// includes `correlation_id`. We exercise the Reject branch (critical
    /// finding under the default policy) so the structured log line fires.
    #[test]
    fn record_scan_result_log_carries_correlation_id() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (uc, artifacts, _events, _lifecycle, repositories, _projections) = make_use_case();
            let artifact_id =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            let severity = SeveritySummary {
                critical: 1,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            };
            uc.record_scan_result(
                artifact_id,
                "trivy".into(),
                findings_from_summary(&severity),
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .unwrap();
        });

        let records = captured.lock().unwrap();
        let scan_event = records
            .iter()
            .find(|(_, msg)| msg.contains("scan-result evaluated"))
            .expect("expected scan-result info log");
        let msg = &scan_event.1;
        assert!(
            msg.contains("correlation_id"),
            "record_scan_result info log must carry correlation_id (AUDIT-info-2): {msg}"
        );
    }

    /// AUDIT-info-2 on the timer path: `release_expired`'s success line
    /// emits `correlation_id` carrying the id that candidate's append
    /// carried — the value an operator joins the log line to the
    /// `ArtifactReleased` event by.
    ///
    /// Asserted as an **equality on the field**, which is why it runs on
    /// `test_support::tracing_capture` rather than this file's flattening
    /// `(Level, String)` capture. The sweep mints the correlation id per
    /// candidate (`Uuid::new_v4()` inside the loop — it is never a caller
    /// argument, and `AppendEvents::correlation_id` is server-generated by
    /// contract), so the only honest claim is that the line's field holds
    /// *that* id, and a rendered line cannot be asked for one field's
    /// value: the same line carries `artifact_id` too, so a substring check
    /// for a uuid stays green exactly when `correlation_id` is the field
    /// that went missing.
    ///
    /// The field rides the event, not `release_expired`'s
    /// `#[tracing::instrument]` span — which is what puts it in reach of a
    /// capture that implements `on_event` alone.
    ///
    /// Selected by `target` + `message`, then pinned to a count of one:
    /// `record_scan_result`'s fast-path release re-emits the same message
    /// (distinguished in production by `source = "scan_complete_fast_path"`),
    /// so the count is what proves the captured line is this sweep's.
    ///
    /// Synchronous `#[test]` driving the async sweep through a current-thread
    /// runtime's `block_on` inside the capture closure: the capture's
    /// serialising guard must not cross an `.await`, and an event emitted on
    /// another thread would never reach the buffer.
    #[test]
    fn audit_info_2_release_expired_success_log_carries_the_appended_correlation_id() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (appended_correlation_id, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, artifacts, event_store, lifecycle, repositories, _projections) =
                    make_use_case();
                let artifact_id = seed_artifact_with_repo(
                    &artifacts,
                    &repositories,
                    QuarantineStatus::Quarantined,
                );
                seed_stream_with_scan_completed(&event_store, artifact_id);

                let released = uc
                    .release_expired(vec![artifact_id])
                    .await
                    .expect("the sweep must not error")
                    .released;
                assert_eq!(
                    released,
                    vec![artifact_id],
                    "the seeded ScanCompleted authorizes exactly this release"
                );

                // The append's correlation id is the assertion's target: the
                // log line is only useful if it names the id the released
                // event actually carries.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1, "one candidate, one append");
                transitions[0].1.correlation_id
            })
        });

        let success: Vec<_> = captured
            .iter()
            .filter(|e| {
                e.level == tracing::Level::INFO
                    && e.message() == "released expired artifact"
                    && e.target
                        .starts_with("hort_app::use_cases::quarantine_use_case")
            })
            .collect();
        assert_eq!(
            success.len(),
            1,
            "expected exactly the timer sweep's success info line; captured {captured:#?}"
        );

        let expected = appended_correlation_id.to_string();
        assert_eq!(
            success[0].field("correlation_id"),
            Some(expected.as_str()),
            "AUDIT-info-2: the timer release's success line must carry correlation_id = the \
             id that candidate's append carried; saw {:#?}",
            success[0]
        );
    }

    /// The hold by a rejection in force is reported at the **default**
    /// level, once per candidate the sweep examines, with what a curator
    /// needs to act on it: the artifact, the kinds in force and its exit.
    /// A row whose every rejection in force is waivable names the
    /// curator's waive; one with an unwaivable rejection in force says
    /// there is none, so nobody waits on a waive that will be refused.
    #[test]
    fn a_hold_by_a_rejection_in_force_is_logged_at_info_with_its_exit() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;
        use hort_domain::events::RejectionReason;

        let ((waivable_id, unwaivable_id), captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, artifacts, events, _lifecycle, repositories, _projections) =
                    make_use_case();
                let mut ids = Vec::new();
                for beneath in [RejectionReason::Provenance, RejectionReason::Corruption] {
                    let id = seed_artifact_with_repo(
                        &artifacts,
                        &repositories,
                        QuarantineStatus::Quarantined,
                    );
                    events.set_stream(
                        &StreamId::artifact(id),
                        persisted_moved_into_hold_over(id, beneath),
                    );
                    ids.push(id);
                }
                let summary = uc.release_expired(ids.clone()).await.unwrap();
                assert_eq!(summary.held_rejection_in_force, 2);
                (ids[0], ids[1])
            })
        });

        let line_for = |id: Uuid| {
            let id = id.to_string();
            let lines: Vec<_> = captured
                .iter()
                .filter(|e| {
                    e.level == tracing::Level::INFO
                        && e.target
                            .starts_with("hort_app::use_cases::quarantine_use_case")
                        && e.message().contains("held by a rejection still in force")
                        && e.field("artifact_id") == Some(id.as_str())
                })
                .collect();
            assert_eq!(lines.len(), 1, "one info line per candidate; {captured:#?}");
            lines[0].clone()
        };
        let waivable = line_for(waivable_id);
        assert_eq!(waivable.field("unwaivable"), Some("[]"));
        assert!(
            waivable.field("exit").unwrap().contains("curator's waive"),
            "{waivable:#?}"
        );
        let unwaivable = line_for(unwaivable_id);
        assert_eq!(unwaivable.field("unwaivable"), Some(r#"["corruption"]"#));
        assert!(
            unwaivable.field("exit").unwrap().starts_with("none"),
            "{unwaivable:#?}"
        );
    }

    // -- score-projection wiring tests ------------------------------------------

    #[tokio::test]
    async fn quarantine_artifact_threads_score_delta_to_lifecycle() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::None);
        let window_start = Utc::now() - chrono::Duration::hours(24);
        uc.quarantine_artifact(artifact_id, window_start, Actor::Api(api_actor()))
            .await
            .unwrap();

        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let (repo_id, delta) = &deltas[0];
        assert_eq!(
            *repo_id,
            artifacts
                .find_by_id(artifact_id)
                .await
                .unwrap()
                .repository_id
        );
        assert_eq!(delta.quarantined_delta, 1);
        assert_eq!(delta.released_delta, 0);
        assert_eq!(delta.rejected_delta, 0);
        assert!(delta.last_scan_at.is_none());
    }

    /// Fail-closed: a candidate with no authority
    /// (no `ScanCompleted`, no `scan_backends:[]` policy) is not
    /// released, so no score delta is threaded. The released path's
    /// delta is covered by `release_expired_releases_via_scan_succeeded`
    /// and by the scan-result fast path's
    /// `quarantined_delta = -1 / released_delta = +1` assertion.
    #[tokio::test]
    async fn release_expired_fail_closed_threads_no_delta() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        uc.release_expired(vec![artifact_id]).await.unwrap();

        assert!(lifecycle.score_deltas().is_empty());
    }

    #[tokio::test]
    async fn record_scan_result_clean_threads_severity_only_delta() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let severity = SeveritySummary {
            critical: 0,
            high: 5,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let (_repo, delta) = &deltas[0];
        // Clean scan, no status transition.
        assert_eq!(delta.quarantined_delta, 0);
        assert_eq!(delta.rejected_delta, 0);
        assert_eq!(delta.high_delta, 5);
        assert_eq!(delta.critical_delta, 0);
        assert!(delta.last_scan_at.is_some());
    }

    #[tokio::test]
    async fn record_scan_result_reject_threads_quarantined_to_rejected_delta() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let (_repo, delta) = &deltas[0];
        // Quarantined → Rejected: -1 quarantined, +1 rejected, severity counts bump.
        assert_eq!(delta.quarantined_delta, -1);
        assert_eq!(delta.rejected_delta, 1);
        assert_eq!(delta.released_delta, 0);
        assert_eq!(delta.critical_delta, 1);
        assert!(delta.last_scan_at.is_some());
    }

    /// A re-scan that re-derives a `Reject` on an artifact already in the
    /// terminal `Rejected` state must (a) return Ok — no churn, no
    /// `cannot reject artifact in state rejected` error — AND (b) RECORD the
    /// fresh `ScanCompleted` + findings so a manual rescan refreshes the stored
    /// result, while skipping the duplicate `ArtifactRejected` event and the
    /// score re-count. The earlier pure-skip recorded nothing, which left the
    /// operator unable to see the current scan result without a release; this
    /// test pins that a rescan now updates findings.
    #[tokio::test]
    async fn record_scan_result_reject_on_already_rejected_records_findings_no_duplicate_reject() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Rejected);
        let severity = SeveritySummary {
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
            negligible: 0,
        };

        // Returns Ok — a recoverable re-scan, not the hard
        // `cannot reject artifact in state rejected` error that looped the job.
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings_from_summary(&severity),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // The fresh scan IS recorded (the dual-write fired) so a rescan
        // refreshes the stored result — not a silent no-op.
        let txns = lifecycle.committed_transitions();
        assert_eq!(
            txns.len(),
            1,
            "the fresh scan must be recorded so a rescan refreshes findings"
        );
        let (saved, batch, _) = &txns[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Rejected,
            "artifact stays terminal"
        );
        assert!(
            batch
                .events
                .iter()
                .any(|e| matches!(&e.event, DomainEvent::ScanCompleted(_))),
            "fresh ScanCompleted recorded"
        );
        // ... but NOT a duplicate ArtifactRejected, and no score re-count.
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(&e.event, DomainEvent::ArtifactRejected(_))),
            "no duplicate ArtifactRejected on an already-rejected artifact"
        );
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let delta = deltas[0].1;
        assert_eq!(
            delta.last_scan_at,
            lifecycle.last_scan_at_writes().first().map(|(_, at)| *at)
        );
        assert_eq!(delta.quarantined_delta, 0);
        assert_eq!(delta.rejected_delta, 0);
        assert_eq!(delta.released_delta, 0);
        assert_eq!(
            (
                delta.critical_delta,
                delta.high_delta,
                delta.medium_delta,
                delta.low_delta
            ),
            (0, 0, 0, 0)
        );
    }

    /// A re-scan that comes back CLEAN on an artifact already in the terminal
    /// `Rejected` state must (a) return Ok — no churn, no `cannot record clean
    /// scan for artifact in state rejected` invariant that loops the job
    /// (`attempts=3`) — AND (b) RECORD the fresh `ScanCompleted` so the stored
    /// result refreshes, while staying terminal (a clean signal must NOT
    /// un-reject a rejected artifact; ADR 0007 fail-closed) and skipping the
    /// score re-count. This is the clean-branch mirror of
    /// `record_scan_result_reject_on_already_rejected_records_findings_no_duplicate_reject`
    /// — the reject branch was taught the graceful already-terminal handling;
    /// the clean branch had the same churn bug.
    #[tokio::test]
    async fn record_scan_result_clean_on_already_rejected_records_no_loop_stays_terminal() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections) = make_use_case();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Rejected);

        // Clean re-scan (no findings) of a terminal artifact: returns Ok —
        // not the hard `cannot record clean scan for artifact in state rejected`
        // error that looped the job.
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            vec![],
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .unwrap();

        // The fresh clean scan IS recorded (the dual-write fired) so a rescan
        // refreshes the stored result — not a silent no-op and not a loop.
        let txns = lifecycle.committed_transitions();
        assert_eq!(
            txns.len(),
            1,
            "the fresh clean scan must be recorded so a rescan refreshes findings"
        );
        let (saved, batch, _) = &txns[0];
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Rejected,
            "a clean scan must NOT un-reject a terminal artifact (ADR 0007 fail-closed)"
        );
        assert!(
            batch
                .events
                .iter()
                .any(|e| matches!(&e.event, DomainEvent::ScanCompleted(_))),
            "fresh ScanCompleted recorded"
        );
        assert!(
            !batch
                .events
                .iter()
                .any(|e| matches!(&e.event, DomainEvent::ArtifactReleased(_))),
            "no release on a clean re-scan of a terminal artifact"
        );
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        let delta = deltas[0].1;
        assert_eq!(
            delta.last_scan_at,
            lifecycle.last_scan_at_writes().first().map(|(_, at)| *at)
        );
        assert_eq!(delta.quarantined_delta, 0);
        assert_eq!(delta.rejected_delta, 0);
        assert_eq!(delta.released_delta, 0);
        assert_eq!(
            (
                delta.critical_delta,
                delta.high_delta,
                delta.medium_delta,
                delta.low_delta
            ),
            (0, 0, 0, 0)
        );
    }

    /// Fail-closed: when no authority is constructible
    /// (no `ScanCompleted`, no `scan_backends:[]` waiver), the timer
    /// sweep skips the artifact and logs a fail-closed skip line — it
    /// does NOT log the "released expired artifact" success line.
    ///
    /// What that success line itself says is asserted elsewhere, one claim
    /// per test: `release_expired_info_log_carries_resolved_authority_kind`
    /// asserts the resolved authority kind (`authority=scan_succeeded` /
    /// `authority=scan_waived`) and nothing else, and
    /// `audit_info_2_release_expired_success_log_carries_the_appended_correlation_id`
    /// asserts the `correlation_id` field's value. Neither stands in for the
    /// other: with the `correlation_id` field deleted from the production
    /// line, the authority-kind test stays green.
    #[test]
    fn release_expired_fail_closed_logs_skip() {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (uc, artifacts, _events, _lifecycle, repositories, _projections) = make_use_case();
            let artifact_id =
                seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
            uc.release_expired(vec![artifact_id]).await.unwrap();
        });

        let records = captured.lock().unwrap();
        assert!(
            records
                .iter()
                .any(|(_, msg)| msg.contains("skipping: no release authority")),
            "fail-closed: timer sweep must log the no-authority skip arm, not a release"
        );
        assert!(
            !records
                .iter()
                .any(|(_, msg)| msg.contains("released expired artifact")),
            "fail-closed: timer sweep must NOT log a release"
        );
    }

    // ---- the findings blob is bounded, and a bounded one says so ---------
    //
    // `record_scan_result` is the single CAS write site for the findings
    // blob, so `FINDINGS_BLOB_MAX_BYTES` is enforced here, in
    // `persist_findings_blob`. A finding set is unbounded, so for a
    // large enough one there is no complete blob — and refusing to
    // write one ended the scan with no verdict at all, worst for
    // precisely the artifacts with the most findings.

    /// A finding at every length `Finding::validate` permits — a
    /// 1024-byte title, 32 references of 256 bytes, 32 fixed versions —
    /// so its serialisation is a little over 10 KB and a corpus can be
    /// built just past the cap without a magic number. This is also the
    /// shape the measured defect had: runaway scanner output at the
    /// per-field caps, times several hundred findings.
    ///
    /// `index` separates the identity keys; `severity` and `cvss_score`
    /// are what the retained order turns on.
    fn bulky_finding(
        index: usize,
        severity: SeverityThreshold,
        cvss_score: Option<f32>,
    ) -> Finding {
        Finding {
            purl: format!("pkg:npm/p{index:06}@1"),
            vulnerability_id: format!("CVE-2026-{index:06}"),
            severity,
            cvss_score,
            title: "t".repeat(1024),
            fixed_versions: (0..32).map(|i| format!("{i:032}")).collect(),
            source_scanner: "trivy".into(),
            references: (0..32)
                .map(|i| format!("https://example.test/{i}{}", "r".repeat(230)))
                .collect(),
            aliases: vec![],
            informational_class: None,
            severity_basis: hort_domain::types::SeverityBasis::Assessed,
            component_relation: ComponentRelation::NotEstablished,
            statement: hort_domain::types::FindingStatement::Unstated,
            advisory_published_at: None,
        }
    }

    /// `count` bulky `High` findings, descending `cvss_score` so the
    /// within-tier key is exercised, plus one trailing `Critical`
    /// carrying the LOWEST score in the set.
    ///
    /// The corpus bites on purpose: the only finding that exceeds a
    /// `Critical` threshold arrives **last**, so a prefix of the arrival
    /// order drops it, and it carries the lowest score, so any order
    /// that let the score outrank the tier drops it too.
    fn over_cap_corpus(count: usize) -> Vec<Finding> {
        let mut findings: Vec<Finding> = (0..count)
            .map(|i| bulky_finding(i, SeverityThreshold::High, Some(9.9 - (i as f32) / 1000.0)))
            .collect();
        findings.push(bulky_finding(
            999_999,
            SeverityThreshold::Critical,
            Some(0.1),
        ));
        findings
    }

    /// The complete set's serialised blob, for the "this corpus is the
    /// defect's shape" precondition each test below states before
    /// invoking the use case.
    fn complete_blob_len(findings: &[Finding]) -> usize {
        let serialised: Vec<Vec<u8>> = findings
            .iter()
            .map(|f| serde_json::to_vec(f).unwrap())
            .collect();
        findings_blob_bytes(&serialised).len()
    }

    /// The one `ScanCompleted` of the one committed batch.
    fn committed_scan_completed(lifecycle: &Arc<MockArtifactLifecycle>) -> ScanCompleted {
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "exactly one commit");
        let (_saved, batch, _metadata) = &transitions[0];
        let scans: Vec<ScanCompleted> = batch
            .events
            .iter()
            .filter_map(|e| match &e.event {
                DomainEvent::ScanCompleted(scan) => Some(scan.clone()),
                _ => None,
            })
            .collect();
        let shape: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            scans.len(),
            1,
            "exactly one ScanCompleted per scan result, got {shape:?}",
        );
        scans.into_iter().next().expect("checked above")
    }

    /// The `Vec<Finding>` behind a `ScanCompleted.findings_blob`, read
    /// back through the port the production readers use.
    async fn read_blob(
        storage: &Arc<MockStoragePort>,
        scan: &ScanCompleted,
    ) -> (Vec<u8>, Vec<Finding>) {
        let hash = scan
            .findings_blob
            .as_ref()
            .expect("a scan with findings records a blob");
        let port: Arc<dyn StoragePort> = storage.clone();
        let mut reader = port.get(hash).await.expect("the blob was written");
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).await.expect("blob reads");
        let findings: Vec<Finding> = serde_json::from_slice(&bytes).expect("blob deserialises");
        (bytes, findings)
    }

    /// **The defect.** A finding set whose complete serialisation
    /// exceeds the cap produces a blob that is *written*, a verdict that
    /// is *recorded*, and a marker that tells a reader the blob is short
    /// — where it previously produced `DomainError::Validation`, burned
    /// the attempt budget and left the artifact with no verdict at all.
    ///
    /// The aggregates are of the COMPLETE set: `finding_count` is the
    /// true total and the severity counts are untouched, so a threshold
    /// walk over them is unaffected by the bounded blob.
    #[tokio::test]
    async fn record_scan_result_bounds_an_over_cap_findings_blob_and_records_the_true_total() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let findings = over_cap_corpus(1000);
        let total = findings.len();
        let complete_len = complete_blob_len(&findings);
        assert!(
            complete_len > FINDINGS_BLOB_MAX_BYTES,
            "the corpus must be the defect's shape; measured {complete_len} bytes against \
             the {FINDINGS_BLOB_MAX_BYTES} byte cap"
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("an over-cap finding set must still record a verdict");

        let scan = committed_scan_completed(&lifecycle);
        assert_eq!(
            scan.finding_count, total as u32,
            "the recorded total is the complete set's, whatever the blob holds"
        );
        assert_eq!(scan.severity_summary.critical, 1);
        assert_eq!(scan.severity_summary.high, total as u32 - 1);
        let retained = scan
            .findings_blob_retained
            .expect("a bounded blob records how many findings it holds");
        assert!(
            retained >= 1 && (retained as usize) < total,
            "{retained} retained of {total}: a bounded blob holds some but not all"
        );
        assert!(!scan.findings_blob_is_complete());
        scan.validate()
            .expect("the event the scan path built is valid");

        let (bytes, decoded) = read_blob(&storage, &scan).await;
        assert!(
            bytes.len() <= FINDINGS_BLOB_MAX_BYTES,
            "the written blob must fit the cap; got {} bytes",
            bytes.len()
        );
        assert_eq!(
            decoded.len(),
            retained as usize,
            "the recorded retained count must be what the blob actually holds"
        );
        assert!(
            decoded
                .iter()
                .any(|f| f.severity == SeverityThreshold::Critical),
            "the trailing, lowest-scored Critical must survive a truncation that \
             dropped Highs ahead of it"
        );
    }

    /// The retained count is the largest one that fits — the fill is a
    /// measurement, not a guess. One more finding in the retained order
    /// would cross the cap.
    #[tokio::test]
    async fn the_retained_blob_is_as_large_as_the_cap_allows() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections, _refs, _storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let findings = over_cap_corpus(1000);
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("record_scan_result");

        let retained = committed_scan_completed(&lifecycle)
            .findings_blob_retained
            .expect("bounded") as usize;
        let serialised: Vec<Vec<u8>> = ordered_most_severe_first(&findings)
            .iter()
            .map(|f| serde_json::to_vec(f).unwrap())
            .collect();
        assert!(
            findings_blob_bytes(&serialised[..retained]).len() <= FINDINGS_BLOB_MAX_BYTES,
            "the retained prefix must fit"
        );
        assert!(
            findings_blob_bytes(&serialised[..retained + 1]).len() > FINDINGS_BLOB_MAX_BYTES,
            "retaining one more finding must exceed the cap"
        );
    }

    /// **The property the retained order exists for**, over the blob the
    /// use case actually wrote: for *every* [`SeverityThreshold`], if
    /// the complete set contains a finding that exceeds it, so does the
    /// retained set.
    ///
    /// Asserted through
    /// [`finding_exceeds_threshold`](hort_domain::policy::threshold::finding_exceeds_threshold)
    /// itself — the function a policy decision actually calls — so this
    /// test and the policy cannot drift.
    #[tokio::test]
    async fn the_retained_blob_answers_every_threshold_as_the_complete_set_does() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let findings = over_cap_corpus(1000);
        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("record_scan_result");

        let scan = committed_scan_completed(&lifecycle);
        assert!(
            scan.findings_blob_retained.is_some(),
            "the corpus is bounded"
        );
        let (_bytes, decoded) = read_blob(&storage, &scan).await;
        assert!(
            decoded.len() < findings.len(),
            "the blob is genuinely short"
        );

        for threshold in [
            SeverityThreshold::Critical,
            SeverityThreshold::High,
            SeverityThreshold::Medium,
            SeverityThreshold::Low,
        ] {
            use hort_domain::policy::threshold::finding_exceeds_threshold;

            let complete_exceeds = findings
                .iter()
                .any(|f| finding_exceeds_threshold(f.severity, threshold));
            let retained_exceeds = decoded
                .iter()
                .any(|f| finding_exceeds_threshold(f.severity, threshold));
            assert_eq!(
                complete_exceeds, retained_exceeds,
                "threshold {threshold:?}: the retained blob must answer every threshold \
                 the way the complete set does",
            );
        }
    }

    /// A set that fits is not truncated, records no retained count, and
    /// is **not reordered away from the documented order**: the blob's
    /// elements are sorted by their complete JSON value, which is what
    /// keeps the blob hash independent of the scanner's arrival order.
    ///
    /// The corpus's severity order and its byte order disagree, so a
    /// blob written in the selection order would fail this.
    #[tokio::test]
    async fn record_scan_result_leaves_a_fitting_findings_blob_complete_and_byte_ordered() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        // `z` is the most severe and sorts LAST by bytes; `a` is the
        // least severe and sorts first.
        let findings = vec![
            bulky_finding(1, SeverityThreshold::Low, Some(1.0)),
            bulky_finding(3, SeverityThreshold::Critical, Some(9.0)),
            bulky_finding(2, SeverityThreshold::Medium, Some(5.0)),
        ];
        let complete_len = complete_blob_len(&findings);
        assert!(
            complete_len <= FINDINGS_BLOB_MAX_BYTES,
            "this corpus must fit; measured {complete_len} bytes"
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            findings.clone(),
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("record_scan_result");

        let scan = committed_scan_completed(&lifecycle);
        assert_eq!(
            scan.findings_blob_retained, None,
            "a complete blob records no retained count"
        );
        assert!(scan.findings_blob_is_complete());

        let (bytes, decoded) = read_blob(&storage, &scan).await;
        assert_eq!(decoded.len(), 3, "nothing was dropped");
        let mut serialised: Vec<Vec<u8>> = decoded
            .iter()
            .map(|f| serde_json::to_vec(f).unwrap())
            .collect();
        serialised.sort_unstable();
        assert_eq!(
            bytes,
            findings_blob_bytes(&serialised),
            "the blob's elements are ordered by their serialisation, not by severity \
             and not by arrival"
        );
        assert_eq!(
            decoded[0].vulnerability_id, "CVE-2026-000001",
            "the byte order puts the least severe finding first, which is exactly why \
             the severity order is the SELECTION order and not the stored one"
        );
    }

    /// The one input shape no retained set can represent: a single
    /// finding that exceeds the cap on its own. A `Finding`'s
    /// `references` entries carry no per-entry length cap, so one
    /// finding can be arbitrarily large — and that is a different
    /// defect, whose fix is a per-entry cap on `Finding` rather than a
    /// smaller blob here. Until then the scan fails loudly instead of
    /// storing an empty array and calling it evidence.
    #[tokio::test]
    async fn record_scan_result_refuses_one_finding_that_exceeds_the_cap_on_its_own() {
        let (uc, artifacts, _events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);

        let mut huge = bulky_finding(1, SeverityThreshold::Critical, Some(9.8));
        huge.references = vec!["r".repeat(FINDINGS_BLOB_MAX_BYTES + 1)];
        huge.validate()
            .expect("no per-entry length cap exists on references; this finding is valid");

        let err = uc
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                vec![huge],
                ScanAssessment::Analysed,
                TEST_SCAN_ROLE,
                None,
            )
            .await
            .expect_err("a single finding over the cap has no representable blob");
        match err {
            AppError::Domain(DomainError::Validation(msg)) => {
                assert!(
                    msg.contains("findings_blob"),
                    "validation message must mention findings_blob; got: {msg}"
                );
                assert!(
                    msg.contains("byte cap"),
                    "validation message must mention 'byte cap'; got: {msg}"
                );
            }
            other => panic!("expected Domain(Validation), got {other:?}"),
        }
        assert_eq!(
            storage.put_call_count(),
            0,
            "nothing is written when no retained set can represent the input"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "the refusal happens before the commit"
        );
    }

    // ---- a bounded PRIOR blob cannot establish a transition -------------

    /// A prior `ScanCompleted` at position 1 whose blob holds only
    /// `retained` of its `finding_count` findings, preceded by the
    /// genesis event so the pairing resolves a non-`NoStream` version.
    fn seed_prior_scan(
        events: &Arc<MockEventStore>,
        artifact_id: Uuid,
        finding_count: u32,
        retained: Option<u32>,
    ) {
        let stream_id = StreamId::artifact(artifact_id);
        let prior = PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: 1,
            global_position: 2,
            event: DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count,
                severity_summary: SeveritySummary {
                    critical: 0,
                    high: finding_count,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: Some(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .parse()
                        .expect("static valid SHA-256 hex"),
                ),
                findings_blob_retained: retained,
                assessment: ScanAssessment::Analysed,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: system_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        };
        events.set_stream(
            &stream_id,
            vec![dummy_persisted_event(&stream_id, artifact_id, 0), prior],
        );
    }

    /// **The third reader of the blob, and the one the bound changes.**
    /// `ArtifactBecameVulnerable` fires only when the current findings
    /// contain pairs absent from the prior scan — and a prior blob
    /// holding only its most severe findings cannot establish absence.
    /// Every finding it dropped would read as new, on every rescan,
    /// forever, and the event's `previously_clean_at` would assert the
    /// artifact was "provably clean of these specific findings" when it
    /// was not.
    ///
    /// So no event: an append-only audit record with a logged gap beats
    /// one that claims an unproven transition.
    ///
    /// The prior blob **is** seeded in CAS, and holds a finding the
    /// current scan does not report — so a path that read it would
    /// compute a non-empty delta and append the event, which is the
    /// shape `a_complete_prior_blob_still_appends_became_vulnerable`
    /// below pins. The unread `get_call_count` is the other half: the
    /// answer comes from the record, not from up to 8 MiB nobody may
    /// decide over.
    #[tokio::test]
    async fn a_bounded_prior_blob_appends_no_became_vulnerable() {
        let (uc, artifacts, events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_prior_scan(&events, artifact_id, 2, Some(1));
        storage.insert_content(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .expect("static valid SHA-256 hex"),
            serde_json::to_vec(&vec![bulky_finding(7, SeverityThreshold::High, Some(7.5))])
                .unwrap(),
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            vec![bulky_finding(42, SeverityThreshold::High, Some(7.5))],
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("the scan still records its verdict");

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (_saved, batch, _metadata) = &transitions[0];
        let shape: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert!(
            !shape.contains(&"ArtifactBecameVulnerable"),
            "a transition that cannot be established must not be claimed; got {shape:?}",
        );
        assert_eq!(
            storage.get_call_count(),
            0,
            "a bounded prior blob is answered from the record, not from a read of up to \
             8 MiB nobody may decide over"
        );
    }

    /// The other half, so the suppression above is not simply "this path
    /// never fires": the same shape with a COMPLETE prior blob does
    /// append the event. The prior blob is seeded in CAS and holds a
    /// finding the current scan no longer reports, so the delta is
    /// genuinely non-empty.
    #[tokio::test]
    async fn a_complete_prior_blob_still_appends_became_vulnerable() {
        let (uc, artifacts, events, lifecycle, repositories, _projections, _refs, storage) =
            make_use_case_with_storage();
        let artifact_id =
            seed_artifact_with_repo(&artifacts, &repositories, QuarantineStatus::Quarantined);
        seed_prior_scan(&events, artifact_id, 1, None);
        let prior_findings = vec![bulky_finding(7, SeverityThreshold::High, Some(7.5))];
        storage.insert_content(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .expect("static valid SHA-256 hex"),
            serde_json::to_vec(&prior_findings).unwrap(),
        );

        uc.record_scan_result(
            artifact_id,
            "trivy".into(),
            vec![bulky_finding(42, SeverityThreshold::High, Some(7.5))],
            ScanAssessment::Analysed,
            TEST_SCAN_ROLE,
            None,
        )
        .await
        .expect("record_scan_result");

        let transitions = lifecycle.committed_transitions();
        let (_saved, batch, _metadata) = &transitions[0];
        let became = batch
            .events
            .iter()
            .find_map(|e| match &e.event {
                DomainEvent::ArtifactBecameVulnerable(p) => Some(p.clone()),
                _ => None,
            })
            .expect("a complete prior baseline establishes the transition");
        assert_eq!(became.new_findings.len(), 1);
        assert_eq!(became.new_findings[0].vulnerability_id, "CVE-2026-000042");
    }
}
