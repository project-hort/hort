//! `ProvenanceMisrejectionRepairUseCase` — the corrective path for the
//! artifacts stranded by the defect ADR 0039's 2026-09-12 amendment
//! removed.
//!
//! # Why this exists at all
//!
//! The amendment stops the defect recurring — a missing signature now
//! holds indefinitely instead of rejecting. It does nothing for the
//! artifacts already stranded by the old behaviour, and those are not
//! reachable by any existing operator action:
//!
//! - `POST /admin/curation/quarantine/:id/reevaluate` answers
//!   `still_rejected` and writes nothing.
//!   [`Artifact::re_evaluate`](hort_domain::entities::artifact::Artifact::re_evaluate)'s
//!   eligibility guard admits only a **scan-clearable** rejection, and a
//!   provenance rejection leaves `rejection_reason = None`, which is
//!   fail-closed ineligible. That refusal is *correct* (ADR 0041
//!   invariant #6(a)): a scan re-judgement must never clear a provenance
//!   rejection.
//! - `release` / `waive` does not reach them either. `Rejected` *is* a
//!   release source state, for the curator's manual waive alone, and
//!   that waive reaches the provenance axis
//!   ([`is_curator_overridable`](hort_domain::entities::artifact::is_curator_overridable)).
//!   But these rows carry no recorded reason at all — a provenance
//!   rejection left `rejection_reason = None`, as above — and the axis
//!   conjunct refuses a reason-less rejection fail-closed: a release that
//!   guessed from an absent reason would override whatever actually
//!   condemned the artifact.
//! - Re-pushing produces no ingest: the content is already present, so
//!   the push is a no-op.
//!
//! So every named exit from `Rejected` runs into a check that
//! structurally excludes this rejection kind. This module is the missing
//! exit.
//!
//! # Shape: an admin-invoked, dry-run-by-default, one-shot repair
//!
//! Deliberately **not** a startup reconciliation and **not** a periodic
//! task handler. The population is bounded and historical — every
//! artifact in it was stranded by code that no longer exists — so
//! anything that runs forever would outlive its purpose and become a path
//! nobody remembers can fire. An operator-triggered surface also means
//! the repair happens when someone has read what it will touch, which is
//! what the dry-run exists for: [`RepairRequest::dry_run`] defaults to
//! *true* at the HTTP edge, so the report is the default outcome and
//! mutation is the opt-in.
//!
//! Authority is `Permission::Admin` (the HTTP route sits under the
//! `AdminPrincipal` gate, not the curator gate that protects
//! `/admin/curation/*`). That is a deliberate consequence of ADR 0038 —
//! service accounts are strictly non-admin — so this cannot be wired into
//! a pipeline; a human operator with an IdP-assumed admin session runs it.
//! It is not a curation decision: no verdict is being made about the
//! artifact, a structurally invalid one is being withdrawn.
//!
//! # The predicate
//!
//! Exactly three conjuncts, each load-bearing — see
//! [`Artifact::repair_provenance_misrejection`](hort_domain::entities::artifact::Artifact::repair_provenance_misrejection)
//! for why. This module's job is to resolve the two stream-derived ones
//! and hand them to the domain as verified facts:
//!
//! 1. `quarantine_status = Rejected` — the listing filter, re-checked by
//!    the domain's source-state guard.
//! 2. nothing **in force** on the stream — the pairing's one fold
//!    ([`ArtifactAtVersion::condemnations`], the same
//!    `CondemnationsInForce` `release` and `re_evaluate` take), not "no
//!    `ArtifactRejected` was ever recorded". A live rejection on any axis
//!    is in force, and so is a **historical CAS corruption tombstone**
//!    that carries `ArtifactCorrupted` alone (the fold reads that event as
//!    the corruption condemnation it is) — repairing one would hand
//!    corrupt bytes back to the release sweep. A rejection a competent
//!    authority has since lifted is in the history and no longer in
//!    force, so such a row is judged on conjunct 3 like any other.
//! 3. provenance evidence on the stream that this terminalisation was
//!    never valid — resolved by [`provenance_rejection_evidence`] into
//!    the domain's [`ProvenanceRejectionEvidence`]. **A disjunction of
//!    two proofs**, because a provenance rejection can be entitled to no
//!    terminal state for either of two reasons:
//!
//!    - a `ProvenanceVerified` is on the stream, which contradicts the
//!      rejection outright. Resolved via [`provenance_clearance_from`],
//!      the single-source release-gate helper, with
//!      `ProvenanceMode::Required` passed **literally**, not with the
//!      repository's currently-active mode: the question is "does this
//!      artifact's stream contradict its rejection?", which is a fact
//!      about the stream. An operator loosening the policy afterwards
//!      must not change whether the artifact was wrongly condemned — and
//!      under any other mode the helper answers `NotRequired` without
//!      reading the stream at all, which would prove nothing.
//!    - the stream's only provenance verdict is a
//!      `ProvenanceRejected{Unsigned}`. That verdict is a statement about
//!      a point in time and ADR 0039 D1 forbids it from ever being
//!      terminal, so it needs no contradiction — it is invalid on its own
//!      terms. This is the arm that reaches a descriptor which can never
//!      carry a signature of its own, and for which the first arm's proof
//!      can therefore never arrive.
//!
//!    The refusals are load-bearing: a **positive disproof** on the
//!    stream (a signature present and wrong) is terminal by D1/D4, and a
//!    stream with no provenance verdict at all establishes nothing about
//!    why the artifact is `Rejected`. And a positive disproof with **no
//!    companion of its own** is refused before anything else is read —
//!    a pre-D6 disproof carries its `ProvenanceRejected` alone, so the
//!    fold holds nothing for it and nothing was ever lifted; without that
//!    refusal a verification anywhere on its stream would answer
//!    `Contradicted` and the sweep would read the same verification as
//!    `Cleared`. See [`unpaired_positive_disproof`] for the pairing rule
//!    and its stated limit, and [`ProvenanceRejectionEvidence`] for the
//!    four cases over a positive disproof.
//!
//! Conjunct 2 is evaluated first because it is the cheap, highly
//! selective one: almost every `Rejected` artifact has a rejection in
//! force, so the evidence scan is reached only by the few that do not.
//!
//! # Exit
//!
//! `Rejected → Quarantined`, never straight to `Released`. The repair
//! withdraws an illegal terminalisation; it does not decide servability.
//! The original observation-window anchor rides the emitted
//! `ArtifactQuarantined`, so the artifact lands back in front of the
//! ordinary release sweep with an already-elapsed window, and the sweep
//! applies the live scan / curation / provenance gates. **What happens
//! next differs per arm, and both outcomes are the sweep's to decide:**
//!
//! - a contradicted rejection already resolves `Cleared` at the
//!   provenance leg (the first arm's proof is exactly that helper's
//!   input), so the next sweep tick releases it;
//! - a never-terminal one resolves `Pending`, which denies the timer arm
//!   of `Artifact::release` — so the sweep **holds** it indefinitely,
//!   neither releasing nor re-rejecting, which is precisely D1's
//!   prescribed treatment of an unsigned artifact. It can still leave the
//!   hold the way D1 intends: its own verify, or the parent's
//!   provenance-clearance cascade, which
//!   `Artifact::cascade_provenance_clearance` refuses from `Rejected` and
//!   admits from `Quarantined`. For a signature's own constituents that
//!   cascade is the only exit there is, and the illegal terminal state was
//!   what blocked it.

use std::sync::Arc;

use uuid::Uuid;

use hort_domain::entities::artifact::{
    ProvenanceClearance, ProvenanceRejectionEvidence, QuarantineStatus,
};
use hort_domain::entities::scan_policy::ProvenanceMode;
use hort_domain::events::{
    Actor, ApiActor, ArtifactReEvaluated, DomainEvent, PersistedEvent, ReEvaluationTrigger,
    RejectionReason, NO_POLICY,
};
use hort_domain::ports::artifact_lifecycle::ArtifactLifecyclePort;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::curation_queue_repository::{CurationQueueFilter, CurationQueueRepository};
use hort_domain::ports::event_store::{AppendEvents, EventStore, EventToAppend};
use hort_domain::ports::provenance::ProvenanceRejectReason;

use crate::error::{AppError, AppResult};
use crate::event_store_publisher::EventStorePublisher;
use crate::projectors::repo_security_score::RepoSecurityScoreProjector;
use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::release_clearance::provenance_clearance_from;
use crate::use_cases::{refuse_append_past_cap, ArtifactAtVersion, OverCapStream};

/// Hard cap on how many `Rejected` rows one call examines. Mirrors the
/// curation queue's own `MAX_QUEUE_LIMIT`, which is the listing this
/// scans. The bound is reported rather than applied silently — see
/// [`RepairReport::scan_cap_hit`].
pub const MAX_SCAN_LIMIT: u32 = 500;

/// Default scan bound when the caller supplies none.
pub const DEFAULT_SCAN_LIMIT: u32 = 100;

/// One call's parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRequest {
    /// Narrow the scan to one repository. `None` scans every repository,
    /// newest-rejected first (the curation queue's own ordering).
    pub repository_id: Option<Uuid>,
    /// Narrow the scan to one artifact — the way to reach a known
    /// artifact directly rather than paging towards it, since the scan
    /// has no cursor and `None` always returns the same newest rows.
    ///
    /// A **conjunction** with `repository_id`, not an alternative: a
    /// mismatched pair returns empty. No precedence rule, no silent
    /// widening.
    pub artifact_id: Option<Uuid>,
    /// How many `Rejected` rows to examine. Clamped to
    /// [`MAX_SCAN_LIMIT`].
    pub limit: u32,
    /// When `true` (the HTTP default) the call reports the affected set
    /// and writes nothing — no event, no status, no projection delta.
    pub dry_run: bool,
}

impl Default for RepairRequest {
    fn default() -> Self {
        Self {
            repository_id: None,
            artifact_id: None,
            limit: DEFAULT_SCAN_LIMIT,
            dry_run: true,
        }
    }
}

/// One artifact the predicate matched — enough for an operator to
/// recognise it without a second lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedArtifact {
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub repository_key: String,
    pub package_name: String,
    pub version: Option<String>,
}

/// What one call did (or, on a dry run, would do).
#[derive(Debug)]
pub struct RepairReport {
    /// Echoes the request — a report is worthless if the reader cannot
    /// tell whether it describes a plan or a change.
    pub dry_run: bool,
    /// How many `Rejected` rows the listing returned and this call
    /// examined.
    pub scanned: usize,
    /// The listing filled its limit, so there may be more `Rejected` rows
    /// beyond it. **Never silently truncated** — also logged at `warn!`.
    pub scan_cap_hit: bool,
    /// Artifacts matching all three conjuncts. On a dry run these are the
    /// artifacts a non-dry run would repair; otherwise they are the ones
    /// it did repair.
    pub affected: Vec<AffectedArtifact>,
    /// Per-artifact failures. Continue-on-error, mirroring
    /// `CurationUseCase::block`: successful repairs are not rolled back
    /// (events are immutable).
    pub failed: Vec<(Uuid, String)>,
}

/// The first positive provenance disproof on `stream` that has **no
/// `ArtifactRejected{Provenance}` companion of its own**, with its reason
/// and stream position — or `None` when every positive disproof is
/// paired (or there is none).
///
/// # The pairing rule — an observation, not a proof of one append
///
/// Neither payload carries a reference to the other, so a companion is
/// recognised by what the one production writer leaves on the read path:
/// `Artifact::complete_provenance` returns `ProvenanceRejected` and then
/// its `ArtifactRejected{Provenance}` in one batch, which the store writes
/// at consecutive positions under one correlation id. A disproof is
/// therefore **paired** exactly when the event read immediately after it
/// — the next `stream_position`, since `stream` is the complete capped
/// read in position order — is an `ArtifactRejected` on the provenance
/// axis **and** carries the disproof's `correlation_id`:
///
/// - **both halves are required**, and either failing reads as unpaired.
///   An adjacent provenance rejection with a different id is exactly the
///   shape the correlation half exists to exclude, and a same-id rejection
///   further along the stream is the shape the adjacency half excludes;
/// - **an `ArtifactRejected` on any other axis never pairs**, whatever
///   its position or id;
/// - **one companion covers one disproof.** It is per disproof, never
///   stream-wide: "some `ArtifactRejected{Provenance}` exists" admits a
///   stream whose first disproof was paired and waived and whose later
///   one was never recorded at all.
///
/// It is not a proof that the two were one append, and nothing on the
/// read path could be: the store exposes no append boundary to a reader,
/// the port's correlation id is one batch-level id with no uniqueness per
/// append (it is server-generated, which is about where it comes from —
/// bulk curation reuses one id across several per-artifact appends), and
/// the adapter writes it onto every event of the batch. Two adjacent
/// appends sharing an id are indistinguishable from one. The rule is an
/// accepted heuristic resting on a **census**: the one production
/// `ProvenanceRejected` construction writes its companion next in the
/// same batch, and the one production `RejectionReason::Provenance`
/// construction is that companion — so an unpaired disproof and a lone
/// provenance rejection are each stored history only, and the shape that
/// defeats the rule needs both, adjacent and sharing an id. A future
/// writer of a bare `ArtifactRejected{Provenance}` widens that residual.
///
/// Ambiguity resolves to **unpaired**, and unpaired refuses: a false
/// refusal costs an operator a repairable artifact and is visible, while
/// a false pairing lets the repair move a disproven artifact toward
/// release.
fn unpaired_positive_disproof(stream: &[PersistedEvent]) -> Option<(u64, ProvenanceRejectReason)> {
    stream.iter().enumerate().find_map(|(index, persisted)| {
        let DomainEvent::ProvenanceRejected(rejected) = &persisted.event else {
            return None;
        };
        if rejected.reason == ProvenanceRejectReason::Unsigned {
            return None;
        }
        let paired = stream
            .get(index + 1)
            .is_some_and(|next| is_provenance_companion_of(persisted, next));
        (!paired).then_some((persisted.stream_position, rejected.reason))
    })
}

/// Is `next` — the event read immediately after `disproof` — its
/// companion? See [`unpaired_positive_disproof`] for why both observations
/// are required and what they cannot prove.
fn is_provenance_companion_of(disproof: &PersistedEvent, next: &PersistedEvent) -> bool {
    next.correlation_id == disproof.correlation_id
        && matches!(
            &next.event,
            DomainEvent::ArtifactRejected(rejected)
                if rejected.rejected_by == RejectionReason::Provenance
        )
}

/// Resolve conjunct 3 over a stream the caller already holds: does this
/// artifact's provenance evidence establish that its `Rejected` status
/// records a verdict that was never entitled to be terminal?
///
/// The two accepting arms are the module docs' disjunction. The order is
/// load-bearing in every direction:
///
/// - **An unpaired positive disproof is looked for first** and outranks
///   everything, a verification included
///   ([`ProvenanceRejectionEvidence::UnpairedDisproof`]). Testing the
///   verification first is what let a pre-D6 disproof answer
///   `Contradicted`: it carries its `ProvenanceRejected` alone, so the
///   fold has nothing in force for it, and a verification anywhere on
///   the stream would then return the row to `Quarantined` for a sweep
///   that reads the same verification as `Cleared`.
/// - **The contradiction is tested next**, through
///   [`provenance_clearance_from`] so this path cannot drift from the
///   release gate's own reading of `Cleared`. Reached with every disproof
///   paired, a stream carrying a verification and a disproof whose
///   rejection is no longer in force — case 4, a curator's waive — is
///   admitted here.
/// - **A positive disproof then wins over an `Unsigned`.** The scan
///   returns on the first non-`Unsigned` reason rather than accumulating,
///   which is what makes "`Unsigned` and nothing else" the condition:
///   an `Unsigned` followed by a later disproof is a disproven artifact,
///   not a misrejected one.
///
/// Binding the reason rather than enumerating it is deliberate here, and
/// is the fail-closed direction: [`ProvenanceRejectReason`]'s own
/// contract is that every variant is a positive disproof, with
/// `Unsigned` the single exception ADR 0039 D1 carved out of it. A future
/// variant is therefore a disproof by construction, and classifying it
/// as one refuses the repair.
fn provenance_rejection_evidence(stream: &[PersistedEvent]) -> ProvenanceRejectionEvidence {
    if let Some((_, reason)) = unpaired_positive_disproof(stream) {
        return ProvenanceRejectionEvidence::UnpairedDisproof(reason);
    }

    if provenance_clearance_from(stream, ProvenanceMode::Required) == ProvenanceClearance::Cleared {
        return ProvenanceRejectionEvidence::Contradicted;
    }

    // No verification on the stream, so the rejection's own reason is the
    // only thing left that can disprove its terminality.
    let mut unsigned_seen = false;
    for persisted in stream {
        if let DomainEvent::ProvenanceRejected(rejected) = &persisted.event {
            match rejected.reason {
                ProvenanceRejectReason::Unsigned => unsigned_seen = true,
                disproof => return ProvenanceRejectionEvidence::Disproved(disproof),
            }
        }
    }

    if unsigned_seen {
        ProvenanceRejectionEvidence::NeverTerminal
    } else {
        ProvenanceRejectionEvidence::NoVerdict
    }
}

/// See the module docs.
pub struct ProvenanceMisrejectionRepairUseCase {
    events: Arc<dyn EventStore>,
    artifacts: Arc<dyn ArtifactRepository>,
    lifecycle: Arc<dyn ArtifactLifecyclePort>,
    curation_queue: Arc<dyn CurationQueueRepository>,
    /// The one place a re-entry's quarantine anchor is assembled. The
    /// repair returns the artifact to `Quarantined`, so it takes a hold,
    /// and the anchor that hold begins at is the artifact's own age
    /// evidence rather than anything this pass knows (ADR 0054).
    anchor_resolver: Arc<QuarantineAnchorResolver>,
}

impl ProvenanceMisrejectionRepairUseCase {
    pub fn new(
        events: Arc<EventStorePublisher>,
        artifacts: Arc<dyn ArtifactRepository>,
        lifecycle: Arc<dyn ArtifactLifecyclePort>,
        curation_queue: Arc<dyn CurationQueueRepository>,
        anchor_resolver: Arc<QuarantineAnchorResolver>,
    ) -> Self {
        Self {
            events,
            artifacts,
            lifecycle,
            curation_queue,
            anchor_resolver,
        }
    }

    /// Scan the `Rejected` population for artifacts in D6's illegal state
    /// whose stream contradicts the rejection, and (unless
    /// [`RepairRequest::dry_run`]) return each to `Quarantined`.
    #[tracing::instrument(skip(self), fields(actor_id = %actor.user_id))]
    pub async fn run(&self, request: RepairRequest, actor: ApiActor) -> AppResult<RepairReport> {
        let limit = request.limit.clamp(1, MAX_SCAN_LIMIT);
        let candidates = self
            .curation_queue
            .list_queue(CurationQueueFilter {
                repository_id: request.repository_id,
                artifact_id: request.artifact_id,
                status: Some(QuarantineStatus::Rejected),
                // Deliberately unfiltered. The discriminator the queue
                // projects is the reason of the artifact's **latest
                // recorded** `ArtifactRejected` — a historical fact, not
                // what is in force — so a repairable row can carry any
                // kind: none at all (nothing was ever recorded), or
                // `provenance` and any other axis a competent authority
                // has since lifted. Filtering on it, null-only or
                // otherwise, would drop exactly that second population,
                // and would be a second place the predicate lives. The
                // listing supplies candidates; the stream decides.
                rejection_reason_kind: None,
                limit,
            })
            .await?;

        let scan_cap_hit = candidates.len() as u32 >= limit;
        if scan_cap_hit {
            // Narrowing is what reaches the rest, not repetition. The
            // listing is `ORDER BY created_at DESC LIMIT n` with no
            // cursor, so an identical re-run returns the identical newest
            // n rows for as long as the population is unchanged — and a
            // dry run changes nothing by construction.
            tracing::warn!(
                limit,
                "provenance-misrejection repair filled its scan limit — there may be \
                 further Rejected artifacts beyond it. The scan has no cursor, so \
                 re-running the same request returns the same rows; narrow it by \
                 repository or by artifact to reach the rest"
            );
        }

        let mut report = RepairReport {
            dry_run: request.dry_run,
            scanned: candidates.len(),
            scan_cap_hit,
            affected: Vec::new(),
            failed: Vec::new(),
        };

        for entry in candidates {
            let artifact_id = entry.artifact_id;
            match self.repair_one(artifact_id, request.dry_run, &actor).await {
                Ok(true) => report.affected.push(AffectedArtifact {
                    artifact_id,
                    repository_id: entry.repository_id,
                    repository_key: entry.repository_key,
                    package_name: entry.package_name,
                    version: entry.version,
                }),
                // The predicate did not match — the overwhelmingly common
                // case (every genuinely rejected artifact). Not a
                // failure, and deliberately not logged per row.
                Ok(false) => {}
                Err(e) => report.failed.push((artifact_id, e.to_string())),
            }
        }

        tracing::info!(
            actor_id = %actor.user_id,
            dry_run = request.dry_run,
            scanned = report.scanned,
            affected = report.affected.len(),
            failed = report.failed.len(),
            scan_cap_hit = report.scan_cap_hit,
            "provenance-misrejection repair completed"
        );
        Ok(report)
    }

    /// Evaluate the predicate for one artifact and, on a match and a
    /// non-dry run, commit the repair. `Ok(true)` means "matched";
    /// `Ok(false)` means "not in the illegal state, left alone".
    async fn repair_one(
        &self,
        artifact_id: Uuid,
        dry_run: bool,
        actor: &ApiActor,
    ) -> AppResult<bool> {
        // The artifact, its stream and the version the repair's append
        // will carry — one observation. Both conjuncts below are decided
        // from that stream; a version read after them would already
        // contain whatever committed in between, so the repair would not
        // conflict with it.
        let mut paired = ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Tolerate,
        )
        .await?;

        // Conjunct 1. Checked here, not left to the domain guard, so that
        // "this artifact is not in the illegal state" is one uniform
        // answer across all three conjuncts rather than a refusal for two
        // of them and an error for the third. The domain's source-state
        // guard stays as defence-in-depth and, reached through this path,
        // can no longer fire.
        if paired.artifact().quarantine_status != QuarantineStatus::Rejected {
            return Ok(false);
        }

        let persisted = paired.evidence()?;

        // Conjunct 2 — cheap and highly selective, so it runs first and
        // short-circuits the clearance check for every genuine rejection.
        // Read off the pairing's one fold, the same value both domain
        // calls below receive, so the preflight and the transition cannot
        // disagree about what is in force. A rejection lifted since it was
        // recorded is not in force and continues; a live one on any axis,
        // and a legacy corruption tombstone, stop here.
        let condemnations = paired.condemnations()?.clone();
        if condemnations.any_in_force() {
            return Ok(false);
        }

        // Conjunct 3 — a disjunction of two proofs, behind the
        // companion-less refusal. See the module docs for both arms, and
        // on why `Required` is passed literally rather than resolved from
        // the repository's policy.
        let provenance = provenance_rejection_evidence(persisted);
        if let ProvenanceRejectionEvidence::UnpairedDisproof(reason) = provenance {
            // The one per-row line this pass writes for a refusal. A
            // non-matching row is otherwise silent (every genuinely
            // rejected artifact is one), but an operator who narrowed a
            // dry run to this artifact sees only its absence from
            // `affected`, and this is the reason behind that absence.
            let position = unpaired_positive_disproof(persisted).map(|(position, _)| position);
            tracing::info!(
                artifact_id = %artifact_id,
                disproof_position = ?position,
                reason = ?reason,
                "provenance-misrejection repair left an artifact alone: its stream carries \
                 a positive provenance disproof with no ArtifactRejected{{Provenance}} \
                 companion of its own, so no rejection was ever recorded for it and nothing \
                 lifted it, whatever verification the stream carries. The pairing is an \
                 observation, not a proof of one append: a companion is the next event on \
                 the stream carrying the disproof's correlation id, and either observation \
                 failing reads as unpaired"
            );
        }
        if !provenance.disproves_terminality() {
            return Ok(false);
        }

        // The anchor the repair's hold begins at — the artifact's own age
        // evidence, assembled in the one place every hold path assembles
        // it. Resolved before the dry-run branch so the probe below asks
        // the domain the same question the real run asks: a dry run that
        // reports a set the real run would refuse is worse than no
        // report, and the derivation is read-only.
        let derived = self
            .anchor_resolver
            .derive_for_re_entry(paired.artifact())
            .await;

        if dry_run {
            // `repair_provenance_misrejection` takes `&mut self`, so this
            // runs against a throwaway clone and the loaded artifact is
            // discarded either way.
            let mut probe = paired.artifact().clone();
            probe.repair_provenance_misrejection(&condemnations, provenance, derived)?;
            return Ok(true);
        }

        let stream_id = paired.stream_id().clone();
        let expected_version = paired.expected_version();
        // `ArtifactReEvaluated` plus the `ArtifactQuarantined` companion
        // — two events. Repeatable: the repair returns the artifact to
        // `Quarantined`, from where the illegal state it corrects is
        // reachable again, and the admin verb driving it has no
        // per-artifact bound.
        refuse_append_past_cap(&stream_id, paired.stream_len(), 2)?;
        let previous_status = paired.artifact().quarantine_status;
        let quarantined = paired
            .artifact_mut()
            .repair_provenance_misrejection(&condemnations, provenance, derived)
            .map_err(AppError::Domain)?;
        let new_status = paired.artifact().quarantine_status;
        let artifact = paired.into_artifact();

        let re_evaluated = ArtifactReEvaluated {
            artifact_id,
            // No policy was consulted — the repair is a structural
            // correction, not a re-derivation of a policy verdict.
            policy_id: NO_POLICY,
            trigger: ReEvaluationTrigger::ProvenanceMisrejectionRepair,
            previous_status,
            new_status,
        };
        let score_delta =
            RepoSecurityScoreProjector::compute_re_evaluated_delta(previous_status, new_status);
        let correlation_id = Uuid::new_v4();

        self.lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![
                        EventToAppend::new(DomainEvent::ArtifactReEvaluated(re_evaluated)),
                        EventToAppend::new(DomainEvent::ArtifactQuarantined(quarantined)),
                    ],
                    correlation_id,
                    causation_id: None,
                    actor: Actor::Api(actor.clone()),
                },
                None,
                Some((artifact.repository_id, score_delta)),
            )
            .await
            .map_err(AppError::Domain)?;

        tracing::info!(
            artifact_id = %artifact_id,
            actor_id = %actor.user_id,
            correlation_id = %correlation_id,
            evidence = ?provenance,
            "repaired a provenance misrejection: Rejected with no condemnation in force on \
             its paired stream, and provenance evidence satisfying the repair — returned to \
             Quarantined for the ordinary release sweep"
        );
        Ok(true)
    }
}

#[cfg(test)]
#[path = "provenance_misrejection_repair_tests.rs"]
mod tests;
