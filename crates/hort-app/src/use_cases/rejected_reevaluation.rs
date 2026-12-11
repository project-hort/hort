//! Shared "derive the verdict from the paired evidence" path for a
//! `Rejected` artifact re-evaluation over stored findings under a
//! resolved scan policy.
//!
//! Used by both the loosen direction of the policy-mutation population
//! pass ([`PolicyUseCase::re_evaluate_one_rejected`](crate::use_cases::policy_use_case))
//! and the curator-invoked single-artifact endpoint
//! ([`CurationUseCase::reevaluate`](crate::use_cases::curation_use_case)).
//! Both callers read identical evidence and delegate to the same pure
//! domain derivation
//! ([`hort_domain::policy::decide_rejected_transition`]); this module is
//! the single source of that derivation block so the two call sites
//! cannot drift.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use hort_domain::entities::artifact::ProvenanceClearance;
use hort_domain::entities::condemnations::CondemnationsInForce;
use hort_domain::entities::scan_policy::{ExclusionProjection, ScanPolicyProjection};
use hort_domain::policy::{
    decide_rejected_transition, effective_quarantine_deadline, DefaultPolicy, ReEvaluationOutcome,
};
use hort_domain::ports::storage::StoragePort;
use hort_domain::types::CompositionRole;

use crate::error::AppResult;
use crate::use_cases::release_clearance::provenance_clearance_from;
use crate::use_cases::{scan_history, ArtifactAtVersion};

/// Outcome of [`derive_rejected_outcome`] — either a determined verdict
/// or the reason a verdict could not be derived (both are terminal,
/// non-error results: the artifact stays `Rejected` untouched).
pub(crate) enum RejectedDerivation {
    /// The rejections in force on the artifact are not all scan-clearable,
    /// or nothing is in force (ADR 0041 invariant #6(a)): a scan
    /// re-judgement does not apply to an artifact with a provenance-,
    /// curation-, admin- or corruption-rejection in force, whatever landed
    /// after it. Decided by
    /// [`CondemnationsInForce::check_re_judgement`], the same answer
    /// `Artifact::re_evaluate` gives. No scan evidence is consulted.
    Ineligible { condemnations: CondemnationsInForce },
    /// No `ScanCompleted` event exists on the artifact's stream — there
    /// is no scan evidence to recompute a verdict from.
    NoScanCompleted,
    /// A verdict was derived from stored evidence. `quarantine_deadline`
    /// is the **computed** deadline (never the bare anchor) the caller
    /// must hydrate onto the artifact before invoking
    /// [`Artifact::re_evaluate`](hort_domain::entities::artifact::Artifact::re_evaluate)
    /// so the two decisions agree on boundary semantics; `condemnations`
    /// is the evidence the caller must hand that call — the rejections in
    /// force, folded once from the paired stream the eligibility above was
    /// decided on, so the entity's guard and this derivation read one
    /// value rather than two derivations that could disagree.
    Determined {
        outcome: ReEvaluationOutcome,
        quarantine_deadline: Option<DateTime<Utc>>,
        condemnations: CondemnationsInForce,
        /// The provenance leg of the cross-axis release conjunction
        /// (ADR 0041 invariant #6), resolved from the same evidence as
        /// the verdict.
        ///
        /// Returned from here rather than resolved by the caller
        /// afterwards for two reasons. It is the same answer for both
        /// callers off the same stream, so computing it twice is the
        /// drift risk [`provenance_clearance_from`] exists to remove;
        /// and the caller would have to ask the pairing for the evidence
        /// a second time, which can only fail in a way this function has
        /// already ruled out — an unreachable error arm nobody can test.
        ///
        /// Only the release arm consults it. Computing it on every arm
        /// costs a pure scan of a slice already in hand.
        provenance: ProvenanceClearance,
    },
}

/// Derive a `Rejected` artifact's re-evaluation verdict from the evidence
/// its pairing already observed. See module docs — this is the single
/// derive path shared by every `Rejected`-artifact re-evaluation caller.
///
/// Every answer comes out of `paired`: the rejection reason, the latest
/// scan summary and the per-finding blob hash all come from the one
/// stream read that also fixed the `ExpectedVersion` the caller's append
/// will carry. That is what makes a verdict committed since the pairing
/// fail that append rather than be overwritten by this derivation — see
/// [`ArtifactAtVersion`]'s contract.
///
/// `role` is the part the artifact plays in a composition, as its own
/// format's composite capability answers it, resolved by the caller
/// through
/// [`composition_role_of`](crate::use_cases::scan_kind_resolution::composition_role_of)
/// — the role half of ADR 0064 D2's line.
///
/// `Err` only when the paired stream breached the event cap, so the
/// evidence cannot be read to its tail and no verdict may be derived
/// from the prefix.
pub(crate) async fn derive_rejected_outcome(
    paired: &ArtifactAtVersion,
    storage: &Arc<dyn StoragePort>,
    policy: Option<&ScanPolicyProjection>,
    exclusions: &[ExclusionProjection],
    role: CompositionRole,
    now: DateTime<Utc>,
) -> AppResult<RejectedDerivation> {
    let artifact = paired.artifact();
    let stream = paired.evidence()?;

    // The pairing's own fold — the value its row check read, when the
    // pairing was taken with one — not a second fold of the same stream.
    let condemnations = paired.condemnations()?.clone();
    if condemnations.check_re_judgement().is_err() {
        return Ok(RejectedDerivation::Ineligible { condemnations });
    }

    let Some(last_snapshot) = scan_history::last_scan_completed(stream) else {
        return Ok(RejectedDerivation::NoScanCompleted);
    };

    // Per-finding rows when the blob resolved whole; otherwise the
    // recorded aggregate, which `decide_rejected_transition` walks as-is.
    //
    // The three kinds of unusable finding list collapse to one answer
    // **here and only here**, and the `ScanCompleted` invariants are
    // what make that sound: a scan that recorded no blob has
    // `finding_count == 0`, and the event's validator requires
    // `finding_count` to equal the sum of the severity counts — so a
    // genuine absence reaches the domain as an all-zero summary that
    // walks to clean, while an unreadable or truncated blob reaches it
    // with the counts its scan actually recorded, which are of the
    // complete set in both cases. The summary distinguishes them, so
    // this caller does not have to. The tighten direction has no such
    // summary in its verdict input and must branch on the variant
    // itself.
    //
    // A truncated blob belongs on this arm rather than on the
    // per-finding one precisely because this is the **loosen**
    // direction: the per-finding arm exists so an exclusion can clear
    // findings by CVE id, and over a subset it would clear the subset
    // and release an artifact whose dropped findings name CVEs no
    // exclusion was asked about.
    let evidence = scan_history::last_findings(stream, storage, artifact.id).await;
    let last_findings = match &evidence {
        scan_history::FindingsEvidence::Resolved(findings) => Some(findings.as_slice()),
        scan_history::FindingsEvidence::Absent
        | scan_history::FindingsEvidence::Unreadable { .. }
        | scan_history::FindingsEvidence::Truncated { .. } => None,
    };

    let quarantine_deadline = artifact.quarantine_window_start.map(|anchor| {
        let duration_secs = policy
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);
        effective_quarantine_deadline(anchor, chrono::Duration::seconds(duration_secs))
    });

    let outcome = decide_rejected_transition(
        artifact,
        role,
        &last_snapshot.summary,
        last_findings,
        policy,
        exclusions,
        quarantine_deadline,
        now,
    );

    Ok(RejectedDerivation::Determined {
        outcome,
        quarantine_deadline,
        condemnations,
        provenance: provenance_clearance_from(
            stream,
            policy.map(|p| p.provenance_mode).unwrap_or_default(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::test_support::{
        persisted_artifact_rejected, persisted_scan_completed, sample_artifact, MockEventStore,
        MockStoragePort,
    };
    use crate::use_cases::{OverCapStream, RowExpectation};
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::scan_policy::{
        NegligibleAction, ProvenanceMode, ScanEnforcement, SeverityThreshold,
    };
    use hort_domain::events::{PolicyScope, RejectionReason, StreamId};
    use uuid::Uuid;

    async fn clean_rejection_at(
        anchor: Option<DateTime<Utc>>,
        policy: Option<&ScanPolicyProjection>,
        now: DateTime<Utc>,
    ) -> (ReEvaluationOutcome, Option<DateTime<Utc>>) {
        let mut artifact = sample_artifact(QuarantineStatus::Rejected);
        artifact.quarantine_window_start = anchor;
        let events = MockEventStore::new();
        events.set_stream(
            &StreamId::artifact(artifact.id),
            vec![
                persisted_scan_completed(artifact.id, 0, 0),
                persisted_artifact_rejected(artifact.id, RejectionReason::Scanner, 1),
            ],
        );
        // Unchecked: the derivation is under test, over a row and stream
        // this test seeded together.
        let paired = ArtifactAtVersion::pair(
            &events,
            artifact,
            OverCapStream::Refuse,
            RowExpectation::Unchecked,
        )
        .await
        .expect("pair clean scan and rejection");
        let storage: Arc<dyn StoragePort> = Arc::new(MockStoragePort::new());
        match derive_rejected_outcome(
            &paired,
            &storage,
            policy,
            &[],
            CompositionRole::Neither,
            now,
        )
        .await
        .expect("derive clean rejection")
        {
            RejectedDerivation::Determined {
                outcome,
                quarantine_deadline,
                ..
            } => (outcome, quarantine_deadline),
            _ => panic!("clean scan and scan rejection must yield a verdict"),
        }
    }

    fn policy(duration_secs: i64) -> ScanPolicyProjection {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("fixed timestamp");
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: "test-policy".into(),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: duration_secs,
            require_approval: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".into()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: None,
            license_policy: serde_json::json!({}),
            archived: false,
            scan_backends: vec!["trivy".into()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version: 0,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn no_policy_uses_default_window_for_rejected_reevaluation() {
        let anchor = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("fixed timestamp");
        let deadline =
            anchor + chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());
        assert_eq!(
            clean_rejection_at(Some(anchor), None, deadline - chrono::Duration::seconds(1)).await,
            (ReEvaluationOutcome::ResetToQuarantined, Some(deadline))
        );
        assert_eq!(
            clean_rejection_at(Some(anchor), None, deadline).await,
            (ReEvaluationOutcome::ResetToReleased, Some(deadline))
        );
        assert_eq!(
            clean_rejection_at(Some(anchor), None, deadline + chrono::Duration::seconds(1)).await,
            (ReEvaluationOutcome::ResetToReleased, Some(deadline))
        );
    }

    #[tokio::test]
    async fn missing_anchor_still_has_no_deadline() {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("fixed timestamp");
        assert_eq!(
            clean_rejection_at(None, None, now).await,
            (ReEvaluationOutcome::ResetToReleased, None)
        );
    }

    #[tokio::test]
    async fn explicit_policy_duration_and_zero_override_default_window() {
        let anchor = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("fixed timestamp");
        let now = anchor + chrono::Duration::hours(1);
        let two_hours = anchor + chrono::Duration::hours(2);
        assert_eq!(
            clean_rejection_at(Some(anchor), Some(&policy(7_200)), now).await,
            (ReEvaluationOutcome::ResetToQuarantined, Some(two_hours))
        );
        assert_eq!(
            clean_rejection_at(Some(anchor), Some(&policy(0)), now).await,
            (ReEvaluationOutcome::ResetToReleased, Some(anchor))
        );
    }

    /// A scan-axis rejection landing over one that is not scan-clearable
    /// does not make the artifact re-judgeable: the derivation reads every
    /// rejection in force, not the latest, so a clean scan cannot carry a
    /// corruption tombstone — or an admin rejection, or a provenance or
    /// curator one — back into the hold or out of it.
    #[tokio::test]
    async fn a_scan_rejection_over_another_axis_is_ineligible() {
        for first in [
            RejectionReason::Corruption,
            RejectionReason::Admin,
            RejectionReason::Provenance,
            RejectionReason::Curator {
                curator_id: Uuid::from_u128(0xB10C),
            },
        ] {
            let artifact = sample_artifact(QuarantineStatus::Rejected);
            let events = MockEventStore::new();
            events.set_stream(
                &StreamId::artifact(artifact.id),
                vec![
                    persisted_artifact_rejected(artifact.id, first.clone(), 0),
                    persisted_scan_completed(artifact.id, 0, 1),
                    persisted_artifact_rejected(artifact.id, RejectionReason::Scanner, 2),
                ],
            );
            // Unchecked: the derivation is under test, over a row and
            // stream this test seeded together.
            let paired = ArtifactAtVersion::pair(
                &events,
                artifact,
                OverCapStream::Refuse,
                RowExpectation::Unchecked,
            )
            .await
            .expect("pair");
            let storage: Arc<dyn StoragePort> = Arc::new(MockStoragePort::new());
            let derived = derive_rejected_outcome(
                &paired,
                &storage,
                None,
                &[],
                CompositionRole::Neither,
                Utc::now(),
            )
            .await
            .expect("derive");
            let RejectedDerivation::Ineligible { condemnations } = derived else {
                panic!("{first:?} under a scanner rejection must be ineligible, got a verdict");
            };
            assert_eq!(
                condemnations.in_force(),
                &[first.clone(), RejectionReason::Scanner][..],
                "{first:?}"
            );
        }
    }
}
