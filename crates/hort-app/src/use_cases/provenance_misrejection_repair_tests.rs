//! Tests for [`ProvenanceMisrejectionRepairUseCase`].
//!
//! The negative tests are the important ones and are written first-class:
//! a repair that can reach a real rejection is worse than no repair, so
//! every shape that *looks* repairable but is not gets its own test
//! naming what it proves.
//!
//! Every fixture drives the **real** listing → predicate → domain →
//! lifecycle path; only the ports are mocked. The queue mock applies no
//! filtering of its own, so a test can hand the use case rows the real
//! listing would never produce (e.g. a `Released` artifact) and prove the
//! decision does not lean on the listing.

use super::*;
use crate::use_cases::STREAM_EVENT_CAP;

use chrono::{DateTime, Duration, Utc};
use hort_domain::entities::artifact::Artifact;
use hort_domain::entities::condemnations::CondemnationsInForce;
use hort_domain::entities::scan_policy::{
    NegligibleAction, ScanEnforcement, ScanPolicyProjection, SeverityThreshold,
};
use hort_domain::error::DomainError;
use hort_domain::events::PolicyScope;
use hort_domain::events::{
    ArtifactQuarantined, PersistedEvent, ProvenanceRejected, ProvenanceVerified, RejectionReason,
    StreamId,
};
use hort_domain::policy::DefaultPolicy;
use hort_domain::ports::curation_queue_repository::CurationQueueEntry;
use hort_domain::ports::provenance::{ProvenanceRejectReason, SignerIdentity};
use hort_domain::types::ContentHash;

use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::quarantine_use_case::QuarantineUseCase;
use crate::use_cases::test_support::MockRepositoryUpstreamMappingRepository;
use crate::use_cases::test_support::{
    api_actor, persisted_artifact_batches, persisted_artifact_rejected, persisted_scan_completed,
    queue_entry_for, sample_artifact, MockArtifactLifecycle, MockArtifactRepository,
    MockContentReferenceIndex, MockCurationQueueRepository, MockEventStore, MockJobsRepository,
    MockPolicyProjectionRepository, MockRepositoryRepository, MockStoragePort,
};

const VALID_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

struct Fixture {
    uc: ProvenanceMisrejectionRepairUseCase,
    events: Arc<MockEventStore>,
    artifacts: Arc<MockArtifactRepository>,
    lifecycle: Arc<MockArtifactLifecycle>,
    queue: Arc<MockCurationQueueRepository>,
}

fn build() -> Fixture {
    let events = Arc::new(MockEventStore::new());
    let artifacts = Arc::new(MockArtifactRepository::new());
    let lifecycle = Arc::new(MockArtifactLifecycle::new(
        artifacts.clone(),
        events.clone(),
    ));
    let queue = Arc::new(MockCurationQueueRepository::new());
    let uc = ProvenanceMisrejectionRepairUseCase::new(
        crate::event_store_publisher::wrap_for_test(events.clone()),
        artifacts.clone(),
        lifecycle.clone(),
        queue.clone(),
        // The fixture's OWN artifact repository, so the age-evidence read
        // the repair's anchor derivation makes sees the rows the test
        // wrote rather than an empty store.
        Arc::new(QuarantineAnchorResolver::new(
            artifacts.clone(),
            Arc::new(MockContentReferenceIndex::new()),
            Arc::new(MockPolicyProjectionRepository::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    );
    Fixture {
        uc,
        events,
        artifacts,
        lifecycle,
        queue,
    }
}

// ---------------------------------------------------------------------------
// Stream-event builders
// ---------------------------------------------------------------------------

fn persisted(artifact_id: Uuid, position: u64, event: DomainEvent) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: StreamId::artifact(artifact_id),
        stream_position: position,
        global_position: position,
        event,
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: hort_domain::events::system_actor(),
        event_version: 1,
        stored_at: Utc::now(),
    }
}

fn quarantined(artifact_id: Uuid, position: u64, anchor: DateTime<Utc>) -> PersistedEvent {
    persisted(
        artifact_id,
        position,
        DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
            artifact_id,
            quarantine_window_start: anchor,
        }),
    )
}

fn verified(artifact_id: Uuid, position: u64) -> PersistedEvent {
    persisted(
        artifact_id,
        position,
        DomainEvent::ProvenanceVerified(ProvenanceVerified {
            artifact_id,
            content_hash: VALID_SHA256.parse::<ContentHash>().unwrap(),
            backend: "cosign".into(),
            signer: SignerIdentity {
                issuer: "https://token.actions.githubusercontent.com".into(),
                san: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
                    .into(),
            },
            predicate_type: None,
            cascaded_from: None,
        }),
    )
}

/// A `ProvenanceRejected` carrying `reason`. The reason is a parameter
/// because conjunct 3's second arm keys on exactly it: `Unsigned` is the
/// one verdict ADR 0039 D1 forbids from being terminal, every other
/// reason is a positive disproof that may be.
fn provenance_rejected(
    artifact_id: Uuid,
    position: u64,
    reason: ProvenanceRejectReason,
) -> PersistedEvent {
    persisted(
        artifact_id,
        position,
        DomainEvent::ProvenanceRejected(ProvenanceRejected {
            artifact_id,
            content_hash: VALID_SHA256.parse::<ContentHash>().unwrap(),
            backend: "cosign".into(),
            reason,
        }),
    )
}

/// The `backend = "(policy)"` shape the pre-D1 `Required`-mode policy
/// mapping wrote: an `Unsigned` rejection that no verifier produced, with
/// no `ArtifactRejected` companion because the provenance axis did not
/// append one yet. This is the stranded population's actual stream.
fn policy_unsigned_rejected(artifact_id: Uuid, position: u64) -> PersistedEvent {
    persisted(
        artifact_id,
        position,
        DomainEvent::ProvenanceRejected(ProvenanceRejected {
            artifact_id,
            content_hash: VALID_SHA256.parse::<ContentHash>().unwrap(),
            backend: "(policy)".into(),
            reason: ProvenanceRejectReason::Unsigned,
        }),
    )
}

// ---------------------------------------------------------------------------
// Batch builders — for streams whose fixtures depend on which events were
// one write
// ---------------------------------------------------------------------------
//
// The `persisted` builder above mints a fresh correlation id per event, so
// every event it builds is its own append. That is right for independent
// writes and wrong for a producer's batch: the repair recognises a
// disproof's companion as the next event carrying the disproof's
// correlation id, so a pair built event-by-event reads as **unpaired**, and
// a refusal test seeded that way would go green for the wrong reason. The
// builders below return `DomainEvent`s; a fixture groups them into appends
// and seeds them through `persisted_artifact_batches`, which lays each
// batch down the way the adapter writes one — consecutive positions, one
// correlation id, every event validated.

fn quarantined_event(artifact_id: Uuid, anchor: DateTime<Utc>) -> DomainEvent {
    quarantined(artifact_id, 0, anchor).event
}

fn verified_event(artifact_id: Uuid) -> DomainEvent {
    verified(artifact_id, 0).event
}

fn clean_scan_event(artifact_id: Uuid) -> DomainEvent {
    persisted_scan_completed(artifact_id, 0, 0).event
}

/// A `ProvenanceRejected` with `reason` and nothing beside it — the shape a
/// pre-D6 disproof left on its stream.
fn disproof_event(artifact_id: Uuid, reason: ProvenanceRejectReason) -> DomainEvent {
    provenance_rejected(artifact_id, 0, reason).event
}

fn unsigned_event(artifact_id: Uuid) -> DomainEvent {
    policy_unsigned_rejected(artifact_id, 0).event
}

/// An `ArtifactRejected` on `axis`, on its own.
fn rejection_event(artifact_id: Uuid, axis: RejectionReason) -> DomainEvent {
    persisted_artifact_rejected(artifact_id, axis, 0).event
}

/// A curator's waive — the release that lifts every reason it reaches,
/// the provenance axis included.
fn curator_waive_event(artifact_id: Uuid) -> DomainEvent {
    DomainEvent::ArtifactReleased(hort_domain::events::ArtifactReleased {
        artifact_id,
        released_by: hort_domain::events::ReleaseReason::Curator,
        released_by_user_id: Some(Uuid::from_u128(0xC0_2A)),
        justification: Some("reviewed against the publisher's release page".into()),
    })
}

/// **The pair the one production writer returns for a positive disproof**
/// — `Artifact::complete_provenance`'s `Rejected` arm, called, not
/// re-typed — as one batch. Seeded as one append it is a genuine pair; a
/// fixture that needs anything else (an unpaired disproof, a lone or
/// impostor companion) builds it from the single-event builders and says
/// so.
fn disproof_pair(artifact_id: Uuid, reason: ProvenanceRejectReason) -> Vec<DomainEvent> {
    use hort_domain::ports::provenance::ProvenanceVerdict;
    let mut artifact = sample_artifact(QuarantineStatus::Quarantined);
    artifact.id = artifact_id;
    let produced = artifact
        .complete_provenance(ProvenanceVerdict::rejected(reason), "cosign")
        .expect("a held artifact takes a disproof");
    assert!(
        matches!(
            produced.as_slice(),
            [
                DomainEvent::ProvenanceRejected(_),
                DomainEvent::ArtifactRejected(_)
            ]
        ),
        "premise: the producer writes the disproof and then its companion"
    );
    produced
}

// ---------------------------------------------------------------------------
// Seeding
// ---------------------------------------------------------------------------

/// Seed one artifact (repository row + stream) and return it together
/// with the curation-queue row the listing would produce for it. The
/// caller decides which rows reach the use case via
/// [`MockCurationQueueRepository::set_entries`].
///
/// `stream` receives `(artifact_id, anchor)`; the anchor is two hours in
/// the past, matching the historical population (long past its
/// observation deadline).
fn seed(
    f: &Fixture,
    status: QuarantineStatus,
    stream: impl FnOnce(Uuid, DateTime<Utc>) -> Vec<PersistedEvent>,
) -> (Artifact, CurationQueueEntry) {
    let mut artifact = sample_artifact(status);
    let anchor = Utc::now() - Duration::hours(2);
    artifact.quarantine_window_start = Some(anchor);
    // The pre-amendment provenance arm left the column `None` — that is
    // exactly why `re_evaluate` refuses these artifacts.
    artifact.rejection_reason = None;
    let id = artifact.id;
    f.artifacts.insert(artifact.clone());
    f.events
        .set_stream(&StreamId::artifact(id), stream(id, anchor));
    let entry = queue_entry_for(&artifact, "oci-hosted");
    (artifact, entry)
}

/// The exact three-conjunct state: `Rejected`, **no** `ArtifactRejected`
/// on the stream, and a `ProvenanceVerified` that contradicts the
/// rejection — the signature that landed a second after the verdict ran.
fn seed_stranded(f: &Fixture) -> (Artifact, CurationQueueEntry) {
    seed(f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
            verified(id, 2),
        ]
    })
}

/// The **second** stranded population: `Rejected`, no `ArtifactRejected`
/// on the stream, **no `ProvenanceVerified` and none ever coming**, and
/// one `ProvenanceRejected{Unsigned}` from the removed policy mapping.
/// The measured shape of the six rows a cosign signature's own
/// `application/vnd.oci.empty.v1+json` config left behind.
fn seed_never_terminal(f: &Fixture) -> (Artifact, CurationQueueEntry) {
    seed(f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
            policy_unsigned_rejected(id, 2),
        ]
    })
}

/// A policy projection repository holding one `provenance_mode:
/// required` policy scoped to `repository_id`.
///
/// Needed wherever a test asserts what the **sweep** does with a
/// repaired artifact: the sweep resolves the provenance leg from the
/// live policy, and an empty projection repository resolves to the
/// default `VerifyIfPresent` ⇒ `NotRequired`, which clears the timer arm
/// for any artifact at all. Only a `Required` repository asks the
/// question "is this artifact verified?", so only a `Required`
/// repository can show the hold.
///
/// `quarantine_duration_secs: 0` keeps the observation window elapsed on
/// the two-hour-old anchor [`seed`] uses, so the candidate is past its
/// deadline exactly as the real sweep's candidacy filter requires.
fn required_provenance_projections(repository_id: Uuid) -> Arc<MockPolicyProjectionRepository> {
    required_provenance_projections_with_window(repository_id, 0).0
}

/// [`required_provenance_projections`] with the observation window named
/// by the caller, and the projection handed back so a test can assert
/// the premise it rests on instead of inheriting it from this file's
/// choice of default.
fn required_provenance_projections_with_window(
    repository_id: Uuid,
    quarantine_duration_secs: i64,
) -> (Arc<MockPolicyProjectionRepository>, ScanPolicyProjection) {
    let policy = ScanPolicyProjection {
        policy_id: Uuid::new_v4(),
        name: format!("required-provenance-{}", Uuid::new_v4()),
        scope: PolicyScope::Repository(repository_id),
        severity_threshold: SeverityThreshold::Critical,
        quarantine_duration_secs,
        require_approval: false,
        provenance_mode: ProvenanceMode::Required,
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
    };
    let projections = Arc::new(MockPolicyProjectionRepository::new());
    projections.insert(policy.clone());
    (projections, policy)
}

/// The ordinary release sweep over the fixture's own ports, with
/// `projections` as the live policy. Its lifecycle writes back to the
/// fixture's artifact repository and event store, so the sweep reads the
/// real post-repair row and the real post-repair stream rather than a
/// re-seeded copy of them.
fn ordinary_sweep(
    f: &Fixture,
    projections: Arc<MockPolicyProjectionRepository>,
) -> QuarantineUseCase {
    QuarantineUseCase::new(
        f.artifacts.clone(),
        crate::event_store_publisher::wrap_for_test(f.events.clone()),
        Arc::new(MockArtifactLifecycle::new(
            f.artifacts.clone(),
            f.events.clone(),
        )),
        Arc::new(MockRepositoryRepository::new()),
        projections,
        Arc::new(MockContentReferenceIndex::new()),
        Arc::new(MockStoragePort::new()),
        Arc::new(MockJobsRepository::new()),
        Arc::new(QuarantineAnchorResolver::new(
            f.artifacts.clone(),
            Arc::new(MockContentReferenceIndex::new()),
            Arc::new(MockPolicyProjectionRepository::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    )
}

fn repair_request(dry_run: bool) -> RepairRequest {
    RepairRequest {
        dry_run,
        ..RepairRequest::default()
    }
}

// ---------------------------------------------------------------------------
// The positive path
// ---------------------------------------------------------------------------

/// The whole point of this path: an artifact in the exact three-conjunct
/// state is repaired, the repair is recorded as **events** (not a status
/// write), and the ordinary release sweep then releases it.
#[tokio::test]
async fn repairs_the_stranded_state_by_event_and_the_ordinary_sweep_then_releases_it() {
    let f = build();
    let (artifact, entry) = seed_stranded(&f);
    let anchor = artifact.quarantine_window_start.unwrap();
    f.queue.set_entries(vec![entry]);

    let report =
        f.uc.run(repair_request(false), api_actor())
            .await
            .expect("the repair must not itself error");

    assert!(!report.dry_run);
    assert_eq!(report.scanned, 1);
    assert_eq!(report.affected.len(), 1);
    assert_eq!(report.affected[0].artifact_id, artifact.id);
    assert_eq!(report.affected[0].repository_key, "oci-hosted");
    assert!(report.failed.is_empty());

    // The record is the event batch, not a status UPDATE: one atomic
    // commit carrying the audit event and the transition event.
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1, "exactly one transition committed");
    let (committed, append, _) = &transitions[0];
    assert_eq!(committed.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(committed.rejection_reason, None);
    assert_eq!(append.events.len(), 2);
    match &append.events[0].event {
        DomainEvent::ArtifactReEvaluated(e) => {
            assert_eq!(e.trigger, ReEvaluationTrigger::ProvenanceMisrejectionRepair);
            assert_eq!(e.previous_status, QuarantineStatus::Rejected);
            assert_eq!(e.new_status, QuarantineStatus::Quarantined);
            assert_eq!(e.policy_id, NO_POLICY, "no policy was consulted");
        }
        other => panic!("expected ArtifactReEvaluated first, got {other:?}"),
    }
    match &append.events[1].event {
        DomainEvent::ArtifactQuarantined(e) => {
            // Restored, not restarted — the sweep must see an
            // already-elapsed window.
            assert_eq!(e.quarantine_window_start, anchor);
        }
        other => panic!("expected ArtifactQuarantined second, got {other:?}"),
    }
    // The operator's identity rides the envelope, not a payload field.
    assert!(matches!(append.actor, Actor::Api(_)));

    // The score projection is told a Rejected artifact became
    // Quarantined, in the same commit.
    let deltas = f.lifecycle.score_deltas();
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].0, artifact.repository_id);
    assert_eq!(deltas[0].1.rejected_delta, -1);
    assert_eq!(deltas[0].1.quarantined_delta, 1);

    // --- and now the ordinary sweep takes over -------------------------
    //
    // `MockArtifactLifecycle` writes the repaired artifact back to the
    // artifact repo, so the sweep reads the real post-repair row. The
    // stream already carries the `ProvenanceVerified` the release gate
    // resolves `Cleared` from, plus the clean scan that is the ADR 0007
    // release authority.
    //
    // The repository is seeded `provenance_mode: required` so the
    // release genuinely comes from `Cleared`. Without the policy the
    // sweep resolves the default `VerifyIfPresent` ⇒ `NotRequired`,
    // which clears the timer arm for any artifact whatever its stream
    // says — so the `ProvenanceVerified` would be doing no work here and
    // this assertion would hold with it deleted. It is also what makes
    // this the exact contrast to the never-terminal arm's hold: same
    // repository mode, different provenance evidence, opposite outcome.
    let quarantine_uc = ordinary_sweep(&f, required_provenance_projections(artifact.repository_id));
    let summary = quarantine_uc
        .release_expired(vec![artifact.id])
        .await
        .expect("release_expired must not error");
    assert_eq!(
        summary.released,
        vec![artifact.id],
        "the repaired artifact must be released by the ordinary sweep — that is what \
         makes the repair an exit rather than a state change to nowhere"
    );
}

/// **The permissive strand.** A repaired artifact whose repository runs
/// `quarantineDuration: 0` is actually released. Permissive mode is a
/// supported posture — ADR 0007's time gate is collapsed, the
/// fail-closed scan gate is not — and the repair's exit hands the
/// artifact back to the ordinary sweep on its original anchor. For the
/// exit to be an exit, the two have to meet: a zero window is a window
/// of **zero length**, not an absent one, so the repaired artifact is
/// past its deadline from the moment the repair commits.
///
/// # Why three assertions and not one
///
/// `release_expired` never reads the window — expiry is the sweep's
/// *candidacy* signal and never a release authority (ADR 0007) — so
/// handing it an artifact id proves only that the release gates clear.
/// That assertion holds unchanged for an artifact the sweep could never
/// reach, which is exactly the shape of the failure this pins: while a
/// repository's resolved zero window was read as *no* window, such a
/// repository contributed no candidates at all and the repair
/// re-stranded the very artifacts it exists to un-strand, with nothing
/// else able to move `quarantine_window_start` again.
///
/// So the candidacy half is asserted beside it, through
/// [`QuarantineUseCase::is_window_elapsed`] — the anchor +
/// resolved-policy-duration computation that method and the sweep's
/// candidacy filter share — and asserted twice over the one repaired
/// artifact, which is what makes it sensitive rather than merely true:
///
/// - under the repository's permissive window it reads **elapsed**;
/// - under the ordinary window, with the *same* anchor, it reads **not
///   elapsed**.
///
/// Neither answer is available to a resolution that does not consult the
/// duration: one constant answers the first assertion, the other answers
/// the second, and nothing answers both. The adapter's own
/// deadline-grouping half of this claim is pinned against a real
/// database in `hort-adapters-postgres`'s
/// `quarantine_release_candidates` suite; this is the application
/// layer's half, where the repair population lives.
#[tokio::test]
async fn repairs_into_a_permissive_repository_and_the_ordinary_sweep_releases_it() {
    let f = build();
    let (artifact, entry) = seed_stranded(&f);
    let anchor = artifact.quarantine_window_start.unwrap();
    f.queue.set_entries(vec![entry]);

    f.uc.run(repair_request(false), api_actor())
        .await
        .expect("the repair must not itself error");

    // The row the sweep will read: back in the hold, carrying the anchor
    // it was ingested under. Restored, not restarted — the window the
    // sweep resolves is the original one.
    let repaired = f.artifacts.get(artifact.id).expect("the repaired row");
    assert_eq!(repaired.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(repaired.quarantine_window_start, Some(anchor));

    // (1) Candidacy under the repository's live permissive window.
    let (permissive, permissive_policy) =
        required_provenance_projections_with_window(artifact.repository_id, 0);
    assert_eq!(
        permissive_policy.quarantine_duration_secs, 0,
        "premise: the repository's live window is the permissive zero"
    );
    assert!(
        ordinary_sweep(&f, permissive.clone())
            .is_window_elapsed(&repaired)
            .await
            .expect("is_window_elapsed must not error"),
        "a zero-length window puts the deadline at the anchor, so the repaired artifact \
         is past it and the sweep reaches it"
    );

    // (2) The same artifact and the same anchor under the ordinary
    // window: its hold is still running. Without this, assertion (1)
    // would hold for a resolution that never consulted the duration.
    let (ordinary, ordinary_policy) = required_provenance_projections_with_window(
        artifact.repository_id,
        DefaultPolicy::quarantine_duration_secs(),
    );
    assert!(
        Utc::now() - anchor < Duration::seconds(ordinary_policy.quarantine_duration_secs),
        "premise: the ordinary window outlasts the seeded anchor's age, so the contrast \
         below is about the duration and not about the anchor"
    );
    assert!(
        !ordinary_sweep(&f, ordinary)
            .is_window_elapsed(&repaired)
            .await
            .expect("is_window_elapsed must not error"),
        "the repaired artifact is a candidate because its repository's window is zero, \
         not because a repaired artifact is treated as expired"
    );

    // (3) …and the permissive repository's candidate is released, on the
    // ordinary scan-axis authority with the provenance leg cleared by
    // the `ProvenanceVerified` already on the stream. The repository is
    // `provenance_mode: required`, so that clearance is doing real work
    // rather than being waived by the default mode.
    let summary = ordinary_sweep(&f, permissive)
        .release_expired(vec![artifact.id])
        .await
        .expect("release_expired must not error");
    assert_eq!(
        summary.released,
        vec![artifact.id],
        "a repaired artifact in a permissive repository leaves the hold — a collapsed \
         time gate is not a reason to withhold the sweep that is its only exit"
    );
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Released,
    );
}

/// The scan is narrowed exactly as claimed: `status = Rejected`, the
/// caller's repository filter, the clamped limit, and **no**
/// `rejection_reason_kind` filter (the rows this repairs carry no kind,
/// because the discriminator is projected from the very event conjunct 2
/// asserts is absent).
#[tokio::test]
async fn scan_asks_the_listing_for_rejected_rows_only() {
    let f = build();
    let repo = Uuid::new_v4();
    let _ =
        f.uc.run(
            RepairRequest {
                repository_id: Some(repo),
                artifact_id: None,
                limit: 5_000,
                dry_run: true,
            },
            api_actor(),
        )
        .await
        .expect("Ok");
    let filters = f.queue.recorded_filters();
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0].status, Some(QuarantineStatus::Rejected));
    assert_eq!(filters[0].repository_id, Some(repo));
    assert_eq!(filters[0].rejection_reason_kind, None);
    assert_eq!(
        filters[0].limit, MAX_SCAN_LIMIT,
        "an over-large limit is clamped, never passed through"
    );
    assert_eq!(filters[0].artifact_id, None);
}

/// `artifact_id` reaches the listing. The scan has no cursor, so this is
/// the only way an operator gets past the newest page at all — a field
/// accepted here and dropped on the way to the listing would be the
/// accepted-but-inert surface ADR 0015 forbids one layer up.
#[tokio::test]
async fn an_artifact_scoped_request_narrows_the_listing_to_that_artifact() {
    let f = build();
    let artifact = Uuid::new_v4();
    let repo = Uuid::new_v4();
    let _ =
        f.uc.run(
            RepairRequest {
                repository_id: Some(repo),
                artifact_id: Some(artifact),
                limit: 100,
                dry_run: true,
            },
            api_actor(),
        )
        .await
        .expect("Ok");
    let filters = f.queue.recorded_filters();
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0].artifact_id, Some(artifact));
    assert_eq!(
        filters[0].repository_id,
        Some(repo),
        "the two are a conjunction: naming an artifact does not drop the \
         repository filter, so a mismatched pair returns empty rather \
         than widening to either"
    );
}

// ---------------------------------------------------------------------------
// The dry run
// ---------------------------------------------------------------------------

/// A dry run reports the affected set and writes **nothing** — no event,
/// no transition, no score delta — and the artifact row is untouched.
#[tokio::test]
async fn dry_run_reports_without_mutating() {
    let f = build();
    let (artifact, entry) = seed_stranded(&f);
    f.queue.set_entries(vec![entry]);

    let report =
        f.uc.run(repair_request(true), api_actor())
            .await
            .expect("Ok");

    assert!(report.dry_run);
    assert_eq!(report.scanned, 1);
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id],
        "a dry run still names the exact set a real run would touch"
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "a dry run must commit no transition"
    );
    assert!(
        f.events.appended_batches().is_empty(),
        "a dry run must append no event"
    );
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected,
        "a dry run must leave the projection row exactly as it found it"
    );
}

/// The dry run and the real run agree on the affected set — a report the
/// real run would not honour is worse than no report.
#[tokio::test]
async fn dry_run_and_real_run_agree_on_the_affected_set() {
    let f = build();
    let (artifact, entry) = seed_stranded(&f);
    f.queue.set_entries(vec![entry]);

    let dry = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    let real = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(
        dry.affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        real.affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>()
    );
    assert_eq!(real.affected[0].artifact_id, artifact.id);
}

// ---------------------------------------------------------------------------
// The negative tests — what this must NEVER touch
// ---------------------------------------------------------------------------

/// **A genuinely disproven artifact.** Present-but-invalid signature:
/// since the amendment it carries BOTH `ProvenanceRejected` and the
/// `ArtifactRejected` companion, written as one batch by the producer —
/// and that rejection is in force. Conjunct 2 fails. This is the test that
/// matters most — a repair that can reach a real rejection is worse than
/// no repair.
#[tokio::test]
async fn leaves_a_disproof_rejected_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            ],
        )
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(report.scanned, 1);
    assert!(
        report.affected.is_empty(),
        "a forged signature is a statement about the artifact and stays terminal"
    );
    assert!(report.failed.is_empty(), "not matching is not a failure");
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// The same shape with a `ProvenanceVerified` ALSO on the stream (a
/// constituent cleared by cascade before its own signature was later
/// disproven). The pair is genuine and its rejection is in force, so the
/// fold refuses it before the evidence is read. This pins that the
/// conjuncts are an AND, not a "verified wins".
#[tokio::test]
async fn leaves_a_disproof_rejected_artifact_untouched_even_with_a_verified_event() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                vec![verified_event(id)],
                disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            ],
        )
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(report.affected.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A HISTORICAL CAS-corruption tombstone — the important one.**
///
/// `tombstone_from_corruption` now appends an `ArtifactRejected{Corruption}`
/// beside its `ArtifactCorrupted` (ADR 0039's 2026-09-12 amendment, D6).
/// The event store is append-only: no change can add a companion to a
/// stream written before it, so every tombstone predating that fix still
/// carries `ArtifactCorrupted` **alone** — the shape seeded here, with no
/// `ArtifactRejected` anywhere on the stream. The repair refuses it because
/// the fold reads the corruption axis off the axis event itself, so
/// corruption is **in force**; without that it would satisfy all three
/// conjuncts (it carries a `ProvenanceVerified` from before the corruption
/// was found) and hand bytes that do not match their content hash back to
/// the release sweep. Refused, in the dry run and the commit alike.
#[tokio::test]
async fn leaves_a_historical_corruption_tombstoned_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            // Verified while intact, then found corrupt by the CAS scrub.
            verified(id, 1),
            persisted(
                id,
                2,
                DomainEvent::ArtifactCorrupted(hort_domain::events::ArtifactCorrupted {
                    artifact_id: id,
                    computed_hash: VALID_SHA256.parse::<ContentHash>().unwrap(),
                    expected_hash: VALID_SHA256.parse::<ContentHash>().unwrap(),
                    detected_at: Utc::now(),
                }),
            ),
        ]
    });
    f.queue.set_entries(vec![entry]);

    let dry = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    assert!(
        dry.affected.is_empty(),
        "the dry run must not list it either"
    );
    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(
        report.affected.is_empty(),
        "corrupt bytes must never be handed back to the release sweep"
    );
    assert!(report.failed.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A CURRENT CAS-corruption tombstone** — both events, the batch the
/// entity emits today. Refused too: corruption is in force, recorded once
/// by the axis event and once by its companion, which are one fact. The
/// outcome is identical to the historical shape — corrupt bytes stay
/// condemned however the stream spells it.
#[tokio::test]
async fn leaves_a_current_corruption_tombstoned_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        let mut held = sample_artifact(QuarantineStatus::Quarantined);
        held.id = id;
        let tombstone = held
            .tombstone_from_corruption(VALID_SHA256.parse::<ContentHash>().unwrap(), Utc::now())
            .expect("a held artifact can be tombstoned");
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                vec![verified_event(id)],
                tombstone,
            ],
        )
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(
        report.affected.is_empty(),
        "corrupt bytes must never be handed back to the release sweep"
    );
    assert!(report.failed.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A scan-rejected artifact.** Carries `ArtifactRejected{Scanner}`,
/// in force; conjunct 2 fails. Its exit is `re_evaluate`, which is exactly the
/// check this path must not duplicate.
#[tokio::test]
async fn leaves_a_scan_rejected_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 3, 1),
            persisted_artifact_rejected(id, RejectionReason::Scanner, 2),
            // Even with a verified signature on the stream: the scan
            // verdict is a different axis and this path must not clear it.
            verified(id, 3),
        ]
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(report.affected.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A never-signed artifact.** Since the amendment it is `Quarantined`, held
/// indefinitely — the population the amendment created on purpose. Even
/// if the listing hands it over (it never would), conjunct 1 refuses it
/// at the domain's source-state guard, so an unsigned artifact can never
/// be walked back into the release path by this call.
#[tokio::test]
async fn leaves_a_never_signed_held_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Quarantined, |id, anchor| {
        vec![quarantined(id, 0, anchor)]
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(report.affected.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined
    );
}

/// **A `Rejected` artifact with nothing in force and no provenance
/// verdict at all.** The shape that passes conjunct 2 but fails both
/// arms of conjunct 3: no `ProvenanceVerified` contradicts the
/// rejection, and no `ProvenanceRejected` is there to be classified
/// never-terminal either — so nothing establishes that this rejection
/// came from the provenance axis in the first place.
#[tokio::test]
async fn leaves_a_rejection_with_no_contradicting_evidence_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
        ]
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(
        report.affected.is_empty(),
        "with no provenance evidence either way there is nothing to act on"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A released artifact.** Refused by the source-state guard.
#[tokio::test]
async fn leaves_a_released_artifact_untouched() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Released, |id, _anchor| {
        vec![verified(id, 0)]
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(report.affected.is_empty());
    assert!(report.failed.is_empty());
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Released
    );
}

/// A mixed batch: only the stranded artifact moves; its three neighbours
/// are examined and left alone in the same call.
#[tokio::test]
async fn a_mixed_batch_repairs_only_the_stranded_artifact() {
    let f = build();
    let (stranded, stranded_entry) = seed_stranded(&f);
    let (_, disproof) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            ],
        )
    });
    let (_, scan) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_artifact_rejected(id, RejectionReason::Scanner, 1),
        ]
    });
    // A `Rejected` row whose stream carries no provenance verdict at
    // all — neither proof is present, so it is left alone.
    let (_, no_verdict) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![quarantined(id, 0, anchor)]
    });
    // ...and the second repairable population, in the same batch.
    let (never_terminal, never_terminal_entry) = seed_never_terminal(&f);
    f.queue.set_entries(vec![
        disproof,
        stranded_entry,
        scan,
        no_verdict,
        never_terminal_entry,
    ]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(report.scanned, 5);
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![stranded.id, never_terminal.id],
        "both arms of conjunct 3 are reached in one pass, and nothing else is"
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 2);
}

// ---------------------------------------------------------------------------
// Bounds and failure handling
// ---------------------------------------------------------------------------

/// The scan bound is reported, never applied silently: a listing that
/// fills its limit sets `scan_cap_hit` so the operator knows to re-run.
#[tokio::test]
async fn a_full_listing_reports_the_scan_cap() {
    let f = build();
    let (_, a) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![quarantined(id, 0, anchor)]
    });
    let (_, b) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![quarantined(id, 0, anchor)]
    });
    f.queue.set_entries(vec![a, b]);

    let report =
        f.uc.run(
            RepairRequest {
                repository_id: None,
                artifact_id: None,
                limit: 2,
                dry_run: true,
            },
            api_actor(),
        )
        .await
        .unwrap();
    assert!(report.scan_cap_hit);

    // One row short of the limit: not capped.
    let report =
        f.uc.run(
            RepairRequest {
                repository_id: None,
                artifact_id: None,
                limit: 3,
                dry_run: true,
            },
            api_actor(),
        )
        .await
        .unwrap();
    assert!(!report.scan_cap_hit);
}

/// A zero limit is clamped up rather than silently scanning nothing.
#[tokio::test]
async fn a_zero_limit_is_clamped_to_one() {
    let f = build();
    let _ =
        f.uc.run(
            RepairRequest {
                repository_id: None,
                artifact_id: None,
                limit: 0,
                dry_run: true,
            },
            api_actor(),
        )
        .await
        .unwrap();
    assert_eq!(f.queue.recorded_filters()[0].limit, 1);
}

/// Continue-on-error: a per-artifact failure lands in `failed` and the
/// rest of the batch still runs. Successful repairs are not rolled back —
/// events are immutable.
#[tokio::test]
async fn a_per_artifact_failure_does_not_abort_the_batch() {
    let f = build();
    // A listing row whose artifact row was never seeded, so `find_by_id`
    // misses — the listing and the projection disagreeing (a row deleted
    // between the scan and the repair) is exactly the transient this must
    // survive rather than abort on.
    let mut missing = queue_entry_for(&sample_artifact(QuarantineStatus::Rejected), "gone");
    missing.artifact_id = Uuid::new_v4();
    let (stranded, stranded_entry) = seed_stranded(&f);
    f.queue.set_entries(vec![missing.clone(), stranded_entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, missing.artifact_id);
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![stranded.id],
        "the rest of the batch still runs"
    );
}

/// A listing failure is an error, not a silent empty report — an empty
/// affected set must never be indistinguishable from "the query failed".
#[tokio::test]
async fn a_listing_failure_propagates() {
    let f = build();
    f.queue
        .fail_next_list(DomainError::Invariant("queue unavailable".into()));
    let err =
        f.uc.run(repair_request(true), api_actor())
            .await
            .expect_err("a failed listing must surface");
    assert!(err.to_string().contains("queue unavailable"));
}

/// A stream-read failure for one artifact is a per-artifact failure, not
/// a silent skip: a repairable artifact must never be dropped from the
/// report because a read failed.
#[tokio::test]
async fn a_stream_read_failure_is_reported_per_artifact() {
    let f = build();
    let (_, entry) = seed_stranded(&f);
    f.queue.set_entries(vec![entry.clone()]);
    f.events
        .fail_next_read_stream(DomainError::Invariant("event store down".into()));

    let report = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    assert!(report.affected.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, entry.artifact_id);
    assert!(report.failed[0].1.contains("event store down"));
}

/// A candidate whose stream breached the event cap is reported as failed,
/// not silently skipped and not repaired.
///
/// Both conjuncts below the pairing read the stream, and over a truncated
/// prefix the absence of a terminal `ArtifactRejected` means only "not in
/// the part we reached" — which is the shape that would repair a genuinely
/// rejected artifact back into a releasable state.
#[tokio::test]
async fn a_candidate_whose_stream_breached_the_event_cap_is_reported_as_failed() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        let mut stream = vec![quarantined(id, 0, anchor)];
        stream.extend((1..STREAM_EVENT_CAP + 1).map(|i| persisted_scan_completed(id, 0, i)));
        stream
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(true), api_actor()).await.unwrap();

    assert!(report.affected.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, artifact.id);
    assert!(
        report.failed[0]
            .1
            .contains(&format!("{STREAM_EVENT_CAP}-event cap")),
        "the failure must name the cap it is enforcing; got {}",
        report.failed[0].1
    );
}

/// The repair's append is a PAIR — `ArtifactReEvaluated` plus the
/// `ArtifactQuarantined` that returns the artifact to the ordinary sweep
/// — so a stream one short of the cap has room for neither. The candidate
/// is reported as failed rather than repaired, and nothing is committed.
///
/// Distinct from the over-cap test above, which is about a prefix the read
/// cannot prove it finished. This one is about a stream the read saw
/// entirely and that has no room left, which is the case the version check
/// the append carries would have let through.
#[tokio::test]
async fn a_candidate_with_no_room_for_the_repair_pair_is_reported_as_failed() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        let mut stream = vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
            verified(id, 2),
        ];
        // Filler up to one short of the cap, placed AFTER the three
        // events the conjuncts read so every reverse scan still answers
        // the same way.
        stream.extend((3..STREAM_EVENT_CAP - 1).map(|i| quarantined(id, i, anchor)));
        assert_eq!(stream.len() as u64, STREAM_EVENT_CAP - 1);
        stream
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert!(report.affected.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, artifact.id);
    assert!(
        report.failed[0]
            .1
            .contains(&format!("{STREAM_EVENT_CAP}-event cap")),
        "the failure must name the cap it is enforcing; got {}",
        report.failed[0].1
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "neither half of the repair pair lands"
    );
}

/// Conjuncts 2 and 3 are decided from **one** observation of the stream,
/// not two reads of it.
///
/// There is exactly one stream read per candidate — the `ArtifactAtVersion`
/// pairing — and the terminal-rejection record, the provenance clearance
/// and the version the repair's append carries all come out of it. So a
/// failure armed at read index 1 never fires: there is no second read to
/// fail, and the candidate is reported as affected.
///
/// What this closes is not a read-error-handling question (the single read
/// failing is covered above) but an ordering one: with two reads, a
/// `ProvenanceVerified` landing between them would clear conjunct 3 on
/// evidence the terminal-record check never saw, while the append still
/// carried the earlier version — so the repair would commit without
/// conflicting.
#[tokio::test]
async fn both_conjuncts_and_the_version_come_from_one_stream_read() {
    let f = build();
    let (_, entry) = seed_stranded(&f);
    f.queue.set_entries(vec![entry.clone()]);
    // Armed at call index 1 — a second read of the artifact stream. It
    // must never fire.
    f.events
        .fail_read_stream_at(1, DomainError::Invariant("there is no second read".into()));

    let report = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![entry.artifact_id]
    );
    assert!(report.failed.is_empty());
    assert_eq!(
        f.events.read_stream_call_count(),
        1,
        "the repair must observe the candidate's stream exactly once"
    );
}

/// An empty scan is a legitimate, reportable outcome — the expected
/// steady state once the population has been drained.
#[tokio::test]
async fn an_empty_population_reports_nothing_to_do() {
    let f = build();
    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert_eq!(report.scanned, 0);
    assert!(report.affected.is_empty());
    assert!(report.failed.is_empty());
    assert!(!report.scan_cap_hit);
    assert!(f.lifecycle.committed_transitions().is_empty());
}

/// Idempotence: a second run finds nothing, because the first one moved
/// the artifact out of `Rejected` (and the listing, in production, would
/// no longer return it at all — here the stale row is still fed in and
/// the source-state guard refuses it).
#[tokio::test]
async fn a_second_run_is_a_no_op() {
    let f = build();
    let (_, entry) = seed_stranded(&f);
    f.queue.set_entries(vec![entry]);

    let first = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert_eq!(first.affected.len(), 1);

    let second = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(second.affected.is_empty());
    assert!(second.failed.is_empty());
    assert_eq!(
        f.lifecycle.committed_transitions().len(),
        1,
        "no second append"
    );
}

/// [`RepairRequest`]'s default is the safe one: report, do not mutate.
#[test]
fn the_request_default_is_a_dry_run() {
    let r = RepairRequest::default();
    assert!(r.dry_run);
    assert_eq!(r.limit, DEFAULT_SCAN_LIMIT);
    assert_eq!(r.repository_id, None);
}

// ---------------------------------------------------------------------------
// Conjunct 3's second arm — a verdict that may never be terminal
// ---------------------------------------------------------------------------

/// **The second stranded population, end to end.** `Rejected` with no
/// `ArtifactRejected`, no `ProvenanceVerified`, and one
/// `ProvenanceRejected{Unsigned}`: repaired to `Quarantined` on its
/// original anchor, on the strength of the reason alone.
///
/// And then — the half that makes the arm safe — **the ordinary sweep
/// holds it.** It does not release (no `ProvenanceVerified`, so the
/// provenance leg of a `Required` repository's release gate resolves
/// `Pending`, which denies the timer arm) and it does not re-reject
/// (`Unsigned` has no producer left, and an unsigned verify is
/// `NoAttestation`, which `complete_provenance` answers with no events at
/// all). That hold is ADR 0039 D1's prescribed treatment of an unsigned
/// artifact, and it is what the repair hands the decision back to.
#[tokio::test]
async fn repairs_a_never_terminal_rejection_and_the_ordinary_sweep_then_holds_it() {
    let f = build();
    let (artifact, entry) = seed_never_terminal(&f);
    let anchor = artifact.quarantine_window_start.unwrap();
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(report.scanned, 1);
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id],
        "an Unsigned rejection with no ArtifactRejected behind it is D6's illegal state"
    );
    assert!(report.failed.is_empty());

    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    let (committed, append, _) = &transitions[0];
    assert_eq!(committed.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(committed.rejection_reason, None);
    assert_eq!(append.events.len(), 2);
    match &append.events[0].event {
        DomainEvent::ArtifactReEvaluated(e) => {
            assert_eq!(e.trigger, ReEvaluationTrigger::ProvenanceMisrejectionRepair);
            assert_eq!(e.previous_status, QuarantineStatus::Rejected);
            assert_eq!(e.new_status, QuarantineStatus::Quarantined);
        }
        other => panic!("expected ArtifactReEvaluated first, got {other:?}"),
    }
    match &append.events[1].event {
        // Never `ArtifactReleased`, and never a restarted window.
        DomainEvent::ArtifactQuarantined(e) => assert_eq!(e.quarantine_window_start, anchor),
        other => panic!("expected ArtifactQuarantined second, got {other:?}"),
    }

    // --- and now the ordinary sweep takes over -------------------------
    let quarantine_uc = ordinary_sweep(&f, required_provenance_projections(artifact.repository_id));
    let summary = quarantine_uc
        .release_expired(vec![artifact.id])
        .await
        .expect("release_expired must not error");
    assert_eq!(
        summary.skipped_provenance_pending, 1,
        "the hold is attributed to the provenance leg, which is what denies the timer arm"
    );
    assert!(
        summary.released.is_empty(),
        "an artifact nothing has verified must not be released by the repair's exit — \
         the whole argument for the second arm is that the sweep holds it"
    );
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
        "held — neither released nor re-rejected"
    );
}

/// The dry run reaches the second arm too, and still writes nothing: the
/// report an operator reads before mutating must name the same set.
#[tokio::test]
async fn dry_run_lists_a_never_terminal_rejection_without_mutating() {
    let f = build();
    let (artifact, entry) = seed_never_terminal(&f);
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(true), api_actor()).await.unwrap();

    assert!(report.dry_run);
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id]
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert!(f.events.appended_batches().is_empty());
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **A historical positive disproof with no companion is never
/// repaired — whatever verification its stream carries.**
///
/// Every reason except `Unsigned` is a positive disproof — a signature
/// that is present and wrong — and ADR 0039 D1/D4 permit exactly those to
/// be terminal. A disproof written **before** the D6 companion existed
/// carries its `ProvenanceRejected` alone, so nothing was ever in force to
/// lift and the fold is empty. With no verification it is refused; with a
/// verification **before** or **after** it, it is refused all the same —
/// the companion-less refusal outranks the contradiction. Testing the
/// verification first is what made this stream repairable: the repair
/// returned it to `Quarantined` and the sweep read the same verification
/// as `Cleared`.
///
/// Dry run and commit both refuse. Without this test the arm silently
/// becomes a pass-through — a historical forged-signature rejection walked
/// back into the release path — while every other test in this file stays
/// green.
#[tokio::test]
async fn leaves_a_historical_disproof_with_no_companion_untouched() {
    #[derive(Debug, Clone, Copy)]
    enum Verification {
        None,
        Before,
        After,
    }
    let f = build();
    for reason in [
        ProvenanceRejectReason::UntrustedIdentity,
        ProvenanceRejectReason::RekorNotFound,
        ProvenanceRejectReason::CertChainInvalid,
        ProvenanceRejectReason::BundleMalformed,
        ProvenanceRejectReason::DigestMismatch,
    ] {
        for verification in [
            Verification::None,
            Verification::Before,
            Verification::After,
        ] {
            let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
                let mut batches = vec![
                    vec![quarantined_event(id, anchor)],
                    vec![clean_scan_event(id)],
                ];
                if matches!(verification, Verification::Before) {
                    batches.push(vec![verified_event(id)]);
                }
                batches.push(vec![disproof_event(id, reason)]);
                if matches!(verification, Verification::After) {
                    batches.push(vec![verified_event(id)]);
                }
                persisted_artifact_batches(id, batches)
            });
            f.queue.set_entries(vec![entry]);

            for dry_run in [true, false] {
                let report =
                    f.uc.run(repair_request(dry_run), api_actor())
                        .await
                        .unwrap();
                assert!(
                    report.affected.is_empty(),
                    "{reason:?} with verification {verification:?} (dry_run={dry_run}) is a \
                     positive disproof with no companion and must stay terminal"
                );
                assert!(report.failed.is_empty(), "not matching is not a failure");
            }
            assert_eq!(
                f.artifacts.get(artifact.id).unwrap().quarantine_status,
                QuarantineStatus::Rejected
            );
        }
    }
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "no disproof shape may be repaired"
    );

    // The discriminating half, in the same test so the two cannot drift.
    // The stream is the loop's no-verification shape with one field
    // changed — same events, same positions, same backend, only `reason`
    // differs — and it IS repaired. That single-dimension difference is
    // what proves the refusals above come from the reason and not from
    // some other property of the fixture.
    let (unsigned, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
            provenance_rejected(id, 2, ProvenanceRejectReason::Unsigned),
        ]
    });
    f.queue.set_entries(vec![entry]);
    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![unsigned.id],
        "the only difference from the refused streams above is the reason"
    );
    assert_eq!(
        f.artifacts.get(unsigned.id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined
    );
}

/// **The end-to-end consequence of the companion-less refusal, and only
/// that.** A historical disproof with no companion and a verification
/// after it, a clean scan, an elapsed anchor and a `provenance_mode:
/// required` repository: the repair runs first, then the ordinary sweep.
/// With the refusal the row stays `Rejected` and the timer cannot release
/// it; without it the repair returns the row to `Quarantined` and the
/// sweep reads the verification as `Cleared` and releases it.
///
/// This proves the chain end to end and nothing more: it does **not**
/// show the sweep recognises an unpaired disproof — the row is safe here
/// only because the repair refused it. It is not a second, independent
/// guard.
#[tokio::test]
async fn an_unpaired_disproof_left_alone_is_not_released_by_the_sweep() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                vec![clean_scan_event(id)],
                vec![disproof_event(
                    id,
                    ProvenanceRejectReason::UntrustedIdentity,
                )],
                vec![verified_event(id)],
            ],
        )
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(report.affected.is_empty(), "{report:?}");

    let sweep = ordinary_sweep(&f, required_provenance_projections(artifact.repository_id));
    let summary = sweep
        .release_expired(vec![artifact.id])
        .await
        .expect("release_expired must not error");
    assert!(summary.released.is_empty(), "{summary:?}");
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Rejected
    );
}

/// **The "only provenance verdict" narrowing.** An `Unsigned` followed by
/// a later disproof is a disproven artifact, not a misrejected one — the
/// later verdict is a statement about the artifact and it stands.
///
/// Asserted in both orders: the scan returns on the first non-`Unsigned`
/// reason it reads, so a disproof *before* the `Unsigned` must refuse
/// too.
#[tokio::test]
async fn leaves_an_unsigned_followed_by_a_disproof_untouched() {
    let f = build();

    // Each disproof is a genuine pair whose rejection a curator waived,
    // so nothing is in force and nothing is unpaired: the evidence's own
    // ordering is what refuses here (case 3, no verification).
    let (later, later_entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                vec![unsigned_event(id)],
                disproof_pair(id, ProvenanceRejectReason::DigestMismatch),
                vec![curator_waive_event(id)],
            ],
        )
    });
    let (earlier, earlier_entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                disproof_pair(id, ProvenanceRejectReason::DigestMismatch),
                vec![curator_waive_event(id)],
                vec![unsigned_event(id)],
            ],
        )
    });
    f.queue.set_entries(vec![later_entry, earlier_entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();

    assert_eq!(report.scanned, 2);
    assert!(
        report.affected.is_empty(),
        "a stream carrying a disproof is not this population, in either order"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
    for id in [later.id, earlier.id] {
        assert_eq!(
            f.artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
    }
}

/// A `ProvenanceVerified` on the stream still classifies as the
/// contradiction even when an `Unsigned` sits beside it — the first arm
/// is tested first, exactly as the release gate reads `Cleared`. The
/// outcome is the same either way (both are proofs); what this pins is
/// that the two arms do not fight over a stream carrying both.
#[tokio::test]
async fn an_unsigned_rejection_contradicted_by_a_later_verification_is_repaired() {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        vec![
            quarantined(id, 0, anchor),
            persisted_scan_completed(id, 0, 1),
            policy_unsigned_rejected(id, 2),
            // The signature that landed 5.1 s later.
            verified(id, 3),
        ]
    });
    f.queue.set_entries(vec![entry]);

    let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert_eq!(
        report
            .affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id]
    );
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined
    );
}

// ---------------------------------------------------------------------------
// The conjunct-3 resolver, directly
// ---------------------------------------------------------------------------

/// Every arm of [`provenance_rejection_evidence`], over the streams the
/// use-case tests above reach it through — so a refusal that is correct
/// for the wrong reason cannot hide behind an identical report.
#[test]
fn provenance_rejection_evidence_classifies_every_shape() {
    let id = Uuid::new_v4();
    let anchor = Utc::now() - Duration::hours(2);
    let batches = |b: Vec<Vec<DomainEvent>>| persisted_artifact_batches(id, b);

    // A `ProvenanceVerified` anywhere ⇒ the contradiction, whatever else
    // the stream carries — every positive disproof on it paired.
    for stream in [
        vec![quarantined(id, 0, anchor), verified(id, 1)],
        vec![
            quarantined(id, 0, anchor),
            policy_unsigned_rejected(id, 1),
            verified(id, 2),
        ],
        batches(vec![
            vec![quarantined_event(id, anchor)],
            disproof_pair(id, ProvenanceRejectReason::DigestMismatch),
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]),
    ] {
        assert_eq!(
            provenance_rejection_evidence(&stream),
            ProvenanceRejectionEvidence::Contradicted
        );
    }

    // `Unsigned` alone ⇒ never-terminal. More than one of them is still
    // "only `Unsigned`", and an `Unsigned` is never a disproof that needs
    // a companion.
    assert_eq!(
        provenance_rejection_evidence(&[
            quarantined(id, 0, anchor),
            policy_unsigned_rejected(id, 1)
        ]),
        ProvenanceRejectionEvidence::NeverTerminal
    );
    assert_eq!(
        provenance_rejection_evidence(&[
            quarantined(id, 0, anchor),
            policy_unsigned_rejected(id, 1),
            policy_unsigned_rejected(id, 2),
        ]),
        ProvenanceRejectionEvidence::NeverTerminal
    );

    for reason in [
        ProvenanceRejectReason::UntrustedIdentity,
        ProvenanceRejectReason::RekorNotFound,
        ProvenanceRejectReason::CertChainInvalid,
        ProvenanceRejectReason::BundleMalformed,
        ProvenanceRejectReason::DigestMismatch,
    ] {
        // A paired positive disproof with no verification ⇒ refused,
        // carrying the reason it read.
        assert_eq!(
            provenance_rejection_evidence(&batches(vec![
                vec![quarantined_event(id, anchor)],
                disproof_pair(id, reason),
            ])),
            ProvenanceRejectionEvidence::Disproved(reason)
        );
        // Mixed with an `Unsigned`, in both orders: the disproof wins.
        assert_eq!(
            provenance_rejection_evidence(&batches(vec![
                vec![unsigned_event(id)],
                disproof_pair(id, reason),
            ])),
            ProvenanceRejectionEvidence::Disproved(reason)
        );
        assert_eq!(
            provenance_rejection_evidence(&batches(vec![
                disproof_pair(id, reason),
                vec![unsigned_event(id)],
            ])),
            ProvenanceRejectionEvidence::Disproved(reason)
        );
        // An unpaired positive disproof ⇒ refused as unpaired, with or
        // without a verification, which it outranks.
        for stream in [
            batches(vec![vec![disproof_event(id, reason)]]),
            batches(vec![
                vec![verified_event(id)],
                vec![disproof_event(id, reason)],
            ]),
            batches(vec![
                vec![disproof_event(id, reason)],
                vec![verified_event(id)],
            ]),
        ] {
            assert_eq!(
                provenance_rejection_evidence(&stream),
                ProvenanceRejectionEvidence::UnpairedDisproof(reason)
            );
        }
    }

    // No provenance event at all ⇒ no verdict, and an empty stream is the
    // same answer rather than a panic.
    assert_eq!(
        provenance_rejection_evidence(&[quarantined(id, 0, anchor)]),
        ProvenanceRejectionEvidence::NoVerdict
    );
    assert_eq!(
        provenance_rejection_evidence(&[]),
        ProvenanceRejectionEvidence::NoVerdict
    );
}

/// The pairing rule itself, over the shapes each half of it exists for:
/// the producer's pair pairs; a disproof last on the stream, an impostor
/// with another correlation id, a same-id companion further along, and an
/// adjacent same-id rejection on another axis do not; and the position
/// reported is the unpaired disproof's own.
#[test]
fn unpaired_positive_disproof_reads_both_halves_and_the_axis() {
    let id = Uuid::new_v4();
    let reason = ProvenanceRejectReason::CertChainInvalid;

    let paired = persisted_artifact_batches(id, vec![disproof_pair(id, reason)]);
    assert_eq!(unpaired_positive_disproof(&paired), None);
    assert_eq!(unpaired_positive_disproof(&[]), None);

    let last = persisted_artifact_batches(
        id,
        vec![vec![verified_event(id)], vec![disproof_event(id, reason)]],
    );
    assert_eq!(unpaired_positive_disproof(&last), Some((1, reason)));

    let impostor = persisted_artifact_batches(
        id,
        vec![
            vec![disproof_event(id, reason)],
            vec![rejection_event(id, RejectionReason::Provenance)],
        ],
    );
    assert_eq!(impostor[0].stream_position + 1, impostor[1].stream_position);
    assert_ne!(impostor[0].correlation_id, impostor[1].correlation_id);
    assert_eq!(unpaired_positive_disproof(&impostor), Some((0, reason)));

    let separated = persisted_artifact_batches(
        id,
        vec![vec![
            disproof_event(id, reason),
            clean_scan_event(id),
            rejection_event(id, RejectionReason::Provenance),
        ]],
    );
    assert_eq!(separated[0].correlation_id, separated[2].correlation_id);
    assert_eq!(unpaired_positive_disproof(&separated), Some((0, reason)));

    let off_axis = persisted_artifact_batches(
        id,
        vec![vec![
            disproof_event(id, reason),
            rejection_event(id, RejectionReason::Scanner),
        ]],
    );
    assert_eq!(unpaired_positive_disproof(&off_axis), Some((0, reason)));

    // The first unpaired one is named, after a paired one.
    let second = persisted_artifact_batches(
        id,
        vec![
            disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            vec![disproof_event(id, reason)],
        ],
    );
    assert_eq!(unpaired_positive_disproof(&second), Some((2, reason)));
}

// ---------------------------------------------------------------------------
// The pairing rule, through the use case — six streams, each the only
// discriminator of one defective implementation
// ---------------------------------------------------------------------------
//
// Every refused stream below carries a curator's waive (so nothing is in
// force and case 1 cannot refuse it) and a verification (so case 3 cannot
// refuse it): the premise each asserts before it runs. Without both, the
// stream is refused for an unrelated reason and the fixture proves nothing
// about pairing. Each stream is run as a dry run and then for real.

/// What one dry run and one real run did with one seeded artifact.
struct DryThenReal {
    listed_by_dry_run: bool,
    repaired: bool,
    status: QuarantineStatus,
    /// Every transition committed, as `(artifact, batch)`.
    commits: Vec<(Artifact, AppendEvents)>,
}

/// Seed `batches` behind a `Rejected` row, assert the premise that only the
/// pairing rule can refuse it — nothing in force, a verification present —
/// and run the repair as a dry run and then for real.
async fn dry_then_real(
    batches: impl FnOnce(Uuid, DateTime<Utc>) -> Vec<Vec<DomainEvent>>,
) -> DryThenReal {
    let f = build();
    let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(id, batches(id, anchor))
    });
    let stream = f.events.stream_snapshot(&StreamId::artifact(artifact.id));
    assert!(
        !CondemnationsInForce::from_events(stream.iter().map(|p| &p.event)).any_in_force(),
        "premise: nothing in force, so case 1 does not refuse"
    );
    assert_eq!(
        provenance_clearance_from(&stream, ProvenanceMode::Required),
        ProvenanceClearance::Cleared,
        "premise: a verification is on the stream, so case 3 does not refuse"
    );
    f.queue.set_entries(vec![entry]);

    let dry = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    assert!(dry.failed.is_empty(), "{:?}", dry.failed);
    let real = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert!(real.failed.is_empty(), "{:?}", real.failed);
    DryThenReal {
        listed_by_dry_run: dry.affected.iter().any(|a| a.artifact_id == artifact.id),
        repaired: real.affected.iter().any(|a| a.artifact_id == artifact.id),
        status: f.artifacts.get(artifact.id).unwrap().quarantine_status,
        commits: f
            .lifecycle
            .committed_transitions()
            .into_iter()
            .map(|(artifact, append, _)| (artifact, append))
            .collect(),
    }
}

fn assert_refused(outcome: &DryThenReal, what: &str) {
    assert!(!outcome.listed_by_dry_run, "{what}: the dry run listed it");
    assert!(!outcome.repaired, "{what}: the real run repaired it");
    assert_eq!(outcome.status, QuarantineStatus::Rejected, "{what}");
    assert!(
        outcome.commits.is_empty(),
        "{what}: something was committed"
    );
}

/// **(a)** A paired disproof, a curator's waive, then a second **unpaired**
/// disproof, plus a verification. The fold is empty and a provenance
/// rejection is in the history, and the stream is refused: the earlier
/// waive lifted the earlier disproof's rejection and nothing lifted the
/// later one, which was never recorded.
///
/// *Kills:* a checker that, once a paired disproof has been
/// curator-waived, treats every later positive disproof as covered. Every
/// other stream here carries its unpaired disproof before any waive, so
/// this one is that checker's only discriminator.
#[tokio::test]
async fn pairing_a_later_unpaired_disproof_after_a_waived_pair_is_refused() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            vec![curator_waive_event(id)],
            vec![disproof_event(id, ProvenanceRejectReason::DigestMismatch)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert_refused(
        &outcome,
        "(a) a later unpaired disproof after a waived pair",
    );
}

/// **(b)** Two positive disproofs and one companion, paired to the first,
/// **both disproofs before the curator's waive**, plus a verification.
/// Refused: one companion cannot cover two disproofs.
///
/// *Kills:* a checker that validates only the first positive disproof in
/// each waiver interval. The placement is the whole point — with the
/// second disproof after the waive this would be (a) in different clothes.
#[tokio::test]
async fn pairing_one_companion_never_covers_two_disproofs() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            vec![disproof_event(id, ProvenanceRejectReason::DigestMismatch)],
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert_refused(&outcome, "(b) two disproofs, one companion");
}

/// **(c)** A positive disproof with an `ArtifactRejected` on **another
/// axis** adjacent to it and carrying the **same correlation id**, that
/// off-axis rejection curator-waived, plus a verification. Refused: an
/// off-axis rejection never pairs, whatever its position.
///
/// *Kills:* a per-disproof adjacency-and-correlation matcher that omits the
/// axis check. The adjacency and the shared id are what give this stream
/// its own target — seeded any other way it is refused for an unrelated
/// reason.
#[tokio::test]
async fn pairing_an_adjacent_same_id_rejection_on_another_axis_never_pairs() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            vec![
                disproof_event(id, ProvenanceRejectReason::UntrustedIdentity),
                rejection_event(
                    id,
                    RejectionReason::Curator {
                        curator_id: Uuid::from_u128(0xB10C),
                    },
                ),
            ],
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert_refused(&outcome, "(c) an adjacent same-id off-axis rejection");
}

/// **(d)** A positive disproof and an `ArtifactRejected{Provenance}`
/// carrying the **same** correlation id but **separated by an intervening
/// event**, plus a curator's waive and a verification. Refused: adjacency
/// is half the rule, not a tie-breaker.
///
/// *Kills:* a matcher that checks the provenance axis and correlation
/// equality and ignores `stream_position` — every other stream here gives
/// its unpaired disproof an id nothing else carries, so this is that
/// matcher's only discriminator. The store can hold this order: a batch's
/// events are validated one by one and a read is an unfiltered scan by
/// position.
#[tokio::test]
async fn pairing_a_same_id_companion_that_is_not_adjacent_is_refused() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            vec![
                disproof_event(id, ProvenanceRejectReason::UntrustedIdentity),
                clean_scan_event(id),
                rejection_event(id, RejectionReason::Provenance),
            ],
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert_refused(&outcome, "(d) a same-id companion one event too far");
}

/// **The impostor.** An `ArtifactRejected{Provenance}` adjacent to the
/// disproof but written by a **different** append — another correlation
/// id — plus a curator's waive and a verification. Refused: adjacency
/// alone is not a pair.
///
/// *Kills:* a matcher that checks adjacency and the axis and ignores the
/// correlation id — and with it the stream-wide "some
/// `ArtifactRejected{Provenance}` exists" shortcut.
#[tokio::test]
async fn pairing_an_adjacent_companion_from_another_append_is_refused() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            vec![disproof_event(
                id,
                ProvenanceRejectReason::UntrustedIdentity,
            )],
            vec![rejection_event(id, RejectionReason::Provenance)],
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert_refused(&outcome, "the impostor");
}

/// **The positive control — case 4.** The producer's own pair, its
/// rejection lifted by a curator's waive, and a verification: admitted by
/// the dry run and repaired for real, returned to `Quarantined` with the
/// repair's event pair.
///
/// *Kills:* a blanket refusal of every stream carrying a positive
/// disproof, which every refusal above would otherwise accept.
#[tokio::test]
async fn pairing_the_producers_pair_waived_and_verified_is_repaired() {
    let outcome = dry_then_real(|id, anchor| {
        vec![
            vec![quarantined_event(id, anchor)],
            disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
            vec![curator_waive_event(id)],
            vec![verified_event(id)],
        ]
    })
    .await;
    assert!(outcome.listed_by_dry_run, "the dry run must list case 4");
    assert!(outcome.repaired, "the real run must repair case 4");
    assert_eq!(outcome.status, QuarantineStatus::Quarantined);
    assert_eq!(outcome.commits.len(), 1);
    assert_repair_pair(&outcome.commits[0].1);
}

/// The repair's own event pair, in order.
fn assert_repair_pair(append: &AppendEvents) {
    assert_eq!(append.events.len(), 2, "{append:?}");
    match &append.events[0].event {
        DomainEvent::ArtifactReEvaluated(e) => {
            assert_eq!(e.trigger, ReEvaluationTrigger::ProvenanceMisrejectionRepair);
            assert_eq!(e.previous_status, QuarantineStatus::Rejected);
            assert_eq!(e.new_status, QuarantineStatus::Quarantined);
        }
        other => panic!("expected ArtifactReEvaluated first, got {other:?}"),
    }
    assert!(
        matches!(append.events[1].event, DomainEvent::ArtifactQuarantined(_)),
        "expected ArtifactQuarantined second, got {:?}",
        append.events[1].event
    );
}

// ---------------------------------------------------------------------------
// The question is what is in force: a rejection a competent authority has
// since lifted is in the history and no longer refuses the repair
// ---------------------------------------------------------------------------

/// A row whose stream recorded a **curator's block, since waived**, and
/// then the stranded shape: a pre-D1 `ProvenanceRejected{Unsigned}` with no
/// companion. `verified_after` decides the stream's provenance tail — a
/// verification (contradicted) or nothing more (never-terminal).
fn seed_lifted_then_stranded(f: &Fixture, verified_after: bool) -> (Artifact, CurationQueueEntry) {
    seed(f, QuarantineStatus::Rejected, |id, anchor| {
        // The clean scan lands after the waive (a rescan), so it is the
        // latest scan and no rejection is recorded since it — the scan
        // authority the sweep reads.
        let mut batches = vec![
            vec![quarantined_event(id, anchor)],
            vec![rejection_event(
                id,
                RejectionReason::Curator {
                    curator_id: Uuid::from_u128(0xB10C),
                },
            )],
            vec![curator_waive_event(id)],
            vec![clean_scan_event(id)],
            vec![unsigned_event(id)],
        ];
        if verified_after {
            batches.push(vec![verified_event(id)]);
        }
        persisted_artifact_batches(id, batches)
    })
}

/// **The population the repair newly reaches.** The stream carries an
/// `ArtifactRejected` — the curator's block — that the curator's own
/// waive has since lifted, so nothing is in force and the row is judged on
/// its provenance evidence. Reached through `repair_one`: the dry run lists
/// it, the commit repairs it, and the committed batch is the repair's pair.
/// An `ArtifactRejected`-shaped preflight refused this row on every run.
#[tokio::test]
async fn repairs_a_row_whose_recorded_rejection_was_lifted_dry_run_and_commit() {
    let f = build();
    let (artifact, entry) = seed_lifted_then_stranded(&f, true);
    let anchor = artifact.quarantine_window_start.unwrap();
    f.queue.set_entries(vec![entry]);

    let dry = f.uc.run(repair_request(true), api_actor()).await.unwrap();
    assert_eq!(
        dry.affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id],
        "the dry run lists the lifted-rejection row"
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "a dry run writes nothing"
    );

    let real = f.uc.run(repair_request(false), api_actor()).await.unwrap();
    assert_eq!(
        real.affected
            .iter()
            .map(|a| a.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id]
    );
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    assert_eq!(
        transitions[0].0.quarantine_status,
        QuarantineStatus::Quarantined
    );
    assert_repair_pair(&transitions[0].1);
    match &transitions[0].1.events[1].event {
        DomainEvent::ArtifactQuarantined(e) => assert_eq!(e.quarantine_window_start, anchor),
        other => panic!("expected ArtifactQuarantined, got {other:?}"),
    }
    assert_eq!(
        f.artifacts.get(artifact.id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined
    );
}

/// **What the sweep then does with it is conditional on the live gates,
/// and both outcomes are pinned.** From the lifted-rejection row, under a
/// `provenance_mode: required` repository with a clean scan and an elapsed
/// window: with a verification the provenance leg reads `Cleared` and the
/// sweep releases it; with only the `Unsigned` rejection it reads
/// `Pending`, and the sweep holds it at `Quarantined` — neither released
/// nor re-rejected. The repair's own `ArtifactReEvaluated` is not a scan
/// re-judgement and nothing was in force to lift, so the sweep reads the
/// same empty fold the repair did.
#[tokio::test]
async fn a_repaired_lifted_rejection_is_released_or_held_by_the_live_gates() {
    for verified_after in [true, false] {
        let f = build();
        let (artifact, entry) = seed_lifted_then_stranded(&f, verified_after);
        f.queue.set_entries(vec![entry]);

        let report = f.uc.run(repair_request(false), api_actor()).await.unwrap();
        assert_eq!(report.affected.len(), 1, "verified_after={verified_after}");

        let sweep = ordinary_sweep(&f, required_provenance_projections(artifact.repository_id));
        let summary = sweep
            .release_expired(vec![artifact.id])
            .await
            .expect("release_expired must not error");
        let status = f.artifacts.get(artifact.id).unwrap().quarantine_status;
        if verified_after {
            assert_eq!(summary.released, vec![artifact.id], "{summary:?}");
            assert_eq!(status, QuarantineStatus::Released);
        } else {
            assert!(summary.released.is_empty(), "{summary:?}");
            assert_eq!(
                status,
                QuarantineStatus::Quarantined,
                "Pending under Required holds — neither released nor re-rejected"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The listing: the queue's kind is a historical discriminator, not a verdict
// ---------------------------------------------------------------------------

/// A curation-queue double that **applies** the filter the adapter applies
/// — status, artifact, repository, and the rejection-reason kind by
/// equality — over rows whose kind is seeded independently of the artifact
/// row. [`MockCurationQueueRepository`] returns its rows verbatim, so a
/// test over it cannot tell whether the repair narrowed the listing.
struct FilteringQueue {
    rows: Vec<CurationQueueEntry>,
}

impl CurationQueueRepository for FilteringQueue {
    fn list_queue<'a>(
        &'a self,
        filter: CurationQueueFilter,
    ) -> futures::future::BoxFuture<'a, hort_domain::error::DomainResult<Vec<CurationQueueEntry>>>
    {
        let rows = self
            .rows
            .iter()
            .filter(|row| filter.status.is_none_or(|s| s == row.quarantine_status))
            .filter(|row| filter.artifact_id.is_none_or(|a| a == row.artifact_id))
            .filter(|row| filter.repository_id.is_none_or(|r| r == row.repository_id))
            .filter(|row| {
                filter
                    .rejection_reason_kind
                    .as_deref()
                    .is_none_or(|kind| row.rejection_reason_kind.as_deref() == Some(kind))
            })
            .take(filter.limit as usize)
            .cloned()
            .collect();
        Box::pin(async move { Ok(rows) })
    }
}

/// **A non-null queue kind does not preclude the repair.** The queue
/// projects the kind of the artifact's latest *recorded* `ArtifactRejected`
/// — a historical discriminator, not what is in force — so a repairable
/// row can carry `provenance` (a paired disproof since waived, case 4) as
/// well as nothing at all (the classic stranded row). Over a double that
/// applies the reason filter as the adapter does, both are repaired: a
/// repair that narrowed its listing by kind — to either value — loses one
/// of them.
#[tokio::test]
async fn a_row_whose_queue_kind_names_a_lifted_rejection_is_still_a_candidate() {
    let f = build();
    let (lifted, mut lifted_entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
        persisted_artifact_batches(
            id,
            vec![
                vec![quarantined_event(id, anchor)],
                disproof_pair(id, ProvenanceRejectReason::UntrustedIdentity),
                vec![curator_waive_event(id)],
                vec![verified_event(id)],
            ],
        )
    });
    // Seeded independently of the artifact row, as the adapter derives it
    // from the latest ArtifactRejected event.
    lifted_entry.rejection_reason_kind = Some("provenance".into());
    let (stranded, stranded_entry) = seed_stranded(&f);
    assert_eq!(stranded_entry.rejection_reason_kind, None);

    let uc = ProvenanceMisrejectionRepairUseCase::new(
        crate::event_store_publisher::wrap_for_test(f.events.clone()),
        f.artifacts.clone(),
        f.lifecycle.clone(),
        Arc::new(FilteringQueue {
            rows: vec![lifted_entry, stranded_entry],
        }),
        Arc::new(QuarantineAnchorResolver::new(
            f.artifacts.clone(),
            Arc::new(MockContentReferenceIndex::new()),
            Arc::new(MockPolicyProjectionRepository::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    );
    let report = uc.run(repair_request(false), api_actor()).await.unwrap();

    let mut repaired: Vec<Uuid> = report.affected.iter().map(|a| a.artifact_id).collect();
    repaired.sort();
    let mut expected = vec![lifted.id, stranded.id];
    expected.sort();
    assert_eq!(repaired, expected, "{report:?}");
}

/// **The refusal is visible where it is taken.** A row left alone for a
/// disproof with no companion is otherwise silent in the report — it is
/// simply absent from `affected` — so the one line the pass writes for it
/// names the artifact, the disproof's position and reason, and says what
/// the pairing rests on: an observation, not a proof of one append.
#[test]
fn an_unpaired_disproof_refusal_is_logged_with_what_the_pairing_rests_on() {
    use crate::use_cases::test_support::tracing_capture::capture_audit_events;

    let (artifact_id, captured) = capture_audit_events(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let f = build();
            let (artifact, entry) = seed(&f, QuarantineStatus::Rejected, |id, anchor| {
                persisted_artifact_batches(
                    id,
                    vec![
                        vec![quarantined_event(id, anchor)],
                        vec![disproof_event(id, ProvenanceRejectReason::DigestMismatch)],
                        vec![verified_event(id)],
                    ],
                )
            });
            f.queue.set_entries(vec![entry]);
            let report = f.uc.run(repair_request(true), api_actor()).await.unwrap();
            assert!(report.affected.is_empty());
            artifact.id
        })
    });

    let id = artifact_id.to_string();
    let lines: Vec<_> = captured
        .iter()
        .filter(|e| e.level == tracing::Level::INFO && e.field("artifact_id") == Some(id.as_str()))
        .filter(|e| {
            e.message()
                .starts_with("provenance-misrejection repair left an artifact alone")
        })
        .collect();
    assert_eq!(lines.len(), 1, "{captured:#?}");
    assert_eq!(lines[0].field("disproof_position"), Some("Some(1)"));
    assert_eq!(lines[0].field("reason"), Some("DigestMismatch"));
    assert!(
        lines[0]
            .message()
            .contains("The pairing is an observation, not a proof of one append"),
        "{}",
        lines[0].message()
    );
}
