use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::entities::artifact::{Artifact, ArtifactMetadata, QuarantineStatus};
use crate::error::{DomainError, DomainResult};
use crate::events::StreamId;
use crate::ports::content_reference_index::ContentReference;
use crate::ports::event_store::{AppendEvents, AppendResult};
use crate::ports::repo_security_score_repository::ScoreDelta;
use crate::ports::scan_findings_repository::ScanFindingsRow;
use crate::types::sbom::SbomComponent;

use super::BoxFuture;

/// An ingest-time job to enqueue **atomically** with the artifact's creation
/// transition. The common job fields (`artifact_id`, `repository_id`,
/// `content_hash`) come from the `artifact` the commit method already carries;
/// each variant adds only its kind-specific parameters.
///
/// Consumed by [`ArtifactLifecyclePort::commit_transition_with_enqueues`] to
/// close the ingest dual-write hazard — an artifact must never be left with a
/// `ScanRequested` / provenance-gate event but no `jobs` row, which strands it
/// in quarantine (unscanned/unverified, recoverable only by a manual rescan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestEnqueue {
    /// A `kind='scan'` job — the ingest-time auto-scan. **Idempotent** on the
    /// `(artifact_id) WHERE kind='scan'` partial-unique index: a pre-existing
    /// scan job is a benign no-op, NOT a commit rollback.
    Scan {
        format: String,
        priority: i16,
        trigger_source: String,
    },
    /// A `kind='provenance-verify'` job — the ingest-time provenance gate
    /// (ADR 0027). The `jobs.params` is `{"artifact_id": <artifact.id>}`,
    /// derived from the artifact; no idempotency key (one verify per ingest).
    ProvenanceVerify {
        priority: i16,
        trigger_source: String,
    },
}

/// **The** identity rule for an artifact-lifecycle commit: the event
/// batch must be about the artifact whose projection row the same commit
/// writes.
///
/// Every method on [`ArtifactLifecyclePort`] takes an `&Artifact` and an
/// [`AppendEvents`] that each name an artifact independently — the row's
/// `id` and the batch's [`StreamId`] — and persists both together. The
/// atomicity is the point of the port, and it is also what makes a
/// mismatched pair worse than a dual write: a pair that disagrees commits
/// **durably and in full**, leaving the `artifacts` row saying one thing
/// and the stream it is supposed to be derived from saying another, with
/// no intermediate state for anything to notice. Nothing downstream
/// recovers from that — the chain verifier checks the chain against
/// itself and against its anchors and never reads the projection, so a
/// contradiction between them is invisible to it while both halves
/// verify individually.
///
/// So the pair is refused before it is written. The comparison is
/// two-field equality on [`StreamId`] (`category` and `entity_id`), which
/// also rejects an artifact-id-shaped stream in the wrong category.
///
/// # Why this lives in the domain layer rather than in the adapter
///
/// The port is backend-agnostic by decision (ADR 0004: *"A backend cannot
/// satisfy the contract by accepting the parameter and ignoring it"*), and
/// there is exactly one implementation today. A rule written inside that
/// implementation is a rule the second one inherits the absence of without
/// ever seeing it — the same reason
/// [`require_https_metadata_url`](crate::ports::format_handler::require_https_metadata_url)
/// and [`cap_finding_title`](crate::types::finding::cap_finding_title)
/// are single-sourced here. Every implementation calls this; a test double
/// that round-trips the pair — one whose recorded artifact is readable
/// back beside the events it accepted — calls it too, because a double
/// that accepts a pair production refuses lets a test stand on a state the
/// system cannot reach.
///
/// [`DomainError::Invariant`] rather than `Validation`: no caller input
/// reaches this: the mismatch is a wiring defect in the use case that
/// built the pair, and re-running it produces the same pair.
pub fn require_paired_artifact_stream(
    artifact: &Artifact,
    events: &AppendEvents,
) -> DomainResult<()> {
    let expected = StreamId::artifact(artifact.id);
    if events.stream_id == expected {
        return Ok(());
    }
    Err(DomainError::Invariant(format!(
        "artifact-lifecycle commit pairs artifact {} with event stream {}, not {expected}",
        artifact.id, events.stream_id
    )))
}

/// Outbound port for atomic artifact lifecycle transitions.
///
/// Each call persists both the domain events and the mutated artifact state
/// in a single transaction. This eliminates the dual-write hazard where
/// `EventStore::append` + `ArtifactRepository::save` could leave the
/// event log and artifact table inconsistent if a crash occurs between them.
///
/// Atomicity is not agreement, and every method here therefore owes the
/// caller both: see [`require_paired_artifact_stream`], which every
/// implementation calls before it writes anything.
pub trait ArtifactLifecyclePort: Send + Sync {
    /// Atomically append events to the artifact's stream, persist the
    /// artifact's updated state, and optionally upsert the
    /// `artifact_metadata` projection row.
    ///
    /// `metadata` is `Some` only on the ingest path where the format
    /// handler produced an upload-payload metadata blob. State
    /// transitions (quarantine, release, promotion) pass `None` —
    /// metadata is ingest-time-only and is never overwritten by later
    /// transitions today.
    fn commit_transition(
        &self,
        artifact: &Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
    ) -> BoxFuture<'_, DomainResult<AppendResult>>;

    /// `commit_transition` extended with an optional
    /// `repo_security_scores` projection bump.
    ///
    /// `score_delta` is `Some((repository_id, delta))` when the caller
    /// has computed a non-zero delta to apply to the
    /// `repo_security_scores` row in the same transaction. The Postgres
    /// adapter applies the delta inside the existing event-append +
    /// artifact-save transaction so the projection never falls out of
    /// sync with the event log; mock impls used by `hort-app` tests
    /// record the delta for assertion.
    ///
    /// Default impl forwards to [`Self::commit_transition`] and drops
    /// the delta — adequate for legacy callers and inbound-HTTP test
    /// fixtures that don't exercise the score projection. Real
    /// production impls (the Postgres adapter and the application-layer
    /// `MockArtifactLifecycle`) override this method.
    fn commit_transition_with_score<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
        _score_delta: Option<(Uuid, ScoreDelta)>,
    ) -> BoxFuture<'a, DomainResult<AppendResult>> {
        // The default forward keeps the behaviour identical for
        // legacy callers. Adapters that care about the score
        // projection override the body to apply the delta in-tx.
        self.commit_transition(artifact, events, metadata)
    }

    /// Atomic dual-write for a scan
    /// result.
    ///
    /// Persists, in a single SQL transaction:
    ///
    /// 1. The supplied `events` batch (typically `ScanCompleted` plus
    ///    optional `ArtifactBecameVulnerable` and the policy-driven
    ///    `PolicyEvaluated(Fail) + ArtifactRejected` reject path).
    /// 2. The per-finding rows in `scan_findings_rows` — invariant:
    ///    per-finding rows must NEVER land without a
    ///    corresponding `ScanCompleted` event.
    /// 3. The artifact state mutation (`artifact`) — already mutated
    ///    by the use case, just persisted here: its `quarantine_status`
    ///    (conditionally — see `prior_status` below), and its
    ///    `quarantine_window_start` **only where the stored row has
    ///    none**. A verdict that returns a `scan_indeterminate` artifact
    ///    to `Quarantined` stamps the anchor it is held under, and a row
    ///    that never had one must receive it; a row that already carries
    ///    an anchor keeps it, because `artifact` is a snapshot that can
    ///    be older than a concurrently-committed transition.
    /// 4. `artifacts.last_scan_at = last_scan_at`.
    /// 5. Optional `repo_security_scores` projection bump
    ///    (`score_delta`).
    /// 6. Optional `sbom_components` REPLACE for the
    ///    artifact. When `sbom_components` is `Some(slice)`, the
    ///    adapter DELETEs every existing `(artifact_id, purl)` row for
    ///    `artifact.id` and INSERTs the supplied components — both
    ///    inside the same scan transaction. `None` skips the projection
    ///    write entirely (contract: the artifact had no
    ///    extractable SBOM; existing rows stay; eventual cleanup is a
    ///    future concern).
    ///
    /// Existing [`commit_transition`] stays for non-scan transitions.
    ///
    /// This method deliberately has no default impl. The
    /// previous default returned a `DomainError::Invariant` carrying
    /// the magic string `"commit_scan_result not implemented"`, which
    /// the application-layer `QuarantineUseCase` then string-matched
    /// to fall back to a per-row + transition path. Forcing every
    /// `ArtifactLifecyclePort` impl to implement this method removes
    /// the string-match dispatch.
    ///
    /// `prior_status` is the `quarantine_status` the caller **loaded**,
    /// before the domain transition mutated `artifact` — see
    /// [`Self::commit_provenance_verdict`]'s doc for the full
    /// skip-unchanged / conditional-write contract both verdict methods
    /// share (issue #108 H2b).
    ///
    /// `too_many_arguments`: 8 with `&self` — the scan dual-write's
    /// irreducible payload (events + findings + `last_scan_at` + score +
    /// SBOM) plus #108's `prior_status` guard. Bundling into a struct
    /// would churn every impl and call site for no behavioural gain; each
    /// parameter is already individually documented above.
    #[allow(clippy::too_many_arguments)]
    fn commit_scan_result_with_score<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        scan_findings_rows: &'a [ScanFindingsRow],
        last_scan_at: DateTime<Utc>,
        score_delta: Option<(Uuid, ScoreDelta)>,
        sbom_components: Option<&'a [SbomComponent]>,
        prior_status: QuarantineStatus,
    ) -> BoxFuture<'a, DomainResult<AppendResult>>;

    /// Atomically commit a **creation transition**, enqueue its ingest-time
    /// jobs (the auto-scan and the provenance gate), and record its
    /// content-reference `edges`.
    ///
    /// ## No-strand guarantee (backend-defined)
    ///
    /// Commits the `events` batch + artifact state + optional `metadata`
    /// **and** ensures every [`IngestEnqueue`] in `enqueues` becomes a durable
    /// `jobs` row, such that **no event-without-job intermediate state is ever
    /// observable**: an artifact must never carry a `ScanRequested` /
    /// provenance-gate event without its corresponding `jobs` row, which would
    /// strand it in quarantine (unscanned / unverified — fail-closed, but
    /// recoverable only by an operator-triggered manual rescan).
    ///
    /// ## No-edgeless-artifact guarantee
    ///
    /// Every [`ContentReference`] in `edges` is subject to the same
    /// all-or-nothing rule, for a reason that points the other way: a
    /// `content_references` row is a **claim on bytes**, and the storage GC
    /// deletes a CAS blob precisely when no row targets its hash. An artifact
    /// committed without its `primary_content` edge therefore counts **zero**
    /// against its own content, and a released sibling carrying the same bytes
    /// — CAS deduplicates, so the hash is shared — drives the observed count
    /// to zero and authorises the delete. A missing edge does not postpone
    /// collection, it brings it forward, and the artifact it belongs to is the
    /// one left pointing at bytes that no longer exist. So an edge whose
    /// insert fails rolls the whole transition back: the upload fails and is
    /// retriable, which is recoverable, where an edgeless committed artifact
    /// is not.
    ///
    /// What the contract requires is the all-or-nothing, not an order. A
    /// backend that enforces referential integrity between an edge and its
    /// source necessarily applies `edges` **after** the artifact state — the
    /// Postgres adapter's `content_references.source_artifact_id` foreign key
    /// does, so it writes them last; an in-memory double with no such
    /// constraint is free to order them however makes its failure injection
    /// faithful.
    ///
    /// Repeated `(repository_id, source_artifact_id, target_content_hash,
    /// kind)` is an upsert, exactly as [`ContentReferenceIndex::insert`]
    /// defines it, so a retried transition writes the same set.
    ///
    /// [`ContentReferenceIndex::insert`]:
    ///     crate::ports::content_reference_index::ContentReferenceIndex::insert
    ///
    /// *How* the guarantee is met is the adapter's choice — it is **not** part
    /// of the contract, so callers must never assume a shared backend:
    /// - The Postgres adapter spans **one SQL transaction** (events, artifact,
    ///   metadata, and the `jobs` inserts commit-or-roll-back together) — the
    ///   transparent fast path while the event store and the `jobs` table share
    ///   one database.
    /// - A **native event-store** adapter (a different backend from the
    ///   Postgres `jobs` table) MUST NOT assume a shared transaction; it
    ///   fulfils the same guarantee via a transactional outbox / event-stream
    ///   materialization (the durable `ScanRequested` event is the enqueue
    ///   intent; a subscriber materializes the `jobs` row, idempotent on the
    ///   `(artifact_id) WHERE kind='scan'` partial-unique index). Tracked in
    ///   the open-items register ("native event-store ingest-enqueue
    ///   no-strand").
    ///
    /// The scan enqueue is **idempotent** (`ON CONFLICT DO NOTHING` on that
    /// partial-unique index): a pre-existing scan job is a benign no-op, never
    /// a rollback. Any *other* enqueue failure rolls back the whole transition
    /// — the artifact is simply not ingested (the caller's upload fails and is
    /// retriable), never ingested-but-stranded.
    ///
    /// ## Default impl — test doubles only
    ///
    /// The default forwards to [`Self::commit_transition`] and **drops** both
    /// the enqueues and the edges; it does **not** fulfil either guarantee and
    /// exists only so transition-only test doubles compile (mirrors the lossy
    /// default on [`Self::commit_transition_with_score`]). **Every production
    /// adapter MUST override it.**
    fn commit_transition_with_enqueues<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
        enqueues: &'a [IngestEnqueue],
        edges: &'a [ContentReference],
    ) -> BoxFuture<'a, DomainResult<AppendResult>> {
        let _ = (enqueues, edges);
        self.commit_transition(artifact, events, metadata)
    }

    /// Atomically append a **provenance-verdict** transition
    /// (`ProvenanceVerified`, `ProvenanceHeld`, or `ProvenanceRejected` + its
    /// `ArtifactRejected` companion) and persist ONLY the
    /// `quarantine_status` column — never the artifact's full row.
    ///
    /// `commit_transition` persists the caller's full in-memory `Artifact`
    /// snapshot. Provenance-verdict application follows a slow bundle-fetch
    /// / CAS-read round trip after the artifact was first loaded, so that
    /// snapshot can be stale by the time this commits; a full-row
    /// write-back would clobber any column a concurrently-committed
    /// transition wrote in the meantime — most critically
    /// `quarantine_window_start`, the quarantine anchor (issue #90). This
    /// method writes `artifact.quarantine_status` (+ `updated_at`) and
    /// nothing else, so a concurrently-committed transition's other
    /// columns survive.
    ///
    /// ## `prior_status` — the status-column guard (issue #108 H2b)
    ///
    /// #90 (above) scoped the write to the status column, which protected
    /// every OTHER column from the stale snapshot — but left
    /// `quarantine_status` itself, the security-load-bearing column,
    /// written unconditionally from that same stale snapshot. A signed
    /// image that also trips a scan policy could therefore resurrect
    /// `Rejected → Quarantined` and timer-release.
    ///
    /// `prior_status` is the `quarantine_status` the caller **loaded**,
    /// before the domain transition mutated `artifact`. Implementations
    /// MUST honour both halves of the contract:
    ///
    /// 1. **Skip-unchanged.** When `artifact.quarantine_status ==
    ///    prior_status` the transition did not change the status (the
    ///    `ProvenanceVerified` case — the artifact stays `Quarantined`),
    ///    so the status column MUST NOT be written at all. This removes
    ///    the revert vector at the source, independent of any timing
    ///    window: there is simply no write to lose a race with.
    /// 2. **Conditional write.** Otherwise the write MUST be conditional
    ///    on the persisted row still holding `prior_status` (`WHERE id =
    ///    $ AND quarantine_status IS NOT DISTINCT FROM $prior`). A
    ///    present row whose status has since changed MUST fail
    ///    [`DomainError::Conflict`] — NOT be overwritten, and NOT be
    ///    reported as [`DomainError::NotFound`] (which stays reserved for
    ///    a genuinely absent id).
    ///
    /// This is defense-in-depth *behind* the event-store OCC: both verdict
    /// paths append to the same `StreamId::artifact(id)`, so a concurrent
    /// verdict's append already makes the later append fail `Conflict`
    /// before the projection write is reached. The conditional UPDATE
    /// catches any future path whose append does not conflict.
    ///
    /// ## Default impl — test doubles only
    ///
    /// Forwards to [`Self::commit_transition`] (full-row write, and
    /// therefore honouring NEITHER guarantee above). Production adapters
    /// MUST override it.
    fn commit_provenance_verdict<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        prior_status: QuarantineStatus,
    ) -> BoxFuture<'a, DomainResult<AppendResult>> {
        let _ = prior_status;
        self.commit_transition(artifact, events, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal artifact at `id` in `status` — every field a test here
    /// does not care about, which is all of them but those two. One
    /// fixture rather than a literal per test: the struct is twenty-one
    /// fields wide and the tests differ in two.
    fn artifact_at(id: Uuid, status: QuarantineStatus) -> Artifact {
        Artifact {
            id,
            repository_id: Uuid::nil(),
            name: "n".into(),
            name_as_published: "n".into(),
            version: None,
            path: "/".into(),
            size_bytes: 0,
            sha256_checksum: "a".repeat(64).parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: status,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// An empty batch against `stream` — enough to carry the stream id,
    /// which is the only field the pairing rule reads.
    fn empty_batch_for(stream: StreamId) -> AppendEvents {
        AppendEvents {
            stream_id: stream,
            expected_version: crate::ports::event_store::ExpectedVersion::NoStream,
            events: vec![],
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: crate::events::system_actor(),
        }
    }

    // ---- require_paired_artifact_stream --------------------------------

    /// The pair that agrees is accepted — the shape every production
    /// call site builds.
    #[test]
    fn a_batch_on_the_artifacts_own_stream_is_paired() {
        let id = Uuid::from_u128(0xA11);
        let artifact = artifact_at(id, QuarantineStatus::Quarantined);
        let events = empty_batch_for(StreamId::artifact(id));
        assert!(require_paired_artifact_stream(&artifact, &events).is_ok());
    }

    /// A batch on another artifact's stream is refused, and the message
    /// names both sides so the wiring defect is locatable from a log
    /// line alone.
    #[test]
    fn a_batch_on_another_artifacts_stream_is_refused() {
        let mine = Uuid::from_u128(0xA11);
        let theirs = Uuid::from_u128(0xB22);
        let artifact = artifact_at(mine, QuarantineStatus::Quarantined);
        let events = empty_batch_for(StreamId::artifact(theirs));
        let err = require_paired_artifact_stream(&artifact, &events)
            .expect_err("a pair naming two artifacts must not be accepted");
        assert!(
            matches!(err, DomainError::Invariant(_)),
            "a mismatched pair is an internal breach, not caller input: {err:?}"
        );
        let rendered = err.to_string();
        assert!(
            rendered.contains(&mine.to_string()) && rendered.contains(&theirs.to_string()),
            "the message must name both sides: {rendered}"
        );
    }

    /// The comparison is on the whole [`StreamId`], not on its
    /// `entity_id`: a batch carrying the artifact's own id under a
    /// different category is a different stream and is refused too.
    #[test]
    fn a_batch_on_the_right_id_in_the_wrong_category_is_refused() {
        let id = Uuid::from_u128(0xA11);
        let artifact = artifact_at(id, QuarantineStatus::None);
        let events = empty_batch_for(StreamId::policy(id));
        assert_eq!(StreamId::policy(id).entity_id, artifact.id);
        assert!(
            require_paired_artifact_stream(&artifact, &events).is_err(),
            "the same id under another category is not the artifact's stream"
        );
    }

    /// Compile-time assertion that `ArtifactLifecyclePort` is dyn-compatible.
    #[test]
    fn port_is_dyn_compatible() {
        // Compile-time: resolves only if the trait is dyn-compatible.
        // Runtime: size_of call executes in the test body for coverage.
        let _ = size_of::<&dyn ArtifactLifecyclePort>();
    }

    /// Default `commit_transition_with_score` forwards to
    /// `commit_transition` and ignores the score delta. A mock that
    /// overrides only `commit_transition` and inherits the default
    /// must observe both calls landing through `commit_transition`.
    #[tokio::test]
    async fn default_commit_transition_with_score_forwards_to_commit_transition() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingLifecycle {
            calls: Arc<AtomicUsize>,
        }
        impl ArtifactLifecyclePort for CountingLifecycle {
            fn commit_transition(
                &self,
                _artifact: &Artifact,
                _events: AppendEvents,
                _metadata: Option<ArtifactMetadata>,
            ) -> BoxFuture<'_, DomainResult<AppendResult>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![0],
                    })
                })
            }

            // `commit_scan_result_with_score`
            // is deliberately not defaulted; this stub is unreachable in the
            // current test (which only drives `commit_transition_with_score`).
            #[allow(clippy::too_many_arguments)]
            fn commit_scan_result_with_score<'a>(
                &'a self,
                _artifact: &'a Artifact,
                _events: AppendEvents,
                _scan_findings_rows: &'a [ScanFindingsRow],
                _last_scan_at: DateTime<Utc>,
                _score_delta: Option<(Uuid, ScoreDelta)>,
                _sbom_components: Option<&'a [SbomComponent]>,
                _prior_status: QuarantineStatus,
            ) -> BoxFuture<'a, DomainResult<AppendResult>> {
                Box::pin(async { unreachable!() })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let l = CountingLifecycle {
            calls: calls.clone(),
        };

        let artifact = artifact_at(Uuid::nil(), QuarantineStatus::None);

        let events = empty_batch_for(StreamId::artifact(Uuid::nil()));

        // Without score delta — forwards.
        l.commit_transition_with_score(&artifact, events.clone(), None, None)
            .await
            .unwrap();
        // With score delta — also forwards (delta is dropped by the
        // default; concrete impls apply it).
        l.commit_transition_with_score(
            &artifact,
            events,
            None,
            Some((Uuid::nil(), ScoreDelta::default())),
        )
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// The defaulted `commit_transition_with_enqueues` forwards to
    /// `commit_transition` and DROPS both the enqueues and the edges — the
    /// test-double-only behaviour (production adapters override to commit them
    /// atomically). Also exercises the `IngestEnqueue` value type.
    #[tokio::test]
    async fn default_commit_transition_with_enqueues_forwards_and_drops() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingLifecycle {
            calls: Arc<AtomicUsize>,
        }
        impl ArtifactLifecyclePort for CountingLifecycle {
            fn commit_transition(
                &self,
                _artifact: &Artifact,
                _events: AppendEvents,
                _metadata: Option<ArtifactMetadata>,
            ) -> BoxFuture<'_, DomainResult<AppendResult>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![0],
                    })
                })
            }
            #[allow(clippy::too_many_arguments)]
            fn commit_scan_result_with_score<'a>(
                &'a self,
                _artifact: &'a Artifact,
                _events: AppendEvents,
                _scan_findings_rows: &'a [ScanFindingsRow],
                _last_scan_at: DateTime<Utc>,
                _score_delta: Option<(Uuid, ScoreDelta)>,
                _sbom_components: Option<&'a [SbomComponent]>,
                _prior_status: QuarantineStatus,
            ) -> BoxFuture<'a, DomainResult<AppendResult>> {
                Box::pin(async { unreachable!() })
            }
        }

        // `IngestEnqueue` value type: Clone + PartialEq + Debug.
        let scan = IngestEnqueue::Scan {
            format: "pypi".into(),
            priority: 0,
            trigger_source: "ingest".into(),
        };
        let prov = IngestEnqueue::ProvenanceVerify {
            priority: 0,
            trigger_source: "ingest".into(),
        };
        assert_eq!(scan.clone(), scan);
        assert_ne!(scan, prov);
        assert!(format!("{scan:?}").contains("Scan"));

        let calls = Arc::new(AtomicUsize::new(0));
        let l = CountingLifecycle {
            calls: calls.clone(),
        };

        let artifact = artifact_at(Uuid::nil(), QuarantineStatus::None);
        let events = empty_batch_for(StreamId::artifact(Uuid::nil()));

        let edge = ContentReference {
            source_artifact_id: artifact.id,
            target_content_hash: artifact.sha256_checksum.clone(),
            kind: "primary_content".into(),
            metadata: serde_json::Value::Object(serde_json::Map::new()),
            repository_id: artifact.repository_id,
            recorded_at: Utc::now(),
        };

        // The default forwards to commit_transition (dropping the enqueues
        // and the edges alike).
        l.commit_transition_with_enqueues(
            &artifact,
            events.clone(),
            None,
            &[scan, prov],
            std::slice::from_ref(&edge),
        )
        .await
        .unwrap();
        // Empty enqueues and empty edges also forward.
        l.commit_transition_with_enqueues(&artifact, events, None, &[], &[])
            .await
            .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// The defaulted `commit_provenance_verdict` forwards to
    /// `commit_transition` with `metadata: None` — the test-double-only
    /// behaviour (production adapters override to a column-scoped write,
    /// issue #90).
    #[tokio::test]
    async fn default_commit_provenance_verdict_forwards_to_commit_transition() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingLifecycle {
            calls: Arc<AtomicUsize>,
        }
        impl ArtifactLifecyclePort for CountingLifecycle {
            fn commit_transition(
                &self,
                _artifact: &Artifact,
                _events: AppendEvents,
                metadata: Option<ArtifactMetadata>,
            ) -> BoxFuture<'_, DomainResult<AppendResult>> {
                assert!(
                    metadata.is_none(),
                    "commit_provenance_verdict's default must forward metadata: None"
                );
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![0],
                    })
                })
            }
            #[allow(clippy::too_many_arguments)]
            fn commit_scan_result_with_score<'a>(
                &'a self,
                _artifact: &'a Artifact,
                _events: AppendEvents,
                _scan_findings_rows: &'a [ScanFindingsRow],
                _last_scan_at: DateTime<Utc>,
                _score_delta: Option<(Uuid, ScoreDelta)>,
                _sbom_components: Option<&'a [SbomComponent]>,
                _prior_status: QuarantineStatus,
            ) -> BoxFuture<'a, DomainResult<AppendResult>> {
                Box::pin(async { unreachable!() })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let l = CountingLifecycle {
            calls: calls.clone(),
        };

        let artifact = artifact_at(Uuid::nil(), QuarantineStatus::Rejected);
        let events = empty_batch_for(StreamId::artifact(Uuid::nil()));

        l.commit_provenance_verdict(&artifact, events, QuarantineStatus::None)
            .await
            .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// `commit_scan_result_with_score` is
    /// non-defaulted on the trait. Every impl must provide a body, so
    /// any forwarding it does is its own choice (not the trait's).
    /// This compile-time witness confirms the method is required: a
    /// trait impl that omits `commit_scan_result_with_score` does not
    /// compile.
    #[tokio::test]
    async fn commit_scan_result_with_score_is_a_required_method() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct ScanResultLifecycle {
            calls: Arc<AtomicUsize>,
        }
        impl ArtifactLifecyclePort for ScanResultLifecycle {
            fn commit_transition(
                &self,
                _artifact: &Artifact,
                _events: AppendEvents,
                _metadata: Option<ArtifactMetadata>,
            ) -> BoxFuture<'_, DomainResult<AppendResult>> {
                Box::pin(async { unreachable!() })
            }

            #[allow(clippy::too_many_arguments)]
            fn commit_scan_result_with_score<'a>(
                &'a self,
                _artifact: &'a Artifact,
                _events: AppendEvents,
                _scan_findings_rows: &'a [ScanFindingsRow],
                _last_scan_at: DateTime<Utc>,
                _score_delta: Option<(Uuid, ScoreDelta)>,
                _sbom_components: Option<&'a [SbomComponent]>,
                _prior_status: QuarantineStatus,
            ) -> BoxFuture<'a, DomainResult<AppendResult>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![],
                    })
                })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let l = ScanResultLifecycle {
            calls: calls.clone(),
        };
        let artifact = artifact_at(Uuid::nil(), QuarantineStatus::None);
        let events = empty_batch_for(StreamId::artifact(Uuid::nil()));
        l.commit_scan_result_with_score(
            &artifact,
            events,
            &[],
            Utc::now(),
            None,
            None,
            QuarantineStatus::None,
        )
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// The `sbom_components` parameter is `Option`, so
    /// passing `None` (no SBOM) and `Some(&[])` (extracted SBOM with no
    /// listed components) are observably distinct call shapes. Pin the
    /// trait shape with a lifecycle that records which arm fired.
    #[tokio::test]
    async fn commit_scan_result_with_score_threads_sbom_components_argument() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct RecordingLifecycle {
            none_calls: Arc<AtomicUsize>,
            some_empty_calls: Arc<AtomicUsize>,
            some_nonempty_calls: Arc<AtomicUsize>,
        }
        impl ArtifactLifecyclePort for RecordingLifecycle {
            fn commit_transition(
                &self,
                _artifact: &Artifact,
                _events: AppendEvents,
                _metadata: Option<ArtifactMetadata>,
            ) -> BoxFuture<'_, DomainResult<AppendResult>> {
                Box::pin(async { unreachable!() })
            }

            #[allow(clippy::too_many_arguments)]
            fn commit_scan_result_with_score<'a>(
                &'a self,
                _artifact: &'a Artifact,
                _events: AppendEvents,
                _scan_findings_rows: &'a [ScanFindingsRow],
                _last_scan_at: DateTime<Utc>,
                _score_delta: Option<(Uuid, ScoreDelta)>,
                sbom_components: Option<&'a [SbomComponent]>,
                _prior_status: QuarantineStatus,
            ) -> BoxFuture<'a, DomainResult<AppendResult>> {
                match sbom_components {
                    None => self.none_calls.fetch_add(1, Ordering::SeqCst),
                    Some([]) => self.some_empty_calls.fetch_add(1, Ordering::SeqCst),
                    Some(_) => self.some_nonempty_calls.fetch_add(1, Ordering::SeqCst),
                };
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![],
                    })
                })
            }
        }

        let none_calls = Arc::new(AtomicUsize::new(0));
        let some_empty_calls = Arc::new(AtomicUsize::new(0));
        let some_nonempty_calls = Arc::new(AtomicUsize::new(0));
        let l = RecordingLifecycle {
            none_calls: none_calls.clone(),
            some_empty_calls: some_empty_calls.clone(),
            some_nonempty_calls: some_nonempty_calls.clone(),
        };
        let artifact = artifact_at(Uuid::nil(), QuarantineStatus::None);
        let events = empty_batch_for(StreamId::artifact(Uuid::nil()));

        l.commit_scan_result_with_score(
            &artifact,
            events.clone(),
            &[],
            Utc::now(),
            None,
            None,
            QuarantineStatus::None,
        )
        .await
        .unwrap();
        l.commit_scan_result_with_score(
            &artifact,
            events.clone(),
            &[],
            Utc::now(),
            None,
            Some(&[]),
            QuarantineStatus::None,
        )
        .await
        .unwrap();
        let comp = SbomComponent {
            purl: "pkg:npm/foo@1".into(),
            name: "foo".into(),
            version: Some("1".into()),
            ecosystem: crate::types::sbom::Ecosystem::Npm,
            licenses: vec![],
            direct_dependency: true,
        };
        let comps = [comp];
        l.commit_scan_result_with_score(
            &artifact,
            events,
            &[],
            Utc::now(),
            None,
            Some(&comps),
            QuarantineStatus::None,
        )
        .await
        .unwrap();

        assert_eq!(none_calls.load(Ordering::SeqCst), 1);
        assert_eq!(some_empty_calls.load(Ordering::SeqCst), 1);
        assert_eq!(some_nonempty_calls.load(Ordering::SeqCst), 1);
    }
}
