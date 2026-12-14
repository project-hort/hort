//! Real-DB checks that a `quarantined` artifact always has a way out of the
//! hold: the anchor a superseding verdict stamps reaches the row, and a row
//! that is already held without one is released by the sweep once
//! `created_at + D` has elapsed.
//!
//! # Why real adapters, end to end
//!
//! The verdict write is column-scoped (it must not write a stale snapshot
//! back over a concurrently-committed transition), so whether the anchor a
//! verdict stamps actually reaches the row is a property of the Postgres
//! adapter's statement — an assertion against the `Artifact` the use case
//! hands its commit shows only what the use case meant to write. And
//! selection is not release: `release_expired` decides from the stream, so
//! the only proof that an anchor-less row leaves the hold is a sweep that
//! runs through the real candidacy query, the real release decision and the
//! real commit.
//!
//! Every adapter the paths touch is the Postgres one; only the CAS store is
//! the in-memory double, because a zero-finding scan writes no blob.
//!
//! # Skip-when-no-DB convention
//!
//! Every test early-returns when `DATABASE_URL` is unset. Each takes its own
//! throwaway database (`isolated_db_from`), and creating and migrating that
//! is cluster-global work, so each also carries the workspace-wide
//! `#[serial(hort_pg_db)]` key.

#![allow(clippy::expect_used)]

use std::env;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use serial_test::serial;
use sqlx::PgPool;
use uuid::Uuid;

use hort_adapters_postgres::artifact_lifecycle::PgArtifactLifecycle;
use hort_adapters_postgres::artifact_metadata_repo::PgArtifactMetadataRepository;
use hort_adapters_postgres::artifact_repo::PgArtifactRepository;
use hort_adapters_postgres::event_store::PgEventStore;
use hort_adapters_postgres::jobs_repository::PgJobsRepository;
use hort_adapters_postgres::pg_content_reference_repo::PgContentReferenceRepo;
use hort_adapters_postgres::policy_projection_repo::PgPolicyProjectionRepository;
use hort_adapters_postgres::quarantine_release_candidates::PgQuarantineReleaseCandidatesRepository;
use hort_adapters_postgres::repository_repo::PgRepositoryRepository;
use hort_adapters_postgres::repository_upstream_mapping_repo::PgRepositoryUpstreamMappingRepo;
use hort_app::event_store_publisher::EventStorePublisher;
use hort_app::task_handlers::QuarantineReleaseSweepHandler;
use hort_app::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use hort_app::use_cases::quarantine_use_case::QuarantineUseCase;
use hort_app::use_cases::test_support::MockStoragePort;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::events::{
    system_actor, ArtifactReleased, DomainEvent, PersistedEvent, ReleaseReason, ScanAssessment,
    StreamId,
};
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::event_store::{EventStore, ReadFrom};
use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};
use hort_domain::ports::task_handler::{TaskContext, TaskHandler};
use hort_domain::types::composition_role::CompositionRole;

/// A throwaway, fully-migrated database of this test's own, or `None`
/// when `DATABASE_URL` is unset.
async fn isolated_pool() -> Option<PgPool> {
    let url = env::var("DATABASE_URL").ok()?;
    let pool = hort_adapters_postgres::test_support::isolated_db_from(&url).await?;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;
    Some(pool)
}

/// The real adapters, and the use case and sweep composed over them the
/// way the worker composes them.
struct Harness {
    pool: PgPool,
    artifacts: Arc<PgArtifactRepository>,
    events: Arc<PgEventStore>,
    quarantine: Arc<QuarantineUseCase>,
}

impl Harness {
    async fn new(pool: PgPool) -> Self {
        let events = Arc::new(
            PgEventStore::new(pool.clone())
                .await
                .expect("PgEventStore::new"),
        );
        let artifacts = Arc::new(PgArtifactRepository::new(pool.clone(), events.clone()));
        let lifecycle = Arc::new(PgArtifactLifecycle::new(
            events.clone(),
            artifacts.clone(),
            Arc::new(PgArtifactMetadataRepository::new(pool.clone())),
        ));
        let policy_projections = Arc::new(PgPolicyProjectionRepository::new(pool.clone()));
        let content_references = Arc::new(PgContentReferenceRepo::new(pool.clone()));
        let anchor_resolver = Arc::new(QuarantineAnchorResolver::new(
            artifacts.clone(),
            content_references.clone(),
            policy_projections.clone(),
            Arc::new(PgRepositoryUpstreamMappingRepo::new(pool.clone())),
        ));
        let quarantine = Arc::new(QuarantineUseCase::new(
            artifacts.clone(),
            Arc::new(EventStorePublisher::without_broadcast(events.clone())),
            lifecycle,
            Arc::new(PgRepositoryRepository::new(pool.clone())),
            policy_projections,
            content_references,
            Arc::new(MockStoragePort::new()),
            Arc::new(PgJobsRepository::new(pool.clone())),
            anchor_resolver,
        ));
        Self {
            pool,
            artifacts,
            events,
            quarantine,
        }
    }

    /// One tick of the release sweep, through the handler the worker
    /// registers.
    async fn sweep(&self) {
        let handler = QuarantineReleaseSweepHandler::new(
            Arc::new(PgQuarantineReleaseCandidatesRepository::new(
                self.pool.clone(),
            )),
            self.quarantine.clone(),
        );
        handler
            .run(&serde_json::Value::Null, sweep_context())
            .await
            .expect("release sweep tick");
    }

    async fn stream(&self, artifact_id: Uuid) -> Vec<PersistedEvent> {
        self.events
            .read_stream(&StreamId::artifact(artifact_id), ReadFrom::Start, 10_000)
            .await
            .expect("read artifact stream")
    }

    /// Drive the artifact the way production does: no scanner reaches a
    /// verdict, so it is held `scan_indeterminate`; then one does, finds
    /// nothing, and the verdict supersedes the absent one.
    async fn indeterminate_then_clean(&self, artifact_id: Uuid) {
        self.quarantine
            .record_scan_indeterminate(
                artifact_id,
                "trivy".into(),
                "every backend unavailable".into(),
                3,
            )
            .await
            .expect("record_scan_indeterminate");
        assert_eq!(
            self.status(artifact_id).await,
            QuarantineStatus::ScanIndeterminate,
            "premise: the artifact is held for want of a verdict"
        );
        self.quarantine
            .record_scan_result(
                artifact_id,
                "trivy".into(),
                Vec::new(),
                ScanAssessment::Analysed,
                CompositionRole::Neither,
                None,
            )
            .await
            .expect("record_scan_result");
    }

    async fn status(&self, artifact_id: Uuid) -> QuarantineStatus {
        self.artifacts
            .find_by_id(artifact_id)
            .await
            .expect("find_by_id")
            .quarantine_status
    }
}

fn sweep_context() -> TaskContext {
    let now = Utc::now();
    TaskContext {
        task_job_id: Uuid::new_v4(),
        actor: system_actor(),
        correlation_id: Uuid::new_v4(),
        job_row: JobRow {
            id: Uuid::new_v4(),
            kind: "quarantine-release-sweep".to_string(),
            status: JobStatus::Running,
            params: Some(serde_json::Value::Null),
            actor_id: None,
            priority: 0,
            trigger_source: "test".to_string(),
            attempts: 1,
            created_at: now,
            updated_at: now,
            completed_at: None,
            last_error: None,
            result_summary: None,
            kind_fields: KindFields::Other,
        },
    }
}

async fn seed_repo(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let key = format!("it-anchor-{}", id.simple());
    sqlx::query(
        r#"INSERT INTO public.repositories (
               id, key, name, format, repo_type, storage_backend, storage_path,
               replication_priority
           ) VALUES (
               $1, $2, $3,
               'pypi'::repository_format,
               'hosted'::repository_type,
               'filesystem', $4,
               'local_only'::replication_priority
           )"#,
    )
    .bind(id)
    .bind(&key)
    .bind(&key)
    .bind(format!("/tmp/{key}"))
    .execute(pool)
    .await
    .expect("seed repository row");
    id
}

/// The repository's policy: scanning (`trivy`), with `secs` as its
/// quarantine window. Returns the policy id so a test can change the
/// window later, the way a re-applied policy does.
async fn seed_scanning_policy(pool: &PgPool, repo_id: Uuid, secs: i64) -> Uuid {
    let policy_id = Uuid::new_v4();
    sqlx::query(
        r#"INSERT INTO public.policy_projections (
               policy_id, name, scope, severity_threshold,
               rescan_interval_hours, quarantine_duration_secs,
               require_approval, archived, provenance_mode,
               scan_backends, stream_version
           ) VALUES (
               $1, $2, $3, 'high',
               24, $4,
               false, false, 'verify_if_present',
               ARRAY['trivy'], 1
           )"#,
    )
    .bind(policy_id)
    .bind(format!("it-anchor-policy-{}", policy_id.simple()))
    .bind(json!({ "Repository": repo_id }))
    .bind(secs)
    .execute(pool)
    .await
    .expect("seed policy_projections row");
    policy_id
}

async fn set_window(pool: &PgPool, policy_id: Uuid, secs: i64) {
    sqlx::query(
        "UPDATE public.policy_projections SET quarantine_duration_secs = $2 WHERE policy_id = $1",
    )
    .bind(policy_id)
    .bind(secs)
    .execute(pool)
    .await
    .expect("change the policy's window");
}

/// An artifact that ingest left downloadable and window-less — status
/// `None`, no anchor, the shape a `quarantineDuration: 0` ingest writes —
/// minted at `created_at`.
async fn seed_none_origin_artifact(pool: &PgPool, repo: Uuid, created_at: DateTime<Utc>) -> Uuid {
    let id = Uuid::new_v4();
    let key = id.simple().to_string();
    let sha256 = format!("{key}{key}");
    sqlx::query(
        r#"INSERT INTO public.artifacts (
               id, repository_id, name, name_as_published, version, path,
               size_bytes, checksum_sha256, content_type, storage_key,
               quarantine_status, quarantine_window_start, created_at, updated_at
           ) VALUES (
               $1, $2, 'anchor-it', 'anchor-it', '1.0.0', $3,
               0, $4, 'application/octet-stream', $4,
               NULL, NULL, $5, $5
           )"#,
    )
    .bind(id)
    .bind(repo)
    .bind(format!("anchor-it/1.0.0/{key}.tar.gz"))
    .bind(&sha256)
    .bind(created_at)
    .execute(pool)
    .await
    .expect("seed None-origin artifact row");
    id
}

/// The anchor the stream's last `ArtifactQuarantined` announced.
fn announced_anchor(stream: &[PersistedEvent]) -> Option<DateTime<Utc>> {
    stream.iter().rev().find_map(|e| match &e.event {
        DomainEvent::ArtifactQuarantined(q) => Some(q.quarantine_window_start),
        _ => None,
    })
}

/// A `None`-origin artifact that reaches `scan_indeterminate` and then
/// receives a non-blocking verdict while its window is still open is
/// returned to `Quarantined` — and the anchor that hold runs from is in
/// the **row**, re-read through the real adapter after the commit, equal
/// to the one its `ArtifactQuarantined` announced. Before the verdict
/// write filled a missing anchor, the status reached the row and the
/// anchor stayed on the stream, which is the `(quarantined, NULL)` shape
/// the sweep's candidacy then never selected.
#[tokio::test]
#[serial(hort_pg_db)]
async fn a_superseding_verdict_persists_the_anchor_it_stamps() {
    let Some(pool) = isolated_pool().await else {
        return;
    };
    let h = Harness::new(pool.clone()).await;
    let repo = seed_repo(&pool).await;
    // A day-long window and an artifact two hours old: the fast path
    // cannot release in the verdict's own batch, so the artifact stays
    // held and only the row can say for how long.
    seed_scanning_policy(&pool, repo, 24 * 3600).await;
    let created_at = Utc::now() - Duration::hours(2);
    let id = seed_none_origin_artifact(&pool, repo, created_at).await;

    h.indeterminate_then_clean(id).await;

    let row = h.artifacts.find_by_id(id).await.expect("find_by_id");
    assert_eq!(
        row.quarantine_status,
        QuarantineStatus::Quarantined,
        "a non-blocking verdict returns the artifact to the hold"
    );
    let announced = announced_anchor(&h.stream(id).await)
        .expect("the return to the hold announces its anchor on the stream");
    assert_eq!(
        row.quarantine_window_start,
        Some(announced),
        "the row carries the anchor its ArtifactQuarantined announced"
    );
    assert!(
        announced <= row.created_at,
        "a derived anchor is never later than the mint instant it is seeded from"
    );
}

/// The legacy population — a `quarantined` row with no stored anchor
/// whose stream carries a clean, passing verdict — is released by one
/// ordinary sweep tick once `created_at + D` has elapsed, and not before.
///
/// The row is produced by the real scan path and then has its anchor
/// cleared, which is exactly what the pre-fill verdict write left behind;
/// the window is then shortened so `created_at + D` lies in the past, the
/// way an operator's re-applied policy moves it.
#[tokio::test]
#[serial(hort_pg_db)]
async fn the_release_sweep_releases_an_anchorless_quarantined_row() {
    let Some(pool) = isolated_pool().await else {
        return;
    };
    let h = Harness::new(pool.clone()).await;
    let repo = seed_repo(&pool).await;
    let policy = seed_scanning_policy(&pool, repo, 24 * 3600).await;
    let id = seed_none_origin_artifact(&pool, repo, Utc::now() - Duration::hours(2)).await;
    h.indeterminate_then_clean(id).await;

    sqlx::query("UPDATE public.artifacts SET quarantine_window_start = NULL WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("leave the row as the pre-fill verdict write did");
    let row = h.artifacts.find_by_id(id).await.expect("find_by_id");
    assert_eq!(
        (row.quarantine_status, row.quarantine_window_start),
        (QuarantineStatus::Quarantined, None),
        "premise: the stranded shape"
    );
    let events_before = h.stream(id).await.len();

    // Inside the window — `created_at` is two hours old under a day-long
    // window — a tick must leave it held.
    h.sweep().await;
    assert_eq!(
        h.status(id).await,
        QuarantineStatus::Quarantined,
        "an anchor-less row is not released before created_at + D"
    );

    // An hour-long window puts `created_at + D` an hour in the past.
    set_window(&pool, policy, 3600).await;
    h.sweep().await;

    let row = h.artifacts.find_by_id(id).await.expect("find_by_id");
    assert_eq!(
        row.quarantine_status,
        QuarantineStatus::Released,
        "one sweep tick releases the stranded row once its window has elapsed"
    );
    let stream = h.stream(id).await;
    let appended: Vec<&DomainEvent> = stream[events_before..].iter().map(|e| &e.event).collect();
    assert!(
        matches!(
            appended.as_slice(),
            [DomainEvent::ArtifactReleased(ArtifactReleased {
                artifact_id,
                released_by: ReleaseReason::Timer,
                ..
            })] if *artifact_id == id
        ),
        "the release is the timer's, and it is the only thing the sweep appended; got \
         {appended:?}"
    );
}
