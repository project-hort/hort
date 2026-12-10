//! Integration test — de-configuring a repository must not delete its
//! artifacts, on either deletion path, driven through the use cases
//! against a real database.
//!
//! # Why this test exists
//!
//! Deleting a `repositories` row cascades every `artifacts` row it holds
//! (`artifacts.repository_id … ON DELETE CASCADE`), and the purge worklist
//! cascades off `artifacts` in turn — so a repository delete used to remove
//! artifacts directly in SQL, with no `ArtifactDeleted` event, leaving
//! streams that describe artifacts the catalog no longer has. Both paths
//! that delete a repository now refuse a repository that still holds any
//! artifact row, live or soft-deleted:
//!
//! - the gitops apply, which must refuse **before its first write** (it has
//!   no rollback), so this drives the production composition
//!   (`apply_config_from_dir`) and asserts that a stage-1 object of the
//!   refused apply was not written;
//! - the local deletion, `RepositoryUseCase::delete`, over the Postgres
//!   adapter.
//!
//! Each refusal asserts the artifact rows, the worklist entries and the
//! stream events are exactly what they were, read back as raw SQL.
//!
//! # Skip-when-no-DB convention
//!
//! Every test early-returns when `DATABASE_URL` is unset. The pool is a
//! per-test throwaway database (`isolated_db_from`), and each test carries
//! the workspace-wide `#[serial(hort_pg_db)]` key because creating and
//! migrating that database is cluster-global work.

#![allow(clippy::expect_used)]

use std::env;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use serial_test::serial;
use sqlx::PgPool;
use tempfile::TempDir;
use uuid::Uuid;

use hort_adapters_postgres::repository_repo::PgRepositoryRepository;
use hort_app::error::AppError;
use hort_app::use_cases::apply_config_use_case::UpstreamHostAllowlist;
use hort_app::use_cases::repository_use_case::{CreateRepository, RepositoryUseCase};
use hort_domain::entities::repository::{ReplicationPriority, RepositoryFormat, RepositoryType};
use hort_domain::error::DomainError;
use hort_server::config::{AuthConfig, StorageConfig};
use hort_server::gitops_boot::{apply_config_from_dir, GitopsBootError};

async fn isolated_pool() -> Option<PgPool> {
    let url = env::var("DATABASE_URL").ok()?;
    let pool = hort_adapters_postgres::test_support::isolated_db_from(&url).await?;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;
    Some(pool)
}

fn write(dir: &Path, rel: &str, body: &str) {
    let full = dir.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create config subdir");
    }
    fs::write(full, body).expect("write config file");
}

fn write_repository(dir: &Path, name: &str) {
    write(
        dir,
        &format!("repositories/{name}.yaml"),
        &format!(
            "apiVersion: project-hort.de/v1
kind: ArtifactRepository
metadata:
  name: {name}
spec:
  name: {name}
  format: npm
  type: hosted
  storage: {{ backend: filesystem }}
  isPublic: true
  replicationPriority: immediate
"
        ),
    );
}

/// A stage-1 object: written before the stage-2 repository delete, so its
/// absence after a refused apply shows the refusal came before any write.
const STAGE_ONE_RULE: &str = "block-known-bad";

fn write_stage_one_rule(dir: &Path) {
    write(
        dir,
        &format!("policies/{STAGE_ONE_RULE}.yaml"),
        &format!(
            "apiVersion: project-hort.de/v1
kind: CurationRule
metadata:
  name: {STAGE_ONE_RULE}
spec:
  format: any
  pattern: \"evil-package*\"
  action: block
  reason: \"stage-one witness\"
"
        ),
    );
}

/// Run the production gitops apply over `config_dir`.
async fn apply(pool: &PgPool, config_dir: &Path) -> Result<(), GitopsBootError> {
    let storage_root = TempDir::new().expect("storage tempdir");
    let storage_cfg = StorageConfig::Filesystem {
        root: storage_root.path().to_path_buf(),
    };
    let hort_server::storage::StoragePorts { storage, .. } =
        hort_server::storage::build_with_mirror(&storage_cfg, None).expect("filesystem storage");
    apply_config_from_dir(
        pool,
        config_dir,
        &AuthConfig::Disabled,
        UpstreamHostAllowlist::Disabled,
        None,
        Arc::clone(&storage),
        storage_cfg.effective_backend(),
    )
    .await
    .map(|_status| ())
}

async fn scalar_i64(pool: &PgPool, sql: &'static str, bind: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("scalar read")
}

/// `curation_rules` rows carrying the stage-1 rule's name.
async fn stage_one_rule_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM public.curation_rules WHERE name = $1")
        .bind(STAGE_ONE_RULE)
        .fetch_one(pool)
        .await
        .expect("rule count")
}

async fn repository_id(pool: &PgPool, key: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT id FROM public.repositories WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .expect("repository lookup")
}

/// One artifact in `repo` with the rest of its trail: a purge-worklist
/// entry (cascades off `artifacts`) and an event on its stream (no foreign
/// key, survives any cascade). Soft-deleted when `soft_deleted`.
async fn seed_artifact_with_trail(pool: &PgPool, repo: Uuid, soft_deleted: bool) -> Uuid {
    let id = Uuid::new_v4();
    let hex = id.simple().to_string();
    let sha256 = format!("{hex}{hex}");
    sqlx::query(
        r#"INSERT INTO public.artifacts (
               id, repository_id, name, name_as_published, version, path,
               size_bytes, checksum_sha256, content_type, storage_key,
               quarantine_status
           ) VALUES ($1, $2, 'kept-pkg', 'kept-pkg', '1.0.0', $3,
                     1, $4, 'application/octet-stream', $4, 'released')"#,
    )
    .bind(id)
    .bind(repo)
    .bind(format!("kept-pkg/{hex}.tgz"))
    .bind(&sha256)
    .execute(pool)
    .await
    .expect("seed artifact");
    sqlx::query(
        "INSERT INTO public.artifact_purge_worklist (artifact_id, content_hash, refs_remaining) \
         VALUES ($1, $2, 0)",
    )
    .bind(id)
    .bind(&sha256)
    .execute(pool)
    .await
    .expect("seed worklist entry");
    sqlx::query(
        r#"INSERT INTO public.events
              (event_id, stream_id, stream_category, stream_position,
               event_type, event_version, event_data, correlation_id,
               actor_type, prev_event_hash, event_hash)
            VALUES ($1, $2, 'artifact', 0, 'ArtifactIngested', 1,
                    '{}'::jsonb, $1, 'system', $3, $4)"#,
    )
    .bind(id)
    .bind(format!("artifact-{id}"))
    .bind([0u8; 32].as_slice())
    .bind(id.as_bytes().repeat(2))
    .execute(pool)
    .await
    .expect("seed stream event");
    if soft_deleted {
        hort_adapters_postgres::test_support::soft_delete_artifact(pool, id).await;
    }
    id
}

/// `(artifact rows, worklist entries, stream events)` of one artifact.
async fn trail(pool: &PgPool, artifact: Uuid) -> (i64, i64, i64) {
    (
        scalar_i64(
            pool,
            "SELECT COUNT(*) FROM public.artifacts WHERE id = $1",
            artifact,
        )
        .await,
        scalar_i64(
            pool,
            "SELECT COUNT(*) FROM public.artifact_purge_worklist WHERE artifact_id = $1",
            artifact,
        )
        .await,
        scalar_i64(
            pool,
            "SELECT COUNT(*) FROM public.events WHERE stream_id = 'artifact-' || $1::text",
            artifact,
        )
        .await,
    )
}

/// The gitops half: apply `npm-keep` + `npm-gone`, seed an artifact in
/// `npm-gone`, then apply a configuration without `npm-gone` that also adds
/// a stage-1 curation rule. The apply must refuse, name the repository and
/// the count, write nothing, and leave the artifact's whole trail.
async fn assert_gitops_removal_refused(soft_deleted: bool) {
    let Some(pool) = isolated_pool().await else {
        return;
    };
    let dir = TempDir::new().expect("config tempdir");
    write_repository(dir.path(), "npm-keep");
    write_repository(dir.path(), "npm-gone");
    apply(&pool, dir.path()).await.expect("first apply");
    let gone = repository_id(&pool, "npm-gone")
        .await
        .expect("npm-gone was created");
    let artifact = seed_artifact_with_trail(&pool, gone, soft_deleted).await;
    let before = trail(&pool, artifact).await;
    assert_eq!(before, (1, 1, 1), "the baseline: the whole trail exists");

    fs::remove_file(dir.path().join("repositories/npm-gone.yaml")).expect("drop npm-gone");
    write_stage_one_rule(dir.path());
    let result = apply(&pool, dir.path()).await;

    match result {
        Err(GitopsBootError::PreflightValidate(msg)) => {
            assert!(msg.contains("'npm-gone'"), "names the repository: {msg}");
            assert!(
                msg.contains("1 artifact row(s)"),
                "carries the count: {msg}"
            );
        }
        other => panic!("expected a pre-write refusal, got {other:?}"),
    }
    assert_eq!(
        trail(&pool, artifact).await,
        before,
        "artifact trail untouched"
    );
    assert_eq!(
        repository_id(&pool, "npm-gone").await,
        Some(gone),
        "the repository is refused, not deleted"
    );
    assert_eq!(
        stage_one_rule_rows(&pool).await,
        0,
        "stage 1 of the refused apply was not written"
    );
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn gitops_removal_of_a_repository_holding_a_live_artifact_is_refused_before_any_write() {
    assert_gitops_removal_refused(false).await;
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn gitops_removal_of_a_repository_holding_only_soft_deleted_artifacts_is_refused() {
    assert_gitops_removal_refused(true).await;
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn gitops_removal_of_an_empty_repository_still_deletes_it() {
    let Some(pool) = isolated_pool().await else {
        return;
    };
    let dir = TempDir::new().expect("config tempdir");
    write_repository(dir.path(), "npm-keep");
    write_repository(dir.path(), "npm-gone");
    apply(&pool, dir.path()).await.expect("first apply");
    assert!(repository_id(&pool, "npm-gone").await.is_some());

    fs::remove_file(dir.path().join("repositories/npm-gone.yaml")).expect("drop npm-gone");
    write_stage_one_rule(dir.path());
    apply(&pool, dir.path())
        .await
        .expect("an empty repository removal applies");

    assert_eq!(repository_id(&pool, "npm-gone").await, None);
    assert!(repository_id(&pool, "npm-keep").await.is_some());
    // The positive control for the refusal tests' stage-1 witness: the
    // same rule file, applied without a refusal, does produce the row. A
    // rule that never loaded would read zero there too, and the witness
    // would hold vacuously.
    assert_eq!(
        stage_one_rule_rows(&pool).await,
        1,
        "the stage-1 rule of a successful apply is written"
    );
}

/// The local half: `RepositoryUseCase::delete` over the Postgres adapter
/// refuses a repository holding a live artifact and one holding only a
/// soft-deleted artifact, and still deletes an empty one.
#[tokio::test]
#[serial(hort_pg_db)]
async fn local_deletion_refuses_a_populated_repository_and_deletes_an_empty_one() {
    let Some(pool) = isolated_pool().await else {
        return;
    };
    let uc = RepositoryUseCase::new(Arc::new(PgRepositoryRepository::new(pool.clone())));
    let create = |key: &str| CreateRepository {
        key: key.into(),
        name: key.into(),
        description: None,
        format: RepositoryFormat::Npm,
        repo_type: RepositoryType::Hosted,
        storage_backend: "filesystem".into(),
        storage_path: format!("/data/{key}"),
        upstream_url: None,
        is_public: true,
        replication_priority: ReplicationPriority::LocalOnly,
        promotion: None,
        curation_rule_names: Vec::new(),
    };

    for (key, soft_deleted) in [("npm-live", false), ("npm-soft-deleted", true)] {
        let repo = uc
            .create(create(key))
            .await
            .expect("create local repository");
        let artifact = seed_artifact_with_trail(&pool, repo.id, soft_deleted).await;
        let before = trail(&pool, artifact).await;

        match uc.delete(repo.id).await {
            Err(AppError::Domain(DomainError::RepositoryNotEmpty {
                name,
                artifact_rows,
            })) => {
                assert_eq!(name, key);
                assert_eq!(artifact_rows, 1);
            }
            other => panic!("{key}: expected RepositoryNotEmpty, got {other:?}"),
        }
        assert_eq!(
            trail(&pool, artifact).await,
            before,
            "{key}: trail untouched"
        );
        assert_eq!(repository_id(&pool, key).await, Some(repo.id));
    }

    let empty = uc.create(create("npm-empty")).await.expect("create");
    uc.delete(empty.id)
        .await
        .expect("an empty local repository deletes");
    assert_eq!(repository_id(&pool, "npm-empty").await, None);
}
