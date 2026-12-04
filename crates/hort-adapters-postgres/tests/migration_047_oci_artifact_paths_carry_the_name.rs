//! `047_oci_artifact_paths_carry_the_name.sql` — the rewrite that moves the
//! OCI image name out of `artifacts.name` and into the identity key.
//!
//! Every assertion here runs the **real migration file** over rows that
//! predate it, by deleting its `_sqlx_migrations` ledger row and re-running
//! the migrator. A copy of the `UPDATE` typed into the test would prove the
//! test agrees with itself; the statement under test is the one on disk.
//!
//! The migration has no DDL, so the rewind is the ledger row and nothing
//! else — which is also what makes the idempotence assertion exact: running
//! the migrator twice over the post-state is the production second run.

#![allow(clippy::expect_used)]

use std::env;

use serial_test::serial;
use sqlx::{Executor, PgPool};
use uuid::Uuid;

use hort_domain::oci::{parse_oci_artifact_path, OciArtifactRole};

/// The migration version this file is about.
const VERSION: i64 = 47;

/// Connect to a fresh isolated database with every migration applied.
async fn migrated_pool() -> Option<PgPool> {
    let url = env::var("DATABASE_URL").ok()?;
    let pool = hort_adapters_postgres::test_support::isolated_db_from(&url).await?;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;
    Some(pool)
}

/// Drop the ledger row for 047 so the next migrator run re-applies it over
/// whatever this test has seeded. Nothing else needs undoing: the migration
/// adds no object and changes no schema.
async fn rewind(pool: &PgPool) {
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(VERSION)
        .execute(pool)
        .await
        .expect("rewind the _sqlx_migrations row for 047");
}

/// Re-run the migrator, which re-applies exactly the rewound migration.
async fn reapply(pool: &PgPool) {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .expect("047 re-applies cleanly over pre-existing rows");
}

async fn seed_repo(pool: &PgPool) -> Uuid {
    let key = format!("oci-{}", Uuid::new_v4().simple());
    sqlx::query_scalar(
        "INSERT INTO repositories \
            (key, name, format, repo_type, storage_backend, storage_path, replication_priority) \
         VALUES ($1, $1, 'oci', 'hosted', 'filesystem', '/tmp/' || $1, 'local_only') \
         RETURNING id",
    )
    .bind(&key)
    .fetch_one(pool)
    .await
    .expect("seed an OCI repository")
}

/// A 64-hex SHA-256 derived from `seed`, so each row in a test has its own.
fn hex_of(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

/// Seed one artifact row verbatim at `path`, carrying `name`. Returns its id.
async fn seed_artifact(
    pool: &PgPool,
    repo: Uuid,
    name: &str,
    path: &str,
    hex: &str,
    deleted: bool,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO artifacts \
            (repository_id, name, name_as_published, path, size_bytes, \
             checksum_sha256, storage_key, content_type, deleted_at) \
         VALUES ($1, $2, $2, $3, 7, $4, 'cas/' || $4, 'application/octet-stream', \
                 CASE WHEN $5 THEN now() ELSE NULL END) \
         RETURNING id",
    )
    .bind(repo)
    .bind(name)
    .bind(path)
    .bind(hex)
    .bind(deleted)
    .fetch_one(pool)
    .await
    .expect("seed an artifact row")
}

async fn path_of(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT path FROM artifacts WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the row's path back")
}

async fn id_at_path(pool: &PgPool, repo: Uuid, path: &str) -> Option<Uuid> {
    sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2")
        .bind(repo)
        .bind(path)
        .fetch_optional(pool)
        .await
        .expect("resolve a path")
}

// ---------------------------------------------------------------------------
// The acceptance: reachable at the new path, and not at the old one.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial(hort_pg_db)]
async fn a_pre_migration_row_is_reachable_at_its_new_path_and_not_at_its_old_one() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let blob_hex = hex_of(0xa1);
    let manifest_hex = hex_of(0xa2);
    let blob = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &format!("blobs/sha256:{blob_hex}"),
        &blob_hex,
        false,
    )
    .await;
    let manifest = seed_artifact(
        &pool,
        repo,
        "single",
        &format!("manifests/sha256:{manifest_hex}"),
        &manifest_hex,
        false,
    )
    .await;

    reapply(&pool).await;

    assert_eq!(
        path_of(&pool, blob).await,
        format!("blobs/library/nginx/sha256:{blob_hex}"),
        "the role and the digest are the old path's two halves; the name comes from the row"
    );
    assert_eq!(
        path_of(&pool, manifest).await,
        format!("manifests/single/sha256:{manifest_hex}")
    );
    for old in [
        format!("blobs/sha256:{blob_hex}"),
        format!("manifests/sha256:{manifest_hex}"),
    ] {
        assert_eq!(
            id_at_path(&pool, repo, &old).await,
            None,
            "the name-free path resolves nothing afterwards: {old}"
        );
    }
}

/// Counter-assertion on the shape, not just the string: every path the
/// rewrite produces is one the read paths parse, with the row's own name as
/// its namespace. A rewrite that produced an unparseable path would satisfy
/// the equality above and leave the row unreachable by every reader.
#[tokio::test]
#[serial(hort_pg_db)]
async fn every_rewritten_path_parses_with_the_row_s_name_as_its_namespace() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    // Names at the edges of the grammar the path parser admits: nested,
    // single-component, and one literally equal to a role prefix.
    let names = ["library/nginx", "single", "blobs", "manifests", "a.b_c-d"];
    let mut seeded: Vec<(Uuid, &str, OciArtifactRole)> = Vec::new();
    for (index, name) in names.iter().enumerate() {
        for (role, prefix) in [
            (OciArtifactRole::Blob, "blobs"),
            (OciArtifactRole::Manifest, "manifests"),
        ] {
            let seed = u8::try_from(index).expect("few names") * 2
                + u8::from(role == OciArtifactRole::Manifest)
                + 1;
            let hex = hex_of(seed);
            let id = seed_artifact(
                &pool,
                repo,
                name,
                &format!("{prefix}/sha256:{hex}"),
                &hex,
                false,
            )
            .await;
            seeded.push((id, name, role));
        }
    }

    reapply(&pool).await;

    for (id, name, role) in seeded {
        let path = path_of(&pool, id).await;
        let parsed = parse_oci_artifact_path(&path)
            .unwrap_or_else(|| panic!("the rewritten path must parse: {path}"));
        assert_eq!(parsed.role, role, "{path}");
        assert_eq!(parsed.name, Some(name), "{path}");
    }
}

// ---------------------------------------------------------------------------
// Idempotence.
// ---------------------------------------------------------------------------

/// Running the migration twice leaves the same paths. The second run is the
/// real statement over the post-state, not a re-derivation: a rewritten path
/// carries a second `/` before its digest and so no longer matches the
/// anchored name-free pattern.
#[tokio::test]
#[serial(hort_pg_db)]
async fn running_the_migration_twice_leaves_identical_paths() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let hex = hex_of(0xb1);
    let id = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &format!("blobs/sha256:{hex}"),
        &hex,
        false,
    )
    .await;
    // A name that is itself a legal path tail, so a second pass that re-ran
    // the substitution would be visible as a doubled name segment.
    let nested_hex = hex_of(0xb2);
    let nested = seed_artifact(
        &pool,
        repo,
        "blobs/sha256",
        &format!("manifests/sha256:{nested_hex}"),
        &nested_hex,
        false,
    )
    .await;

    reapply(&pool).await;
    let after_first = (path_of(&pool, id).await, path_of(&pool, nested).await);

    rewind(&pool).await;
    reapply(&pool).await;
    let after_second = (path_of(&pool, id).await, path_of(&pool, nested).await);

    assert_eq!(
        after_first, after_second,
        "the rewrite is idempotent: a second run matches no row"
    );
    assert_eq!(after_first.0, format!("blobs/library/nginx/sha256:{hex}"));
    assert_eq!(
        after_first.1,
        format!("manifests/blobs/sha256/sha256:{nested_hex}")
    );
}

// ---------------------------------------------------------------------------
// The stated rule for a name the path grammar cannot carry.
// ---------------------------------------------------------------------------

/// `artifacts.name` is `NOT NULL`, so an absent name is unrepresentable and
/// an **empty** one is the case the rule has to answer. It, and every other
/// name outside the path grammar, keeps the name-free path: the alternative
/// is a path with an empty (or otherwise unparseable) name segment, which no
/// reader resolves and no writer can produce.
#[tokio::test]
#[serial(hort_pg_db)]
async fn a_name_the_path_grammar_cannot_carry_keeps_its_name_free_path() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let cases: Vec<(&str, String)> = vec![
        ("", "the empty name".to_string()),
        (
            "Library/NGINX",
            "uppercase, outside the wire grammar".to_string(),
        ),
        ("foo//bar", "an empty component".to_string()),
        (
            "-leading",
            "a component starting with a separator".to_string(),
        ),
        (
            "trailing-",
            "a component ending with a separator".to_string(),
        ),
        ("a..b", "consecutive separators".to_string()),
        ("a/b/c/d/e/f/g/h/i", "past the 8-component cap".to_string()),
        ("a".repeat(257).leak(), "past the 256-byte cap".to_string()),
    ];
    let mut seeded = Vec::new();
    for (index, (name, why)) in cases.iter().enumerate() {
        let hex = hex_of(u8::try_from(index).expect("few cases") + 0xc0);
        let path = format!("manifests/sha256:{hex}");
        let id = seed_artifact(&pool, repo, name, &path, &hex, false).await;
        seeded.push((id, path, why.clone()));
    }
    // And the row beside them that the migration DOES rewrite, so the
    // assertions below cannot be passing because the statement matched
    // nothing at all.
    let good_hex = hex_of(0xcf);
    let good = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &format!("manifests/sha256:{good_hex}"),
        &good_hex,
        false,
    )
    .await;

    reapply(&pool).await;

    for (id, path, why) in seeded {
        assert_eq!(
            path_of(&pool, id).await,
            path,
            "{why}: the row keeps the identity it has rather than being given a malformed one"
        );
    }
    assert_eq!(
        path_of(&pool, good).await,
        format!("manifests/library/nginx/sha256:{good_hex}"),
        "the grammar-valid neighbour is rewritten, so the statement did run"
    );
    // The negative half stated as a shape: no path in the table carries an
    // empty name segment.
    let empty_segments: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifacts \
          WHERE repository_id = $1 AND path ~ '^(blobs|manifests)//'",
    )
    .bind(repo)
    .fetch_one(&pool)
    .await
    .expect("count empty name segments");
    assert_eq!(
        empty_segments, 0,
        "a path with an empty name segment is one no reader resolves"
    );
}

// ---------------------------------------------------------------------------
// The one collision the target space admits.
// ---------------------------------------------------------------------------

/// During the release in which both shapes were readable, a re-push of the
/// same digest under the same name minted a NEW row at the name-carrying
/// path — ingest deduplicates on the path it builds. So a repository can hold
/// both, and rewriting the name-free row onto its twin's path would violate
/// `artifacts_repository_id_path_live_key` and fail the upgrade.
///
/// The migration leaves that row where it is. Nothing a client can see
/// changes: the twin holds the same bytes under the same name and is the row
/// every read already resolves.
#[tokio::test]
#[serial(hort_pg_db)]
async fn a_live_twin_at_the_target_path_leaves_the_name_free_row_alone() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let hex = hex_of(0xd1);
    let name_free_path = format!("manifests/sha256:{hex}");
    let twin_path = format!("manifests/library/nginx/sha256:{hex}");
    let name_free = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &name_free_path,
        &hex,
        /* deleted = */ false,
    )
    .await;
    let twin = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &twin_path,
        &hex,
        /* deleted = */ false,
    )
    .await;

    // The premise: the uniqueness rule the skip exists to respect.
    let key: Option<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes \
          WHERE schemaname = 'public' AND tablename = 'artifacts' \
            AND indexname = 'artifacts_repository_id_path_live_key'",
    )
    .fetch_optional(&pool)
    .await
    .expect("probe the live-path uniqueness key");
    let key = key.expect("the live-path uniqueness key must exist");
    assert!(
        key.contains("UNIQUE") && key.contains("WHERE (deleted_at IS NULL)"),
        "uniqueness is over live rows only: {key}"
    );

    reapply(&pool).await;

    assert_eq!(
        path_of(&pool, name_free).await,
        name_free_path,
        "the duplicate keeps its path rather than colliding with its twin"
    );
    assert_eq!(path_of(&pool, twin).await, twin_path);
}

/// The same collision one row over: a **soft-deleted** row is outside the
/// partial unique index, so neither rewriting one nor rewriting one onto a
/// live row's path can violate it — and the migration rewrites it, which is
/// what keeps the post-state uniform rather than splitting it by liveness.
#[tokio::test]
#[serial(hort_pg_db)]
async fn a_soft_deleted_row_is_rewritten_even_onto_a_live_row_s_path() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let hex = hex_of(0xe1);
    let target = format!("manifests/library/nginx/sha256:{hex}");
    let deleted = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &format!("manifests/sha256:{hex}"),
        &hex,
        /* deleted = */ true,
    )
    .await;
    let live = seed_artifact(
        &pool,
        repo,
        "library/nginx",
        &target,
        &hex,
        /* deleted = */ false,
    )
    .await;

    reapply(&pool).await;

    assert_eq!(path_of(&pool, deleted).await, target);
    assert_eq!(path_of(&pool, live).await, target);
    let at_target: i64 =
        sqlx::query_scalar("SELECT count(*) FROM artifacts WHERE repository_id = $1 AND path = $2")
            .bind(repo)
            .bind(&target)
            .fetch_one(&pool)
            .await
            .expect("count rows at the target path");
    assert_eq!(
        at_target, 2,
        "two rows at one path is admissible when only one of them is live"
    );
}

// ---------------------------------------------------------------------------
// Scope: the statement touches nothing else.
// ---------------------------------------------------------------------------

/// The discriminator is the path shape — exactly what the name-free OCI
/// builders produced — and not the repository's declared format, because the
/// `/v2/` plane serves whatever repository the URL names. A row whose path is
/// any other shape is untouched, including the other formats' paths and a
/// path that merely starts with a role prefix.
#[tokio::test]
#[serial(hort_pg_db)]
async fn a_path_outside_the_name_free_oci_shape_is_untouched() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;
    rewind(&pool).await;

    let hex = hex_of(0xf1);
    let untouched = [
        // Already name-carrying.
        format!("blobs/library/nginx/sha256:{hex}"),
        // Another digest algorithm is not the keyspace OCI projects into.
        format!("blobs/sha512:{hex}"),
        // Truncated and over-long digests.
        format!("manifests/sha256:{}", "a".repeat(63)),
        format!("manifests/sha256:{}", "a".repeat(65)),
        // Uppercase hex.
        format!("manifests/sha256:{}", "A".repeat(64)),
        // A role prefix that leads something else entirely.
        "manifests/v1.2.3".to_string(),
        // Other formats' identity paths.
        "pkg/1.0.0/pkg-1.0.0.tar.gz".to_string(),
        "com/example/app/1.0/app-1.0.jar".to_string(),
    ];
    let mut seeded = Vec::new();
    for (index, path) in untouched.iter().enumerate() {
        let row_hex = hex_of(u8::try_from(index).expect("few paths") + 0x10);
        seeded.push((
            seed_artifact(&pool, repo, "library/nginx", path, &row_hex, false).await,
            path.clone(),
        ));
    }

    reapply(&pool).await;

    for (id, path) in seeded {
        assert_eq!(path_of(&pool, id).await, path, "untouched: {path}");
    }
}

/// Counter-assertion that the migrator really is re-running the file rather
/// than silently skipping it: with 047's ledger row present, a seeded
/// name-free row survives a migrator run untouched.
#[tokio::test]
#[serial(hort_pg_db)]
async fn without_the_rewind_the_migrator_does_not_re_run_the_rewrite() {
    let Some(pool) = migrated_pool().await else {
        return;
    };
    let repo = seed_repo(&pool).await;

    let hex = hex_of(0x9a);
    let path = format!("blobs/sha256:{hex}");
    let id = seed_artifact(&pool, repo, "library/nginx", &path, &hex, false).await;

    // No rewind: 047 is already in the ledger.
    pool.execute("SELECT 1").await.expect("probe the pool");
    reapply(&pool).await;

    assert_eq!(
        path_of(&pool, id).await,
        path,
        "an applied migration does not re-run, so every assertion above \
         depends on its own rewind"
    );
}
