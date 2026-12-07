//! The content-level verdict read must be an index-only scan bounded by
//! the rows in one repository over one checksum.
//!
//! The download gate asks "is a terminal verdict standing against this
//! content inside this repository?" on the registry's hottest read. The
//! only checksum index was on `(checksum_sha256)` alone, so that question
//! matched every row over those bytes **across all repositories** — a
//! popular base-image layer lives in many — and then visited the heap per
//! candidate to read `quarantine_status`. Migration 046 adds the covering
//! index that bounds it.
//!
//! Both halves are asserted against the real statement
//! (`hort_adapters_postgres::constituent_status::STRONGEST_TERMINAL_CONSTITUENT_SQL`),
//! not a re-typed copy: a copy is a second definition, free to drift into
//! a different plan from the one production runs.

#![allow(clippy::expect_used)]

use std::env;

use serial_test::serial;
use sqlx::AssertSqlSafe;
use sqlx::PgPool;
use uuid::Uuid;

use hort_adapters_postgres::constituent_status::{
    PgConstituentStatusReader, STRONGEST_TERMINAL_CONSTITUENT_SQL,
};

/// The index this migration adds — named once so a rename shows up in
/// both assertions below rather than in one.
const INDEX: &str = "idx_artifacts_repo_checksum_status_covering";

async fn migrated_pool() -> Option<PgPool> {
    let url = env::var("DATABASE_URL").ok()?;
    let pool = hort_adapters_postgres::test_support::isolated_db_from(&url).await?;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;
    Some(pool)
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn the_index_covers_the_status_and_matches_the_live_row_predicate() {
    let Some(pool) = migrated_pool().await else {
        return;
    };

    let (indexdef, is_unique): (String, bool) = sqlx::query_as(
        "SELECT indexes.indexdef, index.indisunique \
         FROM pg_indexes AS indexes \
         JOIN pg_namespace AS namespace ON namespace.nspname = indexes.schemaname \
         JOIN pg_class AS relation ON relation.relnamespace = namespace.oid \
                                  AND relation.relname = indexes.indexname \
         JOIN pg_index AS index ON index.indexrelid = relation.oid \
         WHERE indexes.schemaname = 'public' AND indexes.tablename = 'artifacts' \
           AND indexes.indexname = $1",
    )
    .bind(INDEX)
    .fetch_one(&pool)
    .await
    .expect("the content-verdict covering index must exist on public.artifacts");

    assert!(
        indexdef.contains("(repository_id, checksum_sha256)"),
        "the lookup key is the repository and the checksum, in that order: {indexdef}"
    );
    assert!(
        indexdef.contains("INCLUDE (quarantine_status)"),
        "the ranked column must live in the leaf or every match costs a heap visit: {indexdef}"
    );
    // The predicate is correctness of the plan, not a refinement: a
    // partial index whose predicate does not match the query's is not
    // usable for that query at all. The fold filters `deleted_at IS
    // NULL`, so this index does too — and `is_deleted`, the legacy flag
    // migration 020 dropped, must not reappear here.
    assert!(
        indexdef.contains("WHERE (deleted_at IS NULL)"),
        "the predicate must be the fold query's own row filter: {indexdef}"
    );
    assert!(
        !indexdef.contains("is_deleted"),
        "the removed legacy flag is not this predicate: {indexdef}"
    );
    assert!(
        !is_unique,
        "one repository may hold several rows over one checksum — \
         `artifacts` is unique on (repository_id, path), not on the checksum"
    );
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn the_content_verdict_read_plans_an_index_only_scan() {
    let Some(pool) = migrated_pool().await else {
        return;
    };

    // One repository the read asks about, and others holding the same
    // bytes — the population the old `(checksum_sha256)`-only index could
    // not exclude.
    let repos: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO repositories (
             key, name, format, repo_type, storage_backend, storage_path,
             replication_priority
         )
         SELECT k, k, 'oci', 'hosted', 'filesystem', '/tmp/' || k, 'local_only'
           FROM (SELECT 'repo-' || gen_random_uuid()::text AS k
                   FROM generate_series(1, 20)) AS seeds
         RETURNING id",
    )
    .fetch_all(&pool)
    .await
    .expect("seed repositories");
    let asked_repo = repos[0];

    // Enough mixed rows that a sequential scan is the cheaper plan unless
    // the index applies: 20 repositories × 400 checksums, every row live,
    // plus a soft-deleted tail the predicate must exclude. Each checksum
    // is shared across every repository, which is exactly the base-layer
    // shape that made the unscoped index useless.
    sqlx::query(
        "INSERT INTO artifacts (
             repository_id, name, name_as_published, version, path, size_bytes,
             checksum_sha256, storage_key, content_type, quarantine_status, deleted_at
         )
         SELECT r.id,
                'pkg', 'pkg', '1.0.0',
                'names/' || r.id::text || '/' || n::text,
                10,
                lpad(to_hex(n), 64, '0'),
                'cas/' || lpad(to_hex(n), 64, '0'),
                'application/octet-stream',
                CASE WHEN n % 97 = 0 THEN 'rejected' ELSE 'released' END,
                CASE WHEN n % 11 = 0 THEN now() ELSE NULL END
           FROM unnest($1::uuid[]) AS r(id), generate_series(1, 400) AS n",
    )
    .bind(&repos)
    .execute(&pool)
    .await
    .expect("seed artifacts");
    sqlx::query("ANALYZE public.artifacts")
        .execute(&pool)
        .await
        .expect("analyze seeded artifacts");

    let wanted = vec![format!("{:0>64}", "61")];
    // `AssertSqlSafe` over an `EXPLAIN` prefix on a compile-time `const`
    // — no caller-supplied text reaches the statement; the four values
    // the fold binds are still bound.
    let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "EXPLAIN (FORMAT TEXT) {STRONGEST_TERMINAL_CONSTITUENT_SQL}"
    )))
    .bind(asked_repo)
    .bind(&wanted)
    .bind(PgConstituentStatusReader::terminal_status_binding())
    .bind(PgConstituentStatusReader::content_verdict_binding())
    .fetch_all(&pool)
    .await
    .expect("explain the content-verdict read");
    let plan = plan.join("\n");

    assert!(
        plan.contains(&format!("Index Only Scan using {INDEX}")),
        "the content-verdict read must be an index-only scan on the covering index:\n{plan}"
    );
    assert!(
        !plan.contains("idx_artifacts_checksum"),
        "the unscoped checksum index is the shape this migration replaces:\n{plan}"
    );
    assert!(
        !plan.contains("Seq Scan on artifacts"),
        "a sequential scan over every artifact is the cost this index removes:\n{plan}"
    );

    // Counter-assertion: the corpus is big enough that the plan is a
    // choice and not a foregone conclusion. Asking the same question
    // through a column the index does not key proves the planner falls
    // back here, so the assertion above cannot be passing vacuously.
    let unindexed: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT) \
         SELECT quarantine_status FROM public.artifacts \
          WHERE content_type = $1 AND deleted_at IS NULL LIMIT 1",
    )
    .bind("application/octet-stream")
    .fetch_all(&pool)
    .await
    .expect("explain an unindexed predicate");
    let unindexed = unindexed.join("\n");
    assert!(
        !unindexed.contains(INDEX),
        "a predicate this index does not key must not use it:\n{unindexed}"
    );
}
