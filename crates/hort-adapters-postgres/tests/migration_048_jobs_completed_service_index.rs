//! The per-class queue sample must cost what the queue costs, not what a
//! week of throughput costs.
//!
//! Four of the sample's five aggregates are about `pending`/`running`
//! rows — a handful at any instant — and the fifth, "when did this
//! slice last complete", is the only one that reads the history.
//! `jobs` is a seven-day retention window, so joining the band list
//! straight onto the table made the sample materialise every retained
//! row and replay the lot once per band: the cost of observing the queue
//! tracked production. Migration 048 adds the index that turns the fifth
//! aggregate into one descent per (kind, priority) slice.
//!
//! Both halves are asserted against the real statement
//! (`hort_adapters_postgres::jobs_repository::QUEUE_SAMPLE_BY_BAND_SQL`),
//! not a re-typed copy: a copy is a second definition, free to drift
//! into a different plan from the one the two sampler processes run
//! every minute.

#![allow(clippy::expect_used)]

use std::env;

use serial_test::serial;
use sqlx::AssertSqlSafe;
use sqlx::PgConnection;
use sqlx::PgPool;

use hort_adapters_postgres::jobs_repository::QUEUE_SAMPLE_BY_BAND_SQL;

/// The index this migration adds — named once so a rename shows up in
/// every assertion below rather than in one.
const INDEX: &str = "jobs_completed_service_idx";

/// The two pre-existing partial indexes the live half reaches through,
/// which is why this migration adds no index for that half.
const LIVE_INDEXES: [&str; 2] = ["jobs_claim_idx", "jobs_abandoned_lease_idx"];

async fn migrated_pool() -> Option<PgPool> {
    let url = env::var("DATABASE_URL").ok()?;
    let pool = hort_adapters_postgres::test_support::isolated_db_from(&url).await?;
    hort_adapters_postgres::test_support::migrate_or_panic(&pool).await;
    Some(pool)
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn the_index_keys_the_slice_and_orders_completions_newest_first() {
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
         WHERE indexes.schemaname = 'public' AND indexes.tablename = 'jobs' \
           AND indexes.indexname = $1",
    )
    .bind(INDEX)
    .fetch_one(&pool)
    .await
    .expect("the last-served index must exist on public.jobs");

    // `kind` leads because the guarantee is enforced per kind (ADR 0066
    // D5) and because the per-kind sibling read
    // (`last_completed_at_by_kind`) can then bound itself to one kind's
    // entries; `priority` follows because the sample groups per (band,
    // kind) and a kind's rows carry several ordinals.
    assert!(
        indexdef.contains("(kind, priority, completed_at DESC NULLS LAST)"),
        "the key is the slice followed by the completion time, newest first: {indexdef}"
    );
    // `NULLS LAST` is correctness, not taste. The sample reads the
    // slice's newest completion out of the index's ordering rather than
    // out of `max()`, and `DESC` alone sorts NULLs first — so a
    // `completed` row carrying no `completed_at` would be read as its
    // slice's newest completion where `max()` ignores it.
    assert!(
        indexdef.contains("NULLS LAST"),
        "without NULLS LAST the ordering disagrees with max() on a NULL completion: \
         {indexdef}"
    );
    // The predicate is correctness of the plan, not a refinement: a
    // partial index whose predicate does not match the query's is not
    // usable for that query at all.
    assert!(
        indexdef.contains("WHERE (status = 'completed'::text)"),
        "the predicate must be the read's own row filter: {indexdef}"
    );
    assert!(
        !is_unique,
        "a slice completes many times — this index ranks completions, it does not \
         constrain them"
    );

    // And the live half genuinely has its indexes already, which is the
    // reason this migration adds one index rather than two.
    let live: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes \
          WHERE schemaname = 'public' AND tablename = 'jobs' AND indexname = ANY($1)",
    )
    .bind(LIVE_INDEXES.map(String::from).to_vec())
    .fetch_all(&pool)
    .await
    .expect("read the live-half indexes");
    assert_eq!(
        live.len(),
        LIVE_INDEXES.len(),
        "the live half rests on both pre-existing partial indexes: {live:?}"
    );
}

#[tokio::test]
#[serial(hort_pg_db)]
async fn the_sample_reads_the_queue_and_one_entry_per_completed_slice() {
    let Some(pool) = migrated_pool().await else {
        return;
    };

    // A week of history: a large `completed` majority spread over
    // several kinds and the `priority` ordinals `queue_priority` writes,
    // a `failed` tail, a handful of `pending` rows and one `running`
    // row queued behind a permit. Big enough that a sequential scan is
    // a plan the planner will take when it can — the counter-assertion
    // at the end shows it taking one.
    sqlx::query(
        "INSERT INTO public.jobs (kind, params, priority, trigger_source, status,
                                  created_at, updated_at, completed_at)
         SELECT slice.kind, '{}'::jsonb, slice.priority, 'cron', 'completed',
                now() - (n || ' seconds')::interval,
                now() - (n || ' seconds')::interval,
                now() - (n || ' seconds')::interval
           FROM (VALUES
                   ('scan', 60::smallint, 50000),
                   ('scan', 0::smallint, 25000),
                   ('scan', 31::smallint, 2000),
                   ('prefetch', 0::smallint, 30000),
                   ('prefetch', 30::smallint, 1500),
                   ('prefetch-dependencies', 0::smallint, 8000),
                   ('provenance-verify', 60::smallint, 6000),
                   ('provenance-verify', 61::smallint, 1000),
                   ('oci-index-child-ingest', 60::smallint, 2000),
                   ('noop', 0::smallint, 200),
                   ('prefetch-tick', 0::smallint, 100),
                   ('quarantine-release-sweep', 60::smallint, 100),
                   ('retention-evaluate', 0::smallint, 50),
                   ('policy-reevaluation', 30::smallint, 50)
                ) AS slice(kind, priority, rows),
                generate_series(1, 50000) AS n
          WHERE n <= slice.rows",
    )
    .execute(&pool)
    .await
    .expect("seed the completed history");
    sqlx::query(
        "INSERT INTO public.jobs (kind, params, priority, trigger_source, status,
                                  created_at, updated_at, last_error)
         SELECT 'scan', '{}'::jsonb, 60, 'ingest', 'failed',
                now() - (n || ' seconds')::interval, now(), 'seeded failure'
           FROM generate_series(1, 2000) AS n",
    )
    .execute(&pool)
    .await
    .expect("seed the failed tail");
    sqlx::query(
        "INSERT INTO public.jobs (kind, params, priority, trigger_source, status,
                                  created_at, updated_at)
         VALUES ('scan', '{}'::jsonb, 60, 'ingest', 'pending', now() - interval '40 s', now()),
                ('prefetch', '{}'::jsonb, 0, 'prefetch', 'pending',
                 now() - interval '900 s', now())",
    )
    .execute(&pool)
    .await
    .expect("seed the pending rows");
    sqlx::query(
        "INSERT INTO public.jobs (kind, params, priority, trigger_source, status, locked_by,
                                  locked_until, capacity_waiting_since, created_at, updated_at)
         VALUES ('scan', '{}'::jsonb, 60, 'ingest', 'running', 'worker-1',
                 now() + interval '10 minutes', now() - interval '30 s', now(), now())",
    )
    .execute(&pool)
    .await
    .expect("seed the running row");
    // One pinned connection for the maintenance command and the plans,
    // because both depend on settings that are per-session: a pool hands
    // out whichever connection is idle, and a `SET` that lands on a
    // different one than the `EXPLAIN` is a setting the statement never
    // saw.
    let mut conn = pool.acquire().await.expect("pin one connection");

    // No parallel workers, for the maintenance command and for the
    // plans alike. A parallel worker reaches its leader through a
    // dynamic shared memory segment, which PostgreSQL allocates out of
    // the server host's `/dev/shm` — a containerised server is routinely
    // given a few tens of megabytes of it, and a request the host cannot
    // satisfy fails the whole statement (SQLSTATE 53100). Nothing this
    // test asserts is about parallelism: the service half's recursive
    // descent cannot be parallelised at all, and the counter-assertion
    // wants to see a sequential scan rather than specifically a parallel
    // one. So a serial plan is what makes these assertions depend on the
    // index and the statement rather than on the host's shared-memory
    // budget.
    for setting in [
        "SET max_parallel_maintenance_workers = 0",
        "SET max_parallel_workers_per_gather = 0",
    ] {
        sqlx::query(setting)
            .execute(&mut *conn)
            .await
            .expect("pin the session to a serial plan");
    }

    // `VACUUM` rather than `ANALYZE` alone: the visibility map is what
    // lets an index-only scan skip the heap, and a table that has only
    // ever been bulk-inserted into has none set. A deployment's `jobs`
    // is autovacuumed continuously (migration 009 tunes it down to a
    // 0.02 scale factor precisely because this table churns), so the
    // vacuumed table is the steady state, not a convenience.
    sqlx::query("VACUUM (ANALYZE) public.jobs")
        .execute(&mut *conn)
        .await
        .expect("vacuum the seeded table");

    // The three bands `class_bands()` passes: one per `TaskTier`,
    // partitioning the whole ordinal space.
    let lows: Vec<i16> = vec![60, 30, i16::MIN];
    let highs: Vec<i16> = vec![i16::MAX, 59, 29];

    let plan = explain(&mut conn, QUEUE_SAMPLE_BY_BAND_SQL, &lows, &highs).await;

    // The service half: one descent per slice, out of the index, with no
    // heap visit at all.
    assert!(
        plan.contains(&format!("Index Only Scan using {INDEX}")),
        "the service fact must come out of the index, not out of the table:\n{plan}"
    );
    assert!(
        plan.contains("Index Cond: (ROW(kind, priority) > ROW(served.kind, served.priority))"),
        "each step must ask the index for the first entry past the slice it last saw — \
         that cursor is what bounds the work to the slices:\n{plan}"
    );
    assert!(
        plan.contains("Heap Fetches: 0"),
        "the index carries every column the service half reads, so the scan takes no heap \
         visit:\n{plan}"
    );
    // The live half: bounded by the live rows, through the two
    // pre-existing partial indexes, which is why this migration adds no
    // index for it.
    assert!(
        plan.contains("BitmapOr"),
        "the live half must combine the two partial indexes rather than scan:\n{plan}"
    );
    for index in LIVE_INDEXES {
        assert!(
            plan.contains(&format!("Bitmap Index Scan on {index}")),
            "the live half must reach `{index}`:\n{plan}"
        );
    }
    // And nothing reads the table itself.
    assert!(
        !plan.contains("Seq Scan on jobs"),
        "a scan of a week of retained rows is the cost this change removes:\n{plan}"
    );
    assert!(
        !plan.contains("Materialize"),
        "materialising every retained row and replaying it per band is the shape this \
         change replaces; the band list now replays the answer:\n{plan}"
    );

    // The quantitative form of the same claim: the statement touches a
    // small multiple of the slices it answers about, while the table it
    // answers *from* occupies thousands of pages. Buffers rather than
    // milliseconds, because the buffer count is a property of the plan
    // and not of the machine the suite runs on.
    let pages: i64 =
        sqlx::query_scalar("SELECT relpages::bigint FROM pg_class WHERE relname = 'jobs'")
            .fetch_one(&pool)
            .await
            .expect("read the heap size");
    assert!(
        pages > 1_000,
        "fixture precondition: the history has to be large enough that reading it would \
         show up, or this proves nothing (relpages = {pages})"
    );
    let touched = buffers_hit(&plan);
    assert!(
        touched * 10 < pages,
        "the sample touched {touched} buffers against a {pages}-page table; its cost has \
         to track the queue, not the history:\n{plan}"
    );

    // Counter-assertion 1 — the corpus is big enough that these plans
    // are a choice. Spelling the live half's narrowing as one `IN (...)`
    // list makes it a single `= ANY(array)` qual, which implies neither
    // partial index's predicate, and the planner takes the sequential
    // scan this statement exists to avoid.
    let as_in = QUEUE_SAMPLE_BY_BAND_SQL.replace(
        "WHERE j.status = 'pending' OR j.status = 'running'",
        "WHERE j.status IN ('pending', 'running')",
    );
    assert_ne!(
        as_in, QUEUE_SAMPLE_BY_BAND_SQL,
        "the live half's `OR` spelling is the text this counter-assertion rewrites"
    );
    let in_plan = explain(&mut conn, &as_in, &lows, &highs).await;
    assert!(
        in_plan.contains("Seq Scan on jobs"),
        "an `IN (...)` list must be shown to lose the partial indexes, or the `OR` \
         spelling is being credited for a plan the planner would have taken anyway:\n{in_plan}"
    );

    // Counter-assertion 2 — asking the same question by aggregating the
    // slices instead of descending into them does not use this index
    // either way, which is why the statement's shape and the index are
    // one change and not two.
    let aggregated: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT) \
         SELECT kind, priority, max(completed_at) FROM public.jobs \
          WHERE status = 'completed' GROUP BY kind, priority",
    )
    .fetch_all(&pool)
    .await
    .expect("explain the aggregate form");
    let aggregated = aggregated.join("\n");
    assert!(
        aggregated.contains("Seq Scan on jobs") || aggregated.contains("Parallel Seq Scan on jobs"),
        "a `GROUP BY` over every completed row reads every completed row — the index pays \
         for itself only under the per-slice descent:\n{aggregated}"
    );
}

async fn explain(conn: &mut PgConnection, sql: &str, lows: &[i16], highs: &[i16]) -> String {
    // `AssertSqlSafe` over an `EXPLAIN` prefix on a compile-time `const`
    // (and, for the counter-assertion, a rewrite of that same `const`)
    // — no caller-supplied text reaches the statement; the two band
    // arrays are still bound.
    let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) {sql}"
    )))
    .bind(lows)
    .bind(highs)
    .fetch_all(conn)
    .await
    .expect("explain the per-class sample");
    rows.join("\n")
}

/// Shared buffers the plan's root node accounted for — the whole
/// statement's, since a node's `Buffers` line includes its children's.
fn buffers_hit(plan: &str) -> i64 {
    plan.lines()
        .filter_map(|line| line.trim().strip_prefix("Buffers: shared hit="))
        .filter_map(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse::<i64>().ok())
        })
        .max()
        .expect("EXPLAIN (BUFFERS) reports a shared-buffer count")
}

/// Counter-assertion for the plan test's own premise: the statement it
/// `EXPLAIN`s still asks both halves of the question.
///
/// Needs no database, and that is the point — the plan assertions above
/// self-skip without `DATABASE_URL`, so without this one a statement
/// that had stopped reading completions (or stopped reaching the live
/// rows through the `OR`) would leave this file green everywhere the
/// database is absent.
#[test]
fn the_statement_still_names_both_halves() {
    let sql = QUEUE_SAMPLE_BY_BAND_SQL;
    assert!(
        sql.contains("WHERE j.status = 'completed'"),
        "the service half reads completed rows:\n{sql}"
    );
    assert!(
        sql.contains("WHERE j.status = 'pending' OR j.status = 'running'"),
        "the live half is an `OR` of two equalities:\n{sql}"
    );
    assert!(
        sql.contains("j.completed_at DESC NULLS LAST"),
        "the service half reads the slice's newest completion out of the index order:\n{sql}"
    );
}
