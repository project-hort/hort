//! PostgreSQL implementation of [`QuarantineReleaseCandidatesRepository`].
//!
//! Returns up to `batch_size` held artifacts whose computed deadline has
//! elapsed: every `quarantined` artifact past
//! `COALESCE(quarantine_window_start, created_at) + effective_duration`,
//! and every `scan_indeterminate` artifact in a **scan-waived scope**
//! (resolved `scan_backends` empty) past the same deadline.
//! The effective duration is `ScanPolicy.quarantineDuration`, and the
//! waiver `ScanPolicy.scan_backends`, resolved with the same precedence
//! `QuarantineUseCase::record_scan_result` uses:
//!
//! 1. **Repo-scoped non-archived policy** for `artifacts.repository_id`
//!    → that policy's `quarantine_duration_secs` and waiver.
//! 2. **Global non-archived policy** when no repo-scoped match exists
//!    → that policy's `quarantine_duration_secs` and waiver.
//! 3. **`DefaultPolicy::quarantine_duration_secs()`** (86 400 s), not
//!    waived, otherwise — the same tier every other quarantine-window
//!    consumer falls back to (ingest, the scan fast path,
//!    `is_window_elapsed`, the read-path deadline). A repo with no
//!    resolvable policy row still quarantines everything for 24 h at
//!    ingest, so it must still surface release candidates once that
//!    window elapses; and the default scans, so an absent policy is
//!    never a waiver.
//!
//! Cost is bounded by **number of policies**, not number of artifacts:
//! there are typically a handful of distinct durations, and the adapter
//! resolves each held repo's effective duration into a cutoff instant
//! beside its waiver, then carries the resulting `(repo, cutoff, waived)`
//! triples into **one** ordered scan:
//!
//! ```text
//! WHERE (   (quarantine_status = 'quarantined'
//!            AND COALESCE(quarantine_window_start, created_at)
//!                <= cutoff_for(repository_id))
//!        OR (quarantine_status = 'scan_indeterminate'
//!            AND waived_for(repository_id)
//!            AND COALESCE(quarantine_window_start, created_at)
//!                <= cutoff_for(repository_id)))
//!   AND deleted_at IS NULL
//! ORDER BY release_attempt_at ASC NULLS FIRST, quarantine_window_start ASC
//! LIMIT $batch_size
//! ```
//!
//! **One query, one `LIMIT`** — because the batch budget must not be
//! consumable by one duration group. The earlier shape issued a query per
//! distinct duration and spent a shared budget across them, so the
//! (`HashMap`) visit order decided which groups were queried at all; see
//! Step 2 for the starvation that follows from that and why ordering
//! *within* a batch is a different question.
//!
//! The exact per-repo deadline test is a join predicate, and the
//! broadest of the cutoffs rides along as a pre-join filter on the
//! `quarantined` arm. Step 2 records, as measured, which index the
//! statement reaches its rows through and what that filter buys.
//!
//! **Fair candidacy — the attempt cursor.** Rows are ordered
//! `release_attempt_at ASC NULLS FIRST, quarantine_window_start ASC`, and
//! [`QuarantineReleaseCandidatesRepository::mark_attempted`] stamps the
//! whole batch after each tick. Window-start-only ordering made the
//! selection a fixed point: a candidate that the fail-closed authority
//! gate or the provenance gate permanently holds is never released and so
//! never leaves the head of the ordering, and once such rows filled a
//! whole batch the sweep stopped reaching any other artifact in the
//! deployment at all. With the cursor, never-attempted rows lead — a
//! fresh artifact past its deadline is served on the next tick regardless
//! of backlog size — and attempted rows rotate behind them, so a backlog
//! of N is fully re-attempted every `ceil(N / batch_size)` ticks.
//!
//! `release_attempt_at` is **operational scheduling metadata,
//! deliberately not event-sourced** — the same class as the task queue's
//! scheduling columns. It records *when* the sweep last considered a row,
//! never *what* it decided; nothing outside this ordering reads it, and a
//! replay that ignores it reconstructs the identical artifact. The
//! candidacy/authority layering (ADR 0007) is untouched: candidacy is
//! still "window elapsed" in SQL, authority is still the per-artifact
//! check in `release_expired`. The cursor reorders which candidates a
//! bounded batch re-checks first; it can never authorize a release.
//!
//! **Selection of `quarantined` rows is by deadline, never by current
//! policy.** (The `scan_indeterminate` arm is the one declared
//! departure — see below.) An operator
//! policy with `quarantine_duration_secs = 0` is permissive mode — the
//! policy *exists* but its window collapses to zero. That is a window of
//! zero length, not an absent one: its cutoff is `now`, so every artifact
//! such a repo still holds is past its deadline and is selected here. In
//! steady state that set is empty — both minting paths in
//! `IngestUseCase` (`decide_and_apply_quarantine` and
//! `register_by_hash_inner`) skip the `Quarantined` transition outright
//! when the resolved duration is `<= 0` — so admitting these repos costs
//! nothing. The set is non-empty exactly in the cases that matter: an
//! artifact held under a longer window that an operator has since
//! shortened, or one a corrective path
//! (`ProvenanceMisrejectionRepairUseCase`) put back into the hold. Those
//! artifacts have no other exit — nothing moves `quarantine_window_start`
//! once it is stamped — so excluding their repo from candidacy strands
//! them `quarantined` permanently.
//!
//! **A `quarantined` row with no stored anchor is measured from
//! `created_at`.** No path that holds an artifact means to leave the
//! column NULL — every domain transition into `Quarantined` stamps an
//! anchor — but two writes once left it so: a non-blocking verdict that
//! returned a `scan_indeterminate` artifact from the `None` origin to the
//! hold persisted only its status, and the provenance-misrejection
//! repair, before it derived an anchor, announced one on its
//! `ArtifactQuarantined` without setting it on the row. Such a row is
//! held under a window its own stream records, and selecting on the
//! stored anchor alone would hold it forever: the fast path and
//! `is_window_elapsed` both answer "not elapsed" for it, so this sweep is
//! its only automatic exit. `created_at` is a conservative stand-in,
//! never an early one: it is the mint instant the domain seeds every
//! re-entry anchor from (`derive_for_re_entry`), and every other input to
//! that derivation only moves the anchor earlier — so the row is released
//! no sooner than the anchor it should have carried would have released
//! it.
//!
//! **The one departure: a waived scope's `scan_indeterminate` rows.**
//! `scan_indeterminate` is a hold for want of a verdict (ADR 0007). In a
//! scanning scope its exit is the stranded rescan, which still owes the
//! artifact a verdict; selecting it here would let the release ladder act
//! on a verdict *older than the abstention that caused the hold* — a
//! `ScanCompleted(0), PolicyEvaluated(Pass), ScanIndeterminate` stream
//! folds to `Clears` — and pre-empt the answer that is still coming. So
//! that arm reads current policy and admits a `scan_indeterminate` row
//! only where the resolved policy waives scanning (`scan_backends: []`):
//! no newer verdict is obtainable there, the rescan deliberately does not
//! re-ask (`RescanCandidatesRepository::select_stranded`'s policy guard),
//! and the release ladder's answer from what is already known —
//! `ScanWaived` for an unobserved stream, the standing verdict otherwise,
//! honoured in both directions — is the only one there will be. This is
//! the first place release selection reads policy at all, and it is the
//! correctness argument above that licenses it, not cost.
//!
//! That arm's deadline falls back to `created_at` where the stored anchor
//! is NULL, because a NULL anchor on that status is not evidence that no
//! window is owed — see Step 2.
//!
//! **One uncomputable row costs one repository, not the sweep.** The
//! cutoff is `now` offset by the resolved duration, and a stored
//! `quarantine_duration_secs` large enough that no such instant exists
//! used to panic — on a deployment-wide, every-tick sweep, which made
//! one policy row stop every release in the installation in a crash
//! loop. That repository is now skipped — both arms, so a waived
//! repository's `scan_indeterminate` rows stay held with its
//! `quarantined` ones — named at `error!` level with the value that
//! cannot be computed with, and every other repository's candidates come
//! back normally. See `repo_cutoff`.
//!
//! Whether a selected artifact may actually be released is decided per
//! artifact in `release_expired`: the scan-axis authority (ADR 0007) and
//! the provenance clearance (ADR 0027). Nothing in this module authorizes
//! a release.
//!
//! See `crates/hort-app/src/task_handlers/quarantine_release_sweep.rs`
//! for the handler that consumes this port and feeds the result into
//! `QuarantineUseCase::release_expired`, which enforces the
//! fail-closed authority predicate per artifact.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use hort_domain::error::{DomainError, DomainResult};
use hort_domain::policy::scan::DefaultPolicy;
use hort_domain::ports::quarantine_release_candidates::{
    QuarantineReleaseCandidate, QuarantineReleaseCandidatesRepository,
};

use crate::{map_sqlx_error, BoxFuture};

/// PostgreSQL adapter for the quarantine-release candidacy query.
pub struct PgQuarantineReleaseCandidatesRepository {
    pool: PgPool,
}

impl PgQuarantineReleaseCandidatesRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl QuarantineReleaseCandidatesRepository for PgQuarantineReleaseCandidatesRepository {
    fn select_expired<'a>(
        &'a self,
        batch_size: u32,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, DomainResult<Vec<QuarantineReleaseCandidate>>> {
        Box::pin(async move {
            tracing::debug!(batch_size, %now, "select_expired");

            // -----------------------------------------------------------------
            // Step 1 — resolve every held repo's effective duration and
            // scan waiver.
            //
            // Read every non-archived policy projection's `scope` +
            // `quarantine_duration_secs` + waiver, then walk the held-
            // artifact rows to build the `repo → (duration, waived)` map.
            // Cost is O(policies + held_repos), bounded by the policy set
            // size: "Cost is bounded by *number of policies*, never
            // number of artifacts."
            //
            // Per-repo precedence (mirrors
            // `QuarantineUseCase::record_scan_result`):
            //   repo-scoped non-archived > global non-archived
            //   > `DefaultPolicy::quarantine_duration_secs()`.
            //
            // A repo with no matched policy row still resolves to the
            // 86 400s default — the same window ingest applied when it
            // quarantined those artifacts in the first place.
            // -----------------------------------------------------------------

            // Pull active policies grouped by scope. Tiny rowcount — at
            // most a handful per deployment — so a single fetch_all is
            // cheaper than a per-repo LATERAL.
            //
            // The same read carries the waiver (`scan_backends` empty), so
            // a repository's duration and its waiver always come from one
            // policy row — never from two reads that could disagree.
            #[derive(Debug)]
            struct PolicyRow {
                repo_id: Option<Uuid>, // Some(_) ⇒ Repository(uuid); None ⇒ Global
                quarantine_duration_secs: i64,
                waived: bool,
            }
            let policy_rows: Vec<PolicyRow> = sqlx::query(
                r#"
                SELECT
                    CASE
                        WHEN pp.scope ? 'Repository'
                        THEN (pp.scope->>'Repository')::uuid
                        ELSE NULL
                    END AS repo_id,
                    pp.quarantine_duration_secs AS quarantine_duration_secs,
                    cardinality(pp.scan_backends) = 0 AS waived
                FROM policy_projections pp
                WHERE pp.archived = false
                  AND (pp.scope ? 'Repository' OR pp.scope ? 'Global')
                "#,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "QuarantineReleaseCandidate", "list_active_policies"))?
            .into_iter()
            .map(|row| {
                let repo_id: Option<Uuid> = row.try_get("repo_id").map_err(|e| decode_err(&e))?;
                let quarantine_duration_secs: i64 = row
                    .try_get("quarantine_duration_secs")
                    .map_err(|e| decode_err(&e))?;
                let waived: bool = row.try_get("waived").map_err(|e| decode_err(&e))?;
                Ok::<PolicyRow, DomainError>(PolicyRow {
                    repo_id,
                    quarantine_duration_secs,
                    waived,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

            // Split into repo-scoped (overrides) and the global default.
            // Each entry is `(duration_secs, waived)` from one row.
            let mut repo_scoped: HashMap<Uuid, (i64, bool)> = HashMap::new();
            let mut global_policy: Option<(i64, bool)> = None;
            for p in policy_rows {
                let resolved = (p.quarantine_duration_secs, p.waived);
                match p.repo_id {
                    Some(repo) => {
                        // Repo-scoped policy. If somehow multiple rows
                        // exist (apply pipeline should prevent this),
                        // first read wins — the apply pipeline enforces
                        // at most one non-archived policy per scope.
                        repo_scoped.entry(repo).or_insert(resolved);
                    }
                    None => {
                        global_policy.get_or_insert(resolved);
                    }
                }
            }

            // Walk the held repos. The set of repos that currently hold a
            // release-sweep row of either status is the only set we need
            // a resolution for; resolve each via the precedence above.
            //
            // Both statuses enter anchored or not: a stored NULL anchor
            // on a held row is not evidence that no window is owed, and
            // each arm of Step 2 measures such a row from `created_at`.
            //
            // This statement picks the repositories to resolve, not the
            // rows to release: the ordered scan in Step 2 re-applies its
            // own status and `deleted_at` tests to every row it returns,
            // so the `deleted_at` test here is not what keeps soft-deleted
            // rows out of the batch. What it does keep out is a repository
            // whose only held rows are soft-deleted, which would otherwise
            // reach the resolution loop below — one wasted resolution, and
            // a spurious `error!` from `repo_cutoff` when that
            // repository's duration is uncomputable.
            //
            // Soft-deleted artifacts are excluded here and in the
            // ordered scan below: deletion is the terminal event on
            // the artifact's stream, so releasing one afterwards would
            // append a lifecycle event past the terminal and make a
            // replay reconstruct a deleted artifact as live.
            let held_repos: Vec<Uuid> = sqlx::query(
                r#"
                SELECT DISTINCT repository_id
                FROM artifacts
                WHERE quarantine_status IN ('quarantined', 'scan_indeterminate')
                  AND deleted_at IS NULL
                "#,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| {
                map_sqlx_error(&e, "QuarantineReleaseCandidate", "list_quarantined_repos")
            })?
            .into_iter()
            .map(|row| {
                row.try_get::<Uuid, _>("repository_id")
                    .map_err(|e| decode_err(&e))
            })
            .collect::<Result<Vec<_>, _>>()?;

            // Turn each held repo's resolved effective duration into
            // the cutoff instant its artifacts' windows must have started
            // at or before, and keep the `(repo, cutoff, waived)` triples
            // for the single query below. Precedence is repo-scoped
            // non-archived policy > global non-archived policy >
            // `DefaultPolicy::quarantine_duration_secs()` — the same
            // three-tier resolution every other consumer of the quarantine
            // window uses (`QuarantineUseCase::record_scan_result`, the
            // scan fast path, `is_window_elapsed`, the read-path deadline).
            // It stays here in Rust rather than being re-typed in SQL: this
            // is the tier chain's only copy that can read the domain's own
            // default.
            //
            // The waiver resolves through the same tier chain and from the
            // same row as the duration. The third tier is **not** a
            // waiver: `DefaultPolicy` governs an unconfigured repository
            // and it scans, so a repository with no resolvable policy row
            // resolves to `(default, false)` — the same reading
            // `scan_axis_release_authority` gives an absent policy.
            //
            // For the `quarantined` arm every resolved duration whose
            // cutoff can be computed at all produces a pair (`repo_cutoff`
            // carries the one exception, which is a defective stored row
            // rather than a policy decision): that arm selects by
            // DEADLINE only. A permissive window is a zero-length window,
            // not an absent one — its cutoff is `now`, which is the same
            // arithmetic `effective_quarantine_deadline(anchor, 0)` gives
            // the scan fast path — so every artifact the repo still holds
            // is past its deadline and belongs in the candidate set.
            // Deciding here that a repo's `quarantined` artifacts should
            // not be released would be an authority decision, and those
            // belong to `release_expired` (ADR 0007 scan authority, ADR
            // 0027 provenance clearance). The `waived` flag is read only
            // by the `scan_indeterminate` arm; see Step 2 for why that
            // arm, and only that arm, reads current policy.
            //
            // The `.max(0)` clamp makes zero and negative resolve the same
            // way — both say the window is behind us — and keeps the
            // cutoff off the future side of `now`, where a negative
            // duration would otherwise select rows whose window has NOT
            // elapsed.
            //
            // The three arrays are filled in this one loop, so they stay
            // the same length and every repo keeps its own cutoff and
            // waiver. The repo list arrived `DISTINCT`, which the join
            // below relies on: a repeated repo would match its artifacts
            // once per copy and return the same id several times inside
            // one batch, spending the budget on duplicates.
            let mut cutoff_repos: Vec<Uuid> = Vec::with_capacity(held_repos.len());
            let mut cutoffs: Vec<DateTime<Utc>> = Vec::with_capacity(held_repos.len());
            let mut waivers: Vec<bool> = Vec::with_capacity(held_repos.len());
            // The latest of all the cutoffs, tracked here because this loop
            // already visits every one of them. Step 2 explains what it is
            // for.
            let mut broadest_cutoff: Option<DateTime<Utc>> = None;
            for repo in held_repos {
                let (secs, waived) = repo_scoped
                    .get(&repo)
                    .copied()
                    .or(global_policy)
                    .unwrap_or((DefaultPolicy::quarantine_duration_secs(), false));
                let Some(cutoff) = repo_cutoff(repo, secs.max(0), now) else {
                    continue;
                };
                broadest_cutoff = Some(broadest_cutoff.map_or(cutoff, |widest| widest.max(cutoff)));
                cutoff_repos.push(repo);
                cutoffs.push(cutoff);
                waivers.push(waived);
            }

            // No pair survived the loop. Either no repository holds a
            // release-sweep row at all — the honest meaning of "no
            // candidates" — or every such repository's duration was
            // uncomputable, in which case `repo_cutoff` has already
            // named each one at `error!` level. There is nothing to
            // query either way.
            let Some(broadest_cutoff) = broadest_cutoff else {
                return Ok(Vec::new());
            };

            // -----------------------------------------------------------------
            // Step 2 — one ordered scan over every expired candidate.
            //
            // **The budget must not be consumable by one duration group.**
            // The per-repo cutoffs ride in as a `(repo, cutoff, waived)`
            // relation and the `LIMIT` is applied once, over the whole
            // candidate set of both arms in cursor order, so
            // `release_attempt_at` is a single global rotation.
            //
            // The shape this replaced issued one query per distinct
            // duration and spent a shared budget across them, breaking out
            // when it ran dry — which made the iteration order decide
            // which duration groups were queried **at all**. A group
            // holding a batch-worth of rows the authority or provenance
            // gate never releases could therefore fill the budget on every
            // tick while a releasable artifact in another group was never
            // selected, and the wait had no bound: that order came from a
            // `HashMap` and so was re-drawn per process rather than
            // advancing. Ordering *within* a returned batch genuinely is
            // irrelevant — the handler is loop-driven and per-artifact —
            // but that is a different question from which rows reach the
            // batch, and only the first one is the handler's.
            //
            // **The `quarantined` arm** measures every row from
            // `COALESCE(quarantine_window_start, created_at)`: an anchored
            // row from its stored anchor exactly as before, an anchor-less
            // one from `created_at` (the module doc says why such a row
            // exists and why `created_at` never releases it early). Both
            // cuts take the `COALESCE`; testing only the per-repo one with
            // it would leave `$4` comparing a NULL, which never holds, and
            // the row would stay unselected.
            //
            // **What `$4` is, measured.** The arm's exact deadline test is
            // per row, against that row's own repo cutoff, so it is a join
            // predicate. `$4`, the latest of all the cutoffs, is the same
            // test against one constant: a widening of the exact test and
            // never narrower — a row that qualifies under its own
            // `now - D_repo` necessarily satisfies `now - min(D)` — so it
            // rejects only rows the join predicate would reject anyway,
            // and removing it changes no result. What it buys is cost, and
            // only before the join: it is a **heap filter** on the rows the
            // status index returns, not an index condition, and on a
            // seeded corpus of 220,600 rows it let 6,080 rows reach the
            // join instead of 20,600. It gives the arm no index path. With
            // the `scan_indeterminate` arm in the same statement the
            // planner reaches both arms through `idx_artifacts_quarantine
            // (quarantine_status)`, and the partial cursor index
            // `idx_artifacts_quarantine_release_cursor`
            // (`WHERE quarantine_status = 'quarantined'`) goes unused —
            // before the `COALESCE` and after it alike.
            //
            // **The `scan_indeterminate` arm** admits a held-for-want-of-a-
            // verdict row only where its resolved policy waives scanning,
            // and it is the one place this module reads current policy to
            // decide candidacy rather than deadline alone. That is
            // deliberate. A waived scope is not scanned, so no newer
            // verdict is obtainable for the row and the release ladder's
            // answer from what is already known — `ScanWaived` for an
            // unobserved stream, the earlier verdict otherwise — is the
            // only answer there will ever be. A *scanning* scope still
            // owes the artifact a verdict, and the ladder there would act
            // on a verdict older than the abstention that caused the hold:
            // a `ScanCompleted(0), PolicyEvaluated(Pass), ScanIndeterminate`
            // stream folds to `Clears`, so selecting it would pre-empt the
            // answer the rescan is still coming to give. Excluding it is
            // what keeps that release from happening.
            //
            // Its deadline is `COALESCE(quarantine_window_start,
            // created_at)`. A stored NULL anchor on this status is not
            // evidence that no window is owed: `fail_scan_indeterminate`
            // is valid from `None` and writes no anchor, and a later
            // non-blocking verdict (`supersede_absent_verdict`) derives
            // the one the artifact is then held under — so the window is
            // owed, it is just not stored yet. `created_at` is what the domain
            // seeds that derivation from (`derive_for_re_entry` takes the
            // artifact's `minted_at`), and every further input to it only
            // moves the anchor earlier, so the fallback never releases
            // sooner than the derived anchor would; under a zero window it
            // is no wait at all. `$4` is applied to the `quarantined` arm
            // only; see above for what it does there.
            //
            // **The outer parentheses around the two arms are
            // load-bearing.** `AND a.deleted_at IS NULL` must bind to the
            // whole disjunction; a slip that binds it to one arm alone
            // returns the other arm's soft-deleted rows in the batch, and
            // the sweep would then append a release past the artifact's
            // terminal event. The structural guard over this module's SQL
            // matches on statement text, which such a slip still
            // satisfies. The behavioural check is
            // `select_expired_does_not_select_a_soft_deleted_waived_scan_indeterminate`,
            // whose fixture carries a soft-deleted row of **each** status
            // for that reason: a fixture holding one status cannot see a
            // slip that frees the other arm.
            //
            // The ORDER BY is the anti-starvation contract, not a
            // cosmetic: never-attempted rows (NULL cursor) of either
            // status lead, so a freshly-expired artifact is served on the
            // next tick no matter how large the unreleasable backlog ahead
            // of it is; stamped rows rotate behind them in stamp order.
            // Anchor-less never-attempted rows tie on both keys, and
            // nothing orders them among themselves.
            // -----------------------------------------------------------------
            let rows = sqlx::query(
                r#"
                WITH deadline(repository_id, cutoff, waived) AS (
                    SELECT * FROM unnest($1::uuid[], $2::timestamptz[], $3::bool[])
                )
                SELECT a.id AS artifact_id
                FROM artifacts a
                JOIN deadline d ON d.repository_id = a.repository_id
                WHERE ((a.quarantine_status = 'quarantined'
                        AND COALESCE(a.quarantine_window_start, a.created_at) <= $4
                        AND COALESCE(a.quarantine_window_start, a.created_at) <= d.cutoff)
                    OR (a.quarantine_status = 'scan_indeterminate'
                        AND d.waived
                        AND COALESCE(a.quarantine_window_start, a.created_at) <= d.cutoff))
                  AND a.deleted_at IS NULL
                ORDER BY a.release_attempt_at ASC NULLS FIRST, a.quarantine_window_start ASC
                LIMIT $5
                "#,
            )
            .bind(&cutoff_repos)
            .bind(&cutoffs)
            .bind(&waivers)
            .bind(broadest_cutoff)
            .bind(i64::from(batch_size))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "QuarantineReleaseCandidate", "select_expired"))?;

            let mut candidates: Vec<QuarantineReleaseCandidate> = Vec::with_capacity(rows.len());
            for row in rows {
                let artifact_id: Uuid = row.try_get("artifact_id").map_err(|e| decode_err(&e))?;
                candidates.push(QuarantineReleaseCandidate { artifact_id });
            }

            Ok(candidates)
        })
    }

    fn mark_attempted<'a>(
        &'a self,
        ids: &'a [Uuid],
        at: DateTime<Utc>,
    ) -> BoxFuture<'a, DomainResult<()>> {
        Box::pin(async move {
            if ids.is_empty() {
                return Ok(());
            }
            tracing::debug!(count = ids.len(), %at, "mark_attempted");

            // One statement for the whole batch. A per-id UPDATE would
            // put a round-trip per candidate on a path that runs with up
            // to a full batch every tick; `= ANY($1)` keeps it at one.
            //
            // No `quarantine_status` / `deleted_at` guard: the stamp is a
            // scheduling cursor, so writing it to a row that has since
            // been released or deleted is harmless (the row is no longer
            // a candidate, and nothing but candidacy ordering reads the
            // column). Adding a guard would only risk skipping the stamp
            // on a row that raced back into the pool.
            sqlx::query(
                r#"
                UPDATE artifacts
                SET release_attempt_at = $2
                WHERE id = ANY($1)
                "#,
            )
            .bind(ids)
            .bind(at)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "QuarantineReleaseCandidate", "mark_attempted"))?;

            Ok(())
        })
    }
}

/// The instant a repository's quarantine windows must have started at
/// or before, or `None` when that instant does not exist.
///
/// `now - duration` is fallible twice over, and both failures are
/// reachable from a stored `quarantine_duration_secs`: a
/// [`chrono::TimeDelta`] holds at most `i64::MAX` milliseconds, and
/// subtracting one from `now` leaves the representable `DateTime` range
/// well before that. `TimeDelta::seconds` and `DateTime - TimeDelta`
/// both panic on their own bound, so the arithmetic is done through
/// their checked forms and the two failures share one verdict — there
/// is no useful distinction between "no `TimeDelta`" and "no instant":
/// either way this repository has no deadline to select against.
///
/// **Skipped, never guessed.** The caller drops the repository from the
/// candidacy query and keeps sweeping the others, so one defective row
/// costs that repository's releases instead of every release in the
/// deployment — this loop runs on a single deployment-wide sweep that
/// re-enters every tick, so a panic here is a crash loop with no
/// release path out of it. Substituting a default or a clamped window
/// is not available: the quarantine window is a security decision, and
/// inventing one here would release artifacts under a duration no
/// operator set.
///
/// Fail-closed, and **loud**: the artifacts stay held — `quarantined`
/// ones, and the `scan_indeterminate` ones a waiver would otherwise
/// have admitted — which is the safe direction, but "this repository had nothing to release" and
/// "this repository cannot be computed" are the same observation from
/// outside — so the `error!` carries the repository id and the value
/// that cannot be computed with.
///
/// `hort_config::scan_policy::MAX_POLICY_DURATION_SECS` refuses an
/// uncomputable `quarantineDuration` at apply time, so a row reaching
/// the `None` branch did not come through apply: a hand-edited row, a
/// migration, a future writer, or a value stored before that bound
/// existed. Apply-time validation cannot heal a row already written,
/// which is why this is not redundant with it.
fn repo_cutoff(repo: Uuid, secs: i64, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let cutoff = chrono::TimeDelta::try_seconds(secs).and_then(|window| {
        // Checked: `now - window` is out of range long before
        // `TimeDelta` itself is.
        now.checked_sub_signed(window)
    });
    if cutoff.is_none() {
        tracing::error!(
            repository_id = %repo,
            quarantine_duration_secs = secs,
            "quarantine release sweep: this repository's effective quarantine duration has no \
             representable deadline, so its release candidates cannot be selected — skipping \
             it and sweeping the remaining repositories. Its quarantined artifacts, and its \
             scan_indeterminate artifacts under a scan waiver, stay held until the duration is \
             corrected; correct the ScanPolicy quarantineDuration for this repository (or the \
             global policy it inherits from) and re-apply."
        );
    }
    cutoff
}

fn decode_err(e: &sqlx::Error) -> DomainError {
    tracing::warn!(error = %e, "quarantine_release_candidates row decode failed");
    DomainError::Invariant(format!("quarantine_release_candidates row decode: {e}"))
}

// ---------------------------------------------------------------------------
// Tests — DB-backed; gated on `maybe_pool()` per crate convention.
// Every #[serial(hort_pg_db)] DB test gates on `maybe_pool()` returning
// `Some` (the suite serialises against the shared dev DB; the suite
// silently no-ops on a CI box with no DB configured).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::env;

    use serde_json::json;
    use serial_test::serial;
    use sqlx::PgPool;

    /// Mirrors the per-module `maybe_pool` pattern in
    /// `crates/hort-adapters-postgres/src/terminal_stream_reader.rs` etc.
    /// — silently no-ops when `DATABASE_URL` is unset (CI without a
    /// Postgres service); otherwise builds an isolated DB via
    /// `test_support::isolated_db_from` so the test cannot corrupt
    /// other suites running concurrently.
    async fn maybe_pool() -> Option<PgPool> {
        let url = env::var("DATABASE_URL").ok()?;
        let pool = crate::test_support::isolated_db_from(&url).await?;
        crate::test_support::migrate_or_panic(&pool).await;
        Some(pool)
    }

    /// Seed a minimal repository row with a unique key and return its id.
    async fn seed_repo(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("it-qrc-{}", id.simple());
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

    /// Seed a quarantined artifact whose window started `started` and
    /// return its id.
    async fn seed_quarantined_artifact(pool: &PgPool, repo: Uuid, started: DateTime<Utc>) -> Uuid {
        seed_held_artifact(pool, repo, "quarantined", Some(started), Utc::now()).await
    }

    /// Seed an artifact row at `status` with the given stored window
    /// anchor (`None` writes a NULL anchor) and `created_at`, and return
    /// its id.
    async fn seed_held_artifact(
        pool: &PgPool,
        repo: Uuid,
        status: &str,
        anchor: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let key = id.simple().to_string();
        let sha256 = format!("{key}{key}");
        sqlx::query(
            r#"INSERT INTO public.artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key,
                   quarantine_status, quarantine_window_start, created_at
               ) VALUES (
                   $1, $2, 'qrc-it', 'qrc-it', '0.0.0', $3,
                   0, $4, 'application/octet-stream', $4,
                   $5, $6, $7
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(format!("simple/qrc-it/{key}.tar.gz"))
        .bind(&sha256)
        .bind(status)
        .bind(anchor)
        .bind(created_at)
        .execute(pool)
        .await
        .expect("seed held artifact row");
        id
    }

    /// Seed a `scan_indeterminate` artifact. `anchor: None` is the
    /// NULL-anchor row a `None`-origin `fail_scan_indeterminate` leaves.
    async fn seed_indeterminate_artifact(
        pool: &PgPool,
        repo: Uuid,
        anchor: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
    ) -> Uuid {
        seed_held_artifact(pool, repo, "scan_indeterminate", anchor, created_at).await
    }

    /// Read an artifact's fairness cursor straight from the row.
    async fn read_release_attempt_at(pool: &PgPool, id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT release_attempt_at FROM public.artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read release_attempt_at")
    }

    /// Seed a non-archived repository-scoped policy with the requested
    /// `quarantine_duration_secs`, leaving `provenance_mode` at the
    /// column default (`verify_if_present`).
    async fn seed_repo_scoped_policy(pool: &PgPool, repo_id: Uuid, quarantine_duration_secs: i64) {
        seed_repo_scoped_policy_with_provenance(
            pool,
            repo_id,
            quarantine_duration_secs,
            "verify_if_present",
        )
        .await;
    }

    /// Seed a non-archived repository-scoped policy with an explicit
    /// `provenance_mode`. `provenance_backends` stays at its
    /// `{cosign}` default so the
    /// `policy_projections_provenance_backends_nonempty_unless_off`
    /// constraint holds for every mode.
    async fn seed_repo_scoped_policy_with_provenance(
        pool: &PgPool,
        repo_id: Uuid,
        quarantine_duration_secs: i64,
        provenance_mode: &str,
    ) {
        seed_policy(
            pool,
            PolicyFixture {
                scope: json!({ "Repository": repo_id }),
                quarantine_duration_secs,
                provenance_mode,
                scan_backends: &["trivy"],
                archived: false,
            },
        )
        .await;
    }

    /// The shape of one seeded `policy_projections` row.
    struct PolicyFixture<'a> {
        scope: serde_json::Value,
        quarantine_duration_secs: i64,
        provenance_mode: &'a str,
        /// Empty ⇒ the operator's scan waiver.
        scan_backends: &'a [&'a str],
        archived: bool,
    }

    async fn seed_policy(pool: &PgPool, policy: PolicyFixture<'_>) {
        let policy_id = Uuid::new_v4();
        let name = format!("it-qrc-policy-{}", policy_id.simple());
        let backends: Vec<String> = policy
            .scan_backends
            .iter()
            .map(|b| (*b).to_string())
            .collect();
        sqlx::query(
            r#"INSERT INTO public.policy_projections (
                   policy_id, name, scope, severity_threshold,
                   rescan_interval_hours, quarantine_duration_secs,
                   require_approval, archived, provenance_mode,
                   scan_backends, stream_version
               ) VALUES (
                   $1, $2, $3, 'high',
                   24, $4,
                   false, $5, $6,
                   $7, 1
               )"#,
        )
        .bind(policy_id)
        .bind(&name)
        .bind(&policy.scope)
        .bind(policy.quarantine_duration_secs)
        .bind(policy.archived)
        .bind(policy.provenance_mode)
        .bind(&backends)
        .execute(pool)
        .await
        .expect("seed policy_projections row");
    }

    /// A repository-scoped policy that waives scanning (`scan_backends:
    /// []`) with the given window.
    async fn seed_repo_waived_policy(pool: &PgPool, repo_id: Uuid, secs: i64) {
        seed_policy(
            pool,
            PolicyFixture {
                scope: json!({ "Repository": repo_id }),
                quarantine_duration_secs: secs,
                provenance_mode: "verify_if_present",
                scan_backends: &[],
                archived: false,
            },
        )
        .await;
    }

    /// The Global policy, waived or scanning, with the given window.
    async fn seed_global_policy(pool: &PgPool, secs: i64, waived: bool) {
        seed_policy(
            pool,
            PolicyFixture {
                scope: json!("Global"),
                quarantine_duration_secs: secs,
                provenance_mode: "verify_if_present",
                scan_backends: if waived { &[] } else { &["trivy"] },
                archived: false,
            },
        )
        .await;
    }

    /// `select_expired`'s ids, in batch order.
    async fn selected_ids(pool: &PgPool, batch: u32, now: DateTime<Utc>) -> Vec<Uuid> {
        PgQuarantineReleaseCandidatesRepository::new(pool.clone())
            .select_expired(batch, now)
            .await
            .expect("select_expired Ok")
            .into_iter()
            .map(|c| c.artifact_id)
            .collect()
    }

    /// Seed a repository-scoped policy whose quarantine window is
    /// negative, the way one that **predates**
    /// `policy_projections_quarantine_duration_secs_nonnegative` exists.
    ///
    /// That constraint is `NOT VALID`: it refuses every write from its
    /// migration onwards and leaves rows written before it exactly as
    /// they stand. So a row already in the table is the only state a
    /// negative window survives in — and it is the whole reason the
    /// `.max(0)` clamp this module applies stays. Reproducing the state
    /// means writing the row while the constraint is absent and then
    /// restoring it as the migration left it, which is what the
    /// before-and-after here does; the database is this test's own
    /// (`isolated_db_from`), so no sibling can observe the gap.
    ///
    /// Seeding it any other way would be seeding a row the schema
    /// refuses — a premise no installation can reach, which would make
    /// the clamp below it answer about nothing.
    async fn seed_legacy_negative_window_policy(pool: &PgPool, repo_id: Uuid, secs: i64) {
        assert!(
            secs < 0,
            "the legacy shape this builds is a negative window"
        );
        sqlx::query(
            "ALTER TABLE public.policy_projections
                 DROP CONSTRAINT policy_projections_quarantine_duration_secs_nonnegative",
        )
        .execute(pool)
        .await
        .expect("the non-negativity constraint exists to be lifted");

        seed_repo_scoped_policy(pool, repo_id, secs).await;

        sqlx::query(
            "ALTER TABLE public.policy_projections
                 ADD CONSTRAINT policy_projections_quarantine_duration_secs_nonnegative
                 CHECK (quarantine_duration_secs >= 0) NOT VALID",
        )
        .execute(pool)
        .await
        .expect("restoring it NOT VALID leaves the row just written alone");
    }

    /// `select_expired` returns an empty `Vec` on an empty database —
    /// no policies, no artifacts, no quarantined repos to resolve a
    /// duration for in the first place, so the default-duration
    /// fallback never even gets consulted.
    ///
    /// `#[serial(hort_pg_db)]` per CLAUDE.md "DB-backed test isolation
    /// (parallel-safety contract)": any new hort-adapters-postgres test
    /// that touches the shared DB MUST carry the crate-wide serial
    /// key. The isolated_db_from helper still uses a per-test schema,
    /// but the serial key keeps the inline `--lib` suite ordered.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_returns_empty_on_empty_db() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = PgQuarantineReleaseCandidatesRepository::new(pool);
        let out = repo
            .select_expired(1000, Utc::now())
            .await
            .expect("select_expired must succeed on empty db");
        assert!(
            out.is_empty(),
            "no policies + no artifacts ⇒ no candidates; got {} rows",
            out.len()
        );
    }

    /// A quarantined artifact in a repo with **zero** resolvable policy
    /// rows (no repo-scoped, no Global) becomes a release candidate once
    /// `DefaultPolicy::quarantine_duration_secs()` (86 400 s) has
    /// elapsed. This is the defect this module fixes: previously such a
    /// repo resolved to `None` and was dropped from candidacy forever.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_falls_back_to_default_duration_when_no_policy_resolves() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let started = now
            - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs())
            - chrono::Duration::seconds(1);
        let artifact = seed_quarantined_artifact(&pool, repo, started).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![artifact],
            "an artifact past the default window in a policy-less repo must be a candidate"
        );
    }

    /// The counterpart of the fallback test above: before the default
    /// window has elapsed, the same policy-less artifact is NOT a
    /// candidate.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_default_duration_not_yet_elapsed_is_not_a_candidate() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let started = now - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs())
            + chrono::Duration::seconds(60);
        let artifact = seed_quarantined_artifact(&pool, repo, started).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert!(
            !out.iter().any(|c| c.artifact_id == artifact),
            "an artifact inside the default window must not be a candidate yet"
        );
    }

    /// **Production strand regression.** A repository switched to
    /// `quarantine_duration_secs = 0` while artifacts sat inside a longer
    /// window: those artifacts must still be selected. Nothing else moves
    /// `quarantine_window_start` once it is stamped, so a repo excluded
    /// from candidacy holds its artifacts `quarantined` forever with
    /// `release_attempt_at = NULL` — the observed failure (29 artifacts
    /// held nineteen days, recoverable only by a manual per-artifact
    /// waive).
    ///
    /// A zero window is a window of zero length: its cutoff is `now`, so
    /// every held artifact is past its deadline.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_zero_window_repo_still_selects_artifacts_held_under_a_prior_window() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        // The switch already happened: the live policy is permissive...
        seed_repo_scoped_policy(&pool, repo, 0).await;
        let now = Utc::now();
        // ...but the artifact was anchored minutes before it, well inside
        // the 24h window that was in force at ingest.
        let started = now - chrono::Duration::minutes(12);
        let artifact = seed_quarantined_artifact(&pool, repo, started).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![artifact],
            "an artifact held under a prior window must stay selectable after the repo \
             goes permissive — the sweep is its only exit",
        );
    }

    /// Selection never consults the provenance gate. A held artifact in a
    /// permissive repo under `provenance_mode = 'required'` is a
    /// candidate exactly like any other; whether it may be RELEASED is
    /// `release_expired`'s decision (ADR 0027), and the app-layer sweep
    /// test
    /// `release_expired_zero_window_repo_holds_a_provenance_required_candidate`
    /// pins that it refuses and enqueues the final `provenance-verify`.
    ///
    /// The pair matters: permissive is an opt-in on the quarantine
    /// window, never an opt-out of provenance, and the two halves of that
    /// claim live in two layers.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_zero_window_repo_selects_a_provenance_required_candidate() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_scoped_policy_with_provenance(&pool, repo, 0, "required").await;
        let now = Utc::now();
        let artifact =
            seed_quarantined_artifact(&pool, repo, now - chrono::Duration::minutes(12)).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![artifact],
            "candidacy is deadline-only: a provenance-Required artifact is selected and \
             then refused by the release gate, not hidden from the sweep",
        );
    }

    /// A permissive repository that holds nothing contributes nothing:
    /// step 1 selects only repositories with a `quarantined` row, so the
    /// repo never reaches the grouping at all and no per-duration scan
    /// runs for it. This is what makes admitting zero-duration repos free
    /// in steady state — under `quarantineDuration: 0` ingest never
    /// quarantines, so the held set is empty.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_zero_window_repo_with_no_quarantined_artifacts_contributes_nothing() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let empty_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, empty_repo, 0).await;
        // A second, policy-less repo that DOES hold an expired artifact,
        // so the query has work to do and the assertion is about the
        // permissive repo's absence rather than about an empty result.
        let holding_repo = seed_repo(&pool).await;
        let now = Utc::now();
        let held = seed_quarantined_artifact(
            &pool,
            holding_repo,
            now - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs() + 1),
        )
        .await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![held],
            "a repo holding no quarantined artifact contributes no candidates",
        );
    }

    /// A negative `quarantine_duration_secs` behaves exactly as zero.
    /// The column's non-negativity CHECK is `NOT VALID`, so a row
    /// written before it still carries one and this adapter — which
    /// reads the projection, not the validated YAML — can encounter it.
    /// See [`seed_legacy_negative_window_policy`] for why that is the
    /// only shape it arrives in, and why it is the shape seeded here.
    ///
    /// The clamp is what keeps the cutoff at `now` instead of
    /// `now + |secs|`: an unclamped negative duration would put the
    /// cutoff in the FUTURE and select artifacts whose window has not
    /// elapsed, turning a bad row into an early release.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_negative_duration_behaves_as_zero_without_a_future_cutoff() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_legacy_negative_window_policy(&pool, repo, -3600).await;
        let now = Utc::now();
        // Anchored in the past: past the clamped (zero) window.
        let elapsed =
            seed_quarantined_artifact(&pool, repo, now - chrono::Duration::minutes(5)).await;
        // Anchored in the future: inside any window, and the row an
        // unclamped `now - (-3600s)` cutoff would wrongly select.
        let not_yet =
            seed_quarantined_artifact(&pool, repo, now + chrono::Duration::minutes(30)).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        let ids: Vec<Uuid> = out.iter().map(|c| c.artifact_id).collect();
        assert_eq!(
            ids,
            vec![elapsed],
            "a negative duration resolves to a cutoff of `now`, exactly as zero does",
        );
        assert!(
            !ids.contains(&not_yet),
            "the cutoff must never land after `now` — that would select an unelapsed window",
        );
    }

    // -----------------------------------------------------------------
    // Fair candidacy — the attempt cursor
    // -----------------------------------------------------------------

    /// A never-attempted artifact (`release_attempt_at IS NULL`) is
    /// served ahead of an already-attempted one **even though its
    /// quarantine window started later**. This is the ordering that
    /// stops a permanently-unreleasable head of the backlog from
    /// occupying the batch forever: under the old
    /// `ORDER BY quarantine_window_start` the older row would lead on
    /// every tick, for good.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_serves_never_attempted_before_attempted() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let window = chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());
        // `older` has the earlier window start — it would win outright
        // on window-start ordering alone.
        let older =
            seed_quarantined_artifact(&pool, repo, now - window - chrono::Duration::days(9)).await;
        let newer =
            seed_quarantined_artifact(&pool, repo, now - window - chrono::Duration::days(1)).await;

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());
        adapter
            .mark_attempted(&[older], now - chrono::Duration::minutes(5))
            .await
            .expect("mark_attempted Ok");

        let out = adapter
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![newer, older],
            "NULLS FIRST: the never-attempted candidate leads, the stamped one rotates behind",
        );
    }

    /// Among candidates that have all been attempted, the *least
    /// recently* attempted leads — the rotation is by stamp, and the
    /// window start only breaks ties within the same stamp.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_orders_attempted_candidates_by_stalest_stamp() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let window = chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());
        let recently_tried =
            seed_quarantined_artifact(&pool, repo, now - window - chrono::Duration::days(9)).await;
        let long_ago_tried =
            seed_quarantined_artifact(&pool, repo, now - window - chrono::Duration::days(1)).await;

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());
        adapter
            .mark_attempted(&[recently_tried], now - chrono::Duration::minutes(1))
            .await
            .expect("mark_attempted Ok");
        adapter
            .mark_attempted(&[long_ago_tried], now - chrono::Duration::hours(6))
            .await
            .expect("mark_attempted Ok");

        let out = adapter
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        assert_eq!(
            out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![long_ago_tried, recently_tried],
            "the stalest attempt leads regardless of window start",
        );
    }

    /// One `mark_attempted` call stamps every id in the batch with the
    /// same instant — the bulk contract. A per-id round trip on a
    /// thousand-row batch is exactly what the `= ANY($1)` form avoids.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn mark_attempted_stamps_the_whole_batch_in_one_call() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let a = seed_quarantined_artifact(&pool, repo, now - chrono::Duration::days(3)).await;
        let b = seed_quarantined_artifact(&pool, repo, now - chrono::Duration::days(3)).await;
        let untouched =
            seed_quarantined_artifact(&pool, repo, now - chrono::Duration::days(3)).await;

        assert!(read_release_attempt_at(&pool, a).await.is_none());

        // Whole-second instant: `timestamptz` stores microseconds, so a
        // `Utc::now()` carrying nanoseconds would not round-trip
        // bit-identically and the assertion would be about Postgres'
        // resolution rather than about the stamp.
        let at = DateTime::from_timestamp(now.timestamp() - 30, 0).expect("valid timestamp");
        PgQuarantineReleaseCandidatesRepository::new(pool.clone())
            .mark_attempted(&[a, b], at)
            .await
            .expect("mark_attempted Ok");

        assert_eq!(read_release_attempt_at(&pool, a).await, Some(at));
        assert_eq!(read_release_attempt_at(&pool, b).await, Some(at));
        assert!(
            read_release_attempt_at(&pool, untouched).await.is_none(),
            "the stamp must touch exactly the ids it was handed",
        );
    }

    /// An empty batch is a no-op, not a statement against every row.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn mark_attempted_with_no_ids_leaves_every_row_untouched() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let artifact =
            seed_quarantined_artifact(&pool, repo, now - chrono::Duration::days(3)).await;

        PgQuarantineReleaseCandidatesRepository::new(pool.clone())
            .mark_attempted(&[], now)
            .await
            .expect("mark_attempted Ok");

        assert!(read_release_attempt_at(&pool, artifact).await.is_none());
    }

    /// The candidacy index must match the ORDER BY exactly — same
    /// column order, and `NULLS FIRST` spelled out (it is not the ASC
    /// default).
    ///
    /// This is a schema-drift guard and deliberately **not** a plan
    /// assertion: with both held statuses in one statement the planner
    /// reaches either arm through `idx_artifacts_quarantine
    /// (quarantine_status)` and leaves this index unused — measured, see
    /// `select_expired`'s Step 2. What the guard keeps true is that the
    /// index still describes the order the statement asks for, so the
    /// day either arm gets a statement of its own, or a corpus makes
    /// this index win, it is the index that order needs. Drift would
    /// return correct rows and cost only a sort, so no functional test
    /// would notice it, which is why it is asserted here.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn candidacy_index_matches_the_selection_ordering() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let indexdef: Option<String> = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes \
             WHERE schemaname = 'public' AND tablename = 'artifacts' \
               AND indexname = 'idx_artifacts_quarantine_release_cursor'",
        )
        .fetch_optional(&pool)
        .await
        .expect("probe index definition");

        let def = indexdef.expect("idx_artifacts_quarantine_release_cursor must exist");
        assert!(
            def.contains("release_attempt_at NULLS FIRST"),
            "leading key must be the cursor with NULLS FIRST; got {def}",
        );
        assert!(
            def.contains("quarantine_window_start"),
            "window start must remain the ORDER BY's second key; got {def}",
        );
        assert!(
            def.contains("quarantined"),
            "the index must stay partial on the quarantined set; got {def}",
        );
    }

    /// **Starvation regression.** More unreleasable candidates than fit
    /// in one batch, plus one newer artifact behind them: the newer one
    /// must be reached within two select→mark cycles.
    ///
    /// This is the production failure reproduced in miniature — a
    /// deployment whose oldest batch-worth of candidates could never
    /// self-release (parent-gated blobs) released nothing, anywhere,
    /// ever again. The batch size is parameterised here rather than the
    /// handler's 1000 so the shape is testable; the ordering property
    /// under test is identical at either size.
    ///
    /// "Unreleasable" is modelled by what the adapter can actually see:
    /// the rows stay `quarantined` across ticks (no release ever
    /// happens), so under window-start ordering they would re-fill every
    /// batch forever.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_starve_a_newer_candidate_behind_a_full_unreleasable_batch() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        const BATCH: u32 = 3;

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let window = chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());

        // A backlog strictly larger than one batch, all older than the
        // newcomer, none of which will ever release.
        let mut stuck = Vec::new();
        for days_old in 0..(BATCH + 1) {
            stuck.push(
                seed_quarantined_artifact(
                    &pool,
                    repo,
                    now - window - chrono::Duration::days(10 + i64::from(days_old)),
                )
                .await,
            );
        }
        // The newcomer: past its deadline, but the youngest of the lot.
        let newcomer =
            seed_quarantined_artifact(&pool, repo, now - window - chrono::Duration::minutes(1))
                .await;

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());

        // Two ticks of the real loop: select a batch, then stamp exactly
        // what was selected (what the handler does after
        // `release_expired` returns).
        let mut seen: Vec<Uuid> = Vec::new();
        for tick in 0..2 {
            let batch = adapter
                .select_expired(BATCH, now + chrono::Duration::seconds(tick))
                .await
                .expect("select_expired Ok");
            let ids: Vec<Uuid> = batch.iter().map(|c| c.artifact_id).collect();
            assert_eq!(
                ids.len(),
                BATCH as usize,
                "the backlog is larger than a batch, so every tick fills it",
            );
            adapter
                .mark_attempted(&ids, now + chrono::Duration::seconds(tick))
                .await
                .expect("mark_attempted Ok");
            seen.extend(ids);
        }

        assert!(
            seen.contains(&newcomer),
            "a newly-expired artifact must be reached within ceil(N/batch) ticks, not \
             starved forever behind an unreleasable backlog",
        );
        assert!(
            stuck.iter().all(|id| seen.contains(id)),
            "and the rotation must still re-attempt the whole backlog — fairness is a \
             rotation, not a de-prioritisation",
        );
    }

    // -----------------------------------------------------------------
    // Fair candidacy — across duration groups
    // -----------------------------------------------------------------

    /// **Cross-group starvation regression.** Two duration groups: the
    /// first holds a full batch of rows that never release, the second
    /// holds one that can. The releasable row is selected on the **first**
    /// tick, because the batch's single `LIMIT` is applied over both
    /// groups at once in cursor order.
    ///
    /// The assertion is the exact ordering rather than mere membership,
    /// and that is what makes it a regression test. The shape this
    /// replaced queried one duration group at a time against a shared
    /// budget, so it returned either the long group's three rows (budget
    /// spent, the other group never queried at all) or the short group's
    /// single row followed by two of the long group's — never the
    /// window-start-ordered interleaving below, under either visit order.
    /// And the visit order came from a `HashMap`, so which of those two a
    /// deployment got was re-drawn per process rather than progressing.
    ///
    /// "Never releases" is modelled by what the adapter can see, as in
    /// `select_expired_does_not_starve_a_newer_candidate_behind_a_full_unreleasable_batch`:
    /// the rows stay `quarantined` across ticks because no release ever
    /// happens, which is the signature of a candidate the authority
    /// (ADR 0007) or provenance (ADR 0027) gate permanently holds. Why
    /// such a row is held is `release_expired`'s business; this test is
    /// about the batch slot it occupies.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_reaches_a_second_duration_group_behind_a_full_batch() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        const BATCH: u32 = 3;

        // Group one: a 1 h window.
        let held_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, held_repo, 3600).await;
        // Group two: a 60 s window. A distinct duration, so the old shape
        // put it in a separate `HashMap` bucket.
        let releasable_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, releasable_repo, 60).await;

        let now = Utc::now();
        // A full batch in the long-window group, every row well past its
        // own 1 h deadline, none of which will ever release.
        let held_oldest =
            seed_quarantined_artifact(&pool, held_repo, now - chrono::Duration::hours(5)).await;
        let held_middle =
            seed_quarantined_artifact(&pool, held_repo, now - chrono::Duration::hours(4)).await;
        let held_newest =
            seed_quarantined_artifact(&pool, held_repo, now - chrono::Duration::hours(3)).await;
        // One row in the short-window group, waiting *between* the first
        // two: no ordering the per-group budget could produce matches the
        // global one, in either visit order.
        let releasable =
            seed_quarantined_artifact(&pool, releasable_repo, now - chrono::Duration::minutes(270))
                .await;

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());

        // Repeated calls agree: candidacy is a function of the rows, no
        // longer of a map order a process draws once at startup.
        for call in 0..4 {
            let out = adapter
                .select_expired(BATCH, now)
                .await
                .expect("select_expired Ok");
            assert_eq!(
                out.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
                vec![held_oldest, releasable, held_middle],
                "call {call}: one LIMIT over both duration groups in cursor order — a \
                 releasable artifact must not wait on a group whose rows never release",
            );
        }

        // Acceptance: the within-group rotation is unchanged. Stamp what
        // tick one considered and the long group's remaining row, still
        // never-attempted, leads tick two.
        adapter
            .mark_attempted(&[held_oldest, releasable, held_middle], now)
            .await
            .expect("mark_attempted Ok");
        let tick_two = adapter
            .select_expired(BATCH, now + chrono::Duration::seconds(1))
            .await
            .expect("select_expired Ok");
        assert_eq!(
            tick_two.first().map(|c| c.artifact_id),
            Some(held_newest),
            "the never-attempted remainder leads the next tick — the cursor still \
             rotates, now across the whole candidate set rather than inside a group",
        );
    }

    /// Every row is tested against **its own** repository's cutoff, not
    /// against some other group's.
    ///
    /// Three rows across two durations, chosen so a pairing that drifted —
    /// the repo array and the cutoff array falling out of step — flips the
    /// answer in both directions: the 2-minute-old row in the 60 s repo is
    /// a candidate and would not be under the 1 h cutoff, and the
    /// 30-minute-old row in the 1 h repo is not and would be under the
    /// 60 s one.
    ///
    /// This also pins the broadest-cutoff pre-filter as a widening and
    /// nothing more. That predicate admits everything at or before
    /// `now - 60s`, which includes the 30-minute-old row; the per-row join
    /// predicate is what rejects it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_tests_each_row_against_its_own_repository_cutoff() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let short_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, short_repo, 60).await;
        let long_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, long_repo, 3600).await;

        let now = Utc::now();
        let short_expired =
            seed_quarantined_artifact(&pool, short_repo, now - chrono::Duration::minutes(2)).await;
        let long_expired =
            seed_quarantined_artifact(&pool, long_repo, now - chrono::Duration::hours(2)).await;
        let long_not_yet =
            seed_quarantined_artifact(&pool, long_repo, now - chrono::Duration::minutes(30)).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("select_expired Ok");

        let ids: Vec<Uuid> = out.iter().map(|c| c.artifact_id).collect();
        assert_eq!(
            ids,
            vec![long_expired, short_expired],
            "each row's deadline is its own repository's; a cutoff borrowed from \
             another group either strands a candidate or selects an unelapsed window",
        );
        assert!(
            !ids.contains(&long_not_yet),
            "a row inside its own window must stay out, however broad another \
             group's cutoff is",
        );
    }

    /// **Counter-assertion — the single-group case is untouched.** With
    /// one duration there is nothing to be fair across, so the one-query
    /// form must return exactly what the per-duration form returned: the
    /// `batch_size` stalest rows in cursor order, with the remainder
    /// rotating in behind them on the next tick.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_single_duration_group_keeps_its_cursor_order_and_limit() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        const BATCH: u32 = 3;

        // No policy row at all: the default-duration tier, which is the
        // common deployment shape — every repo on one window.
        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let window = chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());

        let mut seeded = Vec::new();
        for days_past_deadline in [4_i64, 3, 2, 1] {
            seeded.push(
                seed_quarantined_artifact(
                    &pool,
                    repo,
                    now - window - chrono::Duration::days(days_past_deadline),
                )
                .await,
            );
        }

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());
        let tick_one = adapter
            .select_expired(BATCH, now)
            .await
            .expect("select_expired Ok");
        assert_eq!(
            tick_one.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            seeded[..3].to_vec(),
            "one group, one LIMIT: the three stalest rows, oldest window first",
        );

        adapter
            .mark_attempted(
                &tick_one
                    .iter()
                    .map(|c| c.artifact_id)
                    .collect::<Vec<Uuid>>(),
                now,
            )
            .await
            .expect("mark_attempted Ok");

        let tick_two = adapter
            .select_expired(BATCH, now + chrono::Duration::seconds(1))
            .await
            .expect("select_expired Ok");
        assert_eq!(
            tick_two.iter().map(|c| c.artifact_id).collect::<Vec<_>>(),
            vec![seeded[3], seeded[0], seeded[1]],
            "the never-attempted row leads, the stamped ones rotate behind it in \
             stamp order — unchanged by the single-query form",
        );
    }

    /// A hand-set `quarantine_duration_secs` the sweep cannot compute a
    /// deadline from costs that repository's candidates and nothing
    /// else: `select_expired` returns `Ok`, the defective repository's
    /// artifact is absent, and the healthy repository's artifact comes
    /// back exactly as it would have on its own.
    ///
    /// The value is written straight to `policy_projections` because
    /// that is the only way it can exist — apply refuses it
    /// (`hort_config::scan_policy::MAX_POLICY_DURATION_SECS`), and the
    /// rows this guard is for are the ones that did not come through
    /// apply. Before the guard this call panicked, and because the
    /// sweep is single and deployment-wide, that stopped every release
    /// in the installation rather than this one repository's.
    ///
    /// `#[serial(hort_pg_db)]` per CLAUDE.md's parallel-safety
    /// contract.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_skips_repo_whose_stored_duration_has_no_deadline() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let elapsed = now
            - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs())
            - chrono::Duration::seconds(1);

        // The defective repository: a window that elapsed long ago, and
        // a stored duration with no representable deadline.
        let broken_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, broken_repo, i64::MAX).await;
        let broken_artifact = seed_quarantined_artifact(&pool, broken_repo, elapsed).await;

        // The healthy repository beside it, on the default duration.
        let healthy_repo = seed_repo(&pool).await;
        let healthy_artifact = seed_quarantined_artifact(&pool, healthy_repo, elapsed).await;

        let out = PgQuarantineReleaseCandidatesRepository::new(pool)
            .select_expired(1000, now)
            .await
            .expect("an uncomputable stored duration must not fail the whole sweep");

        let ids: Vec<Uuid> = out.iter().map(|c| c.artifact_id).collect();
        assert_eq!(
            ids,
            vec![healthy_artifact],
            "the healthy repository's candidate must come back and the defective \
             repository's must not; got {ids:?}"
        );
        assert!(
            !ids.contains(&broken_artifact),
            "an artifact whose repository has no computable deadline cannot be a candidate — \
             the deadline test it would have to pass does not exist"
        );
    }

    // ===================================================================
    // The `scan_indeterminate` arm — a waived scope releases its
    // undecided holds.
    //
    // Every assertion here is on the adapter's candidate list. Handed
    // any of these ids directly, `release_expired` already releases the
    // waived ones, so an outcome-level assertion would pass whether or
    // not selection reached them; selection is the half under test.
    //
    // The selection fixtures put the subject row in a repository holding
    // no other anchored row of either status. A `quarantined`
    // sibling would carry the repository through the pre-selection on
    // its own and hide a pre-selection that never admits
    // `scan_indeterminate`; an anchored `scan_indeterminate` sibling
    // would hide one that admits it only with an anchor.
    // ===================================================================

    /// The window every waived-scope fixture below resolves to.
    const WAIVED_WINDOW_SECS: i64 = 3600;

    fn window() -> chrono::Duration {
        chrono::Duration::seconds(WAIVED_WINDOW_SECS)
    }

    /// A second, longer window, for the fixtures that give the two policy
    /// tiers different durations.
    const LONG_WINDOW_SECS: i64 = 24 * 3600;

    /// An instant past the [`WAIVED_WINDOW_SECS`] deadline and inside the
    /// [`LONG_WINDOW_SECS`] one: a row anchored here is a candidate under
    /// the short window and not under the long one, so which tier its
    /// duration came from decides whether it is selected.
    fn between_the_two_deadlines(now: DateTime<Utc>) -> DateTime<Utc> {
        now - window() - chrono::Duration::hours(1)
    }

    /// An anchored `scan_indeterminate` row in a waived scope whose window
    /// has elapsed is a candidate. Its stream, in the shape this models,
    /// carries an `ArtifactQuarantined` and a `ScanIndeterminate` and no
    /// `ScanCompleted`, so the ladder answers `ScanWaived` for it — that
    /// half is the app layer's and is not observable here.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_selects_an_anchored_waived_scan_indeterminate_past_its_window() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let anchor = now - window() - chrono::Duration::minutes(1);
        let held = seed_indeterminate_artifact(&pool, repo, Some(anchor), anchor).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![held],
            "a waived scope's scan_indeterminate row past its deadline must be a candidate",
        );
    }

    /// The negative of the test above, and the one that keeps the arm's
    /// deadline test honest: the same row with its window still open is
    /// not a candidate. Without it an arm that dropped the deadline test
    /// would satisfy every other assertion in this section.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_an_anchored_waived_scan_indeterminate_in_its_window() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        // Anchored ten minutes ago under a one-hour window; created long
        // before, so only the anchor can be what keeps it out.
        let anchor = now - chrono::Duration::minutes(10);
        let created = now - chrono::Duration::days(3);
        let held = seed_indeterminate_artifact(&pool, repo, Some(anchor), created).await;

        let ids = selected_ids(&pool, 1000, now).await;
        assert!(
            !ids.contains(&held),
            "an open window holds a waived scan_indeterminate row exactly as it holds a \
             quarantined one; got {ids:?}",
        );
    }

    /// The stored anchor, where there is one, is the deadline's base even
    /// when it is **earlier** than `created_at` — the shape first-seen
    /// evidence and the upstream publish-time clamp produce. Here the
    /// anchor's deadline has passed and `created_at + D` has not, so the
    /// row is selected only if the anchor wins; `created_at` is the
    /// fallback for a NULL anchor, never a floor under a present one.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_measures_from_a_stored_anchor_earlier_than_created_at() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let anchor = now - window() - chrono::Duration::minutes(10);
        let created = now - chrono::Duration::minutes(10);
        let held = seed_indeterminate_artifact(&pool, repo, Some(anchor), created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![held],
            "an anchor past its deadline selects the row even though created_at + D has not \
             elapsed",
        );
    }

    /// A NULL anchor is measured from `created_at`: once `created_at + D`
    /// has elapsed the row is a candidate. Three predicates have to admit
    /// it at once — the status filter, the repository pre-selection, and
    /// the deadline test, whose `<=` a bare NULL anchor can never satisfy.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_selects_an_anchorless_waived_scan_indeterminate_once_created_at_elapses(
    ) {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let created = now - window() - chrono::Duration::minutes(1);
        let held = seed_indeterminate_artifact(&pool, repo, None, created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![held],
            "an anchor-less waived scan_indeterminate row older than its window must be a \
             candidate",
        );
    }

    /// The other half, and what distinguishes the `created_at` fallback
    /// from no deadline at all: an anchor-less row created inside the
    /// window is not yet a candidate. A stored NULL anchor is not proof
    /// that no window is owed — the row's own stream can record one the
    /// column never received — so it waits as long as the anchor the
    /// domain would derive for it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_an_anchorless_waived_scan_indeterminate_before_created_at_elapses(
    ) {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let created = now - window() + chrono::Duration::minutes(10);
        let held = seed_indeterminate_artifact(&pool, repo, None, created).await;

        let ids = selected_ids(&pool, 1000, now).await;
        assert!(
            !ids.contains(&held),
            "an anchor-less row created inside the window must wait it out; got {ids:?}",
        );
    }

    /// A scanning scope's `scan_indeterminate` rows are not candidates,
    /// anchored or not. That scope still owes them a verdict through the
    /// stranded rescan, and the ladder would otherwise act on whatever
    /// older verdict their stream carries.
    ///
    /// A `quarantined` row in the same scanning repository *is* selected:
    /// the waiver test belongs to the `scan_indeterminate` arm alone. The
    /// waived control in the second repository makes the exclusion an
    /// assertion about the policy rather than about an empty result.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_scan_indeterminate_in_a_scanning_scope() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);

        let scanning = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, scanning, WAIVED_WINDOW_SECS).await;
        let anchored = seed_indeterminate_artifact(&pool, scanning, Some(long_ago), long_ago).await;
        let anchorless = seed_indeterminate_artifact(&pool, scanning, None, long_ago).await;
        let quarantined = seed_quarantined_artifact(&pool, scanning, long_ago).await;

        let waived = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, waived, WAIVED_WINDOW_SECS).await;
        let control = seed_indeterminate_artifact(&pool, waived, None, long_ago).await;

        let mut ids = selected_ids(&pool, 1000, now).await;
        ids.sort();
        let mut expected = vec![quarantined, control];
        expected.sort();
        assert_eq!(
            ids, expected,
            "scanning scope: its quarantined row is selected and neither scan_indeterminate \
             row is (anchored {anchored}, anchor-less {anchorless})",
        );
    }

    /// Resolution precedence (a): a repository-scoped **scanning** policy
    /// shadows a Global waiver. Fails if the repo-scoped row stops
    /// shadowing the Global one. The second repository has no policy of
    /// its own, so the Global waiver governs it and its row is selected —
    /// proof that the waiver was read at all.
    ///
    /// The duration resolves through the same chain, and the two tiers
    /// carry different windows so that is observable too: a short
    /// repo-scoped window under a long Global one, with a `quarantined`
    /// row in the shadowed repository placed between the two deadlines.
    /// It is selected only if its repository's duration came from the
    /// repo-scoped row; read from the Global row it is still in its
    /// window.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_repo_scoped_scanning_shadows_a_global_waiver() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        seed_global_policy(&pool, LONG_WINDOW_SECS, true).await;
        let shadowed = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, shadowed, WAIVED_WINDOW_SECS).await;
        let inheriting = seed_repo(&pool).await;

        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);
        let held = seed_indeterminate_artifact(&pool, shadowed, None, long_ago).await;
        let control = seed_indeterminate_artifact(&pool, inheriting, None, long_ago).await;
        let between = between_the_two_deadlines(now);
        let quarantined = seed_quarantined_artifact(&pool, shadowed, between).await;

        let mut ids = selected_ids(&pool, 1000, now).await;
        ids.sort();
        let mut expected = vec![control, quarantined];
        expected.sort();
        assert_eq!(
            ids, expected,
            "the repo-scoped scanning policy governs {held} and the duration of {quarantined}; \
             only the Global-governed scan_indeterminate row and the quarantined row past the \
             repo-scoped deadline are candidates",
        );
    }

    /// Resolution precedence (b): a repository-scoped **waiver** under a
    /// scanning Global policy is selected. The second repository inherits
    /// the scanning Global policy and its row stays out.
    ///
    /// The duration half, in the direction that would release early: a
    /// long repo-scoped window under a short Global one, with a second
    /// anchor-less row in the waived repository created between the two
    /// deadlines. Its own repository's window is still open, so it is not
    /// a candidate; a duration read from the Global row would select it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_repo_scoped_waiver_wins_over_a_scanning_global() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        seed_global_policy(&pool, WAIVED_WINDOW_SECS, false).await;
        let waived = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, waived, LONG_WINDOW_SECS).await;
        let inheriting = seed_repo(&pool).await;

        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);
        let held = seed_indeterminate_artifact(&pool, waived, None, long_ago).await;
        let scanned = seed_indeterminate_artifact(&pool, inheriting, None, long_ago).await;
        let in_window =
            seed_indeterminate_artifact(&pool, waived, None, between_the_two_deadlines(now)).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![held],
            "the repo-scoped waiver governs its own repository, and so does its window: \
             {in_window} is still inside it; {scanned} inherits a scanning Global policy and \
             stays out",
        );
    }

    /// Resolution precedence (c): an **archived** repository-scoped
    /// policy is no policy, so the Global waiver governs and the row is
    /// selected. The release-side twin of
    /// `select_stranded_resolves_global_waiver_after_repo_policy_archived`
    /// in `tests/rescan_candidates.rs`: the rescan excludes this artifact
    /// because its scope is waived, and this arm is its exit.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_archived_repo_policy_leaves_the_global_waiver_to_govern() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_policy(
            &pool,
            PolicyFixture {
                scope: json!({ "Repository": repo }),
                quarantine_duration_secs: WAIVED_WINDOW_SECS,
                provenance_mode: "verify_if_present",
                scan_backends: &["trivy"],
                archived: true,
            },
        )
        .await;
        seed_global_policy(&pool, WAIVED_WINDOW_SECS, true).await;

        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);
        let held = seed_indeterminate_artifact(&pool, repo, None, long_ago).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![held],
            "an archived repo-scoped policy does not shadow the Global waiver",
        );
    }

    /// Resolution precedence (d): no resolvable policy is **not** a
    /// waiver — `DefaultPolicy` governs an unconfigured repository and it
    /// scans. Fails if the fallback is written as waived.
    ///
    /// A `quarantined` row in the same repository is selected, so the
    /// repository was pre-selected and resolved (to the default window);
    /// only the waiver is what excludes its `scan_indeterminate` rows.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_no_resolvable_policy_is_not_a_waiver() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        let now = Utc::now();
        let past_default = now
            - chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs())
            - chrono::Duration::days(1);
        let anchored =
            seed_indeterminate_artifact(&pool, repo, Some(past_default), past_default).await;
        let anchorless = seed_indeterminate_artifact(&pool, repo, None, past_default).await;
        let quarantined = seed_quarantined_artifact(&pool, repo, past_default).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![quarantined],
            "no policy ⇒ the scanning default ⇒ neither scan_indeterminate row \
             ({anchored}, {anchorless}) is a candidate",
        );
    }

    /// The combined set shares one `LIMIT` and one cursor. Never-attempted
    /// rows of **either** status lead stamped rows of either status, and
    /// the stamped ones rotate behind them stalest first, whatever their
    /// status.
    ///
    /// No order is asserted *among* the never-attempted rows: the
    /// anchor-less one ties with nothing here, but an anchor-less row
    /// ties on both sort keys with any other, and nothing guarantees the
    /// relative order of a tie.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_never_attempted_rows_of_either_status_lead_stamped_rows() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let days = |n: i64| now - window() - chrono::Duration::days(n);

        // Stamped rows carry the OLDEST windows, so window-start ordering
        // alone would put them first.
        let stamped_quarantined = seed_quarantined_artifact(&pool, repo, days(9)).await;
        let stamped_indeterminate =
            seed_indeterminate_artifact(&pool, repo, Some(days(8)), days(8)).await;
        let fresh_quarantined = seed_quarantined_artifact(&pool, repo, days(2)).await;
        let fresh_indeterminate =
            seed_indeterminate_artifact(&pool, repo, Some(days(1)), days(1)).await;
        let fresh_anchorless = seed_indeterminate_artifact(&pool, repo, None, days(1)).await;

        let adapter = PgQuarantineReleaseCandidatesRepository::new(pool.clone());
        adapter
            .mark_attempted(&[stamped_quarantined], now - chrono::Duration::minutes(1))
            .await
            .expect("mark_attempted Ok");
        adapter
            .mark_attempted(&[stamped_indeterminate], now - chrono::Duration::hours(1))
            .await
            .expect("mark_attempted Ok");

        let all = selected_ids(&pool, 1000, now).await;
        assert_eq!(all.len(), 5, "every row is past its deadline; got {all:?}");
        let mut head = all[..3].to_vec();
        head.sort();
        let mut fresh = vec![fresh_quarantined, fresh_indeterminate, fresh_anchorless];
        fresh.sort();
        assert_eq!(
            head, fresh,
            "never-attempted rows of both statuses lead; got {all:?}",
        );
        assert_eq!(
            all[3..].to_vec(),
            vec![stamped_indeterminate, stamped_quarantined],
            "stamped rows rotate behind, stalest stamp first, across statuses",
        );

        // One LIMIT over both arms: a batch of three is exactly the
        // never-attempted rows.
        let mut batch = selected_ids(&pool, 3, now).await;
        batch.sort();
        assert_eq!(batch, fresh, "the shared LIMIT is spent in cursor order");
    }

    /// A soft-deleted waived `scan_indeterminate` row is not a candidate,
    /// anchored or not. The structural guard over this module's SQL
    /// matches on statement text, which an `A AND deleted_at IS NULL OR B`
    /// precedence slip still satisfies — this is the behavioural check
    /// that slip would fail. The live control keeps the assertion off an
    /// empty result.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_a_soft_deleted_waived_scan_indeterminate() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let repo = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, repo, WAIVED_WINDOW_SECS).await;
        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);
        let deleted_anchored =
            seed_indeterminate_artifact(&pool, repo, Some(long_ago), long_ago).await;
        let deleted_anchorless = seed_indeterminate_artifact(&pool, repo, None, long_ago).await;
        // A soft-deleted `quarantined` row belongs here as much as the two
        // above: the predicate's outer parentheses are what keep the
        // liveness test from binding to one arm only, and a slip that frees
        // the OTHER arm is invisible to a fixture holding one status. The
        // live row beside it is what makes the repository reachable at all,
        // so an empty result cannot satisfy this assertion.
        let deleted_quarantined =
            seed_held_artifact(&pool, repo, "quarantined", Some(long_ago), long_ago).await;
        let live = seed_indeterminate_artifact(&pool, repo, None, long_ago).await;
        sqlx::query("UPDATE public.artifacts SET deleted_at = now() WHERE id = ANY($1)")
            .bind(vec![
                deleted_anchored,
                deleted_anchorless,
                deleted_quarantined,
            ])
            .execute(&pool)
            .await
            .expect("soft-delete three rows");

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![live],
            "soft-deleted rows are never candidates, whichever arm would admit them",
        );
    }

    /// An uncomputable duration drops a waived repository's
    /// `scan_indeterminate` rows exactly as it drops its `quarantined`
    /// ones: no deadline exists to test either against. The healthy
    /// waived repository beside it comes back normally.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_uncomputable_duration_drops_the_waived_repos_scan_indeterminate_rows() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let long_ago = now - chrono::Duration::days(3);

        let broken = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, broken, i64::MAX).await;
        let broken_anchored =
            seed_indeterminate_artifact(&pool, broken, Some(long_ago), long_ago).await;
        let broken_anchorless = seed_indeterminate_artifact(&pool, broken, None, long_ago).await;

        let healthy = seed_repo(&pool).await;
        seed_repo_waived_policy(&pool, healthy, WAIVED_WINDOW_SECS).await;
        let healthy_row = seed_indeterminate_artifact(&pool, healthy, None, long_ago).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![healthy_row],
            "the defective repository's rows ({broken_anchored}, {broken_anchorless}) stay \
             held; the healthy one's is selected",
        );
    }

    // ===================================================================
    // The `quarantined` arm's anchor-less rows — measured from
    // `created_at`.
    //
    // A `quarantined` row with a NULL anchor is held under a window its
    // own stream records but its column never received. These pin that
    // such a row is selected once `created_at + D` has elapsed and not
    // before, that the fallback reaches only anchor-less `quarantined`
    // rows, and that it changes nothing for an anchored one. Selection is
    // asserted at the adapter because `release_expired` releases such an
    // artifact when handed its id — an outcome-level assertion would pass
    // without the selection ever choosing it.
    //
    // The positive fixture holds the anchor-less row alone in its
    // repository, so the pre-selection and the ordered scan each have to
    // admit it on their own; every negative fixture carries a live,
    // anchored, elapsed control, so an empty result cannot satisfy it.
    // ===================================================================

    /// The window every anchor-less `quarantined` fixture below resolves to.
    const ANCHORLESS_WINDOW_SECS: i64 = 3600;

    fn anchorless_window() -> chrono::Duration {
        chrono::Duration::seconds(ANCHORLESS_WINDOW_SECS)
    }

    /// A repository with a scanning repository-scoped policy of
    /// [`ANCHORLESS_WINDOW_SECS`] and, when `with_control` is set, one
    /// anchored `quarantined` row whose window elapsed long ago.
    async fn seed_anchorless_scope(
        pool: &PgPool,
        now: DateTime<Utc>,
        with_control: bool,
    ) -> (Uuid, Option<Uuid>) {
        let repo = seed_repo(pool).await;
        seed_repo_scoped_policy(pool, repo, ANCHORLESS_WINDOW_SECS).await;
        let control = if with_control {
            let long_ago = now - chrono::Duration::days(3);
            Some(seed_held_artifact(pool, repo, "quarantined", Some(long_ago), long_ago).await)
        } else {
            None
        };
        (repo, control)
    }

    /// An anchor-less `quarantined` row whose `created_at + D` has elapsed
    /// is a candidate. It is the only row its repository holds, so the
    /// repository pre-selection has to admit it as well as the ordered
    /// scan — a fix to either statement alone leaves this red.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_selects_an_anchorless_quarantined_row_once_created_at_elapses() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, _) = seed_anchorless_scope(&pool, now, false).await;
        let created = now - anchorless_window() - chrono::Duration::minutes(1);
        let stranded = seed_held_artifact(&pool, repo, "quarantined", None, created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![stranded],
            "an anchor-less quarantined row past created_at + D must be a candidate",
        );
    }

    /// The same row inside its window is not a candidate: the fallback is
    /// a deadline measured from `created_at`, not a pass for every row
    /// without an anchor.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_an_anchorless_quarantined_row_before_created_at_elapses(
    ) {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, control) = seed_anchorless_scope(&pool, now, true).await;
        let created = now - chrono::Duration::minutes(10);
        let in_window = seed_held_artifact(&pool, repo, "quarantined", None, created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![control.expect("control row")],
            "an anchor-less quarantined row created inside its window ({in_window}) is not \
             yet a candidate",
        );
    }

    /// An anchored `quarantined` row is still measured from its anchor
    /// when `created_at` is far older: `created_at` stands in for a
    /// missing anchor and never for a present one.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_measures_an_anchored_quarantined_row_from_its_anchor_not_created_at() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, control) = seed_anchorless_scope(&pool, now, true).await;
        let anchor = now - chrono::Duration::minutes(10);
        let created = now - chrono::Duration::days(3);
        let open_window =
            seed_held_artifact(&pool, repo, "quarantined", Some(anchor), created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![control.expect("control row")],
            "an anchored row inside its window ({open_window}) is held whatever its created_at",
        );
    }

    /// The fallback reaches only `quarantined` rows: an anchor-less row of
    /// any status the sweep does not release from — `None`, `released`,
    /// `rejected` — stays out even with `created_at` long past. A
    /// parenthesisation slip that let the `created_at` deadline stand
    /// beside the status test instead of under it would select all three.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_selects_no_anchorless_row_outside_the_quarantined_status() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, control) = seed_anchorless_scope(&pool, now, true).await;
        let long_ago = now - chrono::Duration::days(3);
        let released = seed_held_artifact(&pool, repo, "released", None, long_ago).await;
        let rejected = seed_held_artifact(&pool, repo, "rejected", None, long_ago).await;
        let unheld = seed_held_artifact(&pool, repo, "released", None, long_ago).await;
        sqlx::query("UPDATE public.artifacts SET quarantine_status = NULL WHERE id = $1")
            .bind(unheld)
            .execute(&pool)
            .await
            .expect("store the None status");

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![control.expect("control row")],
            "anchor-less rows outside `quarantined` ({released}, {rejected}, {unheld}) are \
             never candidates",
        );
    }

    /// A soft-deleted anchor-less `quarantined` row is not a candidate.
    /// The live anchor-less row beside it is the control, and is what
    /// makes the repository reachable at all. A behavioural check because
    /// the structural guard over this SQL reads statement text, which a
    /// precedence slip binding `deleted_at IS NULL` to one disjunct still
    /// satisfies.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_does_not_select_a_soft_deleted_anchorless_quarantined_row() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, _) = seed_anchorless_scope(&pool, now, false).await;
        let long_ago = now - chrono::Duration::days(3);
        let deleted = seed_held_artifact(&pool, repo, "quarantined", None, long_ago).await;
        let live = seed_held_artifact(&pool, repo, "quarantined", None, long_ago).await;
        sqlx::query("UPDATE public.artifacts SET deleted_at = now() WHERE id = $1")
            .bind(deleted)
            .execute(&pool)
            .await
            .expect("soft-delete one row");

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![live],
            "a soft-deleted anchor-less quarantined row ({deleted}) is never a candidate",
        );
    }

    /// Admitting anchor-less rows leaves the anchored ones' order and
    /// budget as they were: on a tied (never-attempted) cursor the
    /// anchored rows lead in anchor order, and the anchor-less row, whose
    /// NULL sorts last, is what a full batch leaves out.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_anchorless_quarantined_rows_take_no_budget_ahead_of_anchored_ones() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let (repo, _) = seed_anchorless_scope(&pool, now, false).await;
        let oldest = now - chrono::Duration::days(5);
        // Created before both anchored rows' anchors, so an ordering on
        // `created_at` would put it first.
        let anchorless = seed_held_artifact(&pool, repo, "quarantined", None, oldest).await;
        let older_anchor = now - chrono::Duration::days(3);
        let newer_anchor = now - chrono::Duration::days(2);
        let second = seed_held_artifact(&pool, repo, "quarantined", Some(newer_anchor), now).await;
        let first = seed_held_artifact(&pool, repo, "quarantined", Some(older_anchor), now).await;

        assert_eq!(
            selected_ids(&pool, 2, now).await,
            vec![first, second],
            "a batch of two holds the two anchored rows in anchor order; the anchor-less \
             one ({anchorless}) waits for the next",
        );
        assert_eq!(
            selected_ids(&pool, 3, now).await,
            vec![first, second, anchorless],
            "with room for it, the anchor-less row follows the anchored ones",
        );
    }

    /// An anchor-less row is measured against **its own** repository's
    /// window, never the broadest one. Every fixture above holds its
    /// anchor-less row in a database with one repository, where `$4` and
    /// that repository's cutoff are the same instant, so a statement that
    /// tested such a row against `$4` alone passed them all.
    ///
    /// Two repositories separate the two cuts: a 1 h window holding an
    /// anchored row long past it — the control, which also makes `$4`
    /// `now - 1h` — and a 48 h window holding an anchor-less row created
    /// 2 h ago. That row is past `$4` and 46 hours inside its own window,
    /// so selecting it would release it under a window no operator set
    /// for it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_measures_an_anchorless_quarantined_row_against_its_own_repository_window(
    ) {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        let short_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, short_repo, 3600).await;
        let long_ago = now - chrono::Duration::days(3);
        let control =
            seed_held_artifact(&pool, short_repo, "quarantined", Some(long_ago), long_ago).await;
        let long_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, long_repo, 48 * 3600).await;
        let created = now - chrono::Duration::hours(2);
        let in_own_window =
            seed_held_artifact(&pool, long_repo, "quarantined", None, created).await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![control],
            "an anchor-less row 2 h into a 48 h window ({in_own_window}) is not a candidate \
             because another repository's window is 1 h",
        );
    }

    /// The tier chain resolves an anchor-less row's window exactly as it
    /// resolves an anchored one's: a repository-scoped policy over the
    /// Global one, and the Global one over the 24 h default.
    ///
    /// Global is 48 h. The repository with its own 1 h policy holds an
    /// anchor-less row created 2 h ago, a candidate only if the
    /// repository-scoped tier wins. The repository with none holds one
    /// created 30 h ago, which is a candidate under the default and not
    /// under the Global window it should resolve to.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn select_expired_resolves_an_anchorless_quarantined_rows_window_through_the_tier_chain()
    {
        let Some(pool) = maybe_pool().await else {
            eprintln!("skipping: no DATABASE_URL");
            return;
        };

        let now = Utc::now();
        seed_global_policy(&pool, 48 * 3600, false).await;
        let scoped_repo = seed_repo(&pool).await;
        seed_repo_scoped_policy(&pool, scoped_repo, 3600).await;
        let scoped = seed_held_artifact(
            &pool,
            scoped_repo,
            "quarantined",
            None,
            now - chrono::Duration::hours(2),
        )
        .await;
        let global_repo = seed_repo(&pool).await;
        let under_global = seed_held_artifact(
            &pool,
            global_repo,
            "quarantined",
            None,
            now - chrono::Duration::hours(30),
        )
        .await;

        assert_eq!(
            selected_ids(&pool, 1000, now).await,
            vec![scoped],
            "the repository-scoped 1 h window selects its row, and the Global 48 h window \
             holds the other ({under_global}) where the 24 h default would not",
        );
    }

    // ===================================================================
    // `repo_cutoff` — the uncomputable-duration skip
    //
    // DB-free: the decision is pure arithmetic over `(secs, now)`, so
    // these run in every gate including one with no `DATABASE_URL`.
    // The end-to-end half — that a defective row costs its own
    // repository and nothing else — is
    // `select_expired_skips_repo_whose_stored_duration_has_no_deadline`
    // below.
    // ===================================================================

    /// Minimal capturing subscriber layer: records `(level, rendered
    /// fields)` per event. The skip's whole contract is that it is not
    /// silent, so the message and both fields are what the tests
    /// assert.
    #[derive(Clone, Default)]
    struct CapturedEvents {
        records: std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>,
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CapturedEvents {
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
            struct V(String);
            impl tracing::field::Visit for V {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0.push_str(&format!("{}={v:?} ", f.name()));
                }
                fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
                    self.0.push_str(&format!("{}={v} ", f.name()));
                }
                fn record_i64(&mut self, f: &tracing::field::Field, v: i64) {
                    self.0.push_str(&format!("{}={v} ", f.name()));
                }
            }
            let mut v = V(String::new());
            event.record(&mut v);
            self.records
                .lock()
                .unwrap()
                .push((*event.metadata().level(), v.0));
        }
    }

    /// Run `repo_cutoff` under a thread-local capturing subscriber and
    /// return its verdict together with the records it emitted.
    ///
    /// A global no-op passthrough is installed once first: `tracing`
    /// caches per-callsite interest, and a callsite first reached with
    /// no subscriber at all caches as "never" for the rest of the test
    /// binary — which would make every assertion below vacuously pass
    /// depending on test order. `rebuild_interest_cache` then
    /// re-evaluates against the thread-local subscriber. Mirrors the
    /// capture block in `hort-app`'s
    /// `task_handlers/quarantine_release_sweep.rs`.
    fn capture_repo_cutoff(
        repo: Uuid,
        secs: i64,
        now: DateTime<Utc>,
    ) -> (Option<DateTime<Utc>>, Vec<(tracing::Level, String)>) {
        use std::sync::OnceLock;
        use tracing_subscriber::layer::SubscriberExt;

        /// Discards every event; its only job is to keep callsite
        /// interest out of the permanently-cached "never" state.
        struct Passthrough;
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Passthrough {
            fn register_callsite(
                &self,
                _meta: &'static tracing::Metadata<'static>,
            ) -> tracing::subscriber::Interest {
                tracing::subscriber::Interest::sometimes()
            }
        }
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::Registry::default().with(Passthrough),
            );
        });

        let layer = CapturedEvents::default();
        let records = layer.records.clone();
        let subscriber = tracing_subscriber::Registry::default().with(layer);
        let verdict = {
            let _guard = tracing::subscriber::set_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            repo_cutoff(repo, secs, now)
        };
        let out = records.lock().unwrap().clone();
        (verdict, out)
    }

    /// An ordinary duration resolves to `now - duration` and says
    /// nothing. The counter-assertion to every skip test below: if this
    /// one logged, the capture harness would be reporting noise rather
    /// than the skip.
    #[test]
    fn repo_cutoff_computes_an_ordinary_duration_silently() {
        let repo = Uuid::from_u128(0x0a);
        let now = Utc::now();
        let secs = DefaultPolicy::quarantine_duration_secs();

        let (verdict, records) = capture_repo_cutoff(repo, secs, now);

        assert_eq!(
            verdict,
            Some(now - chrono::Duration::seconds(secs)),
            "a computable duration must still produce exactly `now - duration`"
        );
        assert!(
            !records
                .iter()
                .any(|(level, _)| *level == tracing::Level::ERROR),
            "a computable duration must not log at error level; got {records:?}"
        );
    }

    /// A zero-length window — the permissive-mode policy — resolves to
    /// `now` and is not a skip. Pinned here because the skip branch
    /// sits on the same arithmetic, and collapsing the two would strand
    /// every artifact in a permissive repository.
    #[test]
    fn repo_cutoff_treats_a_zero_window_as_now() {
        let (verdict, records) = capture_repo_cutoff(Uuid::from_u128(0x0b), 0, Utc::now());
        assert!(verdict.is_some(), "a zero window is a window, not a skip");
        assert!(!records
            .iter()
            .any(|(level, _)| *level == tracing::Level::ERROR));
    }

    /// A stored duration past `TimeDelta`'s own limit is skipped, not
    /// panicked on, and the log names the repository and the value.
    #[test]
    fn repo_cutoff_skips_and_names_a_duration_past_the_timedelta_limit() {
        let repo = Uuid::from_u128(0x0c);
        let secs = i64::MAX;
        assert!(
            chrono::TimeDelta::try_seconds(secs).is_none(),
            "fixture precondition: this value must be the TimeDelta-limit case"
        );

        let (verdict, records) = capture_repo_cutoff(repo, secs, Utc::now());

        assert_eq!(verdict, None, "an unrepresentable duration must be skipped");
        let errors: Vec<_> = records
            .iter()
            .filter(|(level, _)| *level == tracing::Level::ERROR)
            .collect();
        assert_eq!(errors.len(), 1, "exactly one error record; got {records:?}");
        let rendered = &errors[0].1;
        assert!(
            rendered.contains(&repo.to_string()),
            "the log must name the repository id so the skip is attributable; got {rendered}"
        );
        assert!(
            rendered.contains(&secs.to_string()),
            "the log must name the value that cannot be computed with; got {rendered}"
        );
        assert!(
            rendered.contains("skipping"),
            "the log must say the repository was skipped — 'no releases here' must not read \
             as calm; got {rendered}"
        );
        assert!(
            rendered.contains("scan_indeterminate"),
            "the log must say the repository's waived scan_indeterminate rows stay held too, \
             not only its quarantined ones; got {rendered}"
        );
    }

    /// The second half of the guard, and the reason the verdict is
    /// `checked_sub_signed` rather than `try_seconds` alone: a duration
    /// `TimeDelta` holds perfectly well can still have no `DateTime`
    /// behind it, because the representable calendar range runs out
    /// roughly three orders of magnitude earlier. This value is inside
    /// the apply-time bound, so it is a duration an operator could set
    /// today and have accepted.
    #[test]
    fn repo_cutoff_skips_a_duration_with_no_representable_instant() {
        let repo = Uuid::from_u128(0x0d);
        // ~31.7 million years: a valid `TimeDelta`, and far outside the
        // `DateTime<Utc>` calendar range.
        let secs: i64 = 1_000_000_000_000_000;
        assert!(
            chrono::TimeDelta::try_seconds(secs).is_some(),
            "fixture precondition: this value must be a valid TimeDelta, so the test is \
             exercising the instant-range failure and not the TimeDelta one"
        );
        assert!(
            u64::try_from(secs).expect("non-negative")
                <= hort_config_max_policy_duration_secs_for_test(),
            "fixture precondition: this value is accepted by the apply-time bound, so the \
             skip is not redundant with it"
        );

        let (verdict, records) = capture_repo_cutoff(repo, secs, Utc::now());

        assert_eq!(verdict, None, "no instant ⇒ no cutoff ⇒ skip");
        let errors: Vec<_> = records
            .iter()
            .filter(|(level, _)| *level == tracing::Level::ERROR)
            .collect();
        assert_eq!(errors.len(), 1, "exactly one error record; got {records:?}");
        assert!(errors[0].1.contains(&repo.to_string()));
        assert!(errors[0].1.contains(&secs.to_string()));
    }

    /// `hort-config` is not a dependency of this crate (the adapter
    /// layer does not parse gitops YAML), so the apply-time bound is
    /// restated here for the one fixture precondition that needs it.
    /// `chrono::TimeDelta::MAX.num_seconds()` is the same derivation
    /// `hort_config::scan_policy::MAX_POLICY_DURATION_SECS` uses, so
    /// the two cannot disagree.
    fn hort_config_max_policy_duration_secs_for_test() -> u64 {
        chrono::TimeDelta::MAX.num_seconds() as u64
    }
}
