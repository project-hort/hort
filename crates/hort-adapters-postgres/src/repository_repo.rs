use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use hort_domain::entities::repository::Repository;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::types::{Page, PageRequest};

use crate::mappers::RepositoryRow;
use crate::{map_sqlx_error, BoxFuture};

/// PostgreSQL implementation of [`RepositoryRepository`].
pub struct PgRepositoryRepository {
    pool: PgPool,
}

impl PgRepositoryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Delete the repository row `lock_sql` selects, unless it still holds
    /// any `artifacts` row.
    ///
    /// `lock_sql` takes `$1 = id`, returns the row's `key`, and must end in
    /// `FOR UPDATE`; it is where the two callers differ (`delete_managed`
    /// additionally requires `managed_by = 'gitops'`). No row selected
    /// maps to `NotFound`, exactly as the bare `DELETE`'s
    /// `rows_affected() == 0` did before the guard.
    ///
    /// # Why the check and the delete are one transaction, in this order
    ///
    /// The repository row's delete cascades every `artifacts` row through
    /// `artifacts.repository_id … ON DELETE CASCADE`, with no
    /// `ArtifactDeleted` event and taking the purge worklist along — see
    /// [`DomainError::RepositoryNotEmpty`]. A count followed by an
    /// unqualified `DELETE` is not atomic: an ingest whose artifact insert
    /// is in flight when the count runs is invisible to it, and the cascade
    /// then removes that row once the ingest commits. Folding the count
    /// into the `DELETE`'s own `WHERE` does not close that either — one
    /// statement evaluates its predicate against one snapshot, and the
    /// row lock it then waits on does not make it re-read `artifacts`.
    ///
    /// What does close it is the row lock the foreign key already takes.
    /// Every `artifacts` insert's foreign-key check holds `FOR KEY SHARE`
    /// on the referenced `repositories` row until its transaction ends,
    /// and `FOR UPDATE` conflicts with it. So:
    ///
    /// 1. `FOR UPDATE` on the repository row waits out every in-flight
    ///    artifact insert into it;
    /// 2. the count is a **separate statement** under `READ COMMITTED`,
    ///    so it takes a fresh snapshot after the lock is granted and sees
    ///    every insert that committed while step 1 waited;
    /// 3. an insert arriving after step 1 blocks on its own foreign-key
    ///    check until this transaction ends, then fails it, because the
    ///    row it references is gone.
    ///
    /// The isolation level is pinned rather than inherited because step 2
    /// depends on it: under `REPEATABLE READ` the count would reuse the
    /// transaction's first snapshot and miss the very insert step 1
    /// waited for.
    async fn delete_unpopulated(&self, id: Uuid, lock_sql: &'static str) -> DomainResult<()> {
        let map = |e: sqlx::Error| map_sqlx_error(&e, "Repository", &id.to_string());
        let mut tx = self.pool.begin().await.map_err(map)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await
            .map_err(map)?;
        let Some(key) = sqlx::query_scalar::<_, String>(lock_sql)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map)?
        else {
            return Err(DomainError::NotFound {
                entity: "Repository",
                id: id.to_string(),
            });
        };
        let artifact_rows: i64 = sqlx::query_scalar(COUNT_ARTIFACT_ROWS_SQL)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map)?;
        if artifact_rows > 0 {
            // Dropping `tx` rolls back and releases the row lock; nothing
            // was written.
            return Err(DomainError::RepositoryNotEmpty {
                name: key,
                artifact_rows: artifact_rows.unsigned_abs(),
            });
        }
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map)?;
        tx.commit().await.map_err(map)
    }
}

/// Every `artifacts` row a repository holds — the rows deleting the
/// repository row would cascade away.
const COUNT_ARTIFACT_ROWS_SQL: &str = r#"
    SELECT COUNT(*)
    -- DELETED-INCLUSIVE: this decides whether deleting the repository row
    -- may cascade its artifact rows away. A soft-deleted artifact is still
    -- a physical row and cascades exactly like a live one, with no
    -- ArtifactDeleted event and taking its purge-worklist entries along,
    -- so a liveness predicate here would permit the very deletion this
    -- count exists to refuse.
      FROM artifacts
     WHERE repository_id = $1
"#;

/// SQL fragment for selecting all repository columns with enum casts.
///
/// `managed_by` / `managed_by_digest` are appended next so the column
/// order matches `RepositoryRow`'s field order. The curation-rule-name
/// lookup is folded into the same SELECT via a correlated `ARRAY_AGG`
/// subquery — every read path returns the row + its attached rule
/// names in a single round-trip. The previous
/// `attach_rule_names` helper, which fired one extra junction query
/// per row, is gone. The subquery sorts by `cr.name` to preserve the
/// stable ordering callers depended on; an empty `COALESCE` fallback
/// keeps the column non-NULL for repositories with no rules attached
/// so sqlx's `Vec<String>` decode never sees a SQL NULL. The decoded
/// `RepositoryRowWithRules` (this file) flattens `RepositoryRow` and
/// attaches the names slice without modifying the shared row mapper.
const SELECT_COLS: &str = r#"
    id, key, name, description,
    format::TEXT as format,
    repo_type::TEXT as repo_type,
    storage_backend, storage_path, upstream_url,
    index_upstream_url,
    is_public, download_audit_enabled, index_mode,
    prefetch_enabled, prefetch_triggers, prefetch_depth,
    prefetch_transitive_depth, prefetch_max_age_days,
    prefetch_max_descendants,
    replication_priority::TEXT as replication_priority,
    promotion_target_id, promotion_policy_id,
    created_at, updated_at,
    managed_by, managed_by_digest,
    COALESCE((
        SELECT ARRAY_AGG(cr.name ORDER BY cr.name)
        FROM repository_curation_rules rcr
        JOIN curation_rules cr ON cr.id = rcr.curation_rule_id
        WHERE rcr.repository_id = repositories.id
    ), ARRAY[]::TEXT[]) AS curation_rule_names
"#;

/// Row decoded from every repository read path: the existing
/// [`RepositoryRow`] flattened in via `#[sqlx(flatten)]`, plus the
/// `curation_rule_names` array materialised by the correlated
/// `ARRAY_AGG` subquery in [`SELECT_COLS`]. Kept local to this file so
/// the shared row mapper stays a 1:1 projection of the `repositories`
/// table — the junction-rule slice is a query-side concern, not part
/// of the row shape itself.
#[derive(Debug, FromRow)]
struct RepositoryRowWithRules {
    #[sqlx(flatten)]
    row: RepositoryRow,
    curation_rule_names: Vec<String>,
}

impl From<RepositoryRowWithRules> for Repository {
    fn from(value: RepositoryRowWithRules) -> Self {
        let mut repo: Repository = value.row.into();
        repo.curation_rule_names = value.curation_rule_names;
        repo
    }
}

impl RepositoryRepository for PgRepositoryRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Repository>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %id, "find_by_id");
            let sql = format!("SELECT {SELECT_COLS} FROM repositories WHERE id = $1");
            let row: RepositoryRowWithRules = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", &id.to_string()))?;
            Ok(row.into())
        })
    }

    fn find_by_key(&self, key: &str) -> BoxFuture<'_, DomainResult<Repository>> {
        let key = key.to_string();
        Box::pin(async move {
            tracing::debug!(entity = "Repository", key = %key, "find_by_key");
            let sql = format!("SELECT {SELECT_COLS} FROM repositories WHERE key = $1");
            let row: RepositoryRowWithRules = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(&key)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", &key))?;
            Ok(row.into())
        })
    }

    fn list(
        &self,
        page: PageRequest,
        search: Option<&str>,
    ) -> BoxFuture<'_, DomainResult<Page<Repository>>> {
        let search = search.map(|s| format!("%{}%", crate::escape_like_pattern(&s.to_lowercase())));
        let offset = page.offset as i64;
        let limit = page.limit as i64;
        Box::pin(async move {
            tracing::debug!(entity = "Repository", "list");
            let sql = format!(
                r#"SELECT {SELECT_COLS}
                   FROM repositories
                   WHERE ($1::TEXT IS NULL
                          OR LOWER(key) LIKE $1 ESCAPE '\'
                          OR LOWER(name) LIKE $1 ESCAPE '\'
                          OR LOWER(COALESCE(description, '')) LIKE $1 ESCAPE '\')
                   ORDER BY name
                   OFFSET $2 LIMIT $3"#
            );
            let rows: Vec<RepositoryRowWithRules> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(&search)
                .bind(offset)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", "list"))?;

            let count_sql = r#"
                SELECT COUNT(*)
                FROM repositories
                WHERE ($1::TEXT IS NULL
                       OR LOWER(key) LIKE $1 ESCAPE '\'
                       OR LOWER(name) LIKE $1 ESCAPE '\'
                       OR LOWER(COALESCE(description, '')) LIKE $1 ESCAPE '\')
            "#;
            let total: Option<i64> = sqlx::query_scalar(count_sql)
                .bind(&search)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", "count"))?;
            let total = total.unwrap_or(0);

            let items: Vec<Repository> = rows.into_iter().map(Into::into).collect();

            Ok(Page {
                items,
                total: total as u64,
            })
        })
    }

    fn list_after(
        &self,
        after: Option<Uuid>,
        limit: u64,
    ) -> BoxFuture<'_, DomainResult<Vec<Repository>>> {
        let limit = limit as i64;
        Box::pin(async move {
            tracing::debug!(
                entity = "Repository",
                has_cursor = after.is_some(),
                "list_after"
            );
            let sql = format!(
                r#"SELECT {SELECT_COLS}
                   FROM repositories
                   WHERE ($1::uuid IS NULL OR id > $1)
                   ORDER BY id
                   LIMIT $2"#
            );
            let rows: Vec<RepositoryRowWithRules> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(after)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", "list_after"))?;
            Ok(rows.into_iter().map(Into::into).collect())
        })
    }

    fn save(&self, repository: &Repository) -> BoxFuture<'_, DomainResult<()>> {
        let repo = repository.clone();
        Box::pin(async move {
            tracing::debug!(entity = "Repository", key = %repo.key, "save");
            let format_str = repo.format.to_string();
            let repo_type_str = repo.repo_type.to_string();
            let replication_str = repo.replication_priority.to_string();

            let (promotion_target_id, promotion_policy_id) = match &repo.promotion {
                Some(p) => (Some(p.target_id), p.policy_id),
                None => (None, None),
            };

            let index_mode_str = repo.index_mode.to_string();
            // Bind the prefetch columns. The triggers list is
            // `Option<Vec<String>>` — `None` writes SQL NULL (the
            // canonical "no triggers" representation), `Some(_)` writes
            // a `text[]`. Knob columns are nullable but the domain holds
            // concrete `u32` values; we always write the current values
            // so a re-apply reflects the in-effect configuration on disk
            // rather than re-resolving against a future
            // `PrefetchPolicy::default()` drift.
            let prefetch_triggers_db: Option<Vec<String>> =
                if repo.prefetch_policy.triggers.is_empty() {
                    None
                } else {
                    Some(
                        repo.prefetch_policy
                            .triggers
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    )
                };
            let prefetch_depth_db: i32 = repo.prefetch_policy.depth as i32;
            let prefetch_transitive_depth_db: i32 = repo.prefetch_policy.transitive_depth as i32;
            let prefetch_max_age_db: Option<i32> =
                repo.prefetch_policy.max_age_days.map(|v| v as i32);
            // Narrow `u32 → i32`. The hort-config validator caps
            // operator-set values at 100_000 (well below i32::MAX) so
            // the `as i32` cast is total in practice; an out-of-band
            // write that overflows lands as a negative which the mapper's
            // defensive `try_from` then folds back to the in-code default
            // on read (mirrors the depth/transitive_depth discipline).
            let prefetch_max_descendants_db: i32 = repo.prefetch_policy.max_descendants as i32;
            sqlx::query(
                r#"
                INSERT INTO repositories (
                    id, key, name, description,
                    format, repo_type,
                    storage_backend, storage_path, upstream_url,
                    index_upstream_url,
                    is_public, download_audit_enabled, index_mode,
                    prefetch_enabled, prefetch_triggers, prefetch_depth,
                    prefetch_transitive_depth, prefetch_max_age_days,
                    prefetch_max_descendants,
                    replication_priority,
                    promotion_target_id, promotion_policy_id,
                    created_at, updated_at
                )
                VALUES (
                    $1, $2, $3, $4,
                    $5::repository_format, $6::repository_type,
                    $7, $8, $9,
                    $10,
                    $11, $12, $13,
                    $14, $15, $16,
                    $17, $18,
                    $19,
                    $20::replication_priority,
                    $21, $22,
                    $23, $24
                )
                ON CONFLICT (id) DO UPDATE SET
                    key = EXCLUDED.key,
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    format = EXCLUDED.format,
                    repo_type = EXCLUDED.repo_type,
                    storage_backend = EXCLUDED.storage_backend,
                    storage_path = EXCLUDED.storage_path,
                    upstream_url = EXCLUDED.upstream_url,
                    index_upstream_url = EXCLUDED.index_upstream_url,
                    is_public = EXCLUDED.is_public,
                    download_audit_enabled = EXCLUDED.download_audit_enabled,
                    index_mode = EXCLUDED.index_mode,
                    prefetch_enabled = EXCLUDED.prefetch_enabled,
                    prefetch_triggers = EXCLUDED.prefetch_triggers,
                    prefetch_depth = EXCLUDED.prefetch_depth,
                    prefetch_transitive_depth = EXCLUDED.prefetch_transitive_depth,
                    prefetch_max_age_days = EXCLUDED.prefetch_max_age_days,
                    prefetch_max_descendants = EXCLUDED.prefetch_max_descendants,
                    replication_priority = EXCLUDED.replication_priority,
                    promotion_target_id = EXCLUDED.promotion_target_id,
                    promotion_policy_id = EXCLUDED.promotion_policy_id,
                    updated_at = EXCLUDED.updated_at
                "#,
            )
            .bind(repo.id)
            .bind(&repo.key)
            .bind(&repo.name)
            .bind(&repo.description)
            .bind(&format_str)
            .bind(&repo_type_str)
            .bind(&repo.storage_backend)
            .bind(&repo.storage_path)
            .bind(&repo.upstream_url)
            .bind(&repo.index_upstream_url)
            .bind(repo.is_public)
            .bind(repo.download_audit_enabled)
            .bind(&index_mode_str)
            .bind(repo.prefetch_policy.enabled)
            .bind(&prefetch_triggers_db)
            .bind(prefetch_depth_db)
            .bind(prefetch_transitive_depth_db)
            .bind(prefetch_max_age_db)
            .bind(prefetch_max_descendants_db)
            .bind(&replication_str)
            .bind(promotion_target_id)
            .bind(promotion_policy_id)
            .bind(repo.created_at)
            .bind(repo.updated_at)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Repository", &repo.key))?;

            Ok(())
        })
    }

    fn delete(&self, id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %id, "delete");
            self.delete_unpopulated(id, "SELECT key FROM repositories WHERE id = $1 FOR UPDATE")
                .await
        })
    }

    fn get_virtual_members(
        &self,
        virtual_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Vec<Repository>>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %virtual_repo_id, "get_virtual_members");
            let sql = format!(
                r#"SELECT {SELECT_COLS}
                   FROM repositories
                   WHERE id IN (
                       SELECT member_repo_id
                       FROM virtual_repo_members
                       WHERE virtual_repo_id = $1
                   )
                   ORDER BY (
                       SELECT priority FROM virtual_repo_members
                       WHERE virtual_repo_id = $1 AND member_repo_id = repositories.id
                   )"#
            );
            let rows: Vec<RepositoryRowWithRules> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(virtual_repo_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| {
                    map_sqlx_error(&e, "VirtualRepoMember", &virtual_repo_id.to_string())
                })?;
            let items: Vec<Repository> = rows.into_iter().map(Into::into).collect();
            Ok(items)
        })
    }

    fn add_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %virtual_repo_id, %member_repo_id, "add_virtual_member");
            sqlx::query(
                r#"INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority)
                   VALUES ($1, $2, (
                       SELECT COALESCE(MAX(priority), 0) + 1
                       FROM virtual_repo_members
                       WHERE virtual_repo_id = $1
                   ))
                   ON CONFLICT (virtual_repo_id, member_repo_id) DO NOTHING"#,
            )
            .bind(virtual_repo_id)
            .bind(member_repo_id)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "VirtualRepoMember", &member_repo_id.to_string()))?;
            Ok(())
        })
    }

    fn remove_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %virtual_repo_id, %member_repo_id, "remove_virtual_member");
            sqlx::query(
                r#"DELETE FROM virtual_repo_members
                   WHERE virtual_repo_id = $1 AND member_repo_id = $2"#,
            )
            .bind(virtual_repo_id)
            .bind(member_repo_id)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "VirtualRepoMember", &member_repo_id.to_string()))?;
            Ok(())
        })
    }

    fn replace_virtual_members(
        &self,
        virtual_repo_id: Uuid,
        ordered_member_ids: &[Uuid],
    ) -> BoxFuture<'_, DomainResult<()>> {
        // Own the ids so the returned future is `'static` (the borrowed slice
        // would otherwise have to outlive the call).
        let members: Vec<Uuid> = ordered_member_ids.to_vec();
        Box::pin(async move {
            tracing::debug!(
                entity = "Repository",
                %virtual_repo_id,
                member_count = members.len(),
                "replace_virtual_members (atomic)"
            );
            // One transaction: the DELETE + ordered re-INSERT commit together,
            // so a concurrent reader (another replica on the shared DB) sees
            // either the old set or the new set — never a partial set with the
            // owner edge transiently removed (ADR 0031 rule 2b).
            let mut tx = self.pool.begin().await.map_err(|e| {
                map_sqlx_error(&e, "VirtualRepoMember", &virtual_repo_id.to_string())
            })?;
            sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
                .bind(virtual_repo_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_error(&e, "VirtualRepoMember", &virtual_repo_id.to_string())
                })?;
            for (idx, member_repo_id) in members.iter().enumerate() {
                // `priority` = list index (0 = highest), so persisted order
                // tracks the declared `virtualMembers` order (ADR 0031 rule 3);
                // `get_virtual_members` reads `ORDER BY priority` ASC.
                sqlx::query(
                    r#"INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority)
                       VALUES ($1, $2, $3)"#,
                )
                .bind(virtual_repo_id)
                .bind(member_repo_id)
                .bind(idx as i32)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    map_sqlx_error(&e, "VirtualRepoMember", &member_repo_id.to_string())
                })?;
            }
            tx.commit().await.map_err(|e| {
                map_sqlx_error(&e, "VirtualRepoMember", &virtual_repo_id.to_string())
            })?;
            Ok(())
        })
    }

    fn get_storage_usage(&self, repo_id: Uuid) -> BoxFuture<'_, DomainResult<u64>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %repo_id, "get_storage_usage");
            // Live rows only. The sum is a catalog weight, not a
            // measurement of bytes at rest: dedup means two artifacts
            // sharing one blob are both counted, so this was never the
            // figure that answers "how much disk does the repository
            // hold" and cannot be defended as including soft-deleted rows
            // on the grounds that their blobs survive until purge. What
            // it can answer is "how much does the served catalog weigh",
            // and a deleted artifact is not in it.
            // `::bigint` is load-bearing, not tidiness: Postgres widens
            // `SUM(bigint)` to `numeric` to keep the aggregate from
            // overflowing, so the bare expression does not decode into
            // `i64` and this method returned a decode error for every
            // caller until the cast landed. The cast can itself overflow,
            // on a repository holding more than 8 EiB of catalog — which
            // Postgres raises rather than wrapping, so the failure is loud.
            let usage: Option<i64> = sqlx::query_scalar(
                "SELECT COALESCE(SUM(size_bytes), 0)::bigint FROM artifacts \
                 WHERE repository_id = $1 AND deleted_at IS NULL",
            )
            .bind(repo_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Repository", &repo_id.to_string()))?;
            let usage = usage.unwrap_or(0);

            Ok(usage as u64)
        })
    }

    fn count_artifact_rows(&self, repo_id: Uuid) -> BoxFuture<'_, DomainResult<u64>> {
        Box::pin(async move {
            tracing::debug!(entity = "Repository", %repo_id, "count_artifact_rows");
            let artifact_rows: i64 = sqlx::query_scalar(COUNT_ARTIFACT_ROWS_SQL)
                .bind(repo_id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Repository", &repo_id.to_string()))?;
            Ok(artifact_rows.unsigned_abs())
        })
    }

    fn save_managed(
        &self,
        repository: &Repository,
        digest: &[u8; 32],
    ) -> BoxFuture<'_, DomainResult<()>> {
        // Owned copies for the async block; identical INSERT-or-UPDATE
        // shape as `save()` plus the two managed columns hardcoded
        // to 'gitops' + the supplied digest. Keeping it as a separate
        // statement (rather than parameterising `save()`) makes the
        // gitops vs CRUD intent visible at the call site and prevents
        // an accidental managed-write from a code path that currently
        // builds `Repository { managed_by: GitOps, ... }` for some
        // unrelated reason.
        let repo = repository.clone();
        let digest = digest.to_vec();
        Box::pin(async move {
            tracing::info!(
                entity = "Repository",
                key = %repo.key,
                "save_managed (gitops apply)"
            );
            let format_str = repo.format.to_string();
            let repo_type_str = repo.repo_type.to_string();
            let replication_str = repo.replication_priority.to_string();

            let (promotion_target_id, promotion_policy_id) = match &repo.promotion {
                Some(p) => (Some(p.target_id), p.policy_id),
                None => (None, None),
            };

            let index_mode_str = repo.index_mode.to_string();
            // Same prefetch-column encoding as `save()`.
            let prefetch_triggers_db: Option<Vec<String>> =
                if repo.prefetch_policy.triggers.is_empty() {
                    None
                } else {
                    Some(
                        repo.prefetch_policy
                            .triggers
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    )
                };
            let prefetch_depth_db: i32 = repo.prefetch_policy.depth as i32;
            let prefetch_transitive_depth_db: i32 = repo.prefetch_policy.transitive_depth as i32;
            let prefetch_max_age_db: Option<i32> =
                repo.prefetch_policy.max_age_days.map(|v| v as i32);
            // See `save()` for the wrap discipline; same encoding here.
            let prefetch_max_descendants_db: i32 = repo.prefetch_policy.max_descendants as i32;
            sqlx::query(
                r#"
                INSERT INTO repositories (
                    id, key, name, description,
                    format, repo_type,
                    storage_backend, storage_path, upstream_url,
                    index_upstream_url,
                    is_public, download_audit_enabled, index_mode,
                    prefetch_enabled, prefetch_triggers, prefetch_depth,
                    prefetch_transitive_depth, prefetch_max_age_days,
                    prefetch_max_descendants,
                    replication_priority,
                    promotion_target_id, promotion_policy_id,
                    created_at, updated_at,
                    managed_by, managed_by_digest
                )
                VALUES (
                    $1, $2, $3, $4,
                    $5::repository_format, $6::repository_type,
                    $7, $8, $9,
                    $10,
                    $11, $12, $13,
                    $14, $15, $16,
                    $17, $18,
                    $19,
                    $20::replication_priority,
                    $21, $22,
                    $23, $24,
                    'gitops', $25
                )
                ON CONFLICT (id) DO UPDATE SET
                    key = EXCLUDED.key,
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    format = EXCLUDED.format,
                    repo_type = EXCLUDED.repo_type,
                    storage_backend = EXCLUDED.storage_backend,
                    storage_path = EXCLUDED.storage_path,
                    upstream_url = EXCLUDED.upstream_url,
                    index_upstream_url = EXCLUDED.index_upstream_url,
                    is_public = EXCLUDED.is_public,
                    download_audit_enabled = EXCLUDED.download_audit_enabled,
                    index_mode = EXCLUDED.index_mode,
                    prefetch_enabled = EXCLUDED.prefetch_enabled,
                    prefetch_triggers = EXCLUDED.prefetch_triggers,
                    prefetch_depth = EXCLUDED.prefetch_depth,
                    prefetch_transitive_depth = EXCLUDED.prefetch_transitive_depth,
                    prefetch_max_age_days = EXCLUDED.prefetch_max_age_days,
                    prefetch_max_descendants = EXCLUDED.prefetch_max_descendants,
                    replication_priority = EXCLUDED.replication_priority,
                    promotion_target_id = EXCLUDED.promotion_target_id,
                    promotion_policy_id = EXCLUDED.promotion_policy_id,
                    updated_at = EXCLUDED.updated_at,
                    managed_by = 'gitops',
                    managed_by_digest = EXCLUDED.managed_by_digest
                "#,
            )
            .bind(repo.id)
            .bind(&repo.key)
            .bind(&repo.name)
            .bind(&repo.description)
            .bind(&format_str)
            .bind(&repo_type_str)
            .bind(&repo.storage_backend)
            .bind(&repo.storage_path)
            .bind(&repo.upstream_url)
            .bind(&repo.index_upstream_url)
            .bind(repo.is_public)
            .bind(repo.download_audit_enabled)
            .bind(&index_mode_str)
            .bind(repo.prefetch_policy.enabled)
            .bind(&prefetch_triggers_db)
            .bind(prefetch_depth_db)
            .bind(prefetch_transitive_depth_db)
            .bind(prefetch_max_age_db)
            .bind(prefetch_max_descendants_db)
            .bind(&replication_str)
            .bind(promotion_target_id)
            .bind(promotion_policy_id)
            .bind(repo.created_at)
            .bind(repo.updated_at)
            .bind(&digest)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Repository", &repo.key))?;

            Ok(())
        })
    }

    fn delete_managed(&self, id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            tracing::info!(entity = "Repository", %id, "delete_managed (gitops apply)");
            // Defence in depth: refuse to delete non-gitops rows even
            // though the diff layer never schedules such a delete. The
            // lock's WHERE clause does the filtering; no row selected maps
            // to NotFound (the row didn't exist or wasn't managed).
            self.delete_unpopulated(
                id,
                "SELECT key FROM repositories WHERE id = $1 AND managed_by = 'gitops' FOR UPDATE",
            )
            .await
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::repository::{
        IndexMode, PrefetchPolicy, PrefetchTrigger, PromotionConfig, ReplicationPriority,
        Repository, RepositoryFormat, RepositoryType,
    };
    use serial_test::serial;
    use std::env;

    // -- Compile-time port proof -------------------------------------------

    #[test]
    fn pg_repository_repository_implements_port() {
        fn _assert_port<T: RepositoryRepository>() {}
        _assert_port::<PgRepositoryRepository>();
    }

    // -- DB-backed integration round-trip ----------------------------------
    //
    // The `index_mode` column round-trips end-to-end through
    // `save_managed → find_by_key` for both variants. `#[serial(hort_pg_db)]`
    // per CLAUDE.md's parallel-safety contract — every `maybe_pool()` caller
    // serializes on the crate-wide key to avoid the parallel-DB identity-shift
    // flake the project memory pins (`project_v2_db_tests_need_fresh_db`).

    async fn maybe_pool() -> Option<PgPool> {
        let url = env::var("DATABASE_URL").ok()?;
        let pool = crate::test_support::isolated_db_from(&url).await?;
        crate::test_support::migrate_or_panic(&pool).await;
        Some(pool)
    }

    fn sample_repository(key: &str, index_mode: IndexMode) -> Repository {
        let now = Utc::now();
        Repository {
            id: Uuid::new_v4(),
            key: key.into(),
            name: key.into(),
            description: None,
            format: RepositoryFormat::Npm,
            repo_type: RepositoryType::Proxy,
            storage_backend: "filesystem".into(),
            storage_path: format!("/tmp/{key}"),
            upstream_url: Some("https://registry.npmjs.org".into()),
            index_upstream_url: None,
            is_public: true,
            download_audit_enabled: false,
            replication_priority: ReplicationPriority::OnDemand,
            promotion: None,
            curation_rule_names: Vec::new(),
            index_mode,
            prefetch_policy: PrefetchPolicy::default(),
            created_at: now,
            updated_at: now,
            managed_by: ManagedBy::GitOps,
            managed_by_digest: Some([0u8; 32]),
        }
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_managed_round_trips_index_mode_include_pending() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-idx-mode-ip-{}", Uuid::new_v4().simple());
        let repo = sample_repository(&key, IndexMode::IncludePending);

        adapter
            .save_managed(&repo, &[0x47u8; 32])
            .await
            .expect("save_managed");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_eq!(loaded.index_mode, IndexMode::IncludePending);
        assert_eq!(loaded.key, key);
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_managed_round_trips_index_mode_released_only_default() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-idx-mode-ro-{}", Uuid::new_v4().simple());
        let repo = sample_repository(&key, IndexMode::ReleasedOnly);

        adapter
            .save_managed(&repo, &[0x47u8; 32])
            .await
            .expect("save_managed");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_eq!(loaded.index_mode, IndexMode::ReleasedOnly);
    }

    /// The `repositories_index_mode_check` CHECK constraint
    /// (`002_repositories.sql`) rejects an out-of-domain literal at
    /// write time. The save path can't emit one (the enum's `Display`
    /// only produces the two valid strings), so we exercise the CHECK
    /// by writing the raw bad string with `sqlx::query` to confirm the
    /// migration locks it down.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn index_mode_check_constraint_rejects_unknown_literal() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        // Seed a repository with a deliberately bad `index_mode` —
        // expect a CheckViolation from Postgres (SQLSTATE 23514).
        let id = Uuid::new_v4();
        let key = format!("it-idx-mode-check-{}", id.simple());
        let result = sqlx::query(
            r#"INSERT INTO repositories (
                   id, key, name, format, repo_type, storage_backend, storage_path,
                   replication_priority, index_mode
               ) VALUES (
                   $1, $2, $3,
                   'npm'::repository_format,
                   'hosted'::repository_type,
                   'filesystem', $4,
                   'local_only'::replication_priority,
                   'permissive'
               )"#,
        )
        .bind(id)
        .bind(&key)
        .bind(&key)
        .bind(format!("/tmp/{key}"))
        .execute(&pool)
        .await;

        let err = result.expect_err("CHECK constraint must reject 'permissive'");
        let msg = err.to_string();
        // SQLSTATE 23514 = check_violation. The constraint name surfaces
        // in the message — pin it so a rename without a migration breaks
        // the test.
        assert!(
            msg.contains("repositories_index_mode_check") || msg.contains("23514"),
            "expected index_mode CHECK violation, got: {msg}"
        );
    }

    // -- virtual-member atomic replace (ADR 0031 / S-2) ------------------------

    /// `replace_virtual_members` swaps the entire member set to exactly the
    /// declared ids, in declared priority order, in one transaction. This pins
    /// the behavioural contract (final state + ordering); the *atomicity* it
    /// adds (a concurrent reader never sees a partial set) is structural — the
    /// single `begin()`/`commit()` — and is not reproduced here as a race.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn replace_virtual_members_swaps_to_declared_set_and_order() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let suffix = Uuid::new_v4().simple().to_string();
        let vroot = sample_repository(&format!("it-vroot-{suffix}"), IndexMode::ReleasedOnly);
        let a = sample_repository(&format!("it-vm-a-{suffix}"), IndexMode::ReleasedOnly);
        let b = sample_repository(&format!("it-vm-b-{suffix}"), IndexMode::ReleasedOnly);
        let c = sample_repository(&format!("it-vm-c-{suffix}"), IndexMode::ReleasedOnly);
        for r in [&vroot, &a, &b, &c] {
            adapter
                .save_managed(r, &[0u8; 32])
                .await
                .expect("save_managed");
        }
        // Seed an initial member set [a, b, c] via the per-edge add path.
        for m in [&a, &b, &c] {
            adapter
                .add_virtual_member(vroot.id, m.id)
                .await
                .expect("add_virtual_member");
        }

        // Atomic replace → [c, a]: drops b and re-pins the priority order.
        adapter
            .replace_virtual_members(vroot.id, &[c.id, a.id])
            .await
            .expect("replace_virtual_members");

        let ordered: Vec<Uuid> = adapter
            .get_virtual_members(vroot.id)
            .await
            .expect("get_virtual_members")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            ordered,
            vec![c.id, a.id],
            "replace swaps to exactly the declared set, in declared priority order"
        );

        // Replacing with an empty list clears the set entirely.
        adapter
            .replace_virtual_members(vroot.id, &[])
            .await
            .expect("replace_virtual_members empty");
        let empty: Vec<Uuid> = adapter
            .get_virtual_members(vroot.id)
            .await
            .expect("get_virtual_members")
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(empty.is_empty(), "empty replace clears all edges");
    }

    // -- prefetch policy round-trip --------------------------------------------

    /// A non-default `PrefetchPolicy` (all five fields set to non-
    /// canonical values, every Phase-1 trigger selected) round-trips
    /// through `save_managed → find_by_key` unchanged. Mirrors the
    /// `index_mode` round-trip locks above.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_managed_round_trips_non_default_prefetch_policy() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-prefetch-rt-{}", Uuid::new_v4().simple());
        let mut repo = sample_repository(&key, IndexMode::ReleasedOnly);
        repo.prefetch_policy = PrefetchPolicy {
            enabled: true,
            triggers: vec![
                PrefetchTrigger::TransitiveDeps,
                PrefetchTrigger::Scheduled,
                PrefetchTrigger::OnDistTagMove,
            ],
            depth: 12,
            transitive_depth: 7,
            max_age_days: Some(180),
            // Non-default sentinel so the round-trip exercises the new
            // column end-to-end.
            max_descendants: 750,
        };

        adapter
            .save_managed(&repo, &[0x47u8; 32])
            .await
            .expect("save_managed");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_eq!(loaded.prefetch_policy, repo.prefetch_policy);
    }

    /// Every field a repository still has survives `save → find_by_key`
    /// byte-for-byte.
    ///
    /// This is the assertion that proves no positional parameter slid.
    /// Dropping `quota_bytes` renumbered every placeholder after it —
    /// `$21..$25` became `$20..$24` — and `$N` is **not** type-checked
    /// against the `INSERT` column list, so an off-by-one would compile,
    /// pass clippy, and write `replication_priority` into the column
    /// that used to take the quota. Only a round trip that reads back
    /// *every* field catches that, and only if each field carries a
    /// value distinguishable from its neighbours': the fixture below
    /// therefore sets non-default, mutually-distinct values rather than
    /// reusing [`sample_repository`]'s defaults.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_round_trips_every_remaining_field() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-save-rt-{}", Uuid::new_v4().simple());
        let repo = with_promotion(distinct_repository(&key), &adapter).await;

        adapter.save(&repo).await.expect("save");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_round_trip_fields(&repo, &loaded);
        // `save` names neither `managed_by` nor `managed_by_digest`, so
        // the column defaults decide them — pinned here so the
        // all-fields claim above is honest about which two the statement
        // does not carry.
        assert_eq!(loaded.managed_by, ManagedBy::Local);
        assert_eq!(loaded.managed_by_digest, None);
    }

    /// The same round trip through the **other** UPSERT, which took the
    /// same edit: `save_managed`'s placeholders went `$1..$26` →
    /// `$1..$25`, with `managed_by_digest` landing on `$25`. Asserting
    /// the digest reads back is what pins the *last* placeholder, which
    /// is the one an off-by-one strands.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_managed_round_trips_every_remaining_field() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-managed-rt-{}", Uuid::new_v4().simple());
        let repo = with_promotion(distinct_repository(&key), &adapter).await;
        let digest = [0x5au8; 32];

        adapter
            .save_managed(&repo, &digest)
            .await
            .expect("save_managed");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_round_trip_fields(&repo, &loaded);
        assert_eq!(loaded.managed_by, ManagedBy::GitOps);
        assert_eq!(
            loaded.managed_by_digest,
            Some(digest),
            "the last positional parameter must still be the digest"
        );
    }

    /// Attach a promotion config whose two columns hold **different**
    /// UUIDs, so the round trip can tell them apart.
    ///
    /// This closes the one gap a `promotion: None` fixture leaves. The
    /// two binds are adjacent and both `Option<Uuid>`, so swapping them
    /// is the one renumbering mistake Postgres cannot catch on type —
    /// and with both NULL it cannot catch it on value either. Only
    /// `promotion_target_id` carries a FK to `repositories(id)`
    /// (migration 002), so the target is a real row saved first and the
    /// policy id is a free UUID: a swap then either trips the FK or
    /// reads back transposed.
    async fn with_promotion(mut repo: Repository, adapter: &PgRepositoryRepository) -> Repository {
        let target_key = format!("{}-promo-target", repo.key);
        let target = distinct_repository(&target_key);
        adapter.save(&target).await.expect("save promotion target");
        repo.promotion = Some(PromotionConfig {
            target_id: target.id,
            policy_id: Some(Uuid::new_v4()),
        });
        repo
    }

    /// A repository whose every column-backed field holds a non-default
    /// value distinct from its neighbours', so a bind that shifted by
    /// one cannot read back as equal. Timestamps are microsecond-
    /// truncated because Postgres `timestamptz` stores microseconds.
    fn distinct_repository(key: &str) -> Repository {
        let created = DateTime::from_timestamp_micros(1_762_000_000_000_000).unwrap();
        let updated =
            DateTime::from_timestamp_micros(1_762_000_123_456_789 / 1_000 * 1_000).unwrap();
        Repository {
            id: Uuid::new_v4(),
            key: key.into(),
            name: format!("{key} display name"),
            description: Some(format!("{key} description")),
            format: RepositoryFormat::Cargo,
            repo_type: RepositoryType::Proxy,
            storage_backend: "filesystem".into(),
            storage_path: format!("/srv/{key}"),
            upstream_url: Some("https://upstream.example.com/a".into()),
            index_upstream_url: Some("https://index.example.com/b".into()),
            is_public: true,
            download_audit_enabled: true,
            replication_priority: ReplicationPriority::Scheduled,
            promotion: None,
            curation_rule_names: Vec::new(),
            index_mode: IndexMode::IncludePending,
            prefetch_policy: PrefetchPolicy {
                enabled: true,
                triggers: vec![PrefetchTrigger::Scheduled],
                depth: 11,
                transitive_depth: 6,
                max_age_days: Some(77),
                max_descendants: 321,
            },
            created_at: created,
            updated_at: updated,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    /// Every field both UPSERTs carry, compared as **one struct** rather
    /// than field by field.
    ///
    /// `managed_by` / `managed_by_digest` are the two the two statements
    /// write differently by design (each caller pins its own), so they
    /// are normalised onto the expectation and everything else must
    /// match exactly. Comparing the whole value is what makes this
    /// survive the next schema change: a field added to [`Repository`]
    /// is covered by this round trip without anyone remembering to
    /// extend a list of asserts, which is precisely the omission that
    /// lets a bind slide unnoticed.
    fn assert_round_trip_fields(wrote: &Repository, read: &Repository) {
        let mut expected = wrote.clone();
        expected.managed_by = read.managed_by;
        expected.managed_by_digest = read.managed_by_digest;
        assert_eq!(read, &expected, "a column-for-column round trip");
    }

    /// The `repositories` row a gitops apply writes names no quota
    /// column, which is the "last code reference is gone" half ADR 0030
    /// requires before any contraction can be scheduled. Asserted on
    /// the live `information_schema` rather than on the SQL literal: the
    /// column is still *there* (this change deliberately ships no DDL),
    /// so the claim worth pinning is that the write path leaves it NULL
    /// and never sets it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn the_write_path_never_sets_the_quota_column() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-quota-null-{}", Uuid::new_v4().simple());

        adapter
            .save_managed(&distinct_repository(&key), &[0x11u8; 32])
            .await
            .expect("save_managed");

        let still_there: Option<String> = sqlx::query_scalar(
            "SELECT column_name::TEXT FROM information_schema.columns \
             WHERE table_name = 'repositories' AND column_name = 'quota_bytes'",
        )
        .fetch_optional(&pool)
        .await
        .expect("information_schema read");
        assert_eq!(
            still_there.as_deref(),
            Some("quota_bytes"),
            "no DDL ships here — the column outlives the code reference by \
             one release under expand/contract"
        );

        let quota: Option<i64> =
            sqlx::query_scalar("SELECT quota_bytes FROM repositories WHERE key = $1")
                .bind(&key)
                .fetch_one(&pool)
                .await
                .expect("scalar quota_bytes");
        assert_eq!(
            quota, None,
            "the UPSERT must not name the column, so a fresh row is NULL"
        );
    }

    /// The default policy (disabled, empty triggers, default depths)
    /// round-trips — exercises the NULL-`prefetch_triggers` branch of
    /// the bind path (the canonical "no triggers" representation).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_managed_round_trips_default_prefetch_policy_no_triggers() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-prefetch-default-{}", Uuid::new_v4().simple());
        // sample_repository already sets `prefetch_policy: PrefetchPolicy::default()`.
        let repo = sample_repository(&key, IndexMode::ReleasedOnly);

        adapter
            .save_managed(&repo, &[0x47u8; 32])
            .await
            .expect("save_managed");

        let loaded = adapter.find_by_key(&key).await.expect("find_by_key");
        assert_eq!(loaded.prefetch_policy, PrefetchPolicy::default());
        // Belt-and-braces — the SQL NULL on `prefetch_triggers`
        // surfaces as an empty `Vec` on the way back, NOT as a synthetic
        // `vec![]` produced by the mapper from a non-NULL empty `'{}'`.
        // Both representations collapse domain-side, but the bind path
        // is asserted to chose NULL when the trigger list is empty.
        let raw_triggers: Option<Vec<String>> = sqlx::query_scalar::<_, Option<Vec<String>>>(
            "SELECT prefetch_triggers FROM repositories WHERE key = $1",
        )
        .bind(&key)
        .fetch_one(&pool)
        .await
        .expect("scalar prefetch_triggers");
        assert!(
            raw_triggers.is_none(),
            "empty triggers must persist as SQL NULL (the canonical \"no triggers\" representation), got {raw_triggers:?}"
        );
    }

    /// The `repositories_prefetch_triggers_check` CHECK constraint
    /// rejects an out-of-domain literal on the `prefetch_triggers`
    /// element value at write time. The save path cannot emit one
    /// (the enum's `Display` only produces the four valid strings),
    /// so we exercise the CHECK by writing the raw bad array with
    /// `sqlx::query` — confirms the migration locks it down.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn prefetch_triggers_check_constraint_rejects_unknown_literal() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let id = Uuid::new_v4();
        let key = format!("it-prefetch-check-{}", id.simple());
        let result = sqlx::query(
            r#"INSERT INTO repositories (
                   id, key, name, format, repo_type, storage_backend, storage_path,
                   replication_priority, index_mode, prefetch_triggers
               ) VALUES (
                   $1, $2, $3,
                   'npm'::repository_format,
                   'hosted'::repository_type,
                   'filesystem', $4,
                   'local_only'::replication_priority,
                   'released_only',
                   ARRAY['scheduled', 'eager']::text[]
               )"#,
        )
        .bind(id)
        .bind(&key)
        .bind(&key)
        .bind(format!("/tmp/{key}"))
        .execute(&pool)
        .await;

        let err = result.expect_err("CHECK constraint must reject 'eager' element");
        let msg = err.to_string();
        assert!(
            msg.contains("repositories_prefetch_triggers_check") || msg.contains("23514"),
            "expected prefetch_triggers CHECK violation, got: {msg}"
        );
    }

    /// `list_after` — the keyset variant `PrefetchTickHandler` rotates
    /// against. Orders by `id` ascending and resumes strictly after the
    /// cursor.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_after_orders_by_id_and_resumes_past_cursor() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key_a = format!("it-list-after-a-{}", Uuid::new_v4().simple());
        let key_b = format!("it-list-after-b-{}", Uuid::new_v4().simple());
        let repo_a = sample_repository(&key_a, IndexMode::ReleasedOnly);
        let repo_b = sample_repository(&key_b, IndexMode::ReleasedOnly);
        adapter
            .save_managed(&repo_a, &[0x11u8; 32])
            .await
            .expect("save a");
        adapter
            .save_managed(&repo_b, &[0x22u8; 32])
            .await
            .expect("save b");

        let (first_id, second_id) = if repo_a.id < repo_b.id {
            (repo_a.id, repo_b.id)
        } else {
            (repo_b.id, repo_a.id)
        };

        // The shared-per-test isolated DB may still carry other rows
        // seeded by this same test if it's ever re-run against a dirty
        // fixture, so assert containment + relative order rather than
        // exact contents.
        let all = adapter.list_after(None, 10_000).await.expect("list_after");
        let ids: Vec<Uuid> = all.iter().map(|r| r.id).collect();
        assert!(ids.contains(&first_id) && ids.contains(&second_id));
        let pos_first = ids.iter().position(|&id| id == first_id).unwrap();
        let pos_second = ids.iter().position(|&id| id == second_id).unwrap();
        assert!(
            pos_first < pos_second,
            "list_after must order by id ascending"
        );

        let after_first = adapter
            .list_after(Some(first_id), 10_000)
            .await
            .expect("list_after cursor");
        let after_ids: Vec<Uuid> = after_first.iter().map(|r| r.id).collect();
        assert!(
            !after_ids.contains(&first_id),
            "cursor excludes the row it names"
        );
        assert!(after_ids.contains(&second_id));
    }

    // -- get_storage_usage -------------------------------------------------

    /// The sum counts live artifacts only.
    ///
    /// It is a catalog weight, not a measurement of bytes at rest: dedup
    /// means two artifacts sharing one blob are both counted, so this was
    /// never the figure that answers "how much disk does the repository
    /// hold" and cannot be defended as including soft-deleted rows on the
    /// grounds that their blobs survive until purge.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn get_storage_usage_counts_live_artifacts_only() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let key = format!("it-usage-{}", Uuid::new_v4().simple());
        let repo = sample_repository(&key, IndexMode::ReleasedOnly);
        adapter
            .save_managed(&repo, &[0x47u8; 32])
            .await
            .expect("save_managed");

        let live = seed_sized_artifact(&pool, repo.id, 1_000).await;
        let deleted = seed_sized_artifact(&pool, repo.id, 9_000).await;

        // Both rows present and live: the whole weight.
        assert_eq!(
            adapter
                .get_storage_usage(repo.id)
                .await
                .expect("get_storage_usage"),
            10_000,
            "the baseline — without it the assertion below could pass \
             because nothing was seeded"
        );

        crate::test_support::soft_delete_artifact(&pool, deleted).await;

        assert_eq!(
            adapter
                .get_storage_usage(repo.id)
                .await
                .expect("get_storage_usage"),
            1_000,
            "a soft-deleted artifact is not in the served catalog, so it \
             does not weigh in it"
        );
        let _ = live;
    }

    // -- a repository that holds artifact rows is not deletable --------------

    /// A freshly saved repository: through the managed path when `managed`,
    /// through the local `save` otherwise.
    async fn saved_repository(adapter: &PgRepositoryRepository, managed: bool) -> Repository {
        let key = format!("it-del-{}", Uuid::new_v4().simple());
        let mut repo = sample_repository(&key, IndexMode::ReleasedOnly);
        if managed {
            adapter
                .save_managed(&repo, &[0x51u8; 32])
                .await
                .expect("save_managed");
        } else {
            repo.managed_by = ManagedBy::Local;
            repo.managed_by_digest = None;
            adapter.save(&repo).await.expect("save");
        }
        repo
    }

    #[track_caller]
    fn assert_not_empty(result: DomainResult<()>, repo: &Repository, rows: u64) {
        match result {
            Err(DomainError::RepositoryNotEmpty {
                name,
                artifact_rows,
            }) => {
                assert_eq!(name, repo.key, "the refusal names the repository");
                assert_eq!(
                    artifact_rows, rows,
                    "the refusal carries the blocking count"
                );
            }
            other => panic!("expected RepositoryNotEmpty, got {other:?}"),
        }
    }

    /// Physical `artifacts` rows of `repo`, deleted or not.
    async fn physical_rows(pool: &PgPool, repo: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
            .bind(repo)
            .fetch_one(pool)
            .await
            .expect("count artifact rows")
    }

    /// Both deletion paths refuse a repository holding a live artifact,
    /// and the repository row and the artifact row both survive.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn both_deletes_refuse_a_repository_holding_a_live_artifact() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        for managed in [true, false] {
            let repo = saved_repository(&adapter, managed).await;
            seed_sized_artifact(&pool, repo.id, 10).await;

            let result = if managed {
                adapter.delete_managed(repo.id).await
            } else {
                adapter.delete(repo.id).await
            };

            assert_not_empty(result, &repo, 1);
            adapter
                .find_by_id(repo.id)
                .await
                .expect("the refused repository is still there");
            assert_eq!(physical_rows(&pool, repo.id).await, 1);
        }
    }

    /// A soft-deleted artifact is still a physical row and would cascade
    /// like a live one, so a repository holding only soft-deleted
    /// artifacts is refused on both paths too. `get_storage_usage` reading
    /// zero beside it is the point: the catalog says empty, the table
    /// does not.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn both_deletes_refuse_a_repository_holding_only_soft_deleted_artifacts() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        for managed in [true, false] {
            let repo = saved_repository(&adapter, managed).await;
            let artifact = seed_sized_artifact(&pool, repo.id, 10).await;
            crate::test_support::soft_delete_artifact(&pool, artifact).await;
            assert_eq!(
                adapter.get_storage_usage(repo.id).await.expect("usage"),
                0,
                "the baseline: the catalog holds nothing"
            );

            let result = if managed {
                adapter.delete_managed(repo.id).await
            } else {
                adapter.delete(repo.id).await
            };

            assert_not_empty(result, &repo, 1);
            assert_eq!(physical_rows(&pool, repo.id).await, 1);
        }
    }

    /// The guard leaves an empty repository deletable on both paths, and
    /// leaves the existing `NotFound` outcomes where they were: an unknown
    /// id, and a local row handed to the managed delete.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn both_deletes_still_delete_an_empty_repository() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());

        let managed = saved_repository(&adapter, true).await;
        adapter
            .delete_managed(managed.id)
            .await
            .expect("an empty managed repository deletes");
        let local = saved_repository(&adapter, false).await;
        assert!(
            matches!(
                adapter.delete_managed(local.id).await,
                Err(DomainError::NotFound { .. })
            ),
            "the managed delete still refuses a local row as NotFound"
        );
        adapter
            .delete(local.id)
            .await
            .expect("an empty local repository deletes");

        for gone in [managed.id, local.id] {
            assert!(matches!(
                adapter.find_by_id(gone).await,
                Err(DomainError::NotFound { .. })
            ));
            assert!(matches!(
                adapter.delete(gone).await,
                Err(DomainError::NotFound { .. })
            ));
        }
    }

    /// `count_artifact_rows` is the physical row count: soft-deleted rows
    /// are in it, another repository's rows are not.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn count_artifact_rows_counts_live_and_soft_deleted_rows() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        let repo = saved_repository(&adapter, true).await;
        let other = saved_repository(&adapter, true).await;
        assert_eq!(
            adapter.count_artifact_rows(repo.id).await.expect("count"),
            0
        );

        seed_sized_artifact(&pool, repo.id, 10).await;
        let deleted = seed_sized_artifact(&pool, repo.id, 10).await;
        crate::test_support::soft_delete_artifact(&pool, deleted).await;
        seed_sized_artifact(&pool, other.id, 10).await;

        assert_eq!(
            adapter.count_artifact_rows(repo.id).await.expect("count"),
            2
        );
    }

    /// On both deletion paths the check and the delete are atomic against
    /// an ingest whose artifact insert is still uncommitted when the delete
    /// starts: the delete waits for it on the repository row lock, then
    /// counts the committed row and refuses. The two paths pass separate
    /// lock statements, so each needs its own pin.
    ///
    /// Without the `FOR UPDATE` the count misses the uncommitted row, the
    /// `DELETE` waits on the foreign-key lock instead, and once the insert
    /// commits the cascade removes the row it never counted — data loss.
    ///
    /// With the count reading the transaction's first snapshot instead
    /// (`REPEATABLE READ`), the row is not lost: the cascade reaches a row
    /// committed after that snapshot, PostgreSQL refuses the delete with a
    /// serialization failure (SQLSTATE `40001`), and the artifact survives.
    /// The pinned `READ COMMITTED` still earns its place there, because
    /// that failure surfaces as `Contended` rather than the named
    /// `RepositoryNotEmpty` — the operator is told to retry, not which
    /// repository is populated or by how much.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn both_deletes_wait_out_an_in_flight_artifact_insert_and_refuse() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let adapter = PgRepositoryRepository::new(pool.clone());
        for managed in [true, false] {
            let repo = saved_repository(&adapter, managed).await;

            let mut ingest = pool.begin().await.expect("begin ingest");
            seed_sized_artifact(&mut *ingest, repo.id, 10).await;

            let deleter = PgRepositoryRepository::new(pool.clone());
            let repo_id = repo.id;
            let delete = tokio::spawn(async move {
                if managed {
                    deleter.delete_managed(repo_id).await
                } else {
                    deleter.delete(repo_id).await
                }
            });
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            assert!(
                !delete.is_finished(),
                "the delete must wait for the in-flight insert, not decide without it \
                 (managed: {managed})"
            );

            ingest.commit().await.expect("commit ingest");
            let result = delete.await.expect("delete task");

            assert_not_empty(result, &repo, 1);
            assert_eq!(
                physical_rows(&pool, repo.id).await,
                1,
                "the concurrently ingested artifact survives (managed: {managed})"
            );
        }
    }

    /// Seed an artifact of the requested `size_bytes` and return its id.
    async fn seed_sized_artifact<'e>(
        exec: impl sqlx::PgExecutor<'e>,
        repo: Uuid,
        size_bytes: i64,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let hex = id.simple().to_string();
        let sha256 = format!("{hex}{hex}");
        sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key,
                   quarantine_status
               ) VALUES (
                   $1, $2, 'usage-pkg', 'usage-pkg', $3, $4,
                   $5, $6, 'application/octet-stream', $6,
                   'released'
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(hex.clone())
        .bind(format!("usage-pkg/{hex}.tgz"))
        .bind(size_bytes)
        .bind(&sha256)
        .execute(exec)
        .await
        .expect("seed artifact row");
        id
    }
}
