use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::postgres::PgArguments;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::{Actor, DomainEvent, StreamId};
use hort_domain::ports::artifact_repository::{
    ArtifactRepository, ChecksumMatchRow, PackageFileDigestRow, VersionMatchRow,
};
use hort_domain::ports::event_store::{AppendEvents, EventToAppend, ExpectedVersion};
use hort_domain::types::{
    ContentHash, IdKeysetRequest, LimitedList, Page, PageRequest, LIMIT_LIST_MAX_ITEMS,
};

use crate::event_store::{PgEventStore, PgUnitOfWork};
use crate::mappers::ArtifactRow;
use crate::quarantine_status_sql::{quarantine_status_from_sql, quarantine_status_to_sql};
use crate::{map_sqlx_error, BoxFuture};

/// PostgreSQL implementation of [`ArtifactRepository`].
///
/// Holds the concrete [`PgEventStore`] alongside the pool because
/// [`ArtifactRepository::delete`] is an **event-sourced** transition: the
/// soft-delete write and the `ArtifactDeleted` append have to land in one
/// transaction, which the event store's unit-of-work provides. Every other
/// method here is a plain pooled read/write.
pub struct PgArtifactRepository {
    pool: PgPool,
    event_store: Arc<PgEventStore>,
}

impl PgArtifactRepository {
    pub fn new(pool: PgPool, event_store: Arc<PgEventStore>) -> Self {
        Self { pool, event_store }
    }
}

const SELECT_COLS: &str = r#"
    id, repository_id, name, name_as_published, version, path,
    size_bytes, checksum_sha256, checksum_sha1, checksum_md5,
    content_type, storage_key,
    quarantine_status, quarantine_window_start, upstream_published_at,
    uploaded_by,
    created_at, updated_at, deleted_at
"#;

const UPSERT_SQL: &str = r#"
    INSERT INTO artifacts (
        id, repository_id, name, name_as_published, version, path,
        size_bytes, checksum_sha256, checksum_sha1, checksum_md5,
        content_type, storage_key,
        quarantine_status, quarantine_window_start, upstream_published_at,
        uploaded_by,
        created_at, updated_at
    )
    VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9, $10,
        $11, $12,
        $13, $14, $15,
        $16,
        $17, $18
    )
    ON CONFLICT (id) DO UPDATE SET
        name = EXCLUDED.name,
        name_as_published = EXCLUDED.name_as_published,
        version = EXCLUDED.version,
        path = EXCLUDED.path,
        size_bytes = EXCLUDED.size_bytes,
        checksum_sha256 = EXCLUDED.checksum_sha256,
        checksum_sha1 = EXCLUDED.checksum_sha1,
        checksum_md5 = EXCLUDED.checksum_md5,
        content_type = EXCLUDED.content_type,
        storage_key = EXCLUDED.storage_key,
        quarantine_status = EXCLUDED.quarantine_status,
        quarantine_window_start = EXCLUDED.quarantine_window_start,
        upstream_published_at = EXCLUDED.upstream_published_at,
        uploaded_by = EXCLUDED.uploaded_by,
        updated_at = EXCLUDED.updated_at
"#;

/// Bind all artifact fields to an UPSERT query in parameter order.
fn bind_artifact_params<'q>(
    query: sqlx::query::Query<'q, sqlx::Postgres, PgArguments>,
    artifact: &'q Artifact,
    quarantine_str: &'q Option<String>,
    storage_key: &'q str,
) -> sqlx::query::Query<'q, sqlx::Postgres, PgArguments> {
    query
        .bind(artifact.id)
        .bind(artifact.repository_id)
        .bind(&artifact.name)
        .bind(&artifact.name_as_published)
        .bind(&artifact.version)
        .bind(&artifact.path)
        .bind(artifact.size_bytes)
        .bind(artifact.sha256_checksum.as_ref())
        .bind(&artifact.sha1_checksum)
        .bind(&artifact.md5_checksum)
        .bind(&artifact.content_type)
        .bind(storage_key)
        .bind(quarantine_str)
        .bind(artifact.quarantine_window_start)
        .bind(artifact.upstream_published_at)
        .bind(artifact.uploaded_by)
        .bind(artifact.created_at)
        .bind(artifact.updated_at)
}

impl ArtifactRepository for PgArtifactRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Artifact>> {
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %id, "find_by_id");
            let sql =
                format!("SELECT {SELECT_COLS} FROM artifacts WHERE id = $1 AND deleted_at IS NULL");
            let row: ArtifactRow = sqlx::query_as(AssertSqlSafe(sql))
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &id.to_string()))?;
            Artifact::try_from(row)
        })
    }

    fn find_by_checksum(
        &self,
        sha256: &ContentHash,
    ) -> BoxFuture<'_, DomainResult<Option<Artifact>>> {
        let sha256 = sha256.as_ref().to_string();
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", sha256 = %sha256, "find_by_checksum");
            // `$1::character(64)` puts the cast on the bound value, which
            // is what leaves `idx_artifacts_checksum` usable: the
            // parameter is bound as a `String` and so arrives as `text`,
            // and an uncast comparison casts the **column** instead
            // (`(checksum_sha256)::text = $1`), which no index on it can
            // serve. Unscoped by repository, so the leading index column
            // cannot bound this read either: uncast the plan is a
            // sequential scan, which the `LIMIT 1` stops at the first
            // match and which reads every artifact row in the
            // installation when there is none. See
            // `crate::constituent_status`'s module docs for why the cast
            // changes no answer, and
            // `crates/hort-app/tests/checksum_comparisons_are_cast.rs`
            // for the guard.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE checksum_sha256 = $1::character(64) AND deleted_at IS NULL LIMIT 1"
            );
            let row: Option<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(&sha256)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &sha256))?;
            row.map(Artifact::try_from).transpose()
        })
    }

    fn find_by_repo_and_checksum(
        &self,
        repository_id: Uuid,
        sha256: &ContentHash,
    ) -> BoxFuture<'_, DomainResult<Option<Artifact>>> {
        let sha256 = sha256.as_ref().to_string();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                sha256 = %sha256,
                "find_by_repo_and_checksum"
            );
            // `$2::character(64)`: the cast belongs on the bound value so
            // that `idx_artifacts_repo_checksum_status_covering` applies.
            // Uncast, the digest equality degrades to a filter over every
            // live row of the repository — the repository's size, not the
            // answer's. See `crate::constituent_status`'s module docs.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE repository_id = $1 AND checksum_sha256 = $2::character(64) \
                   AND deleted_at IS NULL LIMIT 1"
            );
            let row: Option<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(&sha256)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &sha256))?;
            row.map(Artifact::try_from).transpose()
        })
    }

    fn find_live_rows_by_repo_and_checksums(
        &self,
        repository_id: Uuid,
        checksums: &[ContentHash],
    ) -> BoxFuture<'_, DomainResult<Vec<ChecksumMatchRow>>> {
        let wanted: Vec<String> = checksums.iter().map(|h| h.as_ref().to_string()).collect();
        Box::pin(async move {
            let checksum_count = wanted.len();
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                checksum_count,
                "find_live_rows_by_repo_and_checksums"
            );
            // An empty set has no rows to find and no statement worth
            // issuing. Answered here rather than let `= ANY('{}')` run,
            // because the caller's own validation rejects an empty entry
            // list before it ever reaches a resolver — so this arm is the
            // adapter refusing to make a round trip for a question with
            // only one answer.
            if wanted.is_empty() {
                return Ok(Vec::new());
            }
            // `= ANY(…)` keeps the whole set in one round trip rather
            // than one per digest, and the element cast is what makes it
            // an index condition rather than a post-filter:
            // `checksum_sha256` is `character(64)` while the bound
            // `Vec<String>` arrives as `text[]`, so `= ANY($2)` compares
            // `(checksum_sha256)::text` and no index on the column can
            // serve it. Spelling the array's element type
            // `character(64)[]` moves the cast to the value side, and the
            // digest set then bounds the scan together with
            // `repository_id`. See `crate::constituent_status`'s module
            // docs for why it changes no answer.
            //
            // Three narrow columns and no `LIMIT`: the caller distinguishes
            // "one row" from "more than one row" and names the rows it
            // refuses over, so a truncated answer would not be a shorter
            // answer but a different one — a digest whose only row fell
            // outside the bound would read as bytes this repository does
            // not hold.
            let rows: Vec<(String, Uuid, Option<String>)> = sqlx::query_as(
                "SELECT checksum_sha256, id, quarantine_status \
                 FROM artifacts \
                 WHERE repository_id = $1 AND checksum_sha256 = ANY($2::character(64)[]) \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&wanted)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "checksum_set"))?;

            let mut out: Vec<ChecksumMatchRow> = Vec::with_capacity(rows.len());
            for (checksum, id, status_str) in rows {
                // `character(64)` is blank-padded on read for a shorter
                // value; the column is exactly 64 characters wide so this
                // is a no-op today, and it keeps the parse from depending
                // on that.
                let hash: ContentHash = checksum.trim_end().parse()?;
                // Fail closed, for the reason every status read in this
                // file does: this row decides a curator release, and
                // `QuarantineStatus::None` — the value a substituted
                // decode lands on — is the one state the bulk waive's
                // own guard would read as "nothing to release". An
                // unreadable status fails the resolution rather than
                // mis-describe the row.
                let status = quarantine_status_from_sql(status_str.as_deref(), || {
                    format!("find_live_rows_by_repo_and_checksums({repository_id}, {id})")
                })?;
                out.push((hash, id, status));
            }
            Ok(out)
        })
    }

    fn find_live_rows_by_repo_name_and_versions(
        &self,
        repository_id: Uuid,
        normalized_name: &str,
        versions: &[String],
    ) -> BoxFuture<'_, DomainResult<Vec<VersionMatchRow>>> {
        let name = normalized_name.to_owned();
        let wanted = versions.to_vec();
        Box::pin(async move {
            if wanted.is_empty() {
                return Ok(Vec::new());
            }
            // Return all matches: a version can name multiple files, and
            // truncating this read would turn ambiguity into a false pick.
            let rows: Vec<(String, Uuid, Option<String>)> = sqlx::query_as(
                // No element-type spelling here, unlike
                // `find_live_rows_by_repo_and_checksums`. That query casts to
                // `character(64)[]` because `bpchar` has its own operator
                // class, so a `text[]` bound array makes the comparison
                // `(checksum_sha256)::text` and no index on the column
                // applies. `name` and `version` are `character varying`,
                // which shares `text`'s operators: spelling the parameters
                // `character varying` produced a byte-identical plan
                // (measured), so the simpler binding stands.
                //
                // The read is covered by `idx_artifacts_repo_name_status_covering`
                // — `(repository_id, name) INCLUDE (version, quarantine_status)
                // WHERE deleted_at IS NULL` — whose key, INCLUDE columns and
                // partial predicate match this statement's filter and its whole
                // projection.
                "SELECT version, id, quarantine_status FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 \
                   AND version = ANY($3::text[]) AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&name)
            .bind(&wanted)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "version_set"))?;
            rows.into_iter()
                .map(|(version, id, status)| {
                    quarantine_status_from_sql(status.as_deref(), || {
                        format!("find_live_rows_by_repo_name_and_versions({repository_id}, {id})")
                    })
                    .map(|decoded| (version, id, decoded))
                })
                .collect()
        })
    }

    fn first_seen_for_checksum(
        &self,
        sha256: &ContentHash,
    ) -> BoxFuture<'_, DomainResult<Option<DateTime<Utc>>>> {
        let sha256 = sha256.as_ref().to_string();
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", sha256 = %sha256, "first_seen_for_checksum");
            // Unscoped by repository, deliberately: the question is "when
            // did hort first hold these bytes, anywhere". `MIN` over the
            // `idx_artifacts_checksum` equality range — no new index, no
            // stored projection to keep in step.
            //
            // That range only exists because of `$1::character(64)`: the
            // parameter is bound as a `String` and so arrives as `text`,
            // and an uncast comparison would cast the **column** instead,
            // leaving the aggregate a sequential scan of every artifact
            // row in the installation. Unscoped by repository, there is
            // no other predicate to bound it. See
            // `crate::constituent_status`'s module docs.
            //
            // Deleted rows participate; the statement's own
            // `DELETED-INCLUSIVE` comment carries the reason.
            //
            // `fetch_one` (not `fetch_optional`): an aggregate over an
            // empty range still returns exactly one row, carrying SQL
            // NULL, which maps to the `None` the caller reads as
            // "no evidence".
            let (first_seen,): (Option<DateTime<Utc>>,) = sqlx::query_as(
                r#"
                    SELECT MIN(created_at)
                    -- DELETED-INCLUSIVE: a soft-deleted row is still
                    -- genuine evidence of when hort first held this
                    -- content, and deletion cannot un-observe it.
                    -- Excluding deleted rows could only move the anchor
                    -- later and so shorten an observation window — the
                    -- unsafe direction. Keeping them anchors fail-safe.
                      FROM artifacts
                     WHERE checksum_sha256 = $1::character(64)
                    "#,
            )
            .bind(&sha256)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &sha256))?;
            Ok(first_seen)
        })
    }

    fn list_by_repository(
        &self,
        repository_id: Uuid,
        page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<Artifact>>> {
        let offset = page.offset as i64;
        let limit = page.limit as i64;
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %repository_id, "list_by_repository");
            let sql = format!(
                r#"SELECT {SELECT_COLS}
                   FROM artifacts
                   WHERE repository_id = $1 AND deleted_at IS NULL
                   ORDER BY name, version
                   OFFSET $2 LIMIT $3"#
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(offset)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", "list"))?;

            let total: Option<i64> = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts \
                     WHERE repository_id = $1 AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "count"))?;

            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;

            Ok(Page {
                items,
                total: total.unwrap_or(0) as u64,
            })
        })
    }

    /// Soft-delete the artifact and append `ArtifactDeleted` to its own
    /// stream — **atomically**, in one transaction, so the projection can
    /// never be marked deleted without the event that records it (or the
    /// reverse).
    ///
    /// The row survives with `deleted_at` set; the CAS blob is untouched
    /// here (blob lifetime is refcount-gated GC — another artifact may
    /// reference the same bytes). The `(repository_id, path)` unique index
    /// is predicated on `deleted_at IS NULL`, so the freed path admits a
    /// fresh ingest as a new artifact.
    ///
    /// The appended `ArtifactDeleted` is also the **byte-release work
    /// item**: `purge_gc::list_pending_purge` enumerates it exactly as it
    /// enumerates an `ArtifactExpired`, so the storage-GC sweep removes
    /// this artifact's `content_references` source edges and collects the
    /// blob once nothing else references it. Committing the event with
    /// `deleted_at` in one transaction is what makes the work item as
    /// durable as the retirement it authorises — a retired row whose
    /// byte-release work item was lost would leave bytes no predicate can
    /// ever reach.
    ///
    /// ## Idempotency
    ///
    /// A missing id and an already-deleted artifact both surface as
    /// [`DomainError::NotFound`]: the pre-read filters `deleted_at IS
    /// NULL`, and the write re-asserts the same predicate, so a re-delete
    /// appends no second terminal event.
    ///
    /// ## Statement order
    ///
    /// Append first, then write `artifacts` — the same events → artifacts
    /// lock order every other transactional path in this adapter uses.
    /// Taking the artifact row first would invert it against
    /// `commit_transition` and let two concurrent writers on the same
    /// artifact deadlock. Correctness does not depend on holding a row
    /// lock across the read: the UPDATE's own `deleted_at IS NULL`
    /// predicate is the arbiter, and a concurrent deleter that won makes
    /// it match zero rows, which rolls this whole transaction back —
    /// including the append.
    fn delete(&self, id: Uuid, actor: Actor) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %id, "delete");
            let not_found = || DomainError::NotFound {
                entity: "Artifact",
                id: id.to_string(),
            };

            let mut uow = self.event_store.begin_unit_of_work().await?;

            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE id = $1 AND deleted_at IS NULL"
            );
            let row: Option<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(id)
                .fetch_optional(uow.conn())
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &id.to_string()))?;
            let Some(row) = row else {
                return Err(not_found());
            };

            let mut artifact = Artifact::try_from(row)?;
            let deleted_at = Utc::now();
            let event = artifact.delete(deleted_at)?;

            // ONCE-ONLY-APPEND: `ArtifactDeleted` is the artifact's
            // terminal event. The read above and the UPDATE below both
            // carry `deleted_at IS NULL`, and a zero-row UPDATE rolls
            // this transaction back including the append — so an artifact
            // takes exactly one of these, ever. It records a deletion
            // that the same transaction performs, and nothing reads an
            // artifact's stream after its terminal event, so refusing it
            // at the event cap would leave a row soft-deleted with no
            // event saying so.
            self.event_store
                .append_in_tx(
                    &mut uow,
                    AppendEvents {
                        stream_id: StreamId::artifact(id),
                        // The terminal deletion event is an independent
                        // observation, not a compare-and-set against a
                        // position the caller read: the state guard is the
                        // conditional UPDATE below.
                        expected_version: ExpectedVersion::Any,
                        events: vec![EventToAppend::new(DomainEvent::ArtifactDeleted(event))],
                        correlation_id: Uuid::new_v4(),
                        causation_id: None,
                        actor,
                    },
                )
                .await?;

            let result = sqlx::query(
                "UPDATE artifacts SET deleted_at = $2, updated_at = $2 \
                 WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(id)
            .bind(deleted_at)
            .execute(uow.conn())
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &id.to_string()))?;

            if result.rows_affected() == 0 {
                // A concurrent deleter committed between the read and
                // this write. Dropping `uow` un-committed rolls back the
                // append too, so no orphan event survives.
                return Err(not_found());
            }

            uow.commit().await?;
            Ok(())
        })
    }

    fn find_by_path(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> BoxFuture<'_, DomainResult<Option<Artifact>>> {
        let path = path.to_owned();
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %repository_id, %path, "find_by_path");
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND deleted_at IS NULL"
            );
            let row: Option<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(&path)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &path))?;
            row.map(Artifact::try_from).transpose()
        })
    }

    fn list_distinct_names(
        &self,
        repository_id: Uuid,
        page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<String>>> {
        let offset = page.offset as i64;
        let limit = page.limit as i64;
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %repository_id, "list_distinct_names");
            // Paginated. Without OFFSET/LIMIT a repo with N distinct
            // names loaded N strings into memory unconditionally; the
            // use-case layer now iterates pages up to the
            // `LIMIT_LIST_MAX_ITEMS` cap.
            let names: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT name FROM artifacts \
                 WHERE repository_id = $1 AND deleted_at IS NULL \
                 ORDER BY name \
                 OFFSET $2 LIMIT $3",
            )
            .bind(repository_id)
            .bind(offset)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "distinct_names"))?;

            // Total is materialised by a separate `COUNT(DISTINCT …)`. The
            // use-case layer's iterate-until-exhaustion loop only consults
            // `items.len() < page.limit` to detect the last page, but
            // exposing the total is consistent with `list_by_repository`.
            let total: Option<i64> = sqlx::query_scalar(
                "SELECT COUNT(DISTINCT name) FROM artifacts \
                 WHERE repository_id = $1 AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "distinct_names_count"))?;

            Ok(Page {
                items: names,
                total: total.unwrap_or(0) as u64,
            })
        })
    }

    fn list_distinct_names_after(
        &self,
        repository_id: Uuid,
        after: Option<&str>,
        limit: u64,
    ) -> BoxFuture<'_, DomainResult<Vec<String>>> {
        let after = after.map(str::to_string);
        let limit = limit as i64;
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                has_cursor = after.is_some(),
                "list_distinct_names_after"
            );
            // Same byte-stable `ORDER BY name` as `list_distinct_names`;
            // `$2 IS NULL` starts at the beginning, otherwise the keyset
            // `name > $2` resumes strictly after the cursor. A cursor
            // naming a since-deleted artifact degrades gracefully — the
            // comparison simply lands on the next existing name.
            let names: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT name FROM artifacts \
                 WHERE repository_id = $1 AND deleted_at IS NULL \
                   AND ($2::text IS NULL OR name > $2) \
                 ORDER BY name \
                 LIMIT $3",
            )
            .bind(repository_id)
            .bind(&after)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", "distinct_names_after"))?;
            Ok(names)
        })
    }

    fn find_by_name_in_repo(
        &self,
        repository_id: Uuid,
        normalized_name: &str,
        page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<Artifact>>> {
        let name = normalized_name.to_owned();
        let offset = page.offset as i64;
        let limit = page.limit as i64;
        Box::pin(async move {
            tracing::debug!(entity = "Artifact", %repository_id, %name, "find_by_name_in_repo");
            // Paginated.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 AND deleted_at IS NULL \
                 ORDER BY version \
                 OFFSET $3 LIMIT $4"
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(&name)
                .bind(offset)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &name))?;

            let total: Option<i64> = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&name)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &name))?;

            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Page {
                items,
                total: total.unwrap_or(0) as u64,
            })
        })
    }

    fn find_by_name_as_published(
        &self,
        repository_id: Uuid,
        raw_name: &str,
        page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<Artifact>>> {
        let raw = raw_name.to_owned();
        let offset = page.offset as i64;
        let limit = page.limit as i64;
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                raw_name = %raw,
                "find_by_name_as_published"
            );
            // Paginated.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE repository_id = $1 AND name_as_published = $2 \
                   AND deleted_at IS NULL \
                 ORDER BY version \
                 OFFSET $3 LIMIT $4"
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(&raw)
                .bind(offset)
                .bind(limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", &raw))?;

            let total: Option<i64> = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts \
                 WHERE repository_id = $1 AND name_as_published = $2 \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&raw)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &raw))?;

            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Page {
                items,
                total: total.unwrap_or(0) as u64,
            })
        })
    }

    fn find_canonical_name_by_collision_key<'a>(
        &'a self,
        repository_id: Uuid,
        collision_key: &'a str,
    ) -> BoxFuture<'a, DomainResult<Option<String>>> {
        let key = collision_key.to_owned();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                collision_key = %key,
                "find_canonical_name_by_collision_key"
            );
            // Fold the stored `name` the same way
            // `FormatHandler::collision_key` folds: lowercase + `_`→`-`.
            // Cargo names are already stored lowercase, so `lower()` is a
            // no-op for the only current caller — but the method signature
            // is format-agnostic, so folding case on the stored side too
            // keeps it correct for any future format whose `collision_key`
            // is `Some` over mixed-case stored names (defensive, ~zero
            // cost). The RETURNED `name` is the verbatim stored form (not
            // lowercased) — the use case compares it against the new
            // crate's canonical name to decide collision.
            //
            // Deleted rows participate; the statement's own
            // `DELETED-INCLUSIVE` comment carries the reason.
            let existing: Option<String> = sqlx::query_scalar(
                r#"
                SELECT name
                -- DELETED-INCLUSIVE: a name-squatting guard. Letting a
                -- deletion free the folded name would let a later publish
                -- claim a name a consumer may still resolve from a
                -- lockfile. Fail closed.
                  FROM artifacts
                 WHERE repository_id = $1
                   AND replace(lower(name), '_', '-') = $2
                 LIMIT 1
                "#,
            )
            .bind(repository_id)
            .bind(&key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &key))?;
            Ok(existing)
        })
    }

    fn list_active_for_repo(
        &self,
        repository_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<LimitedList<Artifact>>> {
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                "list_active_for_repo"
            );
            // Drives the retroactive curation pass over previously-active
            // artifacts. Excludes already-rejected rows (retro-block on
            // a rejected artifact is a no-op; the rejection is sticky).
            //
            // Over-fetch `LIMIT_LIST_MAX_ITEMS + 1` to detect saturation,
            // then funnel through `LimitedList::from_overfetch` which
            // truncates to the cap and flips `truncated`. The cap is a
            // defence-in-depth ceiling against runaway table growth, not
            // a normal operating mode; callers MUST log a `warn!` when
            // truncation fires.
            let cap = LIMIT_LIST_MAX_ITEMS as i64;
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE repository_id = $1 \
                   AND quarantine_status IN ('quarantined', 'released') \
                   AND deleted_at IS NULL \
                 LIMIT $2"
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(repository_id)
                .bind(cap + 1)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", "list_active_for_repo"))?;
            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(LimitedList::from_overfetch(items, cap as usize))
        })
    }

    fn package_version_status(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFuture<'_, DomainResult<Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>>> {
        let pkg = package.to_owned();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                package = %pkg,
                "package_version_status"
            );
            // The hot serve-path query for the quarantine-aware index
            // filter. Backed by the covering index `artifacts
            // (repository_id, name) INCLUDE (version, quarantine_status)`
            // — expect an index-only scan, no heap fetch.
            //
            // `version IS NOT NULL` — null-version rows have nothing to
            // advertise via an index serve (structural/sidecar files);
            // the port doc-comment is explicit that callers needing those
            // use `find_by_name_in_repo` instead. Keeping the filter on
            // the DB side preserves the index-only-scan plan and means
            // the Vec we materialise is already the right size.
            //
            // The DB stores `QuarantineStatus::None` as NULL; map
            // accordingly.
            //
            // Select ONLY `version, quarantine_status` — these are
            // exactly the columns in the covering index's INCLUDE list, so
            // the plan stays an index-only scan with no heap fetch on this
            // highest-QPS serve-path read. The previous `quarantine_deadline`
            // column does not exist (the schema stores the immutable anchor
            // `quarantine_window_start`, never a precomputed deadline — see
            // migration `003_artifacts_cas.sql` and
            // `hort_domain::policy::effective_quarantine_deadline`), so every
            // call 500'd with `column "quarantine_deadline" does not exist`.
            //
            // The third tuple element (the live quarantine deadline) is NOT
            // sourced here: the hot index-serve / prefetch callers ignore it,
            // and Discovery — the only consumer that needs it — reads the
            // anchor via the dedicated `package_version_anchors` query and
            // computes the deadline at the use-case layer. This path returns
            // `None` for the third element by design.
            let rows: Vec<(String, Option<String>)> = sqlx::query_as(
                "SELECT version, quarantine_status \
                 FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 \
                   AND version IS NOT NULL \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&pkg)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &pkg))?;

            let mut triples: Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)> =
                Vec::with_capacity(rows.len());
            for (version, status_str) in rows {
                // Fail closed. This is the read the index-serve filter
                // decides on, so a substituted status is a serving
                // decision the data did not authorise: the whole
                // response fails rather than advertise a version whose
                // state could not be read.
                let status = quarantine_status_from_sql(status_str.as_deref(), || {
                    format!("package_version_status({repository_id}, {pkg:?}, {version:?})")
                })?;
                triples.push((version, status, None));
            }
            Ok(triples)
        })
    }

    fn package_version_anchors(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFuture<'_, DomainResult<Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>>> {
        let pkg = package.to_owned();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                package = %pkg,
                "package_version_anchors"
            );
            // Discovery-only read: per-version status PLUS the immutable
            // quarantine anchor `quarantine_window_start`. Unlike
            // `package_version_status` (the index-only serve path), this
            // reads the anchor column (a heap fetch) and is called only
            // by `DiscoveryUseCase` (low-QPS). The live deadline is
            // computed at the use-case layer via
            // `effective_quarantine_deadline(anchor, duration)` — never
            // stored, so a later `quarantineDuration` edit takes effect
            // without a backfill.
            let rows: Vec<(String, Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
                "SELECT version, quarantine_status, quarantine_window_start \
                 FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 \
                   AND version IS NOT NULL \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&pkg)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &pkg))?;

            let mut triples: Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)> =
                Vec::with_capacity(rows.len());
            for (version, status_str, anchor) in rows {
                // Fail closed, same reasoning as
                // `package_version_status` above: Discovery renders a
                // per-version availability verdict from this read, and
                // a substituted status renders the permissive one.
                let status = quarantine_status_from_sql(status_str.as_deref(), || {
                    format!("package_version_anchors({repository_id}, {pkg:?}, {version:?})")
                })?;
                triples.push((version, status, anchor));
            }
            Ok(triples)
        })
    }

    fn package_version_publish_times(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFuture<'_, DomainResult<Vec<(String, DateTime<Utc>, Option<DateTime<Utc>>)>>> {
        let pkg = package.to_owned();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                package = %pkg,
                "package_version_publish_times"
            );
            // Cargo-pubtime-only read: a heap fetch for `created_at` /
            // `upstream_published_at`, deliberately NOT folded into the
            // `package_version_status` covering-index scan (see the port
            // doc-comment). Low-QPS — called once per cargo proxy
            // sparse-index serve, not on every format's serve path.
            let rows: Vec<(String, DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
                "SELECT version, created_at, upstream_published_at \
                 FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 \
                   AND version IS NOT NULL \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&pkg)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &pkg))?;
            Ok(rows)
        })
    }

    fn package_file_digests(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFuture<'_, DomainResult<Vec<PackageFileDigestRow>>> {
        let pkg = package.to_owned();
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %repository_id,
                package = %pkg,
                "package_file_digests"
            );
            // Per-FILE read behind a proxy index serve's own digest
            // advertisement. A heap fetch for `path` /
            // `checksum_sha256`, deliberately NOT folded into the
            // `package_version_status` covering-index scan (same
            // reasoning as `package_version_publish_times` above), and
            // deliberately WITHOUT that query's `version IS NOT NULL`
            // filter: the question here is "does hort hold this
            // filename", and a pypi row carries no version in its
            // download path at all, so a null-version row is still a
            // file hort holds and serves.
            //
            // `checksum_sha256` is NOT NULL, so every returned row
            // carries a digest; `path` is the logical projection path and
            // the caller derives its own per-format key from it.
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT path, checksum_sha256 \
                 FROM artifacts \
                 WHERE repository_id = $1 AND name = $2 \
                   AND deleted_at IS NULL",
            )
            .bind(repository_id)
            .bind(&pkg)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(&e, "Artifact", &pkg))?;

            let mut out: Vec<PackageFileDigestRow> = Vec::with_capacity(rows.len());
            for (path, checksum) in rows {
                // Fail closed. This read decides which digest the served
                // index advertises for bytes hort hands back itself, so a
                // column that will not parse as a canonical SHA-256 fails
                // the serve rather than dropping the row: a dropped row
                // reads as "hort does not hold this file" and
                // re-advertises the upstream's claim about bytes hort
                // stored, which is the exact substitution this read
                // exists to prevent.
                let hash: ContentHash = checksum.parse().map_err(|_| {
                    DomainError::Invariant(format!(
                        "artifacts.checksum_sha256 is not a canonical SHA-256 digest for \
                         package_file_digests({repository_id}, {pkg:?}, path={path:?})"
                    ))
                })?;
                out.push((path, hash));
            }
            Ok(out)
        })
    }

    fn find_pypi_wheels_without_kind(
        &self,
        kind: &str,
        limit: u32,
        after: Option<Uuid>,
        skip_marker_kind: Option<&str>,
    ) -> BoxFuture<'_, DomainResult<Vec<Artifact>>> {
        let kind = kind.to_owned();
        let limit = limit as i64;
        let skip_marker_kind = skip_marker_kind.map(str::to_owned);
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %kind,
                %limit,
                has_cursor = after.is_some(),
                has_skip_marker_kind = skip_marker_kind.is_some(),
                "find_pypi_wheels_without_kind"
            );
            // Backfill candidacy. Wheels-only (`path LIKE '%.whl'`) AND
            // no `content_references` row of the given kind. The
            // `NOT EXISTS` correlated subquery is index-friendly —
            // `content_references` has a UNIQUE constraint on
            // `(repository_id, source_artifact_id, kind)`, so the EXISTS
            // probe is a single index dive per candidate row.
            //
            // `$3::uuid` keyset cursor: NULL means no lower bound (the
            // first page of a run); otherwise `id > $3`. `$4::text`
            // durable-skip-marker exclusion: NULL (the operator's
            // `ignore_skip_markers: true`) applies no second predicate;
            // otherwise a second NOT EXISTS excludes rows already marked
            // permanently unprocessable under that kind.
            //
            // Resumable across invocations by construction: a fresh
            // invocation starts with `after = NULL`; a failed page leaves
            // the candidate set unchanged, and the next invocation
            // re-derives the same set minus rows that landed a
            // `wheel_metadata` (processed) or skip-marker (structurally
            // unprocessable) ContentReference.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE path LIKE '%.whl' \
                   AND deleted_at IS NULL \
                   AND ($3::uuid IS NULL OR id > $3) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM content_references \
                       WHERE source_artifact_id = artifacts.id \
                         AND kind = $1 \
                   ) \
                   AND ( \
                       $4::text IS NULL \
                       OR NOT EXISTS ( \
                           SELECT 1 FROM content_references \
                           WHERE source_artifact_id = artifacts.id \
                             AND kind = $4 \
                       ) \
                   ) \
                 ORDER BY id \
                 LIMIT $2"
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(&kind)
                .bind(limit)
                .bind(after)
                .bind(&skip_marker_kind)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(&e, "Artifact", "find_pypi_wheels_without_kind"))?;
            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(items)
        })
    }

    fn find_oci_image_manifests_without_kind(
        &self,
        kind: &str,
        limit: u32,
        after: Option<Uuid>,
        skip_marker_kind: Option<&str>,
    ) -> BoxFuture<'_, DomainResult<Vec<Artifact>>> {
        let kind = kind.to_owned();
        let limit = limit as i64;
        let skip_marker_kind = skip_marker_kind.map(str::to_owned);
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %kind,
                %limit,
                has_cursor = after.is_some(),
                has_skip_marker_kind = skip_marker_kind.is_some(),
                "find_oci_image_manifests_without_kind"
            );
            // Backfill candidacy. Manifest-shaped rows under the domain role
            // prefix (legacy and scoped) AND no `content_references`
            // row of the given kind (in practice `oci_config`) AND NOT an
            // image index — discriminated on the stored media type
            // (`artifact_metadata.metadata->>'oci_media_type'`, mirroring
            // `hort-http-oci::manifests::resolve_media_type`'s read). A
            // row with no `artifact_metadata` row at all, or one whose
            // `oci_media_type` field is absent, is NOT excluded — that
            // mirrors `resolve_media_type`'s own fallback to the
            // single-image default and is exactly the pre-metadata-
            // migration shape this backfill targets.
            //
            // `$5::uuid` keyset cursor and `$6::text` durable-skip-marker
            // exclusion mirror `find_pypi_wheels_without_kind`'s `$3`/`$4`
            // — see that method's doc for the resumability contract.
            let sql = format!(
                "SELECT {SELECT_COLS} FROM artifacts \
                 WHERE path LIKE '{manifest_prefix}%' \
                   AND deleted_at IS NULL \
                   AND ($5::uuid IS NULL OR id > $5) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM content_references \
                       WHERE source_artifact_id = artifacts.id \
                         AND kind = $1 \
                   ) \
                   AND ( \
                       $6::text IS NULL \
                       OR NOT EXISTS ( \
                           SELECT 1 FROM content_references \
                           WHERE source_artifact_id = artifacts.id \
                             AND kind = $6 \
                       ) \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM artifact_metadata \
                       WHERE artifact_id = artifacts.id \
                         AND metadata->>'oci_media_type' IN ($3, $4) \
                   ) \
                 ORDER BY id \
                 LIMIT $2",
                manifest_prefix = hort_domain::oci::OCI_MANIFEST_PATH_PREFIX,
            );
            let rows: Vec<ArtifactRow> = sqlx::query_as(AssertSqlSafe(sql))
                .bind(&kind)
                .bind(limit)
                .bind(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE)
                .bind(hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE)
                .bind(after)
                .bind(&skip_marker_kind)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| {
                    map_sqlx_error(&e, "Artifact", "find_oci_image_manifests_without_kind")
                })?;
            let items: Vec<Artifact> = rows
                .into_iter()
                .map(Artifact::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(items)
        })
    }

    fn list_rejected_for_policy(
        &self,
        policy_id: Uuid,
        page: IdKeysetRequest,
    ) -> BoxFuture<'_, DomainResult<Vec<Artifact>>> {
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %policy_id,
                after_id = ?page.after_id,
                "list_rejected_for_policy"
            );
            // The ADR 0041 loosen direction's population, one keyset page
            // at a time. The policy resolution is `POLICY_SCOPE_PREDICATE`,
            // shared with `list_active_for_policy`; only the status
            // predicate differs. See that constant for why the liveness
            // filter is spelled here rather than in it, and
            // `fetch_policy_keyset_page` for why the first page and the
            // rest are two statements.
            let sql = match page.after_id {
                None => format!(
                    "SELECT {SELECT_COLS} FROM artifacts a \
                     WHERE a.deleted_at IS NULL \
                       AND a.quarantine_status = 'rejected' \
                       AND ({POLICY_SCOPE_PREDICATE}) \
                     ORDER BY a.id \
                     LIMIT $2"
                ),
                Some(_) => format!(
                    "SELECT {SELECT_COLS} FROM artifacts a \
                     WHERE a.deleted_at IS NULL \
                       AND a.quarantine_status = 'rejected' \
                       AND a.id > $3 \
                       AND ({POLICY_SCOPE_PREDICATE}) \
                     ORDER BY a.id \
                     LIMIT $2"
                ),
            };
            fetch_policy_keyset_page(&self.pool, sql, policy_id, page, "list_rejected_for_policy")
                .await
        })
    }

    fn list_active_for_policy(
        &self,
        policy_id: Uuid,
        page: IdKeysetRequest,
    ) -> BoxFuture<'_, DomainResult<Vec<Artifact>>> {
        Box::pin(async move {
            tracing::debug!(
                entity = "Artifact",
                %policy_id,
                after_id = ?page.after_id,
                "list_active_for_policy"
            );
            // The complement of `list_rejected_for_policy` — the ADR 0041
            // tighten direction. Same policy resolution, same keyset and
            // the same two statements; only the status predicate differs.
            let sql = match page.after_id {
                None => format!(
                    "SELECT {SELECT_COLS} FROM artifacts a \
                     WHERE a.deleted_at IS NULL \
                       AND a.quarantine_status IN ('quarantined', 'released') \
                       AND ({POLICY_SCOPE_PREDICATE}) \
                     ORDER BY a.id \
                     LIMIT $2"
                ),
                Some(_) => format!(
                    "SELECT {SELECT_COLS} FROM artifacts a \
                     WHERE a.deleted_at IS NULL \
                       AND a.quarantine_status IN ('quarantined', 'released') \
                       AND a.id > $3 \
                       AND ({POLICY_SCOPE_PREDICATE}) \
                     ORDER BY a.id \
                     LIMIT $2"
                ),
            };
            fetch_policy_keyset_page(&self.pool, sql, policy_id, page, "list_active_for_policy")
                .await
        })
    }
}

/// Which artifacts a scan policy resolves to — the rule both ADR 0041
/// population reads (`list_rejected_for_policy`, `list_active_for_policy`)
/// share, written once so the two directions cannot scope one policy
/// differently. Binds `$1` to the policy id. It mirrors
/// `QuarantineUseCase::resolve_active_policy_for_repo`:
///
///   1. If `$1` is a non-archived repo-scoped policy, an artifact in that
///      repository resolves to it.
///   2. If `$1` is a non-archived global policy, an artifact resolves to it
///      unless its repository is shadowed by a non-archived repo-scoped
///      policy (repo-scoped wins over global).
///
/// The liveness filter is deliberately NOT in here: each statement spells
/// `a.deleted_at IS NULL` itself, because the `live_reads_exclude_deleted`
/// guard reads the statement and not the fragments it interpolates — a
/// predicate reachable only one indirection away is a predicate nothing
/// checks.
const POLICY_SCOPE_PREDICATE: &str = r#"
    EXISTS (
      SELECT 1 FROM policy_projections p
      WHERE p.policy_id = $1
        AND p.archived = false
        AND p.scope ? 'Repository'
        AND (p.scope->>'Repository')::uuid = a.repository_id
    )
    OR
    (
      EXISTS (
        SELECT 1 FROM policy_projections p
        WHERE p.policy_id = $1
          AND p.archived = false
          AND p.scope ? 'Global'
      )
      AND NOT EXISTS (
        SELECT 1 FROM policy_projections p2
        WHERE p2.archived = false
          AND p2.scope ? 'Repository'
          AND (p2.scope->>'Repository')::uuid = a.repository_id
      )
    )
"#;

/// Run one of the policy-population keyset statements: `$1` the policy, `$2`
/// the page size, and — on every page after the first — `$3` the exclusive
/// id cursor.
///
/// **The first page and the rest are two statements, not one with a
/// `($n IS NULL OR a.id > $n)` guard.** sqlx keeps each statement prepared
/// per connection, and Postgres may serve a prepared statement from a
/// generic plan, built before the cursor's value is known. Under a generic
/// plan the guard is an `OR` no index condition can be drawn from, so the
/// plan is a primary-key scan from the smallest id with the cursor applied
/// as a filter: every page re-reads every row before it, and a walk is
/// quadratic in its population. Measured over 200 000 rows with
/// `plan_cache_mode = force_generic_plan`, the guarded form discarded
/// 188 146 rows by filter to return a page 90 % of the way through; the
/// bare `a.id > $3` form has `Index Cond: (id > $3)` under the same plan
/// and discarded 8 900, page after page.
async fn fetch_policy_keyset_page(
    pool: &PgPool,
    sql: String,
    policy_id: Uuid,
    page: IdKeysetRequest,
    op: &'static str,
) -> DomainResult<Vec<Artifact>> {
    let query = sqlx::query_as(AssertSqlSafe(sql))
        .bind(policy_id)
        .bind(page.limit as i64);
    let query = match page.after_id {
        None => query,
        Some(after_id) => query.bind(after_id),
    };
    let rows: Vec<ArtifactRow> = query
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(&e, "Artifact", op))?;
    rows.into_iter().map(Artifact::try_from).collect()
}

impl PgArtifactRepository {
    /// Save an artifact within an existing transaction.
    pub(crate) async fn save_in_tx(
        &self,
        tx: &mut PgUnitOfWork,
        artifact: &Artifact,
    ) -> DomainResult<()> {
        tracing::debug!(entity = "Artifact", id = %artifact.id, "save_in_tx");
        let quarantine_str = quarantine_status_to_sql(artifact.quarantine_status);
        let storage_key = artifact.sha256_checksum.as_ref();

        bind_artifact_params(
            sqlx::query(UPSERT_SQL),
            artifact,
            &quarantine_str,
            storage_key,
        )
        .execute(tx.conn())
        .await
        .map_err(|e| map_sqlx_error(&e, "Artifact", &artifact.id.to_string()))?;

        Ok(())
    }

    /// Column-scoped, **prior-status-conditional** UPDATE for a verdict
    /// transition (scan / provenance — issues #90 and #108).
    ///
    /// Writes ONLY `quarantine_status` + `updated_at`, never the full row
    /// (#90): verdict application follows a slow scan-execution /
    /// bundle-fetch round trip after the artifact was loaded, so the
    /// caller's in-memory snapshot of every OTHER column (most critically
    /// `quarantine_window_start`, the quarantine anchor) can be stale by
    /// commit time. A full-row `save_in_tx` write-back would clobber
    /// whatever a concurrently-committed transition wrote to those columns
    /// in the meantime. A verdict that stamps an anchor of its own goes
    /// through [`Self::save_verdict_in_tx`], which is this same statement
    /// plus a fill of a NULL anchor; this form fills nothing.
    ///
    /// #90 left `quarantine_status` ITSELF — the security-load-bearing
    /// column — written unconditionally from that same stale snapshot, so
    /// a signed image that also tripped a scan policy could resurrect
    /// `Rejected → Quarantined` and then timer-release (#108 H2b). The
    /// UPDATE is therefore predicated on the row still holding the status
    /// the caller LOADED (`prior_status`), via `IS NOT DISTINCT FROM` —
    /// NOT `=` — because `QuarantineStatus::None` is stored as SQL `NULL`
    /// and `NULL = NULL` is `NULL`, never true.
    ///
    /// ## The zero-rows split
    ///
    /// Zero affected rows is ambiguous — the id may be absent, or present
    /// with a changed status — and the two must NOT collapse: a
    /// genuinely-absent id is [`DomainError::NotFound`] (a verdict can
    /// only apply to an already-ingested artifact), while a present row
    /// whose status moved under us is [`DomainError::Conflict`] (the
    /// losing verdict is re-derivable; the caller retries or re-runs).
    /// A single statement disambiguates race-free: the `existing` CTE
    /// reads the pre-UPDATE row under the SAME statement snapshot as the
    /// `updated` CTE's write, so no other transaction can commit between
    /// the two reads (a follow-up `SELECT` after the UPDATE could, and
    /// would misreport a concurrently-deleted row as `NotFound` when it
    /// was really a `Conflict`).
    pub(crate) async fn save_verdict_status_in_tx(
        &self,
        tx: &mut PgUnitOfWork,
        artifact_id: Uuid,
        quarantine_status: QuarantineStatus,
        updated_at: DateTime<Utc>,
        prior_status: QuarantineStatus,
    ) -> DomainResult<()> {
        // Named here because the statement's own `debug!` reads
        // `save_verdict_in_tx` for both entry points; this line is what
        // tells a trace which of the two the caller asked for.
        tracing::debug!(
            entity = "Artifact",
            id = %artifact_id,
            "save_verdict_status_in_tx"
        );
        self.save_verdict_in_tx(
            tx,
            artifact_id,
            quarantine_status,
            updated_at,
            prior_status,
            None,
        )
        .await
    }

    /// [`Self::save_verdict_status_in_tx`], plus the one write a verdict
    /// may make outside the status: **filling** an absent quarantine
    /// anchor with `anchor_fill`.
    ///
    /// `quarantine_window_start = COALESCE(quarantine_window_start, $5)`
    /// is monotone, which is what lets it ride a column-scoped write
    /// without reopening what the scoping closes. It writes only where
    /// the row holds NULL, so an anchor a concurrently-committed
    /// transition stamped survives exactly as it does under the status-
    /// only write, whatever the caller's stale snapshot carries. And a
    /// NULL is never a value anything wrote over an anchor on purpose:
    /// every anchor assignment in the domain writes `Some`, and the only
    /// other statement that writes the column, the full-row upsert,
    /// writes back the value the entity was loaded with. `None` here is
    /// `COALESCE(x, NULL)`, which writes nothing.
    ///
    /// The value that needs it is one a verdict **stamps** on an artifact
    /// whose row has none: a non-blocking verdict for an artifact that
    /// reached `scan_indeterminate` from `None` returns it to
    /// `Quarantined` under the anchor it derives
    /// ([`Artifact::supersede_absent_verdict`]) and announces on its
    /// `ArtifactQuarantined`. The row has to carry that anchor too: the
    /// scan fast path and `is_window_elapsed` measure the window from the
    /// column, and answer "not elapsed" for a row that has none.
    ///
    /// [`Artifact::supersede_absent_verdict`]: hort_domain::entities::artifact::Artifact::supersede_absent_verdict
    pub(crate) async fn save_verdict_in_tx(
        &self,
        tx: &mut PgUnitOfWork,
        artifact_id: Uuid,
        quarantine_status: QuarantineStatus,
        updated_at: DateTime<Utc>,
        prior_status: QuarantineStatus,
        anchor_fill: Option<DateTime<Utc>>,
    ) -> DomainResult<()> {
        tracing::debug!(
            entity = "Artifact",
            id = %artifact_id,
            "save_verdict_in_tx"
        );
        let quarantine_str = quarantine_status_to_sql(quarantine_status);
        let prior_str = quarantine_status_to_sql(prior_status);

        let (existed, updated): (bool, bool) = sqlx::query_as(
            "WITH existing AS (
                 -- DELETED-INCLUSIVE: this probe exists to tell `no such
                 -- artifact` apart from `the status moved under us`, so it
                 -- has to see exactly the rows the UPDATE beside it can
                 -- touch. That UPDATE carries no liveness predicate; a
                 -- filter on one side only would report a soft-deleted
                 -- artifact as absent while the UPDATE could still match
                 -- it, turning a lost race into a wrong error.
                 SELECT 1 FROM artifacts WHERE id = $3
             ),
             updated AS (
                 UPDATE artifacts
                 SET quarantine_status = $1,
                     updated_at = $2,
                     quarantine_window_start = COALESCE(artifacts.quarantine_window_start, $5)
                 WHERE id = $3 AND quarantine_status IS NOT DISTINCT FROM $4
                 RETURNING 1
             )
             SELECT EXISTS (SELECT 1 FROM existing), EXISTS (SELECT 1 FROM updated)",
        )
        .bind(quarantine_str)
        .bind(updated_at)
        .bind(artifact_id)
        .bind(prior_str)
        .bind(anchor_fill)
        .fetch_one(tx.conn())
        .await
        .map_err(|e| map_sqlx_error(&e, "Artifact", &artifact_id.to_string()))?;

        if updated {
            return Ok(());
        }
        if !existed {
            return Err(DomainError::NotFound {
                entity: "Artifact",
                id: artifact_id.to_string(),
            });
        }
        // Present, but its status is no longer `prior_status` — a
        // concurrent verdict/transition won. Fail closed: the stale
        // verdict must not overwrite the newer status. `warn!` (not
        // `error!`) — recoverable and expected under contention, matching
        // the `commit_transition` conflict convention.
        tracing::warn!(
            entity = "Artifact",
            id = %artifact_id,
            ?prior_status,
            attempted = ?quarantine_status,
            "verdict status write conflicted: quarantine_status changed since load"
        );
        Err(DomainError::Conflict(format!(
            "artifact {artifact_id} quarantine_status changed concurrently \
             (expected {prior_status}); verdict not applied"
        )))
    }
}

// ---------------------------------------------------------------------------
// Tests — DB-backed integration tests covering pagination + LIMIT bounds.
// Runtime self-skip (issue #94): `maybe_pool()` returns `None` when
// `DATABASE_URL` is unset, and each test does
// `let Some(pool) = maybe_pool().await else { return; };` — a clean,
// fast no-op under plain `cargo test`, full execution when
// `DATABASE_URL` is wired (e.g. `test:integration` CI). Every DB-touching
// test carries `#[serial(hort_pg_db)]`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::env;

    async fn maybe_pool() -> Option<PgPool> {
        let url = env::var("DATABASE_URL").ok()?;
        let pool = crate::test_support::isolated_db_from(&url).await?;
        crate::test_support::migrate_or_panic(&pool).await;
        Some(pool)
    }

    /// Build the adapter under test with a real event store attached —
    /// `delete` is an event-sourced transition and appends through it.
    async fn repo_under_test(pool: &PgPool) -> PgArtifactRepository {
        let event_store = Arc::new(
            PgEventStore::new(pool.clone())
                .await
                .expect("event store init"),
        );
        PgArtifactRepository::new(pool.clone(), event_store)
    }

    async fn seed_repo(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("it-artpag-{}", id.simple());
        sqlx::query(
            r#"INSERT INTO repositories (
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
        .expect("seed repo insert");
        id
    }

    async fn cleanup_repo(pool: &PgPool, repo: Uuid) {
        // DELETE artifacts first to dodge FK constraints.
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(repo)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo)
            .execute(pool)
            .await;
    }

    /// Generate a deterministic 64-character lowercase hex string from a
    /// seed integer. The artifacts table has uniqueness expectations on
    /// `(checksum_sha256)` in places, so each seeded row needs a distinct
    /// hex blob. We avoid bringing in `sha2` as a dev-dep just for tests
    /// — the `Artifact::try_from(ArtifactRow)` path only validates
    /// 64 lowercase hex chars (per `ContentHash`), not actual SHA-2.
    fn deterministic_hex64(seed: usize) -> String {
        // Hash via the std library's `DefaultHasher` for distinctness
        // within a test run, then expand to 64 hex chars by combining
        // the 64-bit hash, its swap, and the input — collision-free for
        // up to ~1e8 distinct seeds, which is far above the test scale.
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        seed.hash(&mut h);
        let h1 = h.finish();
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        (seed.wrapping_add(1)).hash(&mut h2);
        let h2v = h2.finish();
        let mut h3 = std::collections::hash_map::DefaultHasher::new();
        (seed.wrapping_mul(2654435761)).hash(&mut h3);
        let h3v = h3.finish();
        let mut h4 = std::collections::hash_map::DefaultHasher::new();
        (seed.wrapping_mul(0x9E3779B9)).hash(&mut h4);
        let h4v = h4.finish();
        format!("{h1:016x}{h2v:016x}{h3v:016x}{h4v:016x}")
    }

    /// Bulk-insert N artifacts under one repo with the given name. Uses
    /// `name_as_published = name` so callers can hit either of the
    /// `find_by_name_*` paths without re-seeding. Versions are
    /// zero-padded so the natural lexicographic `ORDER BY version` is
    /// deterministic.
    async fn seed_artifacts_with_name(pool: &PgPool, repo: Uuid, name: &str, n: usize) {
        for i in 0..n {
            let id = Uuid::new_v4();
            let path = format!("simple/{name}/{name}-{i:08}.tar.gz");
            let version = format!("{i:08}");
            let sha256 = deterministic_hex64(i ^ (name.len() << 40));
            sqlx::query(
                r#"INSERT INTO artifacts (
                       id, repository_id, name, name_as_published, version, path,
                       size_bytes, checksum_sha256, content_type, storage_key
                   ) VALUES (
                       $1, $2, $3, $3, $4, $5,
                       0, $6, 'application/octet-stream', $6
                   )"#,
            )
            .bind(id)
            .bind(repo)
            .bind(name)
            .bind(&version)
            .bind(&path)
            .bind(&sha256)
            .execute(pool)
            .await
            .expect("seed artifact insert");
        }
    }

    /// Bulk-insert N "active" artifacts (`quarantine_status` = 'released'
    /// for simplicity — the SQL accepts both `quarantined` and `released`).
    async fn seed_active_artifacts(pool: &PgPool, repo: Uuid, n: usize) {
        for i in 0..n {
            let id = Uuid::new_v4();
            let path = format!("simple/active/active-{i:08}.tar.gz");
            let sha256 = deterministic_hex64(i ^ 0xACE_F00D);
            sqlx::query(
                r#"INSERT INTO artifacts (
                       id, repository_id, name, name_as_published, version, path,
                       size_bytes, checksum_sha256, content_type, storage_key,
                       quarantine_status
                   ) VALUES (
                       $1, $2, 'active-name', 'active-name', $3, $4,
                       0, $5, 'application/octet-stream', $5,
                       'released'
                   )"#,
            )
            .bind(id)
            .bind(repo)
            .bind(format!("{i:08}"))
            .bind(&path)
            .bind(&sha256)
            .execute(pool)
            .await
            .expect("seed active artifact");
        }
    }

    /// `find_by_name_in_repo` honours `PageRequest` — request a page of
    /// `limit` items off a seed > limit; the returned page has
    /// `items.len() == limit` AND the total reflects the full row set.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_by_name_in_repo_caps_at_default_page_size() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        // Seed 50 versions, request the first 20 (PageRequest::default).
        seed_artifacts_with_name(&pool, repo_id, "many", 50).await;

        let r = repo_under_test(&pool).await;
        let page = r
            .find_by_name_in_repo(repo_id, "many", PageRequest::default())
            .await
            .expect("page fetch");

        assert_eq!(page.items.len(), 20, "page size matches default limit");
        assert_eq!(page.total, 50, "total reflects the full row set");

        cleanup_repo(&pool, repo_id).await;
    }

    /// The exact version read reaches a row past the first listing page.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn version_matches_reach_the_last_row_beyond_256() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        seed_artifacts_with_name(&pool, repo_id, "many-versions", 258).await;
        let repo = repo_under_test(&pool).await;
        let empty = repo
            .find_live_rows_by_repo_name_and_versions(repo_id, "many-versions", &[])
            .await
            .expect("empty input has no matches");
        assert!(empty.is_empty());
        let rows = repo
            .find_live_rows_by_repo_name_and_versions(
                repo_id,
                "many-versions",
                &["00000257".into()],
            )
            .await
            .expect("exact version query");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "00000257");

        // No plan assertion here, deliberately. A 258-row table makes every
        // index path cost about the same, so the planner's choice is noise:
        // forced with `enable_seqscan = off` it picked
        // `idx_artifacts_name_as_published` and filtered both `name` and
        // `version`, which says nothing about the plan at a real corpus. An
        // assertion over that is one that cannot fail for the reason it was
        // written — the earlier form here checked `"Index Cond"` and
        // `"version"` as independent substrings and so was satisfied by
        // `Index Cond: (repository_id = ...)` plus
        // `Filter: (version = ANY (...))`, the exact miss it meant to exclude.
        //
        // What this test establishes is the correctness property the exact
        // read exists for: a row past the old 256-row page is found. Whether
        // the covering index is chosen is a cost question, and this project
        // answers those on a production-shaped corpus, not a seeded handful.

        sqlx::query("ALTER TABLE artifacts DROP CONSTRAINT artifacts_quarantine_status_check")
            .execute(&pool)
            .await
            .expect("allow malformed stored status in isolated test database");
        sqlx::query("UPDATE artifacts SET quarantine_status = 'bogus' WHERE id = $1")
            .bind(rows[0].1)
            .execute(&pool)
            .await
            .expect("corrupt status");
        assert!(
            repo.find_live_rows_by_repo_name_and_versions(
                repo_id,
                "many-versions",
                &["00000257".into()]
            )
            .await
            .is_err(),
            "an unreadable status cannot become a curation answer"
        );
        sqlx::query("UPDATE artifacts SET quarantine_status = NULL WHERE id = $1")
            .bind(rows[0].1)
            .execute(&pool)
            .await
            .expect("restore status");

        sqlx::query("ALTER TABLE artifacts RENAME TO artifacts_hidden")
            .execute(&pool)
            .await
            .expect("hide table to exercise query failure");
        assert!(
            repo.find_live_rows_by_repo_name_and_versions(
                repo_id,
                "many-versions",
                &["00000257".into()]
            )
            .await
            .is_err(),
            "a query error cannot become absence"
        );
        sqlx::query("ALTER TABLE artifacts_hidden RENAME TO artifacts")
            .execute(&pool)
            .await
            .expect("restore table");
        cleanup_repo(&pool, repo_id).await;
    }

    /// Walking pages of `find_by_name_in_repo` collects every row exactly
    /// once across the entire set. Asserts:
    ///   - cumulative count equals N,
    ///   - no duplicate IDs,
    ///   - the ordering is stable (sorted by version, which is
    ///     zero-padded so lexicographic == numeric).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_by_name_in_repo_paginates_through_all_results() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        seed_artifacts_with_name(&pool, repo_id, "walk", 75).await;

        let r = repo_under_test(&pool).await;
        let mut seen: Vec<Uuid> = Vec::new();
        let mut offset: u64 = 0;
        let limit: u64 = 20;
        loop {
            let page = r
                .find_by_name_in_repo(repo_id, "walk", PageRequest::new(offset, limit))
                .await
                .expect("page fetch");
            if page.items.is_empty() {
                break;
            }
            for a in &page.items {
                seen.push(a.id);
            }
            if (page.items.len() as u64) < limit {
                break;
            }
            offset += page.items.len() as u64;
        }
        assert_eq!(seen.len(), 75, "every row visited exactly once");
        let unique: std::collections::HashSet<Uuid> = seen.iter().copied().collect();
        assert_eq!(unique.len(), 75, "no duplicates across pages");

        cleanup_repo(&pool, repo_id).await;
    }

    /// `PageRequest::new` caps `limit` at the workspace `MAX_LIMIT`
    /// (1 000). Even when a caller asks for 5 000, the materialised
    /// page never exceeds the cap. The repository inherits this
    /// boundary by binding `page.limit` directly.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_by_name_in_repo_max_page_size_capped() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        // Seed enough to hit the cap; 1500 > 1000 = MAX_LIMIT.
        seed_artifacts_with_name(&pool, repo_id, "cap", 1_500).await;

        let r = repo_under_test(&pool).await;
        let page = r
            .find_by_name_in_repo(repo_id, "cap", PageRequest::new(0, 5_000))
            .await
            .expect("page fetch");
        // MAX_LIMIT is 1000; the request was 5000, the page must be ≤ 1000.
        assert!(
            page.items.len() <= 1_000,
            "page size capped at workspace MAX_LIMIT (1000); got {}",
            page.items.len()
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// At `LIMIT_LIST_MAX_ITEMS + 1` rows the adapter truncates to
    /// exactly the cap and flips `truncated`.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_active_for_repo_truncates_at_limit_list_max_items() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        // Seed cap + 1 active artifacts.
        seed_active_artifacts(&pool, repo_id, LIMIT_LIST_MAX_ITEMS as usize + 1).await;

        let r = repo_under_test(&pool).await;
        let list = r
            .list_active_for_repo(repo_id)
            .await
            .expect("list_active_for_repo");
        assert_eq!(list.items.len(), LIMIT_LIST_MAX_ITEMS as usize);
        assert!(list.truncated);

        cleanup_repo(&pool, repo_id).await;
    }

    /// Below the cap, `truncated` stays false. Boundary check on the
    /// over-fetch detection — fetching 2 000 of 2 000 must not surface a
    /// false-positive truncation signal.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_active_for_repo_does_not_truncate_below_cap() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        seed_active_artifacts(&pool, repo_id, 2_000).await;

        let r = repo_under_test(&pool).await;
        let list = r
            .list_active_for_repo(repo_id)
            .await
            .expect("list_active_for_repo");
        assert_eq!(list.items.len(), 2_000);
        assert!(
            !list.truncated,
            "below-cap result must not trip the truncated flag"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// Seed a single artifact with an explicit quarantine status string
    /// and version. Used by the `package_version_status` round-trip
    /// below; the existing helpers don't cover quarantine +
    /// null-version combinations in one shot, and the query exercises
    /// both branches.
    async fn seed_artifact_status(
        pool: &PgPool,
        repo: Uuid,
        name: &str,
        version: Option<&str>,
        status: Option<&str>,
        seed: usize,
    ) {
        let id = Uuid::new_v4();
        let v_path = version.unwrap_or("nover");
        let path = format!("simple/{name}/{name}-{v_path}-{seed:04}.tar.gz");
        let sha256 = deterministic_hex64(seed ^ 0x1247_BEEF_usize);
        sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key,
                   quarantine_status
               ) VALUES (
                   $1, $2, $3, $3, $4, $5,
                   0, $6, 'application/octet-stream', $6,
                   $7
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(name)
        .bind(version)
        .bind(&path)
        .bind(&sha256)
        .bind(status)
        .execute(pool)
        .await
        .expect("seed status artifact");
    }

    /// Round-trip test for [`ArtifactRepository::package_version_status`].
    ///
    /// Seeds artifacts spanning every relevant axis the index-serve
    /// filter cares about:
    ///   - matching `(repository_id, name)` with versions in every
    ///     quarantine status (None → SQL NULL, Quarantined, Released,
    ///     Rejected, ScanIndeterminate),
    ///   - a null-version row that MUST be excluded (the serve filter
    ///     advertises versions; a null-version row has nothing to
    ///     advertise — see the port doc-comment),
    ///   - an artifact under a different `name` in the same repo
    ///     (boundary check on the package filter),
    ///   - an artifact under the same `name` in a different repo
    ///     (boundary check on the repository filter).
    ///
    /// Verifies the adapter returns only the in-scope rows with the
    /// correct `(version, QuarantineStatus)` pairings. `#[serial]` on the
    /// crate-wide `hort_pg_db` key per CLAUDE.md DB-backed test isolation
    /// contract.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_version_status_returns_repo_scoped_pairs_excluding_null_version() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_a = seed_repo(&pool).await;
        let repo_b = seed_repo(&pool).await;

        // repo_a / "leftpad": one row per quarantine status, plus an
        // excluded null-version row.
        seed_artifact_status(&pool, repo_a, "leftpad", Some("1.0.0"), None, 0).await;
        seed_artifact_status(
            &pool,
            repo_a,
            "leftpad",
            Some("1.1.0"),
            Some("quarantined"),
            1,
        )
        .await;
        seed_artifact_status(&pool, repo_a, "leftpad", Some("1.2.0"), Some("released"), 2).await;
        seed_artifact_status(&pool, repo_a, "leftpad", Some("1.3.0"), Some("rejected"), 3).await;
        seed_artifact_status(
            &pool,
            repo_a,
            "leftpad",
            Some("1.4.0"),
            Some("scan_indeterminate"),
            4,
        )
        .await;
        // Null version — MUST be excluded.
        seed_artifact_status(&pool, repo_a, "leftpad", None, Some("released"), 6).await;
        // Different name in the same repo — MUST be excluded.
        seed_artifact_status(
            &pool,
            repo_a,
            "other-pkg",
            Some("1.0.0"),
            Some("released"),
            7,
        )
        .await;
        // Same name, different repo — MUST be excluded.
        seed_artifact_status(&pool, repo_b, "leftpad", Some("2.0.0"), Some("released"), 8).await;

        let r = repo_under_test(&pool).await;
        let triples = r
            .package_version_status(repo_a, "leftpad")
            .await
            .expect("package_version_status");

        // Order is not guaranteed by the adapter — sort before asserting.
        // Drop the third element (`quarantine_until`) for this comparison
        // — the `seed_artifact_status` helper writes the
        // `quarantine_deadline` column to `NULL` regardless of status, so
        // the status round-trip is the right scope for this test.
        // Coverage of `quarantine_until` lives in the `DiscoveryUseCase`
        // tests (`hort-app`).
        let mut got: Vec<(String, QuarantineStatus)> =
            triples.into_iter().map(|(v, s, _)| (v, s)).collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        let want: Vec<(String, QuarantineStatus)> = vec![
            ("1.0.0".to_string(), QuarantineStatus::None),
            ("1.1.0".to_string(), QuarantineStatus::Quarantined),
            ("1.2.0".to_string(), QuarantineStatus::Released),
            ("1.3.0".to_string(), QuarantineStatus::Rejected),
            ("1.4.0".to_string(), QuarantineStatus::ScanIndeterminate),
        ];
        assert_eq!(got, want);

        cleanup_repo(&pool, repo_a).await;
        cleanup_repo(&pool, repo_b).await;
    }

    /// Round-trip for [`ArtifactRepository::package_file_digests`].
    ///
    /// The axes that matter are the ones where it deliberately differs
    /// from `package_version_status`:
    ///   - a **null-version** row is INCLUDED, not excluded — it is a
    ///     file hort holds, and pypi's download path carries no version
    ///     segment at all, so excluding it would drop exactly the rows
    ///     the proxy index serve needs,
    ///   - quarantine status is irrelevant: the question is "does hort
    ///     hold these bytes", which a `rejected` row answers yes to
    ///     (whether it is *served* is the status filter's decision, one
    ///     layer up),
    ///   - and both the name and repository filters still bound it.
    ///
    /// `#[serial]` on the crate-wide `hort_pg_db` key per CLAUDE.md
    /// DB-backed test isolation contract.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_file_digests_returns_every_live_row_including_null_version() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_a = seed_repo(&pool).await;
        let repo_b = seed_repo(&pool).await;

        // Two versioned rows, one rejected, plus a null-version row —
        // all three are files hort holds.
        seed_artifact_status(&pool, repo_a, "leftpad", Some("1.0.0"), None, 10).await;
        seed_artifact_status(
            &pool,
            repo_a,
            "leftpad",
            Some("1.1.0"),
            Some("rejected"),
            11,
        )
        .await;
        seed_artifact_status(&pool, repo_a, "leftpad", None, Some("released"), 12).await;
        // Different name in the same repo — MUST be excluded.
        seed_artifact_status(&pool, repo_a, "other-pkg", Some("1.0.0"), None, 13).await;
        // Same name, different repo — MUST be excluded.
        seed_artifact_status(&pool, repo_b, "leftpad", Some("2.0.0"), None, 14).await;

        let r = repo_under_test(&pool).await;
        let mut got = r
            .package_file_digests(repo_a, "leftpad")
            .await
            .expect("package_file_digests");
        got.sort_by(|a, b| a.0.cmp(&b.0));

        let mut want: Vec<(String, ContentHash)> = vec![
            (
                "simple/leftpad/leftpad-1.0.0-0010.tar.gz".to_string(),
                deterministic_hex64(10_usize ^ 0x1247_BEEF_usize)
                    .parse()
                    .unwrap(),
            ),
            (
                "simple/leftpad/leftpad-1.1.0-0011.tar.gz".to_string(),
                deterministic_hex64(11_usize ^ 0x1247_BEEF_usize)
                    .parse()
                    .unwrap(),
            ),
            (
                "simple/leftpad/leftpad-nover-0012.tar.gz".to_string(),
                deterministic_hex64(12_usize ^ 0x1247_BEEF_usize)
                    .parse()
                    .unwrap(),
            ),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(got, want);

        cleanup_repo(&pool, repo_a).await;
        cleanup_repo(&pool, repo_b).await;
    }

    /// A soft-deleted row is not a file hort serves, so it must not
    /// contribute an advertisement. Pins the `deleted_at IS NULL` half
    /// of the statement (`live_reads_exclude_deleted`'s own subject, one
    /// layer down from its source scan).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_file_digests_excludes_soft_deleted_rows() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        seed_artifact_status(&pool, repo, "leftpad", Some("1.0.0"), None, 20).await;
        sqlx::query("UPDATE artifacts SET deleted_at = now() WHERE repository_id = $1")
            .bind(repo)
            .execute(&pool)
            .await
            .expect("soft-delete the seeded row");

        let r = repo_under_test(&pool).await;
        assert!(r
            .package_file_digests(repo, "leftpad")
            .await
            .expect("package_file_digests")
            .is_empty());

        cleanup_repo(&pool, repo).await;
    }

    /// A never-seen package is an empty vec, not an error — and the
    /// caller reads that as "hort holds none of these files", which
    /// keeps every upstream advertisement verbatim.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_file_digests_unknown_package_returns_empty_vec() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let r = repo_under_test(&pool).await;
        assert!(r
            .package_file_digests(repo, "never-seen-package")
            .await
            .expect("package_file_digests")
            .is_empty());
        cleanup_repo(&pool, repo).await;
    }

    /// Sanity check: a never-seen package returns an empty vec, not an
    /// error. Documents the contract for the `ReleasedOnly` index-mode
    /// cold-start: an empty serve set means "nothing to advertise", not
    /// "lookup failure".
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_version_status_unknown_package_returns_empty_vec() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let r = repo_under_test(&pool).await;
        let triples = r
            .package_version_status(repo, "never-seen-package")
            .await
            .expect("package_version_status");
        assert!(triples.is_empty());
        cleanup_repo(&pool, repo).await;
    }

    /// Seeds one artifact row with an explicit `upstream_published_at`
    /// (vs. [`seed_artifact_status`], which always leaves it NULL) — the
    /// fixture [`package_version_publish_times_precedence`] needs to
    /// exercise both the `Some` and `None` cases.
    async fn seed_artifact_with_publish_time(
        pool: &PgPool,
        repo: Uuid,
        name: &str,
        version: &str,
        upstream_published_at: Option<DateTime<Utc>>,
        seed: usize,
    ) {
        let id = Uuid::new_v4();
        let path = format!("simple/{name}/{name}-{version}-{seed:04}.tar.gz");
        let sha256 = deterministic_hex64(seed ^ 0x5EED_0000_usize);
        sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key,
                   quarantine_status, upstream_published_at
               ) VALUES (
                   $1, $2, $3, $3, $4, $5,
                   0, $6, 'application/octet-stream', $6,
                   'released', $7
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(name)
        .bind(version)
        .bind(&path)
        .bind(&sha256)
        .bind(upstream_published_at)
        .execute(pool)
        .await
        .expect("seed publish-time artifact");
    }

    /// Round-trip test for
    /// [`ArtifactRepository::package_version_publish_times`] — the
    /// timestamp source for the cargo sparse-index `pubtime` field.
    ///
    /// Three versions: one with `upstream_published_at` set (precedence
    /// winner), one with it NULL (falls back to `created_at` at the
    /// use-case layer — this adapter just returns both columns
    /// verbatim), and a third version that is NEVER seeded at all —
    /// proving "never locally ingested" surfaces as row absence, not a
    /// `None`-valued row.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn package_version_publish_times_precedence() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        // Deterministic, microsecond-precision timestamp — TIMESTAMPTZ
        // round-trips at microsecond resolution; `Utc::now()` raw carries
        // nanosecond precision and can fail equality after round-trip.
        let upstream_ts: DateTime<Utc> = "2026-01-15T09:20:00Z".parse().unwrap();
        seed_artifact_with_publish_time(&pool, repo, "leftpad", "1.0.0", Some(upstream_ts), 0)
            .await;
        seed_artifact_with_publish_time(&pool, repo, "leftpad", "1.1.0", None, 1).await;
        // "1.2.0" is deliberately never seeded — never-ingested.

        let r = repo_under_test(&pool).await;
        let mut rows = r
            .package_version_publish_times(repo, "leftpad")
            .await
            .expect("package_version_publish_times");
        rows.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(rows.len(), 2, "only the two seeded versions have rows");
        assert_eq!(rows[0].0, "1.0.0");
        assert_eq!(
            rows[0].2,
            Some(upstream_ts),
            "upstream_published_at round-trips verbatim"
        );
        assert_eq!(rows[1].0, "1.1.0");
        assert_eq!(
            rows[1].2, None,
            "NULL upstream_published_at round-trips as None"
        );
        assert!(
            rows.iter()
                .all(|(_, created_at, _)| *created_at <= Utc::now()),
            "created_at is always populated (NOT NULL column)"
        );
        assert!(
            rows.iter().all(|(v, ..)| v != "1.2.0"),
            "a never-ingested version produces no row at all"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `upstream_published_at` round-trips through the
    /// `bind_artifact_params` write path and the `SELECT_COLS` +
    /// `ArtifactRow` read path. Two artifacts in one serial test: one
    /// with a known `Some(timestamp)`, one with `None`. The field is
    /// nullable (absent ⇒ "no upstream-published-at known"), so the
    /// `None` round-trip is load-bearing — a future migration that
    /// drifted to `NOT NULL` (or a bind that silently substituted a
    /// default) would fail this test.
    ///
    /// The clock-skew clamp lives in the application layer
    /// (`min(published, ingested)`), NOT here — the adapter stores the
    /// untrusted value verbatim for audit.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn artifact_upstream_published_at_round_trips() {
        use crate::event_store::PgEventStore;
        use hort_domain::entities::artifact::Artifact;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;

        // Construct an event store so we can mint a unit-of-work for
        // the `save_in_tx` write path. The startup checks pass against
        // the freshly-migrated test DB.
        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        // A deterministic, microsecond-precision timestamp — TIMESTAMPTZ
        // round-trips at microsecond resolution; using `Utc::now()` raw
        // can fail equality by sub-microsecond loss on some platforms.
        let upstream_ts: DateTime<Utc> = "2025-04-01T12:34:56Z".parse().unwrap();

        // ---- Some(ts) round-trip ----
        let id_some = Uuid::new_v4();
        let sha_some = deterministic_hex64(0x1234_5678);
        let artifact_some = Artifact {
            id: id_some,
            repository_id: repo_id,
            name: "with-upstream".into(),
            name_as_published: "with-upstream".into(),
            version: Some("1.0.0".into()),
            path: format!("with-upstream/1.0.0/{id_some}.tar.gz"),
            size_bytes: 0,
            sha256_checksum: sha_some.parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: Some(upstream_ts),
            uploaded_by: None,
            created_at: upstream_ts,
            updated_at: upstream_ts,
        };
        let mut uow = event_store
            .begin_unit_of_work()
            .await
            .expect("begin uow (some)");
        repo.save_in_tx(&mut uow, &artifact_some)
            .await
            .expect("save_in_tx (some)");
        uow.commit().await.expect("commit (some)");

        let read_some = repo.find_by_id(id_some).await.expect("find_by_id (some)");
        assert_eq!(
            read_some.upstream_published_at,
            Some(upstream_ts),
            "Some(ts) must round-trip verbatim"
        );

        // ---- None round-trip ----
        let id_none = Uuid::new_v4();
        let sha_none = deterministic_hex64(0x8765_4321);
        let artifact_none = Artifact {
            id: id_none,
            repository_id: repo_id,
            name: "no-upstream".into(),
            name_as_published: "no-upstream".into(),
            version: Some("1.0.0".into()),
            path: format!("no-upstream/1.0.0/{id_none}.tar.gz"),
            size_bytes: 0,
            sha256_checksum: sha_none.parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: upstream_ts,
            updated_at: upstream_ts,
        };
        let mut uow = event_store
            .begin_unit_of_work()
            .await
            .expect("begin uow (none)");
        repo.save_in_tx(&mut uow, &artifact_none)
            .await
            .expect("save_in_tx (none)");
        uow.commit().await.expect("commit (none)");

        let read_none = repo.find_by_id(id_none).await.expect("find_by_id (none)");
        assert_eq!(
            read_none.upstream_published_at, None,
            "None must round-trip — the column is nullable and the bind \
             must not silently substitute a default"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// issue #90 — `save_verdict_status_in_tx` must write ONLY
    /// `quarantine_status` + `updated_at`, never the full row: a verdict
    /// commit (scan / provenance) built from a snapshot loaded before a
    /// concurrent transition landed must not clobber that transition's
    /// columns — most critically `quarantine_window_start`, the
    /// quarantine anchor. Pins the real Postgres UPDATE against every
    /// other artifact column, not just the anchor.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_status_in_tx_does_not_clobber_other_columns() {
        use crate::event_store::PgEventStore;
        use hort_domain::entities::artifact::Artifact;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        // Seed a full row via the ordinary full-row write path — as if
        // ingest had committed it, already carrying a quarantine anchor
        // (simulating the concurrent quarantine transition having
        // already landed by the time the verdict commit below runs).
        let id = Uuid::new_v4();
        let sha256 = deterministic_hex64(0xFEED_0090);
        let anchor: DateTime<Utc> = "2025-06-01T00:00:00Z".parse().unwrap();
        let original_updated_at: DateTime<Utc> = "2025-06-01T00:00:00Z".parse().unwrap();
        let artifact = Artifact {
            id,
            repository_id: repo_id,
            name: "verdict-pkg".into(),
            name_as_published: "verdict-pkg".into(),
            version: Some("1.0.0".into()),
            path: format!("verdict-pkg/1.0.0/{id}.tar.gz"),
            size_bytes: 1234,
            sha256_checksum: sha256.parse().unwrap(),
            sha1_checksum: Some("a".repeat(40)),
            md5_checksum: Some("b".repeat(32)),
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::Quarantined,
            rejection_reason: None,
            quarantine_window_start: Some(anchor),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: original_updated_at,
            updated_at: original_updated_at,
        };
        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_in_tx(&mut uow, &artifact)
            .await
            .expect("save_in_tx (seed)");
        uow.commit().await.expect("commit (seed)");

        // The verdict commit: column-scoped write, deciding Rejected.
        // Deliberately does NOT thread `quarantine_window_start` — that's
        // the whole point of the method under test.
        let verdict_updated_at: DateTime<Utc> = "2025-06-01T01:00:00Z".parse().unwrap();
        let mut uow = event_store
            .begin_unit_of_work()
            .await
            .expect("begin uow (verdict)");
        repo.save_verdict_status_in_tx(
            &mut uow,
            id,
            QuarantineStatus::Rejected,
            verdict_updated_at,
            // Prior status == what the seed row holds, so the #108
            // conditional predicate matches and the write proceeds.
            QuarantineStatus::Quarantined,
        )
        .await
        .expect("save_verdict_status_in_tx");
        uow.commit().await.expect("commit (verdict)");

        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Rejected,
            "the verdict's own status change must land"
        );
        assert_eq!(
            saved.updated_at, verdict_updated_at,
            "updated_at must reflect the verdict commit"
        );
        assert_eq!(
            saved.quarantine_window_start,
            Some(anchor),
            "the anchor must survive — a column-scoped verdict commit must not clobber it"
        );
        // Every other column, unrelated to the verdict, must also be
        // untouched — a regression to a full-row UPSERT would clobber
        // these too since the caller of a real verdict commit typically
        // holds a stale in-memory snapshot for them.
        assert_eq!(saved.name, artifact.name);
        assert_eq!(saved.version, artifact.version);
        assert_eq!(saved.path, artifact.path);
        assert_eq!(saved.size_bytes, artifact.size_bytes);
        assert_eq!(saved.sha256_checksum, artifact.sha256_checksum);
        assert_eq!(saved.sha1_checksum, artifact.sha1_checksum);
        assert_eq!(saved.md5_checksum, artifact.md5_checksum);

        cleanup_repo(&pool, repo_id).await;
    }

    /// issue #90 — `save_verdict_status_in_tx` errors `NotFound` rather
    /// than silently no-op-ing when the artifact row does not exist (a
    /// verdict can only ever apply to an already-ingested artifact; a
    /// missing row is an invariant violation, not a benign skip).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_status_in_tx_errors_not_found_on_missing_row() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        let err = repo
            .save_verdict_status_in_tx(
                &mut uow,
                Uuid::new_v4(),
                QuarantineStatus::Rejected,
                Utc::now(),
                QuarantineStatus::Quarantined,
            )
            .await
            .expect_err("missing row must error, not silently no-op");
        assert!(
            matches!(err, DomainError::NotFound { .. }),
            "an ABSENT id must stay NotFound — issue #108 added a Conflict arm for a \
             PRESENT row whose status moved, and the two must not collapse; got {err:?}"
        );
    }

    /// Seed one artifact row at `status` and return its id. Shared by the
    /// #108 conditional-UPDATE tests below.
    #[cfg(test)]
    async fn seed_artifact_at_status(
        pool: &PgPool,
        repo_id: Uuid,
        seed: usize,
        status: QuarantineStatus,
    ) -> (Uuid, DateTime<Utc>) {
        use crate::event_store::PgEventStore;
        use hort_domain::entities::artifact::Artifact;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(pool).await;
        let id = Uuid::new_v4();
        let anchor: DateTime<Utc> = "2025-06-01T00:00:00Z".parse().unwrap();
        let artifact = Artifact {
            id,
            repository_id: repo_id,
            name: "cond-pkg".into(),
            name_as_published: "cond-pkg".into(),
            version: Some("1.0.0".into()),
            path: format!("cond-pkg/1.0.0/{id}.tar.gz"),
            size_bytes: 42,
            sha256_checksum: deterministic_hex64(seed).parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: status,
            rejection_reason: None,
            quarantine_window_start: Some(anchor),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: anchor,
            updated_at: anchor,
        };
        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_in_tx(&mut uow, &artifact)
            .await
            .expect("save_in_tx (seed)");
        uow.commit().await.expect("commit (seed)");
        (id, anchor)
    }

    /// issue #108 H2b — the conditional UPDATE must REFUSE a write whose
    /// `prior_status` no longer matches the persisted row, and must
    /// report that as `Conflict`, NOT `NotFound` (the row is present) and
    /// certainly not by overwriting. This is the projection-layer backstop
    /// behind the event-store OCC: it fires even when the append itself
    /// did not conflict.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_status_in_tx_conflicts_when_prior_status_changed() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        // Persisted row is `Rejected` (as if a scan verdict just landed).
        let (id, _anchor) =
            seed_artifact_at_status(&pool, repo_id, 0xFEED_0108, QuarantineStatus::Rejected).await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        // A stale verdict that LOADED `Quarantined` tries to write.
        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        let err = repo
            .save_verdict_status_in_tx(
                &mut uow,
                id,
                QuarantineStatus::Released,
                Utc::now(),
                QuarantineStatus::Quarantined,
            )
            .await
            .expect_err("a changed prior status must refuse the write");
        drop(uow);

        assert!(
            matches!(err, DomainError::Conflict(_)),
            "a PRESENT row whose status moved must be Conflict, not NotFound — the split is \
             the whole point of the CTE; got {err:?}"
        );
        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Rejected,
            "the persisted status must be left exactly as the concurrent writer left it"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// issue #108 H2b — `QuarantineStatus::None` is stored as SQL `NULL`,
    /// and `NULL = NULL` is `NULL` (never true), so the predicate MUST use
    /// `IS NOT DISTINCT FROM`. A plain `=` would make every
    /// `None`-prior-status verdict spuriously `Conflict`. Pins that the
    /// NULL-prior case MATCHES and the write lands.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_status_in_tx_matches_null_prior_status() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        // Persisted row is `None` → the column is SQL NULL.
        let (id, _anchor) =
            seed_artifact_at_status(&pool, repo_id, 0xFEED_0109, QuarantineStatus::None).await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_verdict_status_in_tx(
            &mut uow,
            id,
            QuarantineStatus::Rejected,
            Utc::now(),
            QuarantineStatus::None,
        )
        .await
        .expect("a NULL prior status must MATCH via IS NOT DISTINCT FROM, not spuriously conflict");
        uow.commit().await.expect("commit");

        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);

        cleanup_repo(&pool, repo_id).await;
    }

    /// Seed a row at `status` whose stored anchor is NULL — the shape a
    /// verdict that stamped an anchor on the entity left behind when only
    /// its status reached the row.
    async fn seed_anchorless_artifact_at_status(
        pool: &PgPool,
        repo_id: Uuid,
        seed: usize,
        status: QuarantineStatus,
    ) -> Uuid {
        let (id, _anchor) = seed_artifact_at_status(pool, repo_id, seed, status).await;
        sqlx::query("UPDATE artifacts SET quarantine_window_start = NULL WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .expect("clear the seeded anchor");
        id
    }

    /// A verdict that stamps an anchor on an artifact whose row has none
    /// persists it. This is the `scan_indeterminate -> Quarantined`
    /// supersede for an artifact that reached `scan_indeterminate` from
    /// `None`: before the fill, the status landed and the anchor did not,
    /// and the row was held with no window any reader could measure.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_in_tx_fills_a_null_anchor() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let id = seed_anchorless_artifact_at_status(
            &pool,
            repo_id,
            0xFEED_0488,
            QuarantineStatus::ScanIndeterminate,
        )
        .await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        let stamped: DateTime<Utc> = "2025-07-01T00:00:00Z".parse().unwrap();
        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_verdict_in_tx(
            &mut uow,
            id,
            QuarantineStatus::Quarantined,
            Utc::now(),
            QuarantineStatus::ScanIndeterminate,
            Some(stamped),
        )
        .await
        .expect("save_verdict_in_tx");
        uow.commit().await.expect("commit");

        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(
            saved.quarantine_window_start,
            Some(stamped),
            "a row with no anchor must receive the one the verdict stamped"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// The fill never replaces: a row that already carries an anchor keeps
    /// it even when the verdict's snapshot holds a different one. The
    /// snapshot was loaded before the verdict's slow round trip, so a
    /// different value in it is exactly the stale column the scoped write
    /// exists not to write back.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_in_tx_keeps_a_present_anchor_over_a_different_snapshot_value() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let (id, stored) =
            seed_artifact_at_status(&pool, repo_id, 0xFEED_0489, QuarantineStatus::Quarantined)
                .await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        let snapshot_anchor: DateTime<Utc> = "2024-01-01T00:00:00Z".parse().unwrap();
        assert_ne!(
            snapshot_anchor, stored,
            "the two anchors must differ to show anything"
        );
        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_verdict_in_tx(
            &mut uow,
            id,
            QuarantineStatus::Rejected,
            Utc::now(),
            QuarantineStatus::Quarantined,
            Some(snapshot_anchor),
        )
        .await
        .expect("save_verdict_in_tx");
        uow.commit().await.expect("commit");

        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(
            saved.quarantine_window_start,
            Some(stored),
            "a present anchor must survive a verdict whose snapshot holds another"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// With nothing to fill, a NULL anchor stays NULL: a verdict on an
    /// artifact that holds no window (a permissive-mode `None -> Rejected`)
    /// must not acquire one by way of the fill.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn save_verdict_in_tx_without_an_anchor_leaves_a_null_anchor_null() {
        use crate::event_store::PgEventStore;

        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let id =
            seed_anchorless_artifact_at_status(&pool, repo_id, 0xFEED_048A, QuarantineStatus::None)
                .await;

        let event_store = PgEventStore::new(pool.clone())
            .await
            .expect("PgEventStore::new");
        let repo = repo_under_test(&pool).await;

        let mut uow = event_store.begin_unit_of_work().await.expect("begin uow");
        repo.save_verdict_in_tx(
            &mut uow,
            id,
            QuarantineStatus::Rejected,
            Utc::now(),
            QuarantineStatus::None,
            None,
        )
        .await
        .expect("save_verdict_in_tx");
        uow.commit().await.expect("commit");

        let saved = repo.find_by_id(id).await.expect("find_by_id");
        assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(saved.quarantine_window_start, None);

        cleanup_repo(&pool, repo_id).await;
    }

    // ---------------------------------------------------------------------
    // find_pypi_wheels_without_kind PG SQL pin
    // ---------------------------------------------------------------------

    /// Seed a single artifact with a specific `path` and optional
    /// `wheel_metadata` ContentReference row for the
    /// `find_pypi_wheels_without_kind` integration tests below. Returns
    /// the artifact's id so the test can correlate the candidate set
    /// against expectations.
    ///
    /// Mirrors `seed_artifact_status`'s direct-insert shape — the test
    /// is asserting the SQL JOIN, not the lifecycle path, so a bare
    /// INSERT keeps the setup minimal and deterministic.
    async fn seed_artifact_at_path(pool: &PgPool, repo: Uuid, path: &str, seed: usize) -> Uuid {
        let id = Uuid::new_v4();
        let sha256 = deterministic_hex64(seed ^ 0xCAFE_BABE_usize);
        sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key
               ) VALUES (
                   $1, $2, 'wbf-pkg', 'wbf-pkg', $3, $4,
                   0, $5, 'application/octet-stream', $5
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(format!("v{seed:08}"))
        .bind(path)
        .bind(&sha256)
        .execute(pool)
        .await
        .expect("seed artifact at path");
        id
    }

    /// Insert a `wheel_metadata` ContentReference row pointing the given
    /// source artifact at an arbitrary (well-formed) content hash —
    /// used to model "this wheel has been backfilled / freshly ingested
    /// already, so the candidacy query MUST exclude it."
    async fn seed_wheel_metadata_ref(
        pool: &PgPool,
        repo_id: Uuid,
        source_artifact_id: Uuid,
        seed: usize,
    ) {
        let target_hash = deterministic_hex64(seed ^ 0xDEAD_BEEF_usize);
        sqlx::query(
            r#"INSERT INTO content_references (
                   repository_id, source_artifact_id, target_content_hash,
                   kind, metadata, recorded_at
               ) VALUES (
                   $1, $2, $3, 'wheel_metadata', '{}'::jsonb, now()
               )"#,
        )
        .bind(repo_id)
        .bind(source_artifact_id)
        .bind(&target_hash)
        .execute(pool)
        .await
        .expect("seed wheel_metadata content_reference");
    }

    /// Insert a `content_references` row of an arbitrary `kind` pointing
    /// the given source artifact at an arbitrary (well-formed) content
    /// hash. Generalises [`seed_wheel_metadata_ref`] (fixed at
    /// `kind = 'wheel_metadata'`) so the skip-marker exclusion tests can
    /// seed `'wheel_metadata_skipped'` / `'oci_membership_skipped'` rows
    /// without a bespoke helper per marker kind.
    async fn seed_content_reference(
        pool: &PgPool,
        repo_id: Uuid,
        source_artifact_id: Uuid,
        kind: &str,
        seed: usize,
    ) {
        let target_hash = deterministic_hex64(seed ^ 0xB16B_00B5_usize);
        sqlx::query(
            r#"INSERT INTO content_references (
                   repository_id, source_artifact_id, target_content_hash,
                   kind, metadata, recorded_at
               ) VALUES (
                   $1, $2, $3, $4, '{}'::jsonb, now()
               )"#,
        )
        .bind(repo_id)
        .bind(source_artifact_id)
        .bind(&target_hash)
        .bind(kind)
        .execute(pool)
        .await
        .expect("seed content_reference");
    }

    /// Empty result on a repo with no wheels at all. Pins the cold-start
    /// no-op (the simplest contract the handler relies on: an empty
    /// candidate set yields summary all-zero).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_pypi_wheels_without_kind_returns_empty_when_no_wheels_exist() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let r = repo_under_test(&pool).await;
        let got = r
            .find_pypi_wheels_without_kind("wheel_metadata", 100, None, None)
            .await
            .expect("query");
        assert!(got.is_empty(), "no wheels seeded → empty candidate set");
        cleanup_repo(&pool, repo).await;
    }

    /// Mixed seed: two wheels without a `wheel_metadata` row
    /// (candidates), one wheel with a row (NOT a candidate — the NOT
    /// EXISTS predicate prunes it), one sdist (path filter excludes it).
    /// The query MUST return exactly the two un-backfilled wheels.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_pypi_wheels_without_kind_excludes_wheels_with_ref_and_sdists() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        // Two wheels with no wheel_metadata row — candidates.
        let wheel_a =
            seed_artifact_at_path(&pool, repo, "files/wbf_pkg-1.0.0-py3-none-any.whl", 100).await;
        let wheel_b =
            seed_artifact_at_path(&pool, repo, "files/wbf_pkg-1.1.0-py3-none-any.whl", 101).await;

        // One wheel WITH a wheel_metadata row — NOT a candidate.
        let wheel_c =
            seed_artifact_at_path(&pool, repo, "files/wbf_pkg-1.2.0-py3-none-any.whl", 102).await;
        seed_wheel_metadata_ref(&pool, repo, wheel_c, 102).await;

        // One sdist — path filter excludes regardless of content_references.
        let _sdist = seed_artifact_at_path(&pool, repo, "files/wbf_pkg-1.0.0.tar.gz", 103).await;

        let r = repo_under_test(&pool).await;
        let got = r
            .find_pypi_wheels_without_kind("wheel_metadata", 100, None, None)
            .await
            .expect("query");

        let got_ids: std::collections::HashSet<Uuid> = got.iter().map(|a| a.id).collect();
        let want_ids: std::collections::HashSet<Uuid> = [wheel_a, wheel_b].into_iter().collect();
        assert_eq!(
            got_ids, want_ids,
            "candidate set MUST be exactly the un-backfilled wheels: {got_ids:?} vs want {want_ids:?}"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `limit` is honoured. Seed 5 candidate wheels, ask for 3; the
    /// adapter MUST return exactly 3 rows (the OFFSET-less LIMIT shape
    /// — no slow walk through the candidate set). Stable ordering is
    /// implicit via `ORDER BY id`; the test does not assert WHICH 3
    /// (the production handler does not care; it re-derives the next
    /// batch on the next invocation).
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_pypi_wheels_without_kind_honours_limit() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        for seed in 200..205 {
            let _ =
                seed_artifact_at_path(&pool, repo, &format!("files/limit-{seed}.whl"), seed).await;
        }

        let r = repo_under_test(&pool).await;
        let got = r
            .find_pypi_wheels_without_kind("wheel_metadata", 3, None, None)
            .await
            .expect("query");
        assert_eq!(got.len(), 3, "LIMIT 3 must yield exactly 3 candidates");

        cleanup_repo(&pool, repo).await;
    }

    // ---------------------------------------------------------------------
    // find_oci_image_manifests_without_kind PG SQL pin
    // ---------------------------------------------------------------------

    /// Seed an `artifact_metadata` row carrying `oci_media_type` in its
    /// JSONB `metadata` column, for the media-type-discrimination tests
    /// below. Mirrors the shape `hort-http-oci`'s manifest write path
    /// stores it in.
    async fn seed_oci_media_type(pool: &PgPool, artifact_id: Uuid, media_type: &str) {
        sqlx::query(
            r#"INSERT INTO artifact_metadata (artifact_id, format, metadata)
               VALUES ($1, 'oci', jsonb_build_object('oci_media_type', $2::text))"#,
        )
        .bind(artifact_id)
        .bind(media_type)
        .execute(pool)
        .await
        .expect("seed artifact_metadata oci_media_type");
    }

    /// Insert an `oci_config` ContentReference row pointing the given
    /// source artifact at an arbitrary content hash — models "this
    /// manifest has already been repaired."
    async fn seed_oci_config_ref(
        pool: &PgPool,
        repo_id: Uuid,
        source_artifact_id: Uuid,
        seed: usize,
    ) {
        let target_hash = deterministic_hex64(seed ^ 0xFACE_FEED_usize);
        sqlx::query(
            r#"INSERT INTO content_references (
                   repository_id, source_artifact_id, target_content_hash,
                   kind, metadata, recorded_at
               ) VALUES (
                   $1, $2, $3, 'oci_config', '{}'::jsonb, now()
               )"#,
        )
        .bind(repo_id)
        .bind(source_artifact_id)
        .bind(&target_hash)
        .execute(pool)
        .await
        .expect("seed oci_config content_reference");
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_returns_empty_when_no_manifests_exist() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let r = repo_under_test(&pool).await;
        let got = r
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query");
        assert!(got.is_empty(), "no manifests seeded → empty candidate set");
        cleanup_repo(&pool, repo).await;
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_selects_scoped_and_legacy_paths() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        let legacy = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:aaaa000000000000000000000000000000000000000000000000000000000000",
            403,
        )
        .await;
        let scoped = seed_artifact_at_path(
            &pool, repo,
            "manifests/library/nginx/sha256:bbbb000000000000000000000000000000000000000000000000000000000000",
            404,
        ).await;
        let got = repo_under_test(&pool)
            .await
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query");
        let ids: std::collections::HashSet<Uuid> = got.into_iter().map(|a| a.id).collect();
        assert!(ids.contains(&legacy));
        assert!(ids.contains(&scoped));
        cleanup_repo(&pool, repo).await;
    }

    /// Mixed seed: an un-backfilled image manifest (candidate), a manifest
    /// that already has an `oci_config` row (NOT a candidate — NOT EXISTS
    /// prunes it), and a blob row under `blobs/sha256:…` (path filter
    /// excludes it regardless of content_references). The query MUST
    /// return exactly the one un-backfilled image manifest.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_excludes_repaired_and_blobs() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        let candidate = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:aaaa000000000000000000000000000000000000000000000000000000000000",
            400,
        )
        .await;
        seed_oci_media_type(
            &pool,
            candidate,
            "application/vnd.oci.image.manifest.v1+json",
        )
        .await;

        let repaired = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:bbbb000000000000000000000000000000000000000000000000000000000000",
            401,
        )
        .await;
        seed_oci_media_type(
            &pool,
            repaired,
            "application/vnd.oci.image.manifest.v1+json",
        )
        .await;
        seed_oci_config_ref(&pool, repo, repaired, 401).await;

        let _blob = seed_artifact_at_path(
            &pool,
            repo,
            "blobs/sha256:cccc000000000000000000000000000000000000000000000000000000000000",
            402,
        )
        .await;

        let r = repo_under_test(&pool).await;
        let got = r
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query");
        let got_ids: std::collections::HashSet<Uuid> = got.iter().map(|a| a.id).collect();
        assert_eq!(
            got_ids,
            [candidate].into_iter().collect(),
            "candidate set MUST be exactly the un-repaired image manifest: {got_ids:?}"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// An image index (`oci_media_type` = the index or manifest-list
    /// media type) MUST NEVER be returned — it legitimately has no
    /// `config`/`layers` edges (it carries `oci_index_member` children
    /// instead), so it would otherwise always match NOT EXISTS
    /// `oci_config` despite having nothing to repair.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_excludes_indexes() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        let index_artifact = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:dddd000000000000000000000000000000000000000000000000000000000000",
            410,
        )
        .await;
        seed_oci_media_type(
            &pool,
            index_artifact,
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
        )
        .await;

        let docker_list_artifact = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:eeee000000000000000000000000000000000000000000000000000000000000",
            411,
        )
        .await;
        seed_oci_media_type(
            &pool,
            docker_list_artifact,
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
        )
        .await;

        let r = repo_under_test(&pool).await;
        let got = r
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query");
        assert!(
            got.is_empty(),
            "both index-shaped manifests must be excluded, got {got:?}"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// A manifest row with NO `artifact_metadata` row at all (the
    /// pre-metadata-migration shape this backfill exists for) is treated
    /// as an image manifest — mirroring `resolve_media_type`'s own
    /// fallback to the single-image default — and MUST be returned.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_includes_rows_with_no_metadata_row() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        let legacy = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:ffff000000000000000000000000000000000000000000000000000000000000",
            420,
        )
        .await;
        // Deliberately no `seed_oci_media_type` call — models a row that
        // predates the metadata-write path entirely.

        let r = repo_under_test(&pool).await;
        let got = r
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query");
        let got_ids: std::collections::HashSet<Uuid> = got.iter().map(|a| a.id).collect();
        assert_eq!(
            got_ids,
            [legacy].into_iter().collect(),
            "a manifest with no artifact_metadata row must be treated as an image manifest"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `limit` is honoured — mirrors `find_pypi_wheels_without_kind_honours_limit`.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_honours_limit() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        for seed in 430..435 {
            let hex = deterministic_hex64(seed);
            let _ =
                seed_artifact_at_path(&pool, repo, &format!("manifests/sha256:{hex}"), seed).await;
        }

        let r = repo_under_test(&pool).await;
        let got = r
            .find_oci_image_manifests_without_kind("oci_config", 3, None, None)
            .await
            .expect("query");
        assert_eq!(got.len(), 3, "LIMIT 3 must yield exactly 3 candidates");

        cleanup_repo(&pool, repo).await;
    }

    /// `after` keyset cursor for the OCI candidacy query — mirrors
    /// `find_pypi_wheels_without_kind_after_cursor_excludes_lower_ids`.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_after_cursor_excludes_lower_ids() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        for seed in 520..525 {
            let hex = deterministic_hex64(seed);
            let _ =
                seed_artifact_at_path(&pool, repo, &format!("manifests/sha256:{hex}"), seed).await;
        }

        let r = repo_under_test(&pool).await;
        let page1 = r
            .find_oci_image_manifests_without_kind("oci_config", 3, None, None)
            .await
            .expect("page 1 query");
        assert_eq!(page1.len(), 3, "first page honours LIMIT 3");
        let cursor = page1.iter().map(|a| a.id).max();

        let page2 = r
            .find_oci_image_manifests_without_kind("oci_config", 3, cursor, None)
            .await
            .expect("page 2 query");
        assert_eq!(page2.len(), 2, "second page drains the remaining 2");

        let page1_ids: std::collections::HashSet<Uuid> = page1.iter().map(|a| a.id).collect();
        let page2_ids: std::collections::HashSet<Uuid> = page2.iter().map(|a| a.id).collect();
        assert!(
            page1_ids.is_disjoint(&page2_ids),
            "the cursor MUST NOT re-return a row from the prior page"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `skip_marker_kind` for the OCI candidacy query — mirrors
    /// `find_pypi_wheels_without_kind_skip_marker_kind_excludes_marked_rows`.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_oci_image_manifests_without_kind_skip_marker_kind_excludes_marked_rows() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        let marked = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:1111000000000000000000000000000000000000000000000000000000000000",
            530,
        )
        .await;
        seed_content_reference(&pool, repo, marked, "oci_membership_skipped", 530).await;

        let unmarked = seed_artifact_at_path(
            &pool,
            repo,
            "manifests/sha256:2222000000000000000000000000000000000000000000000000000000000000",
            531,
        )
        .await;

        let r = repo_under_test(&pool).await;

        let excluding = r
            .find_oci_image_manifests_without_kind(
                "oci_config",
                100,
                None,
                Some("oci_membership_skipped"),
            )
            .await
            .expect("query with marker exclusion");
        let excluding_ids: std::collections::HashSet<Uuid> =
            excluding.iter().map(|a| a.id).collect();
        assert_eq!(
            excluding_ids,
            [unmarked].into_iter().collect(),
            "the marked row must be excluded when skip_marker_kind is Some"
        );

        let ignoring = r
            .find_oci_image_manifests_without_kind("oci_config", 100, None, None)
            .await
            .expect("query with marker exclusion lifted");
        let ignoring_ids: std::collections::HashSet<Uuid> = ignoring.iter().map(|a| a.id).collect();
        assert_eq!(
            ignoring_ids,
            [marked, unmarked].into_iter().collect(),
            "ignore_skip_markers (skip_marker_kind = None) re-surfaces the marked row"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `after` keyset cursor: seed 5 candidates, page through with a
    /// LIMIT smaller than the total, and confirm the cursor excludes
    /// every row already returned — the in-run keyset advance a single
    /// task run relies on to walk past a full page of skips without
    /// re-reading it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_pypi_wheels_without_kind_after_cursor_excludes_lower_ids() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;
        for seed in 500..505 {
            let _ =
                seed_artifact_at_path(&pool, repo, &format!("files/cursor-{seed}.whl"), seed).await;
        }

        let r = repo_under_test(&pool).await;
        let page1 = r
            .find_pypi_wheels_without_kind("wheel_metadata", 3, None, None)
            .await
            .expect("page 1 query");
        assert_eq!(page1.len(), 3, "first page honours LIMIT 3");
        let cursor = page1.iter().map(|a| a.id).max();

        let page2 = r
            .find_pypi_wheels_without_kind("wheel_metadata", 3, cursor, None)
            .await
            .expect("page 2 query");
        assert_eq!(page2.len(), 2, "second page drains the remaining 2");

        let page1_ids: std::collections::HashSet<Uuid> = page1.iter().map(|a| a.id).collect();
        let page2_ids: std::collections::HashSet<Uuid> = page2.iter().map(|a| a.id).collect();
        assert!(
            page1_ids.is_disjoint(&page2_ids),
            "the cursor MUST NOT re-return a row from the prior page"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// `skip_marker_kind`: a row carrying the marker kind is excluded
    /// when the marker kind is passed as `Some(..)`, and re-surfaces
    /// when the caller passes `None` (the operator's
    /// `ignore_skip_markers: true`) — the durable structural-skip
    /// exclusion and its explicit override.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_pypi_wheels_without_kind_skip_marker_kind_excludes_marked_rows() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo = seed_repo(&pool).await;

        let marked =
            seed_artifact_at_path(&pool, repo, "files/skip-marked-1.0.0-py3-none-any.whl", 510)
                .await;
        // Seeded under a distinct kind literal — the marker row, not the
        // `wheel_metadata` "already processed" row.
        seed_content_reference(&pool, repo, marked, "wheel_metadata_skipped", 510).await;

        let unmarked = seed_artifact_at_path(
            &pool,
            repo,
            "files/skip-unmarked-1.0.0-py3-none-any.whl",
            511,
        )
        .await;

        let r = repo_under_test(&pool).await;

        let excluding = r
            .find_pypi_wheels_without_kind(
                "wheel_metadata",
                100,
                None,
                Some("wheel_metadata_skipped"),
            )
            .await
            .expect("query with marker exclusion");
        let excluding_ids: std::collections::HashSet<Uuid> =
            excluding.iter().map(|a| a.id).collect();
        assert_eq!(
            excluding_ids,
            [unmarked].into_iter().collect(),
            "the marked row must be excluded when skip_marker_kind is Some"
        );

        let ignoring = r
            .find_pypi_wheels_without_kind("wheel_metadata", 100, None, None)
            .await
            .expect("query with marker exclusion lifted");
        let ignoring_ids: std::collections::HashSet<Uuid> = ignoring.iter().map(|a| a.id).collect();
        assert_eq!(
            ignoring_ids,
            [marked, unmarked].into_iter().collect(),
            "ignore_skip_markers (skip_marker_kind = None) re-surfaces the marked row"
        );

        cleanup_repo(&pool, repo).await;
    }

    /// The registration-collision probe folds `-`/`_` on BOTH
    /// sides (the probe key is pre-folded by `cargo_collision_key`; the
    /// stored name is folded in SQL via `replace(name, '_', '-')`), so a
    /// stored `foo-bar` is found by a would-be `foo_bar` publish's key and
    /// vice versa. A non-colliding key misses.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn find_canonical_name_by_collision_key_folds_both_separators() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let r = repo_under_test(&pool).await;

        // Stored HYPHEN form is found by the folded key.
        let repo1 = seed_repo(&pool).await;
        seed_artifacts_with_name(&pool, repo1, "foo-bar", 1).await;
        assert_eq!(
            r.find_canonical_name_by_collision_key(repo1, "foo-bar")
                .await
                .expect("probe"),
            Some("foo-bar".to_string()),
            "stored foo-bar is found by the foo_bar publish's folded key"
        );
        // A non-colliding key misses.
        assert_eq!(
            r.find_canonical_name_by_collision_key(repo1, "baz-qux")
                .await
                .expect("probe"),
            None,
            "a non-colliding key returns None"
        );
        cleanup_repo(&pool, repo1).await;

        // Stored UNDERSCORE form also folds to the key — the SQL `replace`
        // runs on the stored name, not only the probe key.
        let repo2 = seed_repo(&pool).await;
        seed_artifacts_with_name(&pool, repo2, "foo_bar", 1).await;
        assert_eq!(
            r.find_canonical_name_by_collision_key(repo2, "foo-bar")
                .await
                .expect("probe"),
            Some("foo_bar".to_string()),
            "a stored foo_bar folds to foo-bar and is found"
        );
        cleanup_repo(&pool, repo2).await;
    }

    // ---------------------------------------------------------------------
    // list_active_for_policy — ADR 0041 Item 2 (tighten-direction population)
    // ---------------------------------------------------------------------

    /// Seed a non-archived **global** scan policy projection so
    /// `list_active_for_policy`'s shadowing rule resolves every
    /// repo not shadowed by a repo-scoped policy. Returns the policy id.
    async fn seed_global_policy(pool: &PgPool) -> Uuid {
        let policy_id = Uuid::new_v4();
        sqlx::query(
            r#"INSERT INTO policy_projections (
                   policy_id, name, scope, severity_threshold,
                   quarantine_duration_secs, require_approval, stream_version
               ) VALUES (
                   $1, $2, '"Global"'::jsonb, 'high',
                   86400, true, 0
               )"#,
        )
        .bind(policy_id)
        .bind(format!("it-active-policy-{}", policy_id.simple()))
        .execute(pool)
        .await
        .expect("seed global policy projection");
        policy_id
    }

    async fn cleanup_policy(pool: &PgPool, policy_id: Uuid) {
        let _ = sqlx::query("DELETE FROM policy_projections WHERE policy_id = $1")
            .bind(policy_id)
            .execute(pool)
            .await;
    }

    /// Bulk-insert N active artifacts under one repo with the given
    /// `quarantine_status`. Distinct version/path/checksum per row.
    async fn seed_status_artifacts(
        pool: &PgPool,
        repo: Uuid,
        status: &str,
        n: usize,
        seed_base: usize,
    ) {
        for i in 0..n {
            insert_status_artifact(pool, repo, Uuid::new_v4(), status, i, seed_base + i).await;
        }
    }

    /// Insert rows whose statuses interleave **by id** exactly as `layout`
    /// lists them: the row at position `p` gets an id derived from
    /// `seed_base` and `p`, so ascending id order is `layout` order on
    /// every run. Returns the ids in that order.
    async fn seed_status_layout(
        pool: &PgPool,
        repo: Uuid,
        layout: &[&str],
        seed_base: usize,
    ) -> Vec<Uuid> {
        let mut ids = Vec::with_capacity(layout.len());
        for (p, status) in layout.iter().enumerate() {
            let id = Uuid::from_u128(((seed_base as u128) << 32) | p as u128);
            insert_status_artifact(pool, repo, id, status, p, seed_base + p).await;
            ids.push(id);
        }
        ids
    }

    /// One active artifact row with the given id and `quarantine_status`;
    /// `ordinal` keeps version and path distinct, `checksum_seed` the
    /// checksum.
    async fn insert_status_artifact(
        pool: &PgPool,
        repo: Uuid,
        id: Uuid,
        status: &str,
        ordinal: usize,
        checksum_seed: usize,
    ) {
        let path = format!("simple/{status}/{status}-{ordinal:08}.tar.gz");
        let sha256 = deterministic_hex64(checksum_seed);
        sqlx::query(
            r#"INSERT INTO artifacts (
                       id, repository_id, name, name_as_published, version, path,
                       size_bytes, checksum_sha256, content_type, storage_key,
                       quarantine_status
                   ) VALUES (
                       $1, $2, $3, $3, $4, $5,
                       0, $6, 'application/octet-stream', $6,
                       $7
                   )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(format!("active-{status}"))
        .bind(format!("{ordinal:08}"))
        .bind(&path)
        .bind(&sha256)
        .bind(status)
        .execute(pool)
        .await
        .expect("seed status artifact");
    }

    /// Seed a non-archived **repo-scoped** policy over `repo`, which
    /// shadows any global policy for that repository.
    async fn seed_repo_scoped_policy(pool: &PgPool, repo: Uuid) -> Uuid {
        let policy_id = Uuid::new_v4();
        sqlx::query(
            r#"INSERT INTO policy_projections (
                   policy_id, name, scope, severity_threshold,
                   quarantine_duration_secs, require_approval, stream_version
               ) VALUES (
                   $1, $2, jsonb_build_object('Repository', $3::text), 'high',
                   86400, true, 0
               )"#,
        )
        .bind(policy_id)
        .bind(format!("it-scoped-{}", policy_id.simple()))
        .bind(repo.to_string())
        .execute(pool)
        .await
        .expect("seed repo-scoped policy");
        policy_id
    }

    /// The ADR 0041 population read for `population` ("rejected" or
    /// "active"), so one walk helper serves both.
    async fn policy_page(
        r: &PgArtifactRepository,
        population: &str,
        policy_id: Uuid,
        after_id: Option<Uuid>,
        limit: u64,
    ) -> Vec<Artifact> {
        let page = IdKeysetRequest::new(after_id, limit);
        match population {
            "rejected" => r.list_rejected_for_policy(policy_id, page).await,
            "active" => r.list_active_for_policy(policy_id, page).await,
            other => panic!("no population {other}"),
        }
        .expect("policy population page")
    }

    /// Walk a population by keyset in pages of `limit`, returning every
    /// page as it came back.
    async fn walk_policy_pages(
        r: &PgArtifactRepository,
        population: &str,
        policy_id: Uuid,
        limit: u64,
    ) -> Vec<Vec<Artifact>> {
        let mut pages = Vec::new();
        let mut after_id = None;
        loop {
            let page = policy_page(r, population, policy_id, after_id, limit).await;
            let full = page.len() as u64 == limit;
            after_id = page.last().map(|a| a.id);
            pages.push(page);
            if !full {
                return pages;
            }
        }
    }

    /// `list_active_for_policy` returns ONLY the `Quarantined` / `Released`
    /// rows of a repo whose active policy resolves to `policy_id`,
    /// excludes `Rejected` / `ScanIndeterminate`, and a keyset walk over
    /// it visits every in-scope row exactly once, ascending by id.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_active_for_policy_filters_status_and_walks_by_keyset() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let policy_id = seed_global_policy(&pool).await;

        // In-scope active rows: 30 released + 20 quarantined = 50.
        seed_status_artifacts(&pool, repo_id, "released", 30, 0).await;
        seed_status_artifacts(&pool, repo_id, "quarantined", 20, 1_000).await;
        // Excluded rows: rejected + scan_indeterminate (not active).
        seed_status_artifacts(&pool, repo_id, "rejected", 5, 2_000).await;
        seed_status_artifacts(&pool, repo_id, "scan_indeterminate", 5, 3_000).await;

        let r = repo_under_test(&pool).await;
        let pages = walk_policy_pages(&r, "active", policy_id, 20).await;
        assert_eq!(
            pages.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![20, 20, 10],
            "page size honoured; the short page ends the walk"
        );
        let ids: Vec<Uuid> = pages.iter().flatten().map(|a| a.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted, "ascending by id, no row twice");
        assert_eq!(ids.len(), 50, "every in-scope active row visited once");
        for a in pages.iter().flatten() {
            assert!(
                matches!(
                    a.quarantine_status,
                    QuarantineStatus::Quarantined | QuarantineStatus::Released
                ),
                "only active statuses returned, got {:?}",
                a.quarantine_status
            );
        }

        cleanup_repo(&pool, repo_id).await;
        cleanup_policy(&pool, policy_id).await;
    }

    /// A repo-scoped policy SHADOWS the global one: `list_active_for_policy`
    /// for the global policy must NOT return active artifacts in a repo
    /// owned by a non-archived repo-scoped policy.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_active_for_policy_global_excludes_repo_shadowed_by_scoped_policy() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let global_policy = seed_global_policy(&pool).await;
        let shadowed_repo = seed_repo(&pool).await;
        let plain_repo = seed_repo(&pool).await;
        let scoped_policy = seed_repo_scoped_policy(&pool, shadowed_repo).await;

        seed_status_artifacts(&pool, shadowed_repo, "released", 3, 5_000).await;
        seed_status_artifacts(&pool, plain_repo, "released", 4, 6_000).await;

        let r = repo_under_test(&pool).await;
        let rows = policy_page(&r, "active", global_policy, None, 100).await;
        // Only the un-shadowed repo's 4 active rows resolve to the global.
        assert_eq!(rows.len(), 4, "shadowed repo's rows excluded from global");
        for a in &rows {
            assert_eq!(
                a.repository_id, plain_repo,
                "only un-shadowed repo rows returned"
            );
        }

        cleanup_repo(&pool, shadowed_repo).await;
        cleanup_repo(&pool, plain_repo).await;
        cleanup_policy(&pool, global_policy).await;
        cleanup_policy(&pool, scoped_policy).await;
    }

    /// The two population reads keep their cursor a bare `a.id > $3` in a
    /// statement of its own, never a `NULL`-or guard folded into the
    /// first-page statement — see `fetch_policy_keyset_page` for the
    /// generic-plan cost that guard carries. A source scan, because the two
    /// forms return the same rows and differ only in plan.
    #[test]
    fn policy_population_cursor_is_never_a_null_or_guard() {
        // Code lines only: the rejected form is named in prose on purpose.
        let code: Vec<&str> = include_str!("artifact_repo.rs")
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let count = |needle: &str| code.iter().filter(|l| l.contains(needle)).count();
        assert_eq!(count(&["IS NULL OR a", ".id >"].concat()), 0);
        // Counter-assertion: both reads still page by the bare cursor, so a
        // rename cannot make the scan vacuously green.
        assert_eq!(count(&["AND a.id > ", "$3"].concat()), 2);
    }

    /// `list_rejected_for_policy` over five rejected rows in pages of two:
    /// disjoint pages whose union is all five, ascending by id, the third
    /// page short — the walk's end. Only `Rejected` rows come back.
    ///
    /// The ids are derived, not random, so the statuses interleave by id
    /// exactly as `LAYOUT` lists them on every run — which is what lets
    /// this test pin each half of the read on its own. The first page is
    /// served by the statement without a cursor and every later page by
    /// the cursor statement, and the smallest id overall and the id right
    /// after the first page's last rejected row are both
    /// `scan_indeterminate`: a status filter that admits it in either
    /// statement alone changes that statement's page, deterministically.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_rejected_for_policy_pages_by_keyset_disjoint_ordered_and_complete() {
        // In ascending id order. `scan_indeterminate` is the status the
        // filter has to keep out for the loosen re-pair's entity refusal to
        // stay unreachable: `re_evaluate` refuses a `ScanIndeterminate`
        // row, and so must this read. `released` / `quarantined` are the
        // other population's statuses and sit between rejected rows too.
        const LAYOUT: [&str; 14] = [
            "scan_indeterminate", // smallest id: first-page statement
            "rejected",
            "released",
            "rejected",           // last row of page 1
            "scan_indeterminate", // next id after page 1: cursor statement
            "quarantined",
            "rejected",
            "rejected", // last row of page 2
            "scan_indeterminate",
            "released",
            "rejected", // page 3, short
            "quarantined",
            "released",
            "quarantined",
        ];
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let policy_id = seed_global_policy(&pool).await;
        let seeded = seed_status_layout(&pool, repo_id, &LAYOUT, 7_000).await;
        let rejected: Vec<Uuid> = seeded
            .iter()
            .zip(LAYOUT)
            .filter(|(_, status)| *status == "rejected")
            .map(|(id, _)| *id)
            .collect();
        // Premise: the derived ids sort in layout order.
        let mut by_id = seeded.clone();
        by_id.sort();
        assert_eq!(by_id, seeded, "derived ids ascend in layout order");

        let r = repo_under_test(&pool).await;
        let pages = walk_policy_pages(&r, "rejected", policy_id, 2).await;
        let page_ids: Vec<Vec<Uuid>> = pages
            .iter()
            .map(|page| page.iter().map(|a| a.id).collect())
            .collect();
        // Each page against the seeded set: the first page is the cursorless
        // statement's answer, the other two the cursor statement's.
        assert_eq!(
            page_ids,
            vec![
                rejected[0..2].to_vec(),
                rejected[2..4].to_vec(),
                rejected[4..5].to_vec()
            ],
            "pages are the seeded rejected rows, ascending by id, two at a time"
        );
        assert!(pages
            .iter()
            .flatten()
            .all(|a| a.quarantine_status == QuarantineStatus::Rejected));

        cleanup_repo(&pool, repo_id).await;
        cleanup_policy(&pool, policy_id).await;
    }

    /// The repo-scoped-shadows-global resolution of
    /// `list_rejected_for_policy`, from both sides: the global policy does
    /// not reach the shadowed repository, and the repo-scoped policy
    /// reaches exactly its own.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_rejected_for_policy_repo_scoped_policy_shadows_the_global_one() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let global_policy = seed_global_policy(&pool).await;
        let shadowed_repo = seed_repo(&pool).await;
        let plain_repo = seed_repo(&pool).await;
        let scoped_policy = seed_repo_scoped_policy(&pool, shadowed_repo).await;
        seed_status_artifacts(&pool, shadowed_repo, "rejected", 3, 8_000).await;
        seed_status_artifacts(&pool, plain_repo, "rejected", 4, 8_100).await;

        let r = repo_under_test(&pool).await;
        let global_rows = policy_page(&r, "rejected", global_policy, None, 100).await;
        assert_eq!(global_rows.len(), 4);
        assert!(global_rows.iter().all(|a| a.repository_id == plain_repo));
        let scoped_rows = policy_page(&r, "rejected", scoped_policy, None, 100).await;
        assert_eq!(scoped_rows.len(), 3);
        assert!(scoped_rows.iter().all(|a| a.repository_id == shadowed_repo));

        // An archived repo-scoped policy shadows nothing and reaches
        // nothing.
        sqlx::query("UPDATE policy_projections SET archived = true WHERE policy_id = $1")
            .bind(scoped_policy)
            .execute(&pool)
            .await
            .expect("archive the scoped policy");
        assert_eq!(
            policy_page(&r, "rejected", global_policy, None, 100)
                .await
                .len(),
            7
        );
        assert!(policy_page(&r, "rejected", scoped_policy, None, 100)
            .await
            .is_empty());

        cleanup_repo(&pool, shadowed_repo).await;
        cleanup_repo(&pool, plain_repo).await;
        cleanup_policy(&pool, global_policy).await;
        cleanup_policy(&pool, scoped_policy).await;
    }

    /// A soft-deleted rejected row is not in the loosen population.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_rejected_for_policy_excludes_soft_deleted_rows() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let policy_id = seed_global_policy(&pool).await;
        seed_status_artifacts(&pool, repo_id, "rejected", 3, 9_000).await;
        let r = repo_under_test(&pool).await;
        let before = policy_page(&r, "rejected", policy_id, None, 100).await;
        assert_eq!(before.len(), 3, "premise");
        let deleted = before[1].id;
        sqlx::query("UPDATE artifacts SET deleted_at = now() WHERE id = $1")
            .bind(deleted)
            .execute(&pool)
            .await
            .expect("soft delete");

        let after = policy_page(&r, "rejected", policy_id, None, 100).await;
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|a| a.id != deleted));

        cleanup_repo(&pool, repo_id).await;
        cleanup_policy(&pool, policy_id).await;
    }

    /// **A failed population read is an error, never an empty page.** An
    /// empty page is how a walker learns the population is exhausted, so a
    /// read that failed and answered empty would end the walk as complete.
    /// The pool is closed after the adapter is built, so every statement
    /// fails.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn policy_population_read_failure_is_an_error_not_an_empty_page() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let r = repo_under_test(&pool).await;
        pool.close().await;
        let page = IdKeysetRequest::new(None, 10);
        let policy_id = Uuid::new_v4();
        assert!(r.list_rejected_for_policy(policy_id, page).await.is_err());
        assert!(r.list_active_for_policy(policy_id, page).await.is_err());
    }

    /// **A row removed behind the cursor moves nothing ahead of it.**
    /// After the first page of each population, the first row of that page
    /// is soft-deleted — another writer acting on a row the walk has
    /// already passed. The next page still starts at the row after the
    /// last one returned, so every remaining row is reached. Under an
    /// offset the rest would shift one rank down and one would be stepped
    /// over.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn policy_population_keyset_survives_a_removal_behind_the_cursor() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let policy_id = seed_global_policy(&pool).await;
        seed_status_artifacts(&pool, repo_id, "rejected", 6, 10_000).await;
        seed_status_artifacts(&pool, repo_id, "released", 6, 10_100).await;
        let r = repo_under_test(&pool).await;

        for population in ["rejected", "active"] {
            let all: Vec<Uuid> = policy_page(&r, population, policy_id, None, 100)
                .await
                .iter()
                .map(|a| a.id)
                .collect();
            assert_eq!(all.len(), 6, "premise: {population}");
            let first = policy_page(&r, population, policy_id, None, 3).await;
            sqlx::query("UPDATE artifacts SET deleted_at = now() WHERE id = $1")
                .bind(first[0].id)
                .execute(&pool)
                .await
                .expect("soft delete a passed row");
            let second =
                policy_page(&r, population, policy_id, first.last().map(|a| a.id), 3).await;
            let reached: Vec<Uuid> = first.iter().chain(&second).map(|a| a.id).collect();
            assert_eq!(
                reached, all,
                "{population}: every row reached once, in order"
            );
        }

        cleanup_repo(&pool, repo_id).await;
        cleanup_policy(&pool, policy_id).await;
    }

    // -----------------------------------------------------------------
    // `first_seen_for_checksum` — the live content-level age evidence
    // behind the quarantine anchor (ADR 0054).
    // -----------------------------------------------------------------

    /// Seed one artifact row carrying an explicit observation instant.
    /// `created_at` is written explicitly (rather than left to the
    /// column default) precisely because it IS the value under test.
    async fn seed_observation(pool: &PgPool, repo: Uuid, sha256: &str, created_at: DateTime<Utc>) {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key,
                   created_at
               ) VALUES (
                   $1, $2, 'obs-pkg', 'obs-pkg', '1.0.0', $3,
                   0, $4, 'application/octet-stream', $4,
                   $5
               )"#,
        )
        .bind(id)
        .bind(repo)
        .bind(format!("obs-pkg/1.0.0/{id}.tar.gz"))
        .bind(sha256)
        .bind(created_at)
        .execute(pool)
        .await
        .expect("seed observation row");
    }

    /// No row carries the hash ⇒ `None`. The aggregate returns one row
    /// holding SQL NULL, so this pins that the adapter maps that to
    /// "no evidence" rather than erroring on a missing row — the caller
    /// reads `None` as "fall back on the mint instant".
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn first_seen_for_checksum_reports_no_evidence_for_an_unknown_hash() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let r = repo_under_test(&pool).await;
        let unknown: ContentHash = deterministic_hex64(0xF145_7BAD).parse().unwrap();

        let seen = r
            .first_seen_for_checksum(&unknown)
            .await
            .expect("aggregate read");

        assert_eq!(seen, None, "unknown hash has no observation");
    }

    /// The evidence is the minimum over EVERY repository's rows for that
    /// hash — the property that dissolves the leader/follower asymmetry:
    /// whichever repository observed the content first supplies the age
    /// fact for all of them. Rows carrying a different hash must not
    /// contribute, however early they are.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn first_seen_for_checksum_is_the_minimum_across_repositories() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_a = seed_repo(&pool).await;
        let repo_b = seed_repo(&pool).await;
        let subject = deterministic_hex64(0x0B5E_4ED0);
        let other = deterministic_hex64(0x07E4_0000);

        let earliest: DateTime<Utc> = "2025-01-02T03:04:05Z".parse().unwrap();
        let later: DateTime<Utc> = "2026-07-08T09:10:11Z".parse().unwrap();
        let decoy: DateTime<Utc> = "2020-01-01T00:00:00Z".parse().unwrap();

        seed_observation(&pool, repo_b, &subject, later).await;
        seed_observation(&pool, repo_a, &subject, earliest).await;
        // A far earlier row for DIFFERENT content — must not leak in.
        seed_observation(&pool, repo_a, &other, decoy).await;

        let r = repo_under_test(&pool).await;
        let seen = r
            .first_seen_for_checksum(&subject.parse().unwrap())
            .await
            .expect("aggregate read");

        assert_eq!(
            seen,
            Some(earliest),
            "the earliest observation of THIS hash, in any repository"
        );

        cleanup_repo(&pool, repo_a).await;
        cleanup_repo(&pool, repo_b).await;
    }

    // -----------------------------------------------------------------------
    // Soft delete — event-sourced terminal transition
    // -----------------------------------------------------------------------

    fn api_actor() -> Actor {
        Actor::Api(hort_domain::events::ApiActor {
            user_id: Uuid::new_v4(),
        })
    }

    /// Read the artifact stream's event types in stream order.
    async fn stream_event_types(pool: &PgPool, artifact_id: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT event_type FROM events \
             WHERE stream_id = $1 ORDER BY stream_position",
        )
        .bind(StreamId::artifact(artifact_id).to_string())
        .fetch_all(pool)
        .await
        .expect("read artifact stream")
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn delete_soft_deletes_the_row_and_appends_the_terminal_event() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let id = seed_artifact_at_path(&pool, repo_id, "simple/sd/sd-1.0.0.tar.gz", 9001).await;
        let r = repo_under_test(&pool).await;

        let actor = api_actor();
        let Actor::Api(ref api) = actor else {
            unreachable!("constructed as an API actor")
        };
        let user_id = api.user_id;
        r.delete(id, actor).await.expect("live artifact deletes");

        // The row survives, marked deleted.
        let (deleted_at, checksum): (Option<DateTime<Utc>>, String) =
            sqlx::query_as("SELECT deleted_at, checksum_sha256 FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("row is retained, not removed");
        assert!(deleted_at.is_some(), "deleted_at must be set");

        // The event landed on the artifact's own stream, attributed.
        assert_eq!(
            stream_event_types(&pool, id).await,
            vec!["ArtifactDeleted".to_owned()]
        );
        let (actor_type, actor_id, data): (String, Option<Uuid>, serde_json::Value) =
            sqlx::query_as(
                "SELECT actor_type, actor_id, event_data FROM events WHERE stream_id = $1",
            )
            .bind(StreamId::artifact(id).to_string())
            .fetch_one(&pool)
            .await
            .expect("read the appended event");
        assert_eq!(actor_type, "api");
        assert_eq!(actor_id, Some(user_id));
        let payload = &data["data"];
        assert_eq!(payload["artifact_id"], serde_json::json!(id));
        assert_eq!(payload["repository_id"], serde_json::json!(repo_id));
        assert_eq!(payload["path"], "simple/sd/sd-1.0.0.tar.gz");
        assert_eq!(payload["content_hash"], serde_json::json!(checksum));

        cleanup_repo(&pool, repo_id).await;
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn delete_hides_the_artifact_from_every_live_read() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let path = "simple/sd/sd-2.0.0.tar.gz";
        let id = seed_artifact_at_path(&pool, repo_id, path, 9002).await;
        let r = repo_under_test(&pool).await;
        r.delete(id, api_actor()).await.expect("deletes");

        assert!(matches!(
            r.find_by_id(id).await,
            Err(DomainError::NotFound { .. })
        ));
        assert!(r.find_by_path(repo_id, path).await.unwrap().is_none());
        assert!(r
            .list_by_repository(repo_id, PageRequest::default())
            .await
            .unwrap()
            .items
            .is_empty());
        assert!(r
            .list_distinct_names(repo_id, PageRequest::default())
            .await
            .unwrap()
            .items
            .is_empty());
        assert!(r
            .find_by_name_in_repo(repo_id, "wbf-pkg", PageRequest::default())
            .await
            .unwrap()
            .items
            .is_empty());
        assert!(r
            .package_version_status(repo_id, "wbf-pkg")
            .await
            .unwrap()
            .is_empty());
        assert!(r
            .package_version_anchors(repo_id, "wbf-pkg")
            .await
            .unwrap()
            .is_empty());

        cleanup_repo(&pool, repo_id).await;
    }

    /// The content-age anchor deliberately still counts deleted rows:
    /// deletion cannot un-observe when hort first held the bytes, and
    /// excluding them could only shorten an observation window.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn delete_does_not_retract_the_content_age_anchor() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let id = seed_artifact_at_path(&pool, repo_id, "simple/sd/sd-3.0.0.tar.gz", 9003).await;
        let checksum: String =
            sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read checksum");
        let r = repo_under_test(&pool).await;
        let before = r
            .first_seen_for_checksum(&checksum.parse().unwrap())
            .await
            .unwrap();
        assert!(before.is_some());

        r.delete(id, api_actor()).await.expect("deletes");

        assert_eq!(
            r.first_seen_for_checksum(&checksum.parse().unwrap())
                .await
                .unwrap(),
            before,
            "a deleted row keeps anchoring the content age"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn re_delete_is_not_found_and_appends_no_second_event() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let id = seed_artifact_at_path(&pool, repo_id, "simple/sd/sd-4.0.0.tar.gz", 9004).await;
        let r = repo_under_test(&pool).await;
        r.delete(id, api_actor()).await.expect("first delete");

        let err = r
            .delete(id, api_actor())
            .await
            .expect_err("re-deleting an already-deleted artifact");
        assert!(matches!(err, DomainError::NotFound { .. }), "got {err:?}");

        assert_eq!(
            stream_event_types(&pool, id).await.len(),
            1,
            "the terminal event must appear exactly once on the stream"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn delete_of_an_absent_artifact_is_not_found_and_appends_nothing() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let r = repo_under_test(&pool).await;
        let ghost = Uuid::new_v4();
        let err = r
            .delete(ghost, api_actor())
            .await
            .expect_err("absent artifact");
        assert!(matches!(err, DomainError::NotFound { .. }), "got {err:?}");
        assert!(stream_event_types(&pool, ghost).await.is_empty());
    }

    /// The hazard the partial unique index exists to close: with the old
    /// table-wide `UNIQUE (repository_id, path)`, a retained deleted row
    /// kept occupying its path and the follow-up insert hit a constraint
    /// violation. A fresh ingest at a deleted artifact's path must
    /// succeed and mint a NEW artifact — new id, new row, new stream.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn re_ingest_at_a_deleted_artifacts_path_creates_a_new_artifact() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let path = "simple/sd/sd-5.0.0.tar.gz";
        let original = seed_artifact_at_path(&pool, repo_id, path, 9005).await;
        let r = repo_under_test(&pool).await;
        r.delete(original, api_actor()).await.expect("deletes");

        // Fresh ingest at the same path — this is the INSERT that the
        // table-wide unique constraint used to reject.
        let replacement = seed_artifact_at_path(&pool, repo_id, path, 9006).await;
        assert_ne!(replacement, original, "re-ingest mints a new artifact id");

        let live = r
            .find_by_path(repo_id, path)
            .await
            .expect("path lookup")
            .expect("the fresh artifact is live at the path");
        assert_eq!(live.id, replacement);
        assert!(live.deleted_at.is_none());

        // Both rows coexist: the deleted one is still readable as history.
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(repo_id)
        .bind(path)
        .fetch_one(&pool)
        .await
        .expect("count rows at the path");
        assert_eq!(rows, 2, "the deleted row is retained alongside the new one");

        // Each has its own stream; the deleted one terminates at its
        // deletion and the new one is untouched by it.
        assert_eq!(
            stream_event_types(&pool, original).await,
            vec!["ArtifactDeleted".to_owned()]
        );
        assert!(stream_event_types(&pool, replacement).await.is_empty());

        cleanup_repo(&pool, repo_id).await;
    }

    /// `list_active_for_repo` drives the retroactive curation pass. A
    /// deleted artifact is not an active one, whatever status it held
    /// when it was deleted.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_active_for_repo_excludes_a_deleted_released_artifact() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let path = "simple/sd/sd-7.0.0.tar.gz";
        let id = seed_artifact_at_path(&pool, repo_id, path, 9009).await;
        sqlx::query("UPDATE artifacts SET quarantine_status = 'released' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("mark released");

        let r = repo_under_test(&pool).await;
        assert_eq!(
            r.list_active_for_repo(repo_id).await.unwrap().items.len(),
            1,
            "a live released artifact is active"
        );

        r.delete(id, api_actor()).await.expect("deletes");
        assert!(
            r.list_active_for_repo(repo_id)
                .await
                .unwrap()
                .items
                .is_empty(),
            "a deleted artifact is never active"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// Two LIVE rows at one path stay impossible — the partial index
    /// narrows the uniqueness scope, it does not remove it.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn two_live_artifacts_cannot_share_a_path() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let path = "simple/sd/sd-6.0.0.tar.gz";
        seed_artifact_at_path(&pool, repo_id, path, 9007).await;

        let sha256 = deterministic_hex64(9008 ^ 0xCAFE_BABE_usize);
        let err = sqlx::query(
            r#"INSERT INTO artifacts (
                   id, repository_id, name, name_as_published, version, path,
                   size_bytes, checksum_sha256, content_type, storage_key
               ) VALUES (
                   $1, $2, 'wbf-pkg', 'wbf-pkg', 'v2', $3,
                   0, $4, 'application/octet-stream', $4
               )"#,
        )
        .bind(Uuid::new_v4())
        .bind(repo_id)
        .bind(path)
        .bind(&sha256)
        .execute(&pool)
        .await
        .expect_err("a second LIVE row at the same path must be rejected");
        assert!(
            err.to_string().to_lowercase().contains("unique"),
            "expected a unique-violation, got {err}"
        );

        cleanup_repo(&pool, repo_id).await;
    }

    /// `list_distinct_names_after` — the keyset variant `PrefetchTickHandler`
    /// rotates against. Byte-stable `ORDER BY name`, resumes strictly
    /// after the cursor, and a cursor naming a since-deleted (here:
    /// never-existed) name degrades gracefully to the next existing
    /// entry rather than erroring or getting stuck.
    #[tokio::test]
    #[serial(hort_pg_db)]
    async fn list_distinct_names_after_orders_by_name_and_resumes_past_cursor() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let repo_id = seed_repo(&pool).await;
        let adapter = repo_under_test(&pool).await;

        for (i, name) in ["alpha", "beta", "gamma"].iter().enumerate() {
            let path = format!("simple/{name}/{name}-0.tar.gz");
            let sha256 = deterministic_hex64(i ^ 0xD157_1000);
            sqlx::query(
                r#"INSERT INTO artifacts (
                       id, repository_id, name, name_as_published, version, path,
                       size_bytes, checksum_sha256, content_type, storage_key
                   ) VALUES (
                       $1, $2, $3, $3, '0', $4,
                       0, $5, 'application/octet-stream', $5
                   )"#,
            )
            .bind(Uuid::new_v4())
            .bind(repo_id)
            .bind(name)
            .bind(&path)
            .bind(&sha256)
            .execute(&pool)
            .await
            .expect("seed named artifact");
        }

        let all = adapter
            .list_distinct_names_after(repo_id, None, 100)
            .await
            .expect("list_distinct_names_after");
        assert_eq!(
            all,
            vec!["alpha", "beta", "gamma"],
            "byte-stable ORDER BY name"
        );

        let after_alpha = adapter
            .list_distinct_names_after(repo_id, Some("alpha"), 100)
            .await
            .expect("list_distinct_names_after cursor");
        assert_eq!(after_alpha, vec!["beta", "gamma"]);

        // "alp" never existed as a name (it sorts strictly between
        // nothing and "alpha") — a cursor at a gap degrades gracefully
        // to every entry actually greater than it.
        let after_gap = adapter
            .list_distinct_names_after(repo_id, Some("alp"), 100)
            .await
            .expect("list_distinct_names_after cursor on gap");
        assert_eq!(after_gap, vec!["alpha", "beta", "gamma"]);

        cleanup_repo(&pool, repo_id).await;
    }
}
