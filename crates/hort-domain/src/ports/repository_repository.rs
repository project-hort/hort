use uuid::Uuid;

use crate::entities::repository::Repository;
use crate::error::{DomainError, DomainResult};
use crate::types::{Page, PageRequest};

use super::BoxFuture;

/// Outbound port for repository persistence.
pub trait RepositoryRepository: Send + Sync {
    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Repository>>;
    fn find_by_key(&self, key: &str) -> BoxFuture<'_, DomainResult<Repository>>;
    fn list(
        &self,
        page: PageRequest,
        search: Option<&str>,
    ) -> BoxFuture<'_, DomainResult<Page<Repository>>>;

    /// Keyset-paginated repository listing ordered by `id` ascending —
    /// the stable total order a cross-tick rotation walk resumes
    /// against (`PrefetchTickHandler`). `after` excludes rows with
    /// `id <= after`; `None` starts at the beginning. Unlike
    /// [`Self::list`], this ignores `search` — a rotation walks every
    /// repository, not a filtered subset — and returns a plain `Vec`
    /// rather than a [`Page`] (no `total` needed by a cursor walker;
    /// mirrors `RetentionCandidateReader::list_candidates`'s shape).
    ///
    /// **Default implementation:** returns
    /// `Err(DomainError::Invariant("list_after not implemented"))` so
    /// existing mocks compile without modification. The Postgres
    /// adapter overrides with the real keyset query.
    fn list_after(
        &self,
        after: Option<Uuid>,
        limit: u64,
    ) -> BoxFuture<'_, DomainResult<Vec<Repository>>> {
        let _ = (after, limit);
        Box::pin(async { Err(DomainError::Invariant("list_after not implemented".into())) })
    }
    fn save(&self, repository: &Repository) -> BoxFuture<'_, DomainResult<()>>;

    /// Delete a repository row.
    ///
    /// **Refuses a populated repository.** When the repository still holds
    /// any `artifacts` row — live or soft-deleted — the adapter returns
    /// [`DomainError::RepositoryNotEmpty`] carrying that count and deletes
    /// nothing. The check and the delete are one unit against a concurrent
    /// ingest: an artifact insert that commits before the delete is
    /// counted, one that arrives after it fails its own foreign-key check.
    /// See [`DomainError::RepositoryNotEmpty`] for why the row count, not
    /// the live count, is the criterion.
    fn delete(&self, id: Uuid) -> BoxFuture<'_, DomainResult<()>>;
    fn get_virtual_members(
        &self,
        virtual_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Vec<Repository>>>;
    fn add_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<()>>;
    fn remove_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<()>>;
    /// **Atomically** replace a virtual repo's entire member set with
    /// `ordered_member_ids`, assigning `priority` = list index (0 = highest).
    ///
    /// Used by `ApplyConfigUseCase` to reconcile a changed member list. The
    /// clear-then-re-add MUST be one transaction: a concurrent reader (another
    /// replica serving against the shared DB during a rolling deploy) must see
    /// either the old set or the new set, **never a partial set**. A partial
    /// set with the owner edge transiently removed would make an owned name
    /// look unowned, momentarily un-suppressing proxies and re-opening the
    /// dependency-confusion window (ADR 0031 rule 2b). Replacing the prior
    /// non-transactional remove-loop-then-add-loop closes that window.
    fn replace_virtual_members(
        &self,
        virtual_repo_id: Uuid,
        ordered_member_ids: &[Uuid],
    ) -> BoxFuture<'_, DomainResult<()>>;
    fn get_storage_usage(&self, repo_id: Uuid) -> BoxFuture<'_, DomainResult<u64>>;

    /// Number of `artifacts` rows the repository holds, **live and
    /// soft-deleted alike** — the rows a delete of the repository row
    /// would cascade away. Zero means the repository is deletable.
    ///
    /// Deliberately not a catalog read (contrast
    /// [`Self::get_storage_usage`], which counts live rows only): a
    /// soft-deleted artifact is still a physical row, and excluding it
    /// would permit exactly the event-less deletion
    /// [`DomainError::RepositoryNotEmpty`] exists to refuse.
    ///
    /// A read, not a guarantee: a caller that acts on the answer races a
    /// concurrent ingest. The deletion paths use it to refuse **before**
    /// they write anything; the atomic refusal is [`Self::delete`] /
    /// [`Self::delete_managed`] themselves.
    ///
    /// **Default implementation fails closed**: it returns
    /// `Err(DomainError::Invariant(..))`, so a port that does not answer
    /// refuses every repository deletion rather than reading as empty.
    fn count_artifact_rows(&self, repo_id: Uuid) -> BoxFuture<'_, DomainResult<u64>> {
        let _ = repo_id;
        Box::pin(async {
            Err(DomainError::Invariant(
                "count_artifact_rows not implemented".into(),
            ))
        })
    }

    /// Managed-write path used exclusively by
    /// `ApplyConfigUseCase`. Sets `managed_by = 'gitops'` and the
    /// `managed_by_digest` in the same statement so a partial write
    /// can't leave a managed row without its digest. The `repository`
    /// argument's own `managed_by` field is ignored — the port writes
    /// `GitOps` unconditionally.
    fn save_managed(
        &self,
        repository: &Repository,
        digest: &[u8; 32],
    ) -> BoxFuture<'_, DomainResult<()>>;

    /// Managed-write delete. Refuses to delete
    /// rows whose `managed_by != 'gitops'` (defence in depth — the
    /// diff layer never schedules such a delete, but the port enforces
    /// the invariant in case of out-of-band SQL or future bugs).
    ///
    /// Refuses a populated repository exactly as [`Self::delete`] does,
    /// with [`DomainError::RepositoryNotEmpty`] and the same atomicity
    /// against a concurrent ingest.
    fn delete_managed(&self, id: Uuid) -> BoxFuture<'_, DomainResult<()>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time assertion that `RepositoryRepository` is dyn-compatible.
    #[test]
    fn port_is_dyn_compatible() {
        // Compile-time: resolves only if the trait is dyn-compatible.
        // Runtime: size_of call executes in the test body for coverage.
        let _ = size_of::<&dyn RepositoryRepository>();
    }
}
