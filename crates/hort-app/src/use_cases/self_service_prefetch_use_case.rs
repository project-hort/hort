//! `SelfServicePrefetchUseCase` (see
//! `docs/architecture/explanation/prefetch-pipeline.md`).
//!
//! The repo-keyed, JWT-only self-service prefetch endpoint backing
//! `POST /api/v1/repositories/{repo_key}/prefetch`. The I/O-bearing
//! orchestration: repo resolution, the `Read ∧ Prefetch` RBAC gate, the
//! token-kind gate, per-item upstream version resolution, a Hort-side
//! held/rejected pre-flight via
//! `ArtifactRepository::package_version_status`, and per-item job enqueue
//! via `JobsRepository::enqueue_task`.
//!
//! # Explicit path — NOT gated by the auto-trigger policy
//!
//! This is the EXPLICIT operator prefetch path (the honest
//! replacement for the removed `OnIndexFetch` implicit trigger). It does
//! NOT route the enqueue decision through the automatic-trigger planner
//! (`prefetch_use_case::PrefetchUseCase`): that planner's
//! `policy.enabled` / `policy.triggers.contains(TransitiveDeps)` gates
//! govern the *automatic* triggers and the *on-ingest* cascade, and
//! applying them here made every explicit prefetch a silent no-op on a
//! default proxy repo (`PrefetchPolicy::default()` is disabled with no
//! triggers). An accepted item is enqueued directly as a `prefetch`
//! leaf-ingest — a fresh ingest via the existing
//! pull-through path; the cascade fires on completion. The transitive
//! cascade and its `max_descendants` cap apply later, only if the
//! ingested root has declared dependencies and the repo opts into the
//! `TransitiveDeps` trigger. (The `prefetch-dependencies` cascade-driver
//! kind cannot ingest a fresh root — see the `PREFETCH_INGEST_KIND`
//! docstring.)
//!
//! # Gate order
//!
//! 1. **Token-kind gate** — `caller.token_kind` must be `CliSession` OR
//!    `ServiceAccount` (issue #80: the CI prefetch caller is designed as a
//!    read+prefetch-only, non-admin ServiceAccount bearer —
//!    `docs/ci/hort-quarantine-integration.md` — so a blanket CliSession-only
//!    gate was implementation drift from that spec). PATs (and no token
//!    kind at all) are still rejected with `Forbidden`. Fires first
//!    (cheapest — no repo resolution required) and emits
//!    `result="token_kind_denied"` ONCE per call. This gate alone grants NO
//!    authority — see Gate 2, which is what actually admits or denies a
//!    ServiceAccount caller.
//! 2. **RBAC gate** — `Permission::Read ∧ Permission::Prefetch` on the
//!    resolved repo (BOTH required). Denial emits
//!    `result="permission_denied"` ONCE per call. This is the ONLY gate
//!    that distinguishes an authorized ServiceAccount caller (CI, holding
//!    an explicit `prefetch` grant) from an unauthorized one — the same
//!    `RbacEvaluator` path every other permission check uses, no bespoke
//!    SA-only logic.
//! 3. **Format refusal** — if the handler the registry resolves for the
//!    repo's format declares no [`VersionDiscovery`], or there is no
//!    handler ([`version_discovery_of`], the derivation the discovery
//!    endpoint and the upstream port share), emits
//!    `result="format_unsupported"` ONCE per call and returns
//!    [`no_version_discovery_message`] wrapped in
//!    [`DomainError::Validation`]. A format that lists no versions has
//!    none to resolve and none a prefetch job could warm.
//!
//! All three gates short-circuit per CALL (not per item). After all
//! three pass, the use case iterates `items` and emits per-item ticks
//! for the remaining ten `result` values (a 100-item batch with 80
//! successes + 15 rejected + 5 timeouts produces 100 ticks).
//!
//! # Per-item orchestration
//!
//! For each [`PrefetchRequestItem`]:
//!
//! - **Name ownership (virtual targets only), first.** The enqueue
//!   target for a virtual repo is its first member carrying a catch-all
//!   upstream mapping — a proxy. ADR 0031 rule 2b says a name a
//!   non-proxy member owns is never served from a proxy, so warming an
//!   upstream copy under that name is refused:
//!   `rejected_packages` with [`RejectionReason::NameOwnedByMember`].
//!   The probe runs over **every** member, including ones the caller
//!   cannot Read — a check limited to the visible members answers a
//!   different question, and answers it `unowned` in exactly the case
//!   that matters (a private hosted owner). It runs before version
//!   resolution so an owned, internal name is never sent to a public
//!   upstream only to be refused afterwards. See
//!   [`VirtualResolutionUseCase::name_owned_by_any_member`] for what
//!   the probe does and does not disclose.
//! - **Resolve version.** If `item.version` is `None`, call
//!   [`UpstreamMetadataPort::list_versions`] and pick the newest per the
//!   [`VersionOrdering`] the repository format's handler answers
//!   ([`VersionDiscovery::version_ordering`]). An empty upstream list or an
//!   upstream-fetch failure surfaces in the `failed` bucket (or
//!   `not_found` for the 404 case).
//! - **Pre-flight against Hort's held set.** Read
//!   [`ArtifactRepository::package_version_status`] for the package
//!   and dispatch by the resolved version's status:
//!   - `Released` ∨ `Quarantined` (incl. the read-time
//!     `QuarantinedAwaitingRelease` derivation) → `skipped_already_held`
//!     (the artifact is locally ingested; already covered).
//!   - `None` → **ENQUEUE**. For a proxy, `None` means "known upstream,
//!     not locally ingested" — exactly what to warm. `None` is NOT
//!     "already held"; the old code mistook proxy `None` for an
//!     un-quarantined hosted upload and skipped every upstream version.
//!   - `Rejected` → `rejected_packages` with
//!     [`RejectionReason::ScanRejected`]; emits
//!     `result="rejected_version"` per-item (auto-release-bypass
//!     anti-pattern — re-prefetch is refused).
//!   - `ScanIndeterminate` → `rejected_packages` with
//!     [`RejectionReason::ScanIndeterminate`]; emits
//!     `result="rejected_version"` per-item.
//! - **Enqueue.** When the version is not locally held (status `None`,
//!   or absent from Hort's catalog), enqueue a `prefetch` **leaf-ingest**
//!   `jobs` row directly via [`JobsRepository::enqueue_task`] — no
//!   auto-trigger planner gate (see "Explicit path" above). This is the
//!   existing pull-through path: the worker's
//!   `PrefetchIngestHandler` pulls `(repository_id, package, version)`
//!   from upstream and `ingest_verified`s it (→ `quarantined`); the
//!   transitive-dep cascade fires *on completion* via the
//!   `IngestUseCase` on-ingest hook when the repo's
//!   `prefetch_policy.triggers` contains `TransitiveDeps`. (Earlier
//!   builds enqueued the `prefetch-dependencies` cascade-DRIVER kind
//!   directly: that handler requires an already-ingested
//!   `artifact_id`, so a fresh-root row failed worker deserialization
//!   and nothing ingested.) A `DomainError::Conflict` from the
//!   single-flight surfaces as `skipped_already_held` (NOT
//!   `failed` — another caller's enqueue is already covering this
//!   version).
//!
//! # Continue-on-error
//!
//! Per-item failures partition into the four [`PrefetchOutcome`]
//! envelope buckets; the batch never aborts on a single bad item. This
//! mirrors the `BlockOutcome` shape at
//! `crates/hort-app/src/use_cases/curation_use_case.rs:118`.
//!
//! # Observability
//!
//! - `#[tracing::instrument(skip(self))]` on the public method.
//!   **No `err`** per the architect-doc rule (`err` conflates privilege
//!   denials with infrastructure errors).
//! - Token-kind / RBAC denials → `tracing::info!` (audit trail — this
//!   is a security-sensitive operation).
//! - Success → `tracing::info!` with fields `repo_key`,
//!   `package_count`, `caller_user_id`, `caller_token_kind`. Package
//!   names are intentionally NOT logged at info — they could amplify
//!   index cardinality on busy deployments.
//! - One `hort_prefetch_self_service_total{format, repository, result}`
//!   tick per call for the three short-circuit gates; per-item ticks
//!   for everything else.
//!
//! [`VersionDiscovery`]: hort_domain::ports::format_handler::VersionDiscovery
//! [`VersionDiscovery::version_ordering`]: hort_domain::ports::format_handler::VersionDiscovery::version_ordering

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tracing::instrument;

use hort_domain::entities::api_token::TokenKind;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::discovery::{
    FailedItem, PackageCoords, PrefetchItemError, PrefetchOutcome, PrefetchRequestItem,
    RejectedItem, RejectionReason,
};
use hort_domain::entities::rbac::Permission;
use hort_domain::entities::repository::{Repository, RepositoryType};
use hort_domain::error::DomainError;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::format_handler::{protocol_format, FormatHandler, VersionOrdering};
use hort_domain::ports::jobs_repository::{JobsRepository, TriggerSource};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, RepositoryUpstreamMappingRepository,
};
use hort_domain::serving::ServedFormats;
use hort_domain::types::task_tier::queue_priority;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::metrics::{
    emit_prefetch_self_service, prefetch_self_service_result_from_item_error, values,
    PrefetchSelfServiceResult, UpstreamFetchError,
};
use crate::ports::upstream_metadata::{
    no_version_discovery_message, version_discovery_of, UpstreamMetadataPort,
};
use crate::rbac::RbacEvaluator;
use crate::use_cases::virtual_resolution::{
    name_owned_by_members, MemberNamePresence, VirtualResolutionUseCase,
};

// issue #80: the prefetch caller's design (docs/ci/hort-quarantine-integration.md
// §"The hort side") is a read+prefetch-only, non-admin ServiceAccount bearer for
// CI — the prior blanket "CliSession only" gate was implementation drift from
// that spec (spec wins per CLAUDE.md's authority hierarchy). ServiceAccount is
// accepted here alongside CliSession; the RBAC gate immediately below (Gate 2)
// is what actually authorizes it (Permission::Read ∧ Permission::Prefetch on
// the resolved repository) — no separate SA-specific logic. PATs remain
// rejected. The discovery/list-versions endpoint carries the same pair for
// the same reason (`discovery_use_case.rs`): the two routes are the read and
// the write half of one CI job, so they admit one identity, and widening
// either one to PATs is a question about ADR 0013's token-kind hierarchy that
// has to be answered for both at once.
const TOKEN_KIND_DENIED_MESSAGE: &str =
    "this endpoint requires a CLI session or service-account token";

/// `kind` value passed to [`JobsRepository::enqueue_task`] for each
/// per-item enqueue: the **leaf-ingest** kind
/// (`PrefetchIngestHandler`) — the existing pull-through
/// path. The handler pulls `(repository_id, package, version)` from
/// upstream and `ingest_verified`s it; its on-ingest hook then fires
/// the `prefetch-dependencies` cascade *on completion* with the freshly
/// ingested `artifact_id` — when the repo's `prefetch_policy.triggers`
/// contains `TransitiveDeps`.
///
/// **Why not `"prefetch-dependencies"`:** that kind is the
/// cascade-DRIVER — its
/// `PrefetchDependenciesHandler` requires an already-ingested
/// `artifact_id` to read an existing manifest; it does **not** ingest a
/// fresh root. A self-service row carrying no `artifact_id` would fail
/// the worker's deserialization ("missing field `artifact_id`"),
/// terminally fail the job, and ingest nothing — silently, since the
/// API has already returned the job id. The leaf-ingest kind is what
/// realises "triggers a fresh ingest via the existing pull-through
/// path … the cascade fires on completion".
const PREFETCH_INGEST_KIND: &str = "prefetch";

/// `trigger_source` value passed to [`JobsRepository::enqueue_task`]
/// for self-service enqueues, taken from the one definition of the set
/// ([`hort_domain::ports::jobs_repository::TriggerSource`]).
/// Distinguishes operator-initiated prefetches from cascade-initiated
/// ones, supporting operator-side audit. Note the underscore: the wire
/// literal is `self_service`, not `self-service`.
const PREFETCH_TRIGGER_SOURCE: &str = TriggerSource::SelfService.as_str();

/// Application use case for the repo-keyed self-service prefetch
/// endpoint.
///
/// Concrete `pub struct`, NOT a trait — mirrors every other use case
/// in `crates/hort-app/src/use_cases/`. Use cases are not dyn-dispatched
/// in this codebase; introducing a `pub trait SelfServicePrefetchUseCase`
/// would be a one-off pattern with no justification.
pub struct SelfServicePrefetchUseCase {
    repositories: Arc<dyn RepositoryRepository>,
    artifacts: Arc<dyn ArtifactRepository>,
    upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
    upstream_metadata: Arc<dyn UpstreamMetadataPort>,
    jobs: Arc<dyn JobsRepository>,
    rbac: Arc<ArcSwap<RbacEvaluator>>,
    /// Virtual-member resolution (ADR 0031). A `type: virtual` target's
    /// held-check walks its members in this priority order instead of
    /// querying the virtual's own id (a virtual repo owns no artifacts or
    /// upstream mapping of its own).
    virtual_resolution: Arc<VirtualResolutionUseCase>,
    /// Format-handler registry keyed by `RepositoryFormat`'s `Display`
    /// output, alias keys included — the composition root's
    /// `compiled_in_format_handlers()`. Gate 3 refuses a format whose
    /// handler declares no [`VersionDiscovery`], and the "pick latest"
    /// path orders upstream versions with the admitted handler's
    /// [`VersionDiscovery::version_ordering`], the same comparator the
    /// scheduled prefetch tick plans with. Required rather than defaulted:
    /// an empty registry would refuse every format.
    ///
    /// [`VersionDiscovery`]: hort_domain::ports::format_handler::VersionDiscovery
    /// [`VersionDiscovery::version_ordering`]: hort_domain::ports::format_handler::VersionDiscovery::version_ordering
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
}

impl SelfServicePrefetchUseCase {
    /// Construct a new `SelfServicePrefetchUseCase` from its outbound
    /// ports and the format-handler registry.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        artifacts: Arc<dyn ArtifactRepository>,
        upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
        upstream_metadata: Arc<dyn UpstreamMetadataPort>,
        jobs: Arc<dyn JobsRepository>,
        rbac: Arc<ArcSwap<RbacEvaluator>>,
        virtual_resolution: Arc<VirtualResolutionUseCase>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> Self {
        Self {
            repositories,
            artifacts,
            upstream_mappings,
            upstream_metadata,
            jobs,
            rbac,
            virtual_resolution,
            format_handlers,
        }
    }

    /// Enqueue a self-service prefetch batch for `repo_key`. See
    /// module-level docs for the full contract.
    #[instrument(skip(self, items))]
    pub async fn enqueue_self_service(
        &self,
        repo_key: &str,
        items: Vec<PrefetchRequestItem>,
        caller: &CallerPrincipal,
    ) -> AppResult<PrefetchOutcome> {
        // -------- Gate 1: token-kind (cheapest first) --------
        //
        // Pre-repo-resolution — fires before any port I/O. The `format`
        // label is unknown here because we have not resolved the repo
        // yet; emit `FORMAT_UNKNOWN` per the catalog's missing-format
        // sentinel rule. The `repository` label collapses to
        // `REPOSITORY_ALL` for pre-resolution gate ticks.
        //
        // CliSession OR ServiceAccount (issue #80 — see this file's module
        // docs and the `TOKEN_KIND_DENIED_MESSAGE` comment above for the
        // spec citation). PATs and the no-token-kind case remain denied here.
        if !matches!(
            caller.token_kind,
            Some(TokenKind::CliSession) | Some(TokenKind::ServiceAccount)
        ) {
            tracing::info!(
                caller_user_id = %caller.user_id,
                caller_token_kind = ?caller.token_kind,
                outcome = "denied",
                "self-service prefetch denied: token kind is not CliSession or ServiceAccount",
            );
            emit_prefetch_self_service(
                values::FORMAT_UNKNOWN,
                values::REPOSITORY_ALL,
                PrefetchSelfServiceResult::TokenKindDenied,
            );
            return Err(AppError::Domain(DomainError::Forbidden(
                TOKEN_KIND_DENIED_MESSAGE.into(),
            )));
        }

        // -------- Resolve repository (anti-enumeration via NotFound) --
        //
        // Mirrors `discovery_use_case` — a missing repo collapses to
        // `NotFound` without ticking a metric (per the catalog's
        // 13-value `result` ceiling — adding a "repo not found" bucket
        // would inflate cardinality without operator-actionable benefit;
        // the 404 envelope is the signal).
        let repository = match self.repositories.find_by_key(repo_key).await {
            Ok(r) => r,
            Err(DomainError::NotFound { .. }) => {
                return Err(AppError::Domain(DomainError::NotFound {
                    entity: "Repository",
                    id: repo_key.to_string(),
                }));
            }
            Err(other) => return Err(AppError::Domain(other)),
        };
        let format_label = repository.format.to_string();
        let repository_label = repository.key.clone();

        // -------- Gate 2: RBAC `Permission::Read ∧ Permission::Prefetch` --
        //
        // Both required — `Prefetch` alone without `Read` would let an
        // actor amplify against a repo they cannot enumerate; the AND
        // aligns prefetch authority with discovery authority. One denial
        // tick per call (not two — the operator sees a single failure
        // mode).
        let evaluator = self.rbac.load();
        let has_read = evaluator.authorize(caller, Permission::Read, Some(repository.id));
        let has_prefetch = evaluator.authorize(caller, Permission::Prefetch, Some(repository.id));
        if !(has_read && has_prefetch) {
            tracing::info!(
                caller_user_id = %caller.user_id,
                repository = %repository.key,
                has_read,
                has_prefetch,
                outcome = "denied",
                "self-service prefetch denied: missing Permission::Read AND Permission::Prefetch on repository",
            );
            emit_prefetch_self_service(
                &format_label,
                &repository_label,
                PrefetchSelfServiceResult::PermissionDenied,
            );
            return Err(AppError::Domain(DomainError::Forbidden(format!(
                "Permission::Read AND Permission::Prefetch required on repository {}",
                repository.key,
            ))));
        }

        // -------- Gate 3: the format lists versions at all -----------
        //
        // Derived from what the format's handler declares, the same
        // derivation the upstream port dispatches through — so a format
        // admitted here is never one the port turns away a call later,
        // and an unregistered format is refused rather than enqueued for
        // a leaf-ingest that has no handler to pull it with. One tick
        // per call.
        //
        // The admitted handler's group carries the comparator the "pick
        // latest" path orders upstream versions with — the one the
        // scheduled prefetch tick plans with, so the two prefetch
        // surfaces cannot disagree about how a format sorts its
        // versions. An alias key resolves its protocol's handler, and
        // with it its protocol's ordering. The `+ Sync` bound is
        // load-bearing — the per-item async loop holds the ref across
        // `.await` points, which requires the resulting future to be
        // `Send` (and for that, every borrow held across an await must
        // be `Sync`).
        let Some((handler, discovery)) = version_discovery_of(&self.format_handlers, &format_label)
        else {
            tracing::info!(
                caller_user_id = %caller.user_id,
                repository = %repository.key,
                format = %format_label,
                "self-service prefetch rejected: the format lists no versions",
            );
            emit_prefetch_self_service(
                &format_label,
                &repository_label,
                PrefetchSelfServiceResult::FormatUnsupported,
            );
            return Err(AppError::Domain(DomainError::Validation(
                no_version_discovery_message(
                    &self.format_handlers,
                    &repository.key,
                    &format_label,
                    None,
                ),
            )));
        };
        let ordering: &(dyn VersionOrdering + Send + Sync) = discovery.version_ordering();

        // -------- Resolve virtual members (ADR 0031 priority order) --
        //
        // Empty for a non-virtual repo — the single-repo path below
        // queries `repository.id` directly and needs no member list. A
        // virtual repo owns no artifacts and no upstream mapping of its
        // own; every held-check and upstream-capability lookup below
        // walks its members instead.
        let is_virtual = matches!(repository.repo_type, RepositoryType::Virtual);
        //
        // Both member lists are scoped to the protocol the virtual is
        // served through — the one its own handler speaks, derived from the
        // registry this use case already resolved that handler from, so it
        // is the set the virtual's protocol route resolves members with. A
        // member that protocol does not speak refuses the whole call
        // (`VirtualResolutionUseCase`): it is neither an owner to ignore
        // nor an enqueue target to warm.
        let served =
            ServedFormats::derive(&self.format_handlers, &protocol_format(handler.as_ref()));
        //
        // The ownership set comes first: it is the gate every item passes
        // through, so a virtual whose members cannot be listed at all
        // fails before anything else is resolved. It is deliberately NOT
        // Read-filtered — see `VirtualResolutionUseCase::unfiltered_members`
        // — and it never reaches the response envelope; the only thing
        // derived from it is the `bool` `name_owned_by_members` returns.
        // Resolved ONCE per call rather than per item.
        let ownership_members: Vec<Repository> = if is_virtual {
            self.virtual_resolution
                .unfiltered_members(&served, &repository)
                .await?
        } else {
            Vec::new()
        };
        let members: Vec<Repository> = if is_virtual {
            self.virtual_resolution
                .resolve_members(&served, &repository, Some(caller))
                .await?
        } else {
            Vec::new()
        };

        // -------- Resolve the enqueue target + its catch-all mapping --
        //
        // Non-virtual: the repo's own catch-all (`path_prefix == ""`)
        // mapping, exactly as before (mirrors `discovery_use_case` and
        // every other repo-scoped proxy call site). A hosted-only repo
        // (no mapping) cannot resolve `version = None`, so per-item
        // version resolution surfaces that case as a `failed` /
        // `UpstreamNotFound` entry below; an explicit version still gets
        // pre-flight-checked, then rejected at the enqueue step (never
        // discovered later, silently, by the leaf handler).
        //
        // Virtual: the first member (priority order) that has a
        // catch-all mapping — the member that would actually serve the
        // fetch. `None` for either shape means no upstream is configured
        // to warm through this target at all.
        let resolved_target: Option<(Uuid, RepositoryUpstreamMapping)> = if is_virtual {
            let mut found = None;
            for member in &members {
                if let Some(m) = self
                    .upstream_mappings
                    .list_for_repository(member.id)
                    .await
                    .map_err(AppError::Domain)?
                    .into_iter()
                    .find(|m| m.path_prefix.is_empty())
                {
                    found = Some((member.id, m));
                    break;
                }
            }
            found
        } else {
            self.upstream_mappings
                .list_for_repository(repository.id)
                .await
                .map_err(AppError::Domain)?
                .into_iter()
                .find(|m| m.path_prefix.is_empty())
                .map(|m| (repository.id, m))
        };

        // -------- Per-item iteration ----------------------------------
        let item_count = items.len();
        let mut outcome = PrefetchOutcome {
            enqueued_job_ids: Vec::new(),
            skipped_already_held: Vec::new(),
            rejected_packages: Vec::new(),
            failed: Vec::new(),
        };

        for item in items {
            self.process_item(
                &repository,
                &format_label,
                &repository_label,
                is_virtual,
                &members,
                &ownership_members,
                &resolved_target,
                ordering,
                item,
                &mut outcome,
            )
            .await;
        }

        // -------- Success log (audit trail) --------------------
        tracing::info!(
            repo_key = %repository.key,
            package_count = item_count,
            caller_user_id = %caller.user_id,
            caller_token_kind = ?caller.token_kind,
            enqueued = outcome.enqueued_job_ids.len(),
            skipped = outcome.skipped_already_held.len(),
            rejected = outcome.rejected_packages.len(),
            failed = outcome.failed.len(),
            "self-service prefetch enqueued",
        );

        Ok(outcome)
    }

    /// Single-item orchestration. Extracted from the batch loop so the
    /// continue-on-error contract is explicit at every per-item branch
    /// (no `?` propagation inside the loop; every error path lands in
    /// the envelope, not aborts the batch).
    #[allow(clippy::too_many_arguments)]
    async fn process_item(
        &self,
        repository: &Repository,
        format_label: &str,
        repository_label: &str,
        is_virtual: bool,
        members: &[Repository],
        ownership_members: &[Repository],
        resolved_target: &Option<(Uuid, RepositoryUpstreamMapping)>,
        ordering: &(dyn VersionOrdering + Send + Sync),
        item: PrefetchRequestItem,
        outcome: &mut PrefetchOutcome,
    ) {
        let coords_request = PackageCoords {
            package: item.package.clone(),
            version: item.version.clone(),
        };

        // ----- Name ownership, before anything else -------------------
        //
        // The enqueue target for a virtual repo is the first member with
        // a catch-all upstream mapping — a PROXY. ADR 0031 rule 2b says
        // a name a non-proxy member owns is never served from a proxy,
        // and warming one is how an upstream artifact would come to
        // exist under a locally-owned name in the first place. So the
        // same ownership question the download and index paths ask gets
        // asked here, before the target is used.
        //
        // **Ownership-first**, mirroring
        // `VirtualResolutionUseCase::aggregate_virtual_index`'s phase
        // ordering and for its reason: the `version = None` branch below
        // sends the requested name to the member's configured upstream,
        // so asking ownership afterwards would hand an internal name to
        // a public registry only to refuse the item anyway.
        //
        // `ownership_members` is unfiltered by the caller's Read and is
        // empty for a non-virtual target, so this is a no-op there. See
        // `VirtualResolutionUseCase::unfiltered_members` for why a
        // caller-filtered ownership check answers the wrong question,
        // and `name_owned_by_members` for what the `bool` does and does
        // not disclose.
        if self
            .name_is_owned_by_member(ownership_members, &item.package)
            .await
        {
            tracing::info!(
                repository = %repository.key,
                package = %item.package,
                outcome = "name_owned_by_member",
                "self-service prefetch refused: a non-proxy member of this virtual \
                 repository owns the requested name, so no upstream copy is warmed \
                 under it",
            );
            outcome.rejected_packages.push(RejectedItem {
                coords: coords_request,
                reason: RejectionReason::NameOwnedByMember,
            });
            emit_prefetch_self_service(
                format_label,
                repository_label,
                PrefetchSelfServiceResult::RejectedVersion,
            );
            return;
        }

        // ----- Resolve version (None ⇒ latest upstream) --------------
        let resolved_version = match item.version.clone() {
            Some(v) => v,
            None => {
                // Latest-upstream path requires a mapping AND a
                // successful list_versions call AND a non-empty result.
                let Some((_, mapping)) = resolved_target.as_ref() else {
                    // Hosted-only repo with `version = None` cannot
                    // resolve a latest — surface as a "not found"
                    // failure (no upstream catalog to consult).
                    outcome.failed.push(FailedItem {
                        coords: coords_request,
                        error: PrefetchItemError::UpstreamNotFound,
                    });
                    emit_prefetch_self_service(
                        format_label,
                        repository_label,
                        PrefetchSelfServiceResult::NotFound,
                    );
                    return;
                };
                match self
                    .upstream_metadata
                    .list_versions(format_label, mapping, &item.package)
                    .await
                {
                    Ok(versions) => {
                        let latest = versions
                            .iter()
                            .max_by(|a, b| ordering.compare(a, b))
                            .cloned();
                        match latest {
                            Some(v) => v,
                            None => {
                                // Upstream returned empty version set —
                                // treat as not-found (the package is
                                // unknown to the upstream catalog).
                                outcome.failed.push(FailedItem {
                                    coords: coords_request,
                                    error: PrefetchItemError::UpstreamNotFound,
                                });
                                emit_prefetch_self_service(
                                    format_label,
                                    repository_label,
                                    PrefetchSelfServiceResult::NotFound,
                                );
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        let item_err = upstream_fetch_to_item_error(&err);
                        outcome.failed.push(FailedItem {
                            coords: coords_request,
                            error: item_err,
                        });
                        emit_prefetch_self_service(
                            format_label,
                            repository_label,
                            prefetch_self_service_result_from_item_error(item_err),
                        );
                        return;
                    }
                }
            }
        };

        // Coords now carry the *resolved* version — when the caller
        // sent `version = None`, the operator-facing envelope still
        // records what HORT chose (so dashboards can correlate inputs).
        let coords_resolved = PackageCoords {
            package: item.package.clone(),
            version: Some(resolved_version.clone()),
        };

        // ----- Pre-flight against HORT's held set ---
        //
        // Virtual: member-aware — walk `members` in ADR 0031 priority
        // order and use the FIRST member that has any record of this
        // exact version (member precedence: a higher-priority member's
        // row — even a `QuarantineStatus::None` one — wins outright over
        // a lower-priority member's absence; mirrors the first-
        // authoritative walk `VirtualResolutionUseCase::resolve_download`
        // uses for the download path). `None` means no member holds any
        // record of the version — a candidate for enqueue.
        //
        // Non-virtual: the existing single-repo query.
        let held_match: Option<QuarantineStatus> = if is_virtual {
            match self
                .member_package_version_status(members, &item.package, &resolved_version)
                .await
            {
                Ok(status) => status,
                Err(err) => {
                    tracing::warn!(
                        repository = %repository.key,
                        package = %item.package,
                        error = %err,
                        "self-service prefetch: member-aware package_version_status failed; \
                         surfaced as Internal",
                    );
                    outcome.failed.push(FailedItem {
                        coords: coords_resolved,
                        error: PrefetchItemError::Internal,
                    });
                    emit_prefetch_self_service(
                        format_label,
                        repository_label,
                        PrefetchSelfServiceResult::Internal,
                    );
                    return;
                }
            }
        } else {
            let held_status = match self
                .artifacts
                .package_version_status(repository.id, &item.package)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    // Infrastructure error from the artifacts port —
                    // surface as a `failed` envelope entry rather than
                    // aborting the batch (continue-on-error contract).
                    // H7: AK-side infrastructure failure → `Internal`, NOT
                    // `network_error`. The old defensive fold mislabelled a
                    // server-side `package_version_status` fault as a network
                    // error, sending operators chasing egress/DNS.
                    tracing::warn!(
                        repository = %repository.key,
                        package = %item.package,
                        error = %err,
                        "self-service prefetch: package_version_status failed; surfaced as Internal",
                    );
                    outcome.failed.push(FailedItem {
                        coords: coords_resolved,
                        error: PrefetchItemError::Internal,
                    });
                    emit_prefetch_self_service(
                        format_label,
                        repository_label,
                        PrefetchSelfServiceResult::Internal,
                    );
                    return;
                }
            };
            held_status
                .iter()
                .find(|(v, _, _)| v == &resolved_version)
                .map(|(_, status, _)| *status)
        };

        if let Some(status) = held_match {
            match status {
                // `Released`, `Quarantined` (incl. the read-time
                // `QuarantinedAwaitingRelease` derivation, which the
                // projection returns as plain `Quarantined`), and `None`
                // all fold here: `package_version_status` reads only the
                // `artifacts` table, whose `checksum_sha256` /
                // `storage_key` columns are NOT NULL, so ANY row this
                // projection returns — regardless of `quarantine_status`
                // — asserts locally-ingested content. Ingested-or-not and
                // quarantine-lifecycle are two different dimensions:
                // row-presence answers the former, `status` only the
                // latter. A `None` row is content with no quarantine
                // lifecycle (a pure Sigstore-bundle referrer, or an
                // ingest with no matching scan policy) — already held,
                // never re-pulled. "Known upstream, not yet ingested" is
                // the row-ABSENT case (`held_match` is `None` at the
                // caller, handled below the match, not here).
                QuarantineStatus::Released
                | QuarantineStatus::Quarantined
                | QuarantineStatus::None => {
                    outcome.skipped_already_held.push(coords_resolved);
                    // Skipped items do NOT tick a per-item result —
                    // the `result` label set does not have a `skipped`
                    // bucket. (Per-item observability for "already held"
                    // lives in the response envelope partition counts,
                    // not in the metric.)
                    return;
                }
                QuarantineStatus::Rejected => {
                    outcome.rejected_packages.push(RejectedItem {
                        coords: coords_resolved,
                        reason: RejectionReason::ScanRejected,
                    });
                    emit_prefetch_self_service(
                        format_label,
                        repository_label,
                        PrefetchSelfServiceResult::RejectedVersion,
                    );
                    return;
                }
                QuarantineStatus::ScanIndeterminate => {
                    outcome.rejected_packages.push(RejectedItem {
                        coords: coords_resolved,
                        reason: RejectionReason::ScanIndeterminate,
                    });
                    emit_prefetch_self_service(
                        format_label,
                        repository_label,
                        PrefetchSelfServiceResult::RejectedVersion,
                    );
                    return;
                }
            }
        }

        // ----- Reject if there is no upstream-capable target ---------
        //
        // The version=None resolution branch above already caught the
        // no-mapping case for a repo with no explicit version request
        // (`UpstreamNotFound`, before any held-check). This is the
        // complementary guard for the two paths that reach here with
        // `resolved_target = None`: an EXPLICIT version against a
        // mapping-less direct repo, or a virtual repo none of whose
        // members can proxy.
        // Both reasons collapse to the same shape: prevention at
        // enqueue time, never a silent `short_circuited` discovered
        // later by the leaf handler.
        let Some((enqueue_repository_id, _)) = resolved_target else {
            outcome.failed.push(FailedItem {
                coords: coords_resolved,
                error: PrefetchItemError::NoUpstreamMapping,
            });
            emit_prefetch_self_service(
                format_label,
                repository_label,
                PrefetchSelfServiceResult::NoUpstreamMapping,
            );
            return;
        };

        // ----- Enqueue directly --------------------------------------
        //
        // Self-service prefetch is the EXPLICIT operator path — the
        // honest replacement for the removed `OnIndexFetch` implicit
        // trigger. The accepted item is enqueued directly, deliberately
        // NOT routed through the auto-trigger planner
        // (`PrefetchUseCase::plan`): that planner's `policy.enabled` /
        // `policy.triggers.contains(TransitiveDeps)` gates govern the
        // *automatic* triggers + the *on-ingest* cascade, and applying
        // them here made every explicit prefetch a silent no-op on a
        // default proxy repo (`PrefetchPolicy::default()` is disabled
        // with no triggers).
        //
        // The enqueued kind is `prefetch` (the leaf-ingest), NOT the
        // `prefetch-dependencies` cascade-driver — only the leaf-ingest
        // pulls + ingests a fresh root (the cascade-driver needs an
        // already-ingested `artifact_id`). The held/rejected pre-flight
        // above and the auth gates are the gates; the `max_descendants`
        // cascade cap applies later, if the on-ingest hook fires the
        // cascade for an ingested root with declared dependencies.

        // ----- Enqueue the prefetch leaf-ingest row ------------------
        //
        // `params` is the `PrefetchParams` shape the worker's
        // `PrefetchIngestHandler` decodes — `(repository_id, package,
        // version)`, no `current_depth` (that field belongs to the
        // cascade-driver, not the leaf-ingest). The handler resolves the
        // repo's format + catch-all upstream mapping, fetches upstream
        // metadata to recover the published checksum, and
        // `ingest_verified`s the pulled bytes (→ `quarantined`). The
        // transitive cascade then fires *on completion* via the
        // `IngestUseCase` on-ingest hook, gated on the repo's
        // `TransitiveDeps` trigger.
        //
        // trigger_source is `"self_service"`, which the
        // migration-009 comment frames as the operator-initiated ROOT
        // enqueue — distinct from the cascade-spawned `"prefetch"`
        // children (an unexpectedly high `self_service` rate is a
        // runaway operator, not a runaway cascade).
        let params = serde_json::json!({
            "repository_id": enqueue_repository_id,
            "package": item.package,
            "version": resolved_version,
        });

        match self
            .jobs
            .enqueue_task(
                PREFETCH_INGEST_KIND,
                &params,
                None,
                queue_priority(PREFETCH_INGEST_KIND, PREFETCH_TRIGGER_SOURCE),
                PREFETCH_TRIGGER_SOURCE,
                None, // non-destructive — no DB-side idempotency key (ADR 0028)
            )
            .await
        {
            Ok(
                hort_domain::ports::jobs_repository::EnqueueOutcome::Enqueued { job_id }
                | hort_domain::ports::jobs_repository::EnqueueOutcome::Duplicate {
                    existing_job_id: job_id,
                },
            ) => {
                // The `job_key` is `None` here so Duplicate cannot fire
                // from the DB layer; the partial-unique single-flight
                // that self-service prefetch relies on surfaces as
                // `Err(Conflict)` from the adapter below, not as a
                // Duplicate outcome. The Duplicate arm is fused with
                // Enqueued here purely to keep the call site exhaustive
                // — if a DB-side key is ever wired here, the operator
                // intent ("this coordinate is being pulled") is already
                // satisfied and the arm naturally Just Works.
                outcome.enqueued_job_ids.push(job_id);
                emit_prefetch_self_service(
                    format_label,
                    repository_label,
                    PrefetchSelfServiceResult::Success,
                );
            }
            Err(DomainError::Conflict(_)) => {
                // A single-flight conflict (another in-flight
                // `prefetch` leaf for the same `(repo, package,
                // version)` coordinate, the `jobs_prefetch_unique` L3
                // index target) means the operator-intent is already
                // covered. Surface as `skipped_already_held`, NOT
                // `failed`. (PullDedup + the artifacts
                // path-UNIQUE also absorb the redundant pull at ingest
                // time, so a non-`Conflict`-returning adapter is still
                // safe — this arm is the explicit-signal path.)
                outcome.skipped_already_held.push(coords_resolved);
            }
            Err(err) => {
                // H7: other jobs-port failures (e.g. a
                // `jobs_trigger_source_check` CHECK violation) are AK-side
                // infrastructure faults → `Internal`, NOT `network_error`.
                // (A `DomainError::Conflict` is handled by the
                // single-flight arm above.)
                tracing::warn!(
                    repository = %repository.key,
                    package = %item.package,
                    version = %resolved_version,
                    error = %err,
                    "self-service prefetch: enqueue_task failed; surfaced as Internal",
                );
                outcome.failed.push(FailedItem {
                    coords: coords_resolved,
                    error: PrefetchItemError::Internal,
                });
                emit_prefetch_self_service(
                    format_label,
                    repository_label,
                    PrefetchSelfServiceResult::Internal,
                );
            }
        }
    }

    /// Member-aware held-check (ADR 0031 aggregation order — see
    /// [`VirtualResolutionUseCase::resolve_members`]). Walks `members`
    /// (priority order, highest first) and returns the FIRST member's
    /// status for `resolved_version`: a lower-priority member's absence
    /// never overrides a higher-priority member's row, even a
    /// `QuarantineStatus::None` one — mirrors the first-authoritative
    /// walk `VirtualResolutionUseCase::resolve_download` uses for the
    /// download-serve path, applied to the held-status coordinate
    /// instead of a download URL. `Ok(None)` means no member holds any
    /// record of this exact version — a candidate for enqueue. Any
    /// member's port error propagates (the caller surfaces it as a
    /// per-item `Internal` failure).
    async fn member_package_version_status(
        &self,
        members: &[Repository],
        package: &str,
        resolved_version: &str,
    ) -> hort_domain::error::DomainResult<Option<QuarantineStatus>> {
        for member in members {
            let rows = self
                .artifacts
                .package_version_status(member.id, package)
                .await?;
            if let Some((_, status, _)) = rows.iter().find(|(v, _, _)| v == resolved_version) {
                return Ok(Some(*status));
            }
        }
        Ok(None)
    }

    /// Does any non-proxy member of this virtual repository hold the
    /// requested name — including a member the caller cannot Read?
    ///
    /// Supplies the per-member name lookup to
    /// [`VirtualResolutionUseCase::name_owned_by_any_member`], which
    /// owns the ownership rule itself (ADR 0031 rule 2b, non-proxy only,
    /// fail-closed on an errored member) so this call site cannot
    /// diverge from the download and index paths' version of it.
    ///
    /// "Holds the name" is name-level, not version-level: any version
    /// at all is ownership. That is deliberate and is the half a
    /// per-version held-check cannot reach — a member owning
    /// `internal-lib` at `1.0` makes `internal-lib` theirs at every
    /// version, which is precisely the new-version confusion variant
    /// rule 2b closes.
    ///
    /// A port error for a member maps to
    /// [`MemberNamePresence::Unavailable`], i.e. "potential owner" — an
    /// outage of the trusted owner must not read as the name being free.
    async fn name_is_owned_by_member(
        &self,
        ownership_members: &[Repository],
        package: &str,
    ) -> bool {
        name_owned_by_members(ownership_members, |member| {
            let artifacts = Arc::clone(&self.artifacts);
            let package = package.to_string();
            async move {
                match artifacts.package_version_status(member.id, &package).await {
                    Ok(rows) if rows.is_empty() => MemberNamePresence::Absent,
                    Ok(_) => MemberNamePresence::Present,
                    Err(_) => MemberNamePresence::Unavailable,
                }
            }
        })
        .await
    }

    /// Read-only outcome of a prefetch job minted by
    /// [`Self::enqueue_self_service`] on the same repository —
    /// `GET /api/v1/repositories/{repo_key}/prefetch/jobs/{job_id}`.
    ///
    /// **Authz is IDENTICAL to `enqueue_self_service`**: the same Gate 1
    /// (token-kind: `CliSession` OR `ServiceAccount`) and the same Gate 2
    /// (`Permission::Read ∧ Permission::Prefetch` on the resolved repo).
    /// The read surface must admit exactly the caller that could have
    /// minted the job id — no more, no less. This is a GET endpoint, so
    /// it routes through `extract_optional_principal` rather than
    /// `require_principal` (`hort-http-core::router.rs`'s method-based
    /// dispatch); `caller: None` (no token, or an unvalidatable one) is
    /// rejected with `AppError::Unauthorized`, mirroring
    /// `DiscoveryUseCase::list_versions`'s Gate 0.
    ///
    /// **Cross-repo isolation:** a `job_id` that exists but belongs to a
    /// DIFFERENT repository, or is not a `prefetch` / `prefetch-dependencies`
    /// job, is indistinguishable from an unknown id — both collapse to
    /// `DomainError::NotFound`. No field of another repository's job is
    /// ever returned to a caller who cannot enumerate it.
    #[instrument(skip(self))]
    pub async fn get_prefetch_job_outcome(
        &self,
        repo_key: &str,
        job_id: Uuid,
        caller: Option<&CallerPrincipal>,
    ) -> AppResult<hort_domain::ports::jobs_repository::JobRow> {
        // -------- Gate 0: anonymous read-endpoint pattern -------------
        let caller = caller.ok_or_else(|| {
            AppError::Unauthorized("prefetch job outcome requires authentication".into())
        })?;

        // -------- Gate 1: token-kind (mirrors enqueue_self_service) ---
        if !matches!(
            caller.token_kind,
            Some(TokenKind::CliSession) | Some(TokenKind::ServiceAccount)
        ) {
            return Err(AppError::Domain(DomainError::Forbidden(
                TOKEN_KIND_DENIED_MESSAGE.into(),
            )));
        }

        // -------- Resolve repository (anti-enumeration via NotFound) --
        let repository = match self.repositories.find_by_key(repo_key).await {
            Ok(r) => r,
            Err(DomainError::NotFound { .. }) => {
                return Err(AppError::Domain(DomainError::NotFound {
                    entity: "Repository",
                    id: repo_key.to_string(),
                }));
            }
            Err(other) => return Err(AppError::Domain(other)),
        };

        // -------- Gate 2: RBAC Read ∧ Prefetch (mirrors enqueue_self_service) --
        let evaluator = self.rbac.load();
        let has_read = evaluator.authorize(caller, Permission::Read, Some(repository.id));
        let has_prefetch = evaluator.authorize(caller, Permission::Prefetch, Some(repository.id));
        if !(has_read && has_prefetch) {
            return Err(AppError::Domain(DomainError::Forbidden(format!(
                "Permission::Read AND Permission::Prefetch required on repository {}",
                repository.key,
            ))));
        }

        // -------- Fetch + repo/kind-scope the job ---------------------
        let not_found = || {
            AppError::Domain(DomainError::NotFound {
                entity: "PrefetchJob",
                id: job_id.to_string(),
            })
        };
        let job = self
            .jobs
            .get_job(job_id)
            .await
            .map_err(AppError::from)?
            .ok_or_else(not_found)?;

        if !matches!(job.kind.as_str(), "prefetch" | "prefetch-dependencies") {
            return Err(not_found());
        }

        // The physical `repository_id` column is populated only for
        // `kind='scan'` rows (`KindFields::Scan`); a prefetch row carries
        // its target repository inside `params.repository_id` instead
        // (`PrefetchParams` / `PrefetchDependenciesParams`).
        let job_repository_id = job
            .params
            .as_ref()
            .and_then(|p| p.get("repository_id"))
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());
        if job_repository_id != Some(repository.id) {
            return Err(not_found());
        }

        Ok(job)
    }
}

/// Map an [`UpstreamFetchError`] to the matching [`PrefetchItemError`]
/// for the per-item `failed` bucket. One-line conversion — the eight
/// fetch variants map 1:1; the `UnsupportedFormat` arm never reaches
/// here because gate 3 refuses, before any per-item call, every format
/// the port would answer it for.
fn upstream_fetch_to_item_error(err: &UpstreamFetchError) -> PrefetchItemError {
    match err {
        UpstreamFetchError::NotFound => PrefetchItemError::UpstreamNotFound,
        UpstreamFetchError::Unauthorized => PrefetchItemError::Unauthorized,
        UpstreamFetchError::RateLimited => PrefetchItemError::RateLimited,
        UpstreamFetchError::Upstream4xx { .. } => PrefetchItemError::Upstream4xx,
        UpstreamFetchError::Upstream5xx { .. } => PrefetchItemError::Upstream5xx,
        UpstreamFetchError::NetworkError(_) => PrefetchItemError::NetworkError,
        UpstreamFetchError::Timeout => PrefetchItemError::Timeout,
        UpstreamFetchError::ParseError(_) => PrefetchItemError::ParseError,
        // Defensive — gate 3 and the port derive participation from the
        // same registry (`version_discovery_of`), so the port answers
        // this only for a format gate 3 already refused. If a composition
        // ever built the two over different registries, surfacing as
        // `NetworkError` keeps the metric closed and the batch
        // progressing.
        UpstreamFetchError::UnsupportedFormat => PrefetchItemError::NetworkError,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    use arc_swap::ArcSwap;
    use chrono::Utc;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::entities::repository::{PrefetchTrigger, Repository, RepositoryFormat};
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use uuid::Uuid;

    use crate::task_handlers::prefetch_ingest::PrefetchParams;
    use crate::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
    use crate::use_cases::test_support::{
        participating_stub_registry, sample_repository, MockArtifactRepository, MockJobsRepository,
        MockRepositoryRepository, MockRepositoryUpstreamMappingRepository,
        MockUpstreamMetadataPort, StubFormatHandler,
    };

    // --- fixtures --------------------------------------------------------

    fn caller_cli_session(claims: &[&str]) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            claims: claims.iter().map(|s| (*s).to_string()).collect(),
            token_kind: Some(TokenKind::CliSession),
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn caller_with_token_kind(claims: &[&str], kind: Option<TokenKind>) -> CallerPrincipal {
        let mut c = caller_cli_session(claims);
        c.token_kind = kind;
        c
    }

    fn npm_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Npm;
        r.is_public = false;
        // Ensure the planner's policy gate lets us through.
        r.prefetch_policy.enabled = true;
        r.prefetch_policy.depth = 4;
        r.prefetch_policy.triggers = vec![PrefetchTrigger::TransitiveDeps];
        r
    }

    fn oci_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Oci;
        r.is_public = false;
        r
    }

    fn maven_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Maven;
        r.is_public = false;
        r
    }

    fn pypi_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Pypi;
        r.is_public = false;
        r.prefetch_policy.enabled = true;
        r.prefetch_policy.depth = 4;
        r.prefetch_policy.triggers = vec![PrefetchTrigger::TransitiveDeps];
        r
    }

    fn virtual_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Npm;
        r.repo_type = RepositoryType::Virtual;
        r.is_public = false;
        r
    }

    /// A `Hosted`-typed member repo — a member that can OWN a name
    /// (ADR 0031 rule 2b: proxies never own).
    fn hosted_member_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Npm;
        r.repo_type = RepositoryType::Hosted;
        r.is_public = false;
        r
    }

    /// A `Proxy`-typed member repo (as opposed to `virtual_repo()`'s
    /// default `Hosted`), for tests that pin the "direct POST against a
    /// proxy member behaves exactly as today" regression.
    fn proxy_member_repo() -> Repository {
        let mut r = sample_repository();
        r.format = RepositoryFormat::Npm;
        r.repo_type = RepositoryType::Proxy;
        r.is_public = false;
        r
    }

    fn evaluator_with_grants(grants: Vec<PermissionGrant>) -> RbacEvaluator {
        RbacEvaluator::new(grants)
    }

    fn grant(subject_claim: &str, repo_id: Uuid, permission: Permission) -> PermissionGrant {
        PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(vec![subject_claim.to_string()]),
            repository_id: Some(repo_id),
            permission,
            created_at: Utc::now(),
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    fn evaluator_with_read_and_prefetch(claim: &str, repo_id: Uuid) -> RbacEvaluator {
        evaluator_with_grants(vec![
            grant(claim, repo_id, Permission::Read),
            grant(claim, repo_id, Permission::Prefetch),
        ])
    }

    fn empty_evaluator() -> RbacEvaluator {
        RbacEvaluator::new(Vec::new())
    }

    fn mapping(repo_id: Uuid) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: String::new(),
            upstream_url: "https://registry.example/".into(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: now,
            updated_at: now,
        }
    }

    struct Harness {
        uc: SelfServicePrefetchUseCase,
        repositories: Arc<MockRepositoryRepository>,
        artifacts: Arc<MockArtifactRepository>,
        mappings: Arc<MockRepositoryUpstreamMappingRepository>,
        upstream: Arc<MockUpstreamMetadataPort>,
        jobs: Arc<MockJobsRepository>,
    }

    /// Build a `VirtualResolutionUseCase` over `repos` with anti-
    /// enumeration disabled — every wired member is visible. Member
    /// Read-visibility is not under test anywhere in this module; the
    /// top-level RBAC gate (Gate 2, on the virtual repo itself) is what
    /// every test here exercises via its own `evaluator` argument, so a
    /// second, independent per-member Read gate would be redundant
    /// complexity with no invariant of its own to pin.
    fn virtual_resolution_for(
        repos: Arc<MockRepositoryRepository>,
    ) -> Arc<VirtualResolutionUseCase> {
        let repository_access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone() as Arc<dyn RepositoryRepository>,
            RbacAccess::Disabled,
            true,
        ));
        Arc::new(VirtualResolutionUseCase::new(
            repos as Arc<dyn RepositoryRepository>,
            repository_access,
        ))
    }

    /// [`virtual_resolution_for`] with per-member Read enforcement ON —
    /// what the name-ownership tests need, because the whole point of
    /// those is a member the caller cannot see. `evaluator` is the same
    /// grant set the top-level gate uses, so a member with no grant in
    /// it is filtered out of `resolve_members` (collapsed to `NotFound`
    /// per ADR 0021) exactly as in production.
    fn virtual_resolution_rbac_filtered(
        repos: Arc<MockRepositoryRepository>,
        rbac: Arc<ArcSwap<RbacEvaluator>>,
    ) -> Arc<VirtualResolutionUseCase> {
        let repository_access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone() as Arc<dyn RepositoryRepository>,
            RbacAccess::Enabled(rbac),
            true,
        ));
        Arc::new(VirtualResolutionUseCase::new(
            repos as Arc<dyn RepositoryRepository>,
            repository_access,
        ))
    }

    /// [`wire_with_repos`] with per-member Read enforcement ON (see
    /// [`virtual_resolution_rbac_filtered`]).
    fn wire_with_repos_member_read_enforced(
        repos: Vec<Repository>,
        evaluator: RbacEvaluator,
    ) -> Harness {
        let repositories = Arc::new(MockRepositoryRepository::new());
        for repo in repos {
            repositories.insert(repo);
        }
        let artifacts = Arc::new(MockArtifactRepository::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let upstream = Arc::new(MockUpstreamMetadataPort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let rbac = Arc::new(ArcSwap::from_pointee(evaluator));
        let virtual_resolution =
            virtual_resolution_rbac_filtered(repositories.clone(), rbac.clone());
        let uc = SelfServicePrefetchUseCase::new(
            repositories.clone(),
            artifacts.clone(),
            mappings.clone(),
            upstream.clone(),
            jobs.clone(),
            rbac,
            virtual_resolution,
            registry(),
        );
        Harness {
            uc,
            repositories,
            artifacts,
            mappings,
            upstream,
            jobs,
        }
    }

    fn wire(repo: Repository, evaluator: RbacEvaluator) -> Harness {
        wire_with_repos(vec![repo], evaluator)
    }

    /// The registry the use case is built over: a participating handler
    /// under each of npm, pypi, cargo and maven, and under `oci` one that
    /// declares no version discovery and names its own protocol's listing.
    fn registry() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut handlers = participating_stub_registry();
        handlers.insert(
            "oci".into(),
            Arc::new(
                StubFormatHandler::new("oci")
                    .without_version_discovery()
                    .with_native_version_listing("/v2"),
            ),
        );
        handlers
    }

    /// Like [`wire`], but inserts every repo in `repos` up front — for
    /// virtual-repo tests that need the virtual root PLUS its members
    /// visible to the same `MockRepositoryRepository`. Member ordering
    /// (ADR 0031 priority) is seeded separately via
    /// `MockRepositoryRepository::seed_virtual_member`, called by the
    /// test after `wire_with_repos` returns.
    fn wire_with_repos(repos: Vec<Repository>, evaluator: RbacEvaluator) -> Harness {
        let repositories = Arc::new(MockRepositoryRepository::new());
        for repo in repos {
            repositories.insert(repo);
        }
        let artifacts = Arc::new(MockArtifactRepository::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let upstream = Arc::new(MockUpstreamMetadataPort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let rbac = Arc::new(ArcSwap::from_pointee(evaluator));
        let virtual_resolution = virtual_resolution_for(repositories.clone());
        let uc = SelfServicePrefetchUseCase::new(
            repositories.clone(),
            artifacts.clone(),
            mappings.clone(),
            upstream.clone(),
            jobs.clone(),
            rbac,
            virtual_resolution,
            registry(),
        );
        Harness {
            uc,
            repositories,
            artifacts,
            mappings,
            upstream,
            jobs,
        }
    }

    /// Capture metrics + run a future, then return the snapshot.
    /// Same pattern as `discovery_use_case_tests::capture`.
    fn capture<F>(f: F) -> Vec<(metrics_util::CompositeKey, DebugValue)>
    where
        F: FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter: Snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(f());
        });
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(k, _u, _d, v)| (k, v))
            .collect()
    }

    fn counter_value(
        snap: &[(metrics_util::CompositeKey, DebugValue)],
        name: &str,
        result_label: &str,
    ) -> Option<u64> {
        for (key, value) in snap {
            if key.key().name() != name {
                continue;
            }
            let labels: HashMap<&str, &str> =
                key.key().labels().map(|l| (l.key(), l.value())).collect();
            if labels.get("result") != Some(&result_label) {
                continue;
            }
            if let DebugValue::Counter(v) = value {
                return Some(*v);
            }
        }
        None
    }

    fn item(pkg: &str, version: Option<&str>) -> PrefetchRequestItem {
        PrefetchRequestItem {
            package: pkg.into(),
            version: version.map(str::to_string),
        }
    }

    // ============================================================
    // H7 regression guard — code↔schema trigger_source drift
    // ============================================================

    /// H7: the `trigger_source` this use case writes must be a value the
    /// `jobs.trigger_source` column accepts, or every enqueue 500s on a
    /// `23514` constraint violation. rc.5 shipped the code fix
    /// (`PREFETCH_TRIGGER_SOURCE = "self_service"`) but NOT the schema
    /// value, and this guard is what catches that class of drift in the
    /// DB-free `--lib` gate.
    ///
    /// It used to prove the point by parsing
    /// `migrations/009_scan_jobs_and_findings.sql` with a local scanner.
    /// Two things were wrong with that, and both are why it is gone:
    ///
    /// - **it read the wrong list.** 009's inline CHECK is what a *fresh*
    ///   install starts from. The list a migrated database enforces is
    ///   the one defined by the newest migration that defines it, so a
    ///   later redefinition would have left this test asserting against
    ///   a set no running database had.
    /// - **it was a second parser of the same CHECK**, in a use case,
    ///   which is one more place the set was spoken.
    ///
    /// So the assertion is now against
    /// [`TriggerSource`](hort_domain::ports::jobs_repository::TriggerSource),
    /// the one definition of the set — and the SQL side is bound to that
    /// type, over the *effective* list, by
    /// `crates/hort-adapters-postgres/tests/jobs_trigger_source_check_lockstep_guard.rs`.
    /// Membership in the type therefore transitively proves CHECK
    /// membership, without this file parsing any SQL.
    #[test]
    fn prefetch_trigger_source_is_a_member_of_the_trigger_source_set() {
        let parsed: TriggerSource = PREFETCH_TRIGGER_SOURCE.parse().unwrap_or_else(|e| {
            panic!(
                "self-service trigger_source `{PREFETCH_TRIGGER_SOURCE}` is not a \
                 trigger-source literal: {e}"
            )
        });
        assert_eq!(
            parsed.as_str(),
            PREFETCH_TRIGGER_SOURCE,
            "the constant must be the variant's own wire literal"
        );
        // The wire literal itself, pinned: `self_service` with an
        // underscore. `self-service` is the near-miss the hyphenated
        // siblings (`seed-import`, `register-by-hash`) invite, and it is
        // not in the set.
        assert_eq!(PREFETCH_TRIGGER_SOURCE, "self_service");
    }

    // ============================================================
    // Gate 1: token-kind
    // ============================================================

    #[test]
    fn token_kind_denied_for_pat_caller_ticks_once_and_returns_forbidden() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                let actor = caller_with_token_kind(&["dev"], Some(TokenKind::Pat));
                let err =
                    h.uc.enqueue_self_service("any-key", vec![item("p", Some("1"))], &actor)
                        .await
                        .expect_err("PAT must be rejected");
                assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
                if let AppError::Domain(DomainError::Forbidden(msg)) = err {
                    assert!(msg.contains("CLI session"), "msg: {msg}");
                }
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "token_kind_denied",
            ),
            Some(1)
        );
    }

    // ============================================================
    // issue #80 token matrix: SA+grant 200 / SA-grant 403 / PAT rejected /
    // CliSession identical. All four share the same repo + grant + item
    // shape (npm_repo, a single explicit-version item, a mapping wired so
    // the leaf-ingest enqueues cleanly) so the ONLY variable is token kind
    // + grants — proving the RBAC gate, not token kind, is what
    // distinguishes an authorized ServiceAccount caller from an
    // unauthorized one. The PAT-rejected case is covered by
    // `token_kind_denied_for_pat_caller_ticks_once_and_returns_forbidden`
    // above (unchanged by this issue).
    // ============================================================

    #[test]
    fn service_account_with_prefetch_grant_succeeds_and_enqueues() {
        // SA + grant -> 200/queued. Proves issue #80's core change: a
        // ServiceAccount bearer is no longer rejected at the token-kind
        // gate when its resolved grants include Read + Prefetch on the
        // target repo (docs/ci/hort-quarantine-integration.md's CI
        // prefetch-caller design).
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("gha-ci", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_with_token_kind(&["gha-ci"], Some(TokenKind::ServiceAccount));
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("a", Some("1.0.0"))], &actor)
                        .await
                        .expect("SA with Read+Prefetch grants must be admitted");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                assert!(outcome.skipped_already_held.is_empty());
                assert!(outcome.rejected_packages.is_empty());
                assert!(outcome.failed.is_empty());
            })
        });
        // Neither denial gate ticked — the call passed both Gate 1 and
        // Gate 2 cleanly.
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "token_kind_denied"
            ),
            None
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            None
        );
    }

    #[test]
    fn service_account_without_prefetch_grant_is_permission_denied_not_token_kind_denied() {
        // SA - grant -> 403, but via the RBAC gate (authority), NOT the
        // token-kind gate (kind). This is the distinction issue #80's
        // design requires: a ServiceAccount is never rejected for BEING a
        // service account, only for lacking the grant.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                // Read-only grant: holds Read (so it could enumerate) but
                // not Prefetch -- deliberately NOT the same as "no grants
                // at all", to prove this is the AND gate rejecting, same
                // as the existing CliSession Read-only-rejected test.
                let eval = evaluator_with_grants(vec![grant(
                    "gha-ci-readonly",
                    repo_id,
                    Permission::Read,
                )]);
                let h = wire(repo, eval);
                let actor =
                    caller_with_token_kind(&["gha-ci-readonly"], Some(TokenKind::ServiceAccount));
                let err =
                    h.uc.enqueue_self_service(&key, vec![item("a", Some("1.0.0"))], &actor)
                        .await
                        .expect_err("SA without a Prefetch grant must be denied");
                if let AppError::Domain(DomainError::Forbidden(msg)) = err {
                    assert!(msg.contains("Prefetch"), "msg: {msg}");
                } else {
                    panic!("expected Forbidden, got other variant");
                }
            })
        });
        // Denied by Gate 2 (authority), never reached/tripped Gate 1
        // (kind) -- the token-kind gate admitted the SA caller.
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "token_kind_denied"
            ),
            None
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            Some(1)
        );
    }

    #[test]
    fn cli_session_with_prefetch_grant_succeeds_identically_to_service_account() {
        // CliSession -> byte-identical behavior to the SA+grant case above
        // (same repo/grant-shape/item; only the token kind differs) --
        // proves this issue did not change CliSession's existing behavior.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("a", Some("1.0.0"))], &actor)
                        .await
                        .expect("CliSession with Read+Prefetch grants must be admitted");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                assert!(outcome.skipped_already_held.is_empty());
                assert!(outcome.rejected_packages.is_empty());
                assert!(outcome.failed.is_empty());
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "token_kind_denied"
            ),
            None
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            None
        );
    }

    #[test]
    fn token_kind_denied_for_none_kind_ticks_once() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                let actor = caller_with_token_kind(&["dev"], None);
                let _err =
                    h.uc.enqueue_self_service("k", vec![], &actor)
                        .await
                        .expect_err("None token-kind must be rejected");
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "token_kind_denied"
            ),
            Some(1)
        );
    }

    // ============================================================
    // Gate 2: RBAC (Read ∧ Prefetch)
    // ============================================================

    #[test]
    fn permission_denied_when_caller_lacks_both_grants() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let key = repo.key.clone();
                let h = wire(repo, empty_evaluator());
                let actor = caller_cli_session(&[]);
                let err =
                    h.uc.enqueue_self_service(&key, vec![], &actor)
                        .await
                        .expect_err("missing both grants must deny");
                assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            Some(1)
        );
    }

    #[test]
    fn permission_denied_when_caller_holds_read_but_not_prefetch() {
        // Read alone is insufficient; the AND gate must reject.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let eval = evaluator_with_grants(vec![grant("dev", repo_id, Permission::Read)]);
                let h = wire(repo, eval);
                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.enqueue_self_service(&key, vec![], &actor)
                        .await
                        .expect_err("Read-only must be rejected");
                if let AppError::Domain(DomainError::Forbidden(msg)) = err {
                    assert!(msg.contains("Read"), "msg: {msg}");
                    assert!(msg.contains("Prefetch"), "msg: {msg}");
                } else {
                    panic!("expected Forbidden, got other variant");
                }
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            Some(1)
        );
    }

    #[test]
    fn permission_denied_when_caller_holds_prefetch_but_not_read() {
        // Prefetch without Read is the dangerous case (amplify against
        // a repo the actor cannot enumerate); the AND gate must reject.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let eval = evaluator_with_grants(vec![grant("dev", repo_id, Permission::Prefetch)]);
                let h = wire(repo, eval);
                let actor = caller_cli_session(&["dev"]);
                let _err =
                    h.uc.enqueue_self_service(&key, vec![], &actor)
                        .await
                        .expect_err("Prefetch-only must be rejected");
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "permission_denied"
            ),
            Some(1)
        );
    }

    // ============================================================
    // Repository resolution: anti-enumeration NotFound
    // ============================================================

    #[tokio::test]
    async fn unknown_repository_key_returns_notfound() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);
        let err =
            h.uc.enqueue_self_service("does-not-exist", vec![], &actor)
                .await
                .expect_err("unknown repo must NotFound");
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    // ============================================================
    // Gate 3: a format that lists no versions
    // ============================================================

    /// Refused once per call, with the one wording: the repository, its
    /// format, and the request its own protocol answers — under a `<name>`
    /// placeholder, since the refusal answers a batch. Nothing is enqueued
    /// and the port is never asked.
    #[test]
    fn a_format_without_version_discovery_is_refused_once_per_call() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = oci_repo();
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.enqueue_self_service(
                        &repo_key,
                        vec![item("library/alpine", Some("3.18")), item("busybox", None)],
                        &actor,
                    )
                    .await
                    .expect_err("a format that lists no versions is refused");
                assert_eq!(
                    err.to_string(),
                    format!(
                        "validation: repository {repo_key} is format oci, which does not list \
                         versions through discovery or self-service prefetch; ask its own \
                         protocol instead: GET /v2/{repo_key}/<name>"
                    )
                );
                assert!(h.jobs.enqueue_calls().is_empty(), "nothing is enqueued");
                assert!(h.upstream.calls().is_empty(), "the port is never asked");
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "format_unsupported"
            ),
            Some(1)
        );
    }

    /// A format the registry has no handler for is refused too, rather
    /// than having an explicit version enqueued for a leaf-ingest with no
    /// handler to pull it with.
    #[test]
    fn a_format_with_no_handler_is_refused_rather_than_enqueued() {
        let snap = capture(|| {
            Box::pin(async {
                let mut repo = sample_repository();
                repo.format = RepositoryFormat::Rubygems;
                repo.is_public = false;
                let repo_id = repo.id;
                let repo_key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let err = h
                    .uc
                    .enqueue_self_service(&repo_key, vec![item("rails", Some("7.1.0"))], &actor)
                    .await
                    .expect_err("a format with no handler is refused");
                assert_eq!(
                    err.to_string(),
                    format!(
                        "validation: repository {repo_key} is format rubygems, which does not \
                         list versions through discovery or self-service prefetch"
                    )
                );
                assert!(h.jobs.enqueue_calls().is_empty(), "nothing is enqueued");
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "format_unsupported"
            ),
            Some(1)
        );
    }

    // ============================================================
    // Empty `items` — no per-item ticks, no enqueues
    // ============================================================

    #[test]
    fn empty_items_returns_empty_envelope_and_no_per_item_ticks() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert!(outcome.skipped_already_held.is_empty());
                assert!(outcome.rejected_packages.is_empty());
                assert!(outcome.failed.is_empty());
                assert!(h.jobs.enqueue_calls().is_empty(), "no enqueues");
            })
        });
        // No per-item ticks — only the gate ticks would fire, and all
        // three gates passed.
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
        assert!(counter_value(
            &snap,
            "hort_prefetch_self_service_total",
            "token_kind_denied"
        )
        .is_none());
    }

    // ============================================================
    // Happy paths
    // ============================================================

    #[test]
    fn all_success_enqueues_each_item_and_ticks_success_per_item() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(
                        &key,
                        vec![
                            item("a", Some("1.0.0")),
                            item("b", Some("2.0.0")),
                            item("c", Some("3.0.0")),
                        ],
                        &actor,
                    )
                    .await
                    .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 3);
                assert!(outcome.skipped_already_held.is_empty());
                assert!(outcome.rejected_packages.is_empty());
                assert!(outcome.failed.is_empty());

                // Verify the leaf-ingest call shape (H8): kind="prefetch"
                // (the `PrefetchIngestHandler` kind), actor_id=None, json
                // params with `repository_id`/`package`/`version` and NO
                // `current_depth` (that field is the cascade-driver's, not
                // the leaf-ingest's).
                let calls = h.jobs.enqueue_calls();
                assert_eq!(calls.len(), 3);
                for (kind, params, actor_id) in &calls {
                    assert_eq!(kind, "prefetch");
                    assert!(actor_id.is_none(), "actor_id is None per design");
                    assert!(params.is_object());
                    assert!(params.get("repository_id").is_some());
                    assert!(params.get("package").is_some());
                    assert!(params.get("version").is_some());
                    assert!(
                        params.get("current_depth").is_none(),
                        "leaf-ingest params must not carry the cascade-driver `current_depth`",
                    );
                }
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(3)
        );
    }

    #[test]
    fn version_none_resolves_latest_from_upstream() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions(
                    "npm",
                    "left-pad",
                    Ok(vec!["1.0.0".into(), "1.1.0".into(), "2.0.0".into()]),
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("left-pad", None)], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                // The picked version (2.0.0) must appear in the
                // enqueued params payload — verifies the planner
                // path consulted the ordering.
                let calls = h.jobs.enqueue_calls();
                assert_eq!(calls[0].1["version"].as_str(), Some("2.0.0"));
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    #[tokio::test]
    async fn enqueues_consumable_prefetch_leaf_job_not_unconsumable_cascade_driver() {
        // Regression pin. Self-service prefetch
        // must enqueue the `prefetch` LEAF-INGEST kind — the existing
        // pull-through path: prefetch of an unknown-status
        // version triggers a fresh ingest via the existing
        // pull-through path, and the cascade fires on completion. Its
        // `PrefetchIngestHandler` pulls + ingests the root
        // `(repository_id, package, version)` from upstream.
        //
        // The earlier code enqueued `prefetch-dependencies` — the
        // cascade-DRIVER kind, whose `PrefetchDependenciesHandler`
        // requires an already-ingested `artifact_id` to read an existing
        // manifest. For a not-yet-ingested root that field is absent, so
        // the worker failed deserialization ("missing field
        // `artifact_id`"), the job terminally failed, and nothing
        // ingested — *silently*, because the API had already returned the
        // job id (worse than an explicit constraint 500). Pin BOTH the
        // kind AND that the worker's leaf consumer can actually
        // deserialize the params the use case produces.
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        h.mappings.upsert(mapping(repo_id)).await.unwrap();
        let actor = caller_cli_session(&["dev"]);
        let outcome =
            h.uc.enqueue_self_service(&key, vec![item("is-number", Some("7.0.0"))], &actor)
                .await
                .expect("ok");
        assert_eq!(outcome.enqueued_job_ids.len(), 1);

        let calls = h.jobs.enqueue_calls();
        assert_eq!(calls.len(), 1, "exactly one enqueue for the single item");
        let (kind, params, _actor_id) = &calls[0];
        assert_eq!(
            kind, "prefetch",
            "self-service must enqueue the leaf-ingest kind that pulls + ingests the root \
             coordinate, NOT the cascade-driver `prefetch-dependencies` (which needs an \
             already-ingested artifact_id and cannot ingest a fresh root)",
        );
        // The worker dispatches by `kind` to `PrefetchIngestHandler`,
        // which deserializes `params` into `PrefetchParams`. A
        // producer→consumer params drift here is exactly the H8 defect:
        // a row the handler for its `kind` cannot parse.
        serde_json::from_value::<PrefetchParams>(params.clone())
            .expect("worker's prefetch-leaf handler must deserialize the enqueued params");
        // And the root coordinate must be carried verbatim.
        assert_eq!(params["package"].as_str(), Some("is-number"));
        assert_eq!(params["version"].as_str(), Some("7.0.0"));
    }

    // ============================================================
    // Already-held buckets (Released / Quarantined / None fold together)
    // ============================================================

    #[test]
    fn already_held_released_skips() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Released)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert_eq!(outcome.skipped_already_held[0].package, "p");
                assert!(h.jobs.enqueue_calls().is_empty());
            })
        });
        // Skipped is not a `result` label — verify no per-item
        // success tick.
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    /// The truthful-envelope property, pinned for Maven specifically:
    /// a re-POST of an already-warmed GAV — pinned version,
    /// colon-joined `groupId:artifactId` package — must classify as
    /// `skipped_already_held`, not re-enqueue a `prefetch` leaf-ingest row.
    /// This is the SAME generic pre-flight (`package_version_status`) every
    /// other format already exercises above; the point of this pin is that
    /// it works unchanged for Maven's `groupId:artifactId` package shape
    /// once the Maven leaf-ingest dispatch arm exists.
    #[test]
    fn maven_gav_already_held_released_skips_on_repost() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = maven_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "com.example:foo",
                    vec![("1.0".into(), QuarantineStatus::Released)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome = h
                    .uc
                    .enqueue_self_service(&key, vec![item("com.example:foo", Some("1.0"))], &actor)
                    .await
                    .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert_eq!(outcome.skipped_already_held[0].package, "com.example:foo");
                assert!(h.jobs.enqueue_calls().is_empty());
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    #[test]
    fn already_held_quarantined_skips_per_6_4a() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Quarantined)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert!(outcome.rejected_packages.is_empty());
                assert!(outcome.failed.is_empty());
            })
        });
        // No rejected tick — the in-progress quarantine is not
        // terminal.
        assert!(counter_value(
            &snap,
            "hort_prefetch_self_service_total",
            "rejected_version"
        )
        .is_none());
    }

    #[test]
    fn absent_row_known_upstream_is_enqueued_not_skipped() {
        // `package_version_status` returns a row ONLY for locally
        // ingested content (the adapter reads `artifacts`, whose
        // `checksum_sha256` / `storage_key` columns are NOT NULL — a
        // returned row asserts ingested content, regardless of its
        // `quarantine_status`). "Known upstream, not yet ingested" is
        // therefore the row-ABSENT case, not any particular status
        // value: seed no row at all for this version. Self-service
        // prefetch must ENQUEUE it (that is the whole point — warm real
        // upstream versions that have never been pulled), not bucket it
        // as `skipped_already_held`.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                // Deliberately no `seed_package_version_status` call —
                // the mock's default is an empty projection, i.e. no
                // row for this (package, version) coordinate.
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(
                    outcome.enqueued_job_ids.len(),
                    1,
                    "row-absent (known-upstream, never ingested) must enqueue"
                );
                assert!(outcome.skipped_already_held.is_empty());
                assert!(outcome.rejected_packages.is_empty());
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    #[test]
    fn none_status_row_is_ingested_content_and_skips() {
        // `package_version_status`'s adapter reads only `artifacts`
        // rows, whose content columns (`checksum_sha256`,
        // `storage_key`) are NOT NULL — so ANY returned row, including
        // one with `QuarantineStatus::None` (a pure Sigstore-bundle
        // referrer, or an ingest with no matching scan policy), is
        // locally-ingested content with no quarantine lifecycle. It
        // must classify held (`skipped_already_held`), the same as
        // Released/Quarantined, and must NOT be re-pulled from upstream
        // on every re-POST.
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::None)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert_eq!(outcome.skipped_already_held[0].package, "p");
                assert!(outcome.rejected_packages.is_empty());
                assert!(h.jobs.enqueue_calls().is_empty());
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    #[test]
    fn self_service_enqueues_even_when_auto_prefetch_policy_is_disabled() {
        // Self-service prefetch is the EXPLICIT operator
        // path (the honest replacement for the removed
        // `OnIndexFetch` implicit trigger). It must NOT be gated by the
        // *automatic*-trigger `prefetch_policy` (`enabled` / `triggers`):
        // a default proxy repo carries `PrefetchPolicy::default()`
        // (disabled, no triggers), and an explicit `hort-cli prefetch`
        // against it must still enqueue. The enqueue is a `prefetch`
        // leaf-ingest; the `TransitiveDeps` trigger governs
        // the on-ingest cascade that fires later, not this root enqueue.
        let snap = capture(|| {
            Box::pin(async {
                // Deliberately NOT npm_repo() — that opts into
                // auto-prefetch. Use the disabled default policy.
                let mut repo = sample_repository();
                repo.format = RepositoryFormat::Npm;
                repo.is_public = false;
                assert!(
                    !repo.prefetch_policy.enabled,
                    "fixture must exercise the disabled default prefetch policy"
                );
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                // Fresh version — no local rows → known upstream, not held.
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("is-number", Some("7.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(
                    outcome.enqueued_job_ids.len(),
                    1,
                    "explicit self-service prefetch must enqueue despite disabled auto-policy"
                );
                assert!(outcome.skipped_already_held.is_empty());
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    // ============================================================
    // Rejected buckets (both flavors)
    // ============================================================

    #[test]
    fn already_held_rejected_surfaces_as_scan_rejected_and_ticks_rejected_version() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Rejected)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.rejected_packages.len(), 1);
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanRejected
                );
                assert!(
                    h.jobs.enqueue_calls().is_empty(),
                    "must NOT re-enqueue rejected"
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    #[test]
    fn already_held_scan_indeterminate_surfaces_as_scan_indeterminate() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::ScanIndeterminate)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.rejected_packages.len(), 1);
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanIndeterminate
                );
            })
        });
        // Both flavors of rejection tick the same metric label.
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    // ============================================================
    // Upstream-fetch failure variants — all surface in `failed`
    // ============================================================

    fn assert_upstream_fetch_error_maps_to_label(
        seed: UpstreamFetchError,
        expected_item_error: PrefetchItemError,
        expected_result_label: &str,
    ) {
        let snap = capture(move || {
            let seed = seed;
            Box::pin(async move {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions("npm", "p", Err(seed));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", None)], &actor)
                        .await
                        .expect("upstream errors surface in envelope, not as Err");
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(outcome.failed[0].error, expected_item_error);
                assert!(outcome.enqueued_job_ids.is_empty());
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                expected_result_label,
            ),
            Some(1),
            "expected {} tick",
            expected_result_label,
        );
    }

    #[test]
    fn upstream_not_found_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::NotFound,
            PrefetchItemError::UpstreamNotFound,
            "not_found",
        );
    }

    #[test]
    fn upstream_unauthorized_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::Unauthorized,
            PrefetchItemError::Unauthorized,
            "unauthorized",
        );
    }

    #[test]
    fn upstream_rate_limited_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::RateLimited,
            PrefetchItemError::RateLimited,
            "rate_limited",
        );
    }

    #[test]
    fn upstream_4xx_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::Upstream4xx { status: 418 },
            PrefetchItemError::Upstream4xx,
            "upstream_4xx",
        );
    }

    #[test]
    fn upstream_5xx_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::Upstream5xx { status: 503 },
            PrefetchItemError::Upstream5xx,
            "upstream_5xx",
        );
    }

    #[test]
    fn upstream_network_error_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::NetworkError("dns".into()),
            PrefetchItemError::NetworkError,
            "network_error",
        );
    }

    #[test]
    fn upstream_timeout_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::Timeout,
            PrefetchItemError::Timeout,
            "timeout",
        );
    }

    #[test]
    fn upstream_parse_error_failure() {
        assert_upstream_fetch_error_maps_to_label(
            UpstreamFetchError::ParseError("packument".into()),
            PrefetchItemError::ParseError,
            "parse_error",
        );
    }

    // ============================================================
    // Empty upstream version set → UpstreamNotFound
    // ============================================================

    #[test]
    fn empty_upstream_version_set_surfaces_as_not_found_failure() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions("npm", "p", Ok(vec![]));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", None)], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(outcome.failed[0].error, PrefetchItemError::UpstreamNotFound);
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "not_found"),
            Some(1)
        );
    }

    // ============================================================
    // No upstream mapping + version = None → UpstreamNotFound
    // ============================================================

    #[test]
    fn hosted_only_repo_with_version_none_yields_upstream_not_found() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                // No mapping seeded — hosted-only repo.
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", None)], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(outcome.failed[0].error, PrefetchItemError::UpstreamNotFound);
                // The upstream port was never called (no mapping).
                assert!(h.upstream.calls().is_empty());
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "not_found"),
            Some(1)
        );
    }

    // ============================================================
    // Idempotency — Conflict from `enqueue_task` surfaces as skipped
    // ============================================================

    #[test]
    fn jobs_conflict_surfaces_as_skipped_already_held_not_failed() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.jobs.fail_next_enqueue(DomainError::Conflict(
                    "prefetch row already in flight".into(),
                ));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert!(outcome.failed.is_empty());
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.skipped_already_held[0].package, "p");
            })
        });
        // No success / failed tick — idempotency hit ticks no result
        // label (envelope partition counts capture this).
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
        assert!(
            counter_value(&snap, "hort_prefetch_self_service_total", "network_error").is_none()
        );
    }

    // ============================================================
    // Jobs port non-Conflict error → Internal failed (H7 fix 2)
    // ============================================================

    #[test]
    fn jobs_invariant_error_surfaces_as_internal_failed() {
        // H7 fix 2: a non-Conflict jobs-port error (e.g. the
        // `jobs_trigger_source_check` CHECK violation) is an AK-side
        // infrastructure fault → `Internal`, NOT `NetworkError` (the old
        // mislabel that sent operators chasing egress/DNS).
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.jobs
                    .fail_next_enqueue(DomainError::Invariant("jobs DB exploded".into()));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(outcome.failed[0].error, PrefetchItemError::Internal);
                assert!(outcome.enqueued_job_ids.is_empty());
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "internal"),
            Some(1)
        );
        assert!(
            counter_value(&snap, "hort_prefetch_self_service_total", "network_error").is_none(),
            "AK-side jobs failure must NOT tick network_error"
        );
    }

    // ============================================================
    // Mixed batch — at least one of every bucket
    // ============================================================

    #[test]
    fn mixed_batch_partitions_correctly_with_per_item_ticks() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                // success: fresh (no held row)
                // skipped: held Released
                // rejected ScanRejected: held Rejected
                // rejected ScanIndeterminate: held ScanIndeterminate
                // failed (timeout): upstream returns timeout for `t`
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p_skipped",
                    vec![("1.0.0".into(), QuarantineStatus::Released)],
                );
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p_rejected",
                    vec![("1.0.0".into(), QuarantineStatus::Rejected)],
                );
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p_indeterminate",
                    vec![("1.0.0".into(), QuarantineStatus::ScanIndeterminate)],
                );
                h.upstream
                    .insert_versions("npm", "p_timeout", Err(UpstreamFetchError::Timeout));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(
                        &key,
                        vec![
                            item("p_success", Some("1.0.0")),
                            item("p_skipped", Some("1.0.0")),
                            item("p_rejected", Some("1.0.0")),
                            item("p_indeterminate", Some("1.0.0")),
                            item("p_timeout", None),
                        ],
                        &actor,
                    )
                    .await
                    .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1, "1 success");
                assert_eq!(outcome.skipped_already_held.len(), 1, "1 skipped");
                assert_eq!(
                    outcome.rejected_packages.len(),
                    2,
                    "2 rejected (both flavors)"
                );
                assert_eq!(outcome.failed.len(), 1, "1 failed (timeout)");
                // Both rejection reasons are present.
                let reasons: Vec<RejectionReason> =
                    outcome.rejected_packages.iter().map(|r| r.reason).collect();
                assert!(reasons.contains(&RejectionReason::ScanRejected));
                assert!(reasons.contains(&RejectionReason::ScanIndeterminate));
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(2),
            "both rejected flavors tick the same label",
        );
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "timeout"),
            Some(1)
        );
    }

    /// Envelope truthfulness across the two "not enqueued" shapes that
    /// share no visible status distinction from the caller's point of
    /// view: a held `None`-row and a rejected row. Paired with a
    /// genuinely absent row to pin that ONLY absence enqueues.
    #[test]
    fn mixed_batch_none_row_absent_and_rejected_partition_correctly() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                // p_held_none: a row exists with status None → skip.
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p_held_none",
                    vec![("1.0.0".into(), QuarantineStatus::None)],
                );
                // p_absent: deliberately no row at all → enqueue.
                // p_rejected: a row exists with status Rejected → reject.
                h.artifacts.seed_package_version_status(
                    repo_id,
                    "p_rejected",
                    vec![("1.0.0".into(), QuarantineStatus::Rejected)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(
                        &key,
                        vec![
                            item("p_held_none", Some("1.0.0")),
                            item("p_absent", Some("1.0.0")),
                            item("p_rejected", Some("1.0.0")),
                        ],
                        &actor,
                    )
                    .await
                    .expect("ok");
                assert_eq!(
                    outcome.enqueued_job_ids.len(),
                    1,
                    "only the absent row enqueues"
                );
                assert_eq!(
                    outcome.skipped_already_held.len(),
                    1,
                    "the None-row classifies held"
                );
                assert_eq!(outcome.rejected_packages.len(), 1, "1 rejected");
                assert_eq!(outcome.failed.len(), 0);
                assert_eq!(outcome.skipped_already_held[0].package, "p_held_none");
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanRejected
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    // ============================================================
    // Artifacts port error path — propagates per item
    // ============================================================

    /// Failing artifact mock that errors on `package_version_status`.
    /// Locally-pinned (one use, mirrors `discovery_use_case`'s
    /// `FailingArtifactsRepo`).
    struct FailingArtifactsRepo;

    impl ArtifactRepository for FailingArtifactsRepo {
        fn package_file_digests(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                Vec<hort_domain::ports::artifact_repository::PackageFileDigestRow>,
            >,
        > {
            unimplemented!("not used by self-service-prefetch test")
        }
        fn find_by_id(
            &self,
            _id: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::entities::artifact::Artifact>,
        > {
            unimplemented!("not used by self-service-prefetch test")
        }
        fn find_by_checksum(
            &self,
            _h: &hort_domain::types::ContentHash,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn find_by_repo_and_checksum(
            &self,
            _r: Uuid,
            _h: &hort_domain::types::ContentHash,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn list_by_repository(
            &self,
            _r: Uuid,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn delete(
            &self,
            _id: Uuid,
            _actor: hort_domain::events::Actor,
        ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn find_by_path(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Option<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(None) })
        }
        fn list_distinct_names(
            &self,
            _r: Uuid,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::types::Page<String>>,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn find_by_name_in_repo(
            &self,
            _r: Uuid,
            _n: &str,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn find_by_name_as_published(
            &self,
            _r: Uuid,
            _n: &str,
            _p: hort_domain::types::PageRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::Page<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::Page::empty()) })
        }
        fn list_active_for_repo(
            &self,
            _r: Uuid,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                hort_domain::types::LimitedList<hort_domain::entities::artifact::Artifact>,
            >,
        > {
            Box::pin(async { Ok(hort_domain::types::LimitedList::empty()) })
        }
        fn list_rejected_for_policy(
            &self,
            _p: Uuid,
            _page: hort_domain::types::IdKeysetRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_active_for_policy(
            &self,
            _p: Uuid,
            _page: hort_domain::types::IdKeysetRequest,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn package_version_status(
            &self,
            _r: Uuid,
            _p: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<
                Vec<(String, QuarantineStatus, Option<chrono::DateTime<Utc>>)>,
            >,
        > {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "package_version_status exploded".into(),
                ))
            })
        }
        fn find_pypi_wheels_without_kind(
            &self,
            _k: &str,
            _l: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn find_oci_image_manifests_without_kind(
            &self,
            _k: &str,
            _l: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            hort_domain::error::DomainResult<Vec<hort_domain::entities::artifact::Artifact>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[test]
    fn artifacts_port_error_surfaces_per_item_as_internal() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let repos = Arc::new(MockRepositoryRepository::new());
                repos.insert(repo);
                let artifacts: Arc<dyn ArtifactRepository> = Arc::new(FailingArtifactsRepo);
                let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
                mappings.upsert(mapping(repo_id)).await.unwrap();
                let upstream = Arc::new(MockUpstreamMetadataPort::new());
                let jobs = Arc::new(MockJobsRepository::new());
                let rbac = Arc::new(ArcSwap::from_pointee(evaluator_with_read_and_prefetch(
                    "dev", repo_id,
                )));
                let virtual_resolution = virtual_resolution_for(repos.clone());
                let uc = SelfServicePrefetchUseCase::new(
                    repos,
                    artifacts,
                    mappings,
                    upstream,
                    jobs,
                    rbac,
                    virtual_resolution,
                    participating_stub_registry(),
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome = uc
                    .enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                    .await
                    .expect("ok");
                assert_eq!(outcome.failed.len(), 1);
                // H7 fix 2: artifacts-port (package_version_status) failure
                // is an AK-side fault → Internal, not NetworkError.
                assert_eq!(outcome.failed[0].error, PrefetchItemError::Internal);
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "internal"),
            Some(1)
        );
    }

    // Each format's ordering is pinned beside its comparator in
    // `hort-formats`, and the registry's half — every participating
    // handler answers an ordering, alias keys resolve their protocol's —
    // by `hort-formats/tests/version_discovery_participation.rs`. This
    // use case only consumes the handler's member; a second copy of
    // those assertions here is the duplication that let the two
    // prefetch surfaces drift apart in the first place.

    // ============================================================
    // upstream_fetch_to_item_error coverage
    // ============================================================

    #[test]
    fn upstream_fetch_to_item_error_covers_every_arm() {
        // Pin the 1:1 mapping; UnsupportedFormat is the defensive
        // fold (gate 3 ordinarily filters it out).
        let pairs = [
            (
                UpstreamFetchError::NotFound,
                PrefetchItemError::UpstreamNotFound,
            ),
            (
                UpstreamFetchError::Unauthorized,
                PrefetchItemError::Unauthorized,
            ),
            (
                UpstreamFetchError::RateLimited,
                PrefetchItemError::RateLimited,
            ),
            (
                UpstreamFetchError::Upstream4xx { status: 418 },
                PrefetchItemError::Upstream4xx,
            ),
            (
                UpstreamFetchError::Upstream5xx { status: 503 },
                PrefetchItemError::Upstream5xx,
            ),
            (
                UpstreamFetchError::NetworkError("dns".into()),
                PrefetchItemError::NetworkError,
            ),
            (UpstreamFetchError::Timeout, PrefetchItemError::Timeout),
            (
                UpstreamFetchError::ParseError("p".into()),
                PrefetchItemError::ParseError,
            ),
            (
                UpstreamFetchError::UnsupportedFormat,
                PrefetchItemError::NetworkError,
            ),
        ];
        for (fetch_err, expected) in pairs {
            assert_eq!(upstream_fetch_to_item_error(&fetch_err), expected);
        }
    }

    // ============================================================
    // PrefetchSelfServiceResult helper coverage
    // ============================================================

    #[test]
    fn prefetch_self_service_result_as_str_covers_every_arm() {
        let pairs = [
            (PrefetchSelfServiceResult::Success, "success"),
            (PrefetchSelfServiceResult::NotFound, "not_found"),
            (PrefetchSelfServiceResult::Unauthorized, "unauthorized"),
            (PrefetchSelfServiceResult::RateLimited, "rate_limited"),
            (PrefetchSelfServiceResult::Upstream4xx, "upstream_4xx"),
            (PrefetchSelfServiceResult::Upstream5xx, "upstream_5xx"),
            (PrefetchSelfServiceResult::NetworkError, "network_error"),
            (PrefetchSelfServiceResult::Timeout, "timeout"),
            (PrefetchSelfServiceResult::ParseError, "parse_error"),
            (
                PrefetchSelfServiceResult::PermissionDenied,
                "permission_denied",
            ),
            (
                PrefetchSelfServiceResult::TokenKindDenied,
                "token_kind_denied",
            ),
            (
                PrefetchSelfServiceResult::FormatUnsupported,
                "format_unsupported",
            ),
            (
                PrefetchSelfServiceResult::RejectedVersion,
                "rejected_version",
            ),
            (PrefetchSelfServiceResult::Internal, "internal"),
            (
                PrefetchSelfServiceResult::NoUpstreamMapping,
                "no_upstream_mapping",
            ),
        ];
        for (variant, expected) in pairs {
            assert_eq!(variant.as_str(), expected);
        }
    }

    #[test]
    fn prefetch_self_service_result_from_upstream_error_kind_covers_taxonomy() {
        use crate::metrics::UpstreamErrorKind;
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::Success),
            PrefetchSelfServiceResult::Success
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::NotFound),
            PrefetchSelfServiceResult::NotFound
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::Unauthorized),
            PrefetchSelfServiceResult::Unauthorized
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::RateLimited),
            PrefetchSelfServiceResult::RateLimited
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::Upstream4xx),
            PrefetchSelfServiceResult::Upstream4xx
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::Upstream5xx),
            PrefetchSelfServiceResult::Upstream5xx
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::NetworkError),
            PrefetchSelfServiceResult::NetworkError
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::Timeout),
            PrefetchSelfServiceResult::Timeout
        );
        assert_eq!(
            PrefetchSelfServiceResult::from_upstream_error_kind(UpstreamErrorKind::ParseError),
            PrefetchSelfServiceResult::ParseError
        );
        // Out-of-band variants fold to NetworkError (defensive).
        for kind in [
            UpstreamErrorKind::ChecksumMismatch,
            UpstreamErrorKind::BodyTooLarge,
            UpstreamErrorKind::PinMismatch,
            UpstreamErrorKind::CaUnknown,
        ] {
            assert_eq!(
                PrefetchSelfServiceResult::from_upstream_error_kind(kind),
                PrefetchSelfServiceResult::NetworkError
            );
        }
    }

    #[test]
    fn prefetch_self_service_result_from_item_error_covers_every_arm() {
        let pairs = [
            (
                PrefetchItemError::UpstreamNotFound,
                PrefetchSelfServiceResult::NotFound,
            ),
            (
                PrefetchItemError::Unauthorized,
                PrefetchSelfServiceResult::Unauthorized,
            ),
            (
                PrefetchItemError::RateLimited,
                PrefetchSelfServiceResult::RateLimited,
            ),
            (
                PrefetchItemError::Upstream4xx,
                PrefetchSelfServiceResult::Upstream4xx,
            ),
            (
                PrefetchItemError::Upstream5xx,
                PrefetchSelfServiceResult::Upstream5xx,
            ),
            (
                PrefetchItemError::NetworkError,
                PrefetchSelfServiceResult::NetworkError,
            ),
            (
                PrefetchItemError::Timeout,
                PrefetchSelfServiceResult::Timeout,
            ),
            (
                PrefetchItemError::ParseError,
                PrefetchSelfServiceResult::ParseError,
            ),
            (
                PrefetchItemError::Internal,
                PrefetchSelfServiceResult::Internal,
            ),
            (
                PrefetchItemError::NoUpstreamMapping,
                PrefetchSelfServiceResult::NoUpstreamMapping,
            ),
        ];
        for (item_err, expected) in pairs {
            assert_eq!(
                prefetch_self_service_result_from_item_error(item_err),
                expected,
                "{item_err:?} mapped to wrong result",
            );
        }
    }

    // ============================================================
    // "Latest" resolution orders through the handler's comparator
    // ============================================================

    /// The "pick latest" path orders upstream versions with the ordering
    /// the repository format's handler answers. `1.10.0` outranks `1.9.0`
    /// under it, where a byte-lexical maximum would have picked `1.9.0`.
    /// PEP 440's own ordering is pinned beside `Pep440Ordering` in
    /// `hort-formats`.
    #[test]
    fn latest_resolution_orders_through_the_handler_s_ordering() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = pypi_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                h.upstream.insert_versions(
                    "pypi",
                    "requests",
                    Ok(vec!["1.9.0".into(), "1.10.0".into(), "1.2.0".into()]),
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("requests", None)], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                let calls = h.jobs.enqueue_calls();
                assert_eq!(
                    calls[0].1["version"].as_str(),
                    Some("1.10.0"),
                    "the handler's ordering: 1.10.0 outranks 1.9.0, which a byte-lexical \
                     maximum would have picked",
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    // ============================================================
    // Virtual repos — member-aware held-check + enqueue-into-member
    // (ADR 0031 aggregation order)
    // ============================================================

    #[test]
    fn virtual_held_in_member_skips() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    member_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Released)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.skipped_already_held.len(), 1);
                assert!(h.jobs.enqueue_calls().is_empty());
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    #[test]
    fn virtual_rejected_in_member_surfaces_scan_rejected() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    member_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Rejected)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.rejected_packages.len(), 1);
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanRejected
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    #[test]
    fn virtual_indeterminate_in_member_surfaces_scan_indeterminate() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    member_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::ScanIndeterminate)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.rejected_packages.len(), 1);
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanIndeterminate
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    #[test]
    fn virtual_missing_everywhere_enqueues_into_proxy_members_id() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                // No held status seeded anywhere — unknown to every member.
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                let calls = h.jobs.enqueue_calls();
                assert_eq!(calls.len(), 1);
                assert_eq!(
                    calls[0].1["repository_id"].as_str(),
                    Some(member_id.to_string().as_str()),
                    "enqueue targets the MEMBER holding the catch-all mapping, not the virtual root",
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    #[test]
    fn virtual_no_upstream_capable_member_rejects_zero_enqueues() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                // Deliberately no catch-all mapping seeded on the member —
                // no upstream-capable member in the virtual at all.
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(
                    outcome.failed[0].error,
                    PrefetchItemError::NoUpstreamMapping
                );
                assert!(h.jobs.enqueue_calls().is_empty());
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "no_upstream_mapping"
            ),
            Some(1)
        );
    }

    /// Member precedence (ADR 0031 aggregation order): the first-ordered
    /// member's row — even a `QuarantineStatus::None` one — wins
    /// classification outright over a lower-ordered member's absence. A
    /// naive "walk until any member has a row, else enqueue" implementation
    /// might keep walking past the primary's `None`-row looking for a
    /// "real" status and land on the secondary's absence; the correct
    /// implementation stops at the first row it finds — a row is content,
    /// regardless of which member holds it or what its status is — and
    /// classifies held.
    #[test]
    fn virtual_member_precedence_first_ordered_member_none_row_wins_over_lower_priority_absence() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let primary = proxy_member_repo();
                let primary_id = primary.id;
                let secondary = proxy_member_repo();
                let secondary_id = secondary.id;
                let h = wire_with_repos(
                    vec![vroot, primary, secondary],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                // Priority order: primary first, secondary second.
                h.repositories.seed_virtual_member(vroot_id, primary_id);
                h.repositories.seed_virtual_member(vroot_id, secondary_id);
                // No upstream mapping seeded on either member: irrelevant
                // here — the held-check short-circuits before the enqueue
                // path would need one.
                // Primary (higher priority) has a row for this version with
                // status None — ingested content with no quarantine
                // lifecycle.
                h.artifacts.seed_package_version_status(
                    primary_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::None)],
                );
                // Secondary (lower priority) has NO row at all for this
                // version — deliberately not seeded.
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(
                    outcome.enqueued_job_ids.is_empty(),
                    "the primary member's None-row wins outright; the secondary's absence \
                     must not retroactively enqueue the item"
                );
                assert_eq!(outcome.skipped_already_held.len(), 1);
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    /// Complement of the precedence test above: the first-ordered member
    /// has NO row at all (absence, not a `None`-status row) — the walk
    /// must continue to the next member and classify by ITS status.
    #[test]
    fn virtual_member_precedence_continues_past_absent_first_member() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let primary = proxy_member_repo();
                let primary_id = primary.id;
                let secondary = proxy_member_repo();
                let secondary_id = secondary.id;
                let h = wire_with_repos(
                    vec![vroot, primary, secondary],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, primary_id);
                h.repositories.seed_virtual_member(vroot_id, secondary_id);
                h.mappings.upsert(mapping(secondary_id)).await.unwrap();
                // Primary: no row at all for "p" — absent, not `None`.
                // Secondary: Rejected.
                h.artifacts.seed_package_version_status(
                    secondary_id,
                    "p",
                    vec![("1.0.0".into(), QuarantineStatus::Rejected)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.rejected_packages.len(), 1);
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::ScanRejected
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    /// Envelope truthfulness end-to-end for a virtual repo: a partial
    /// batch (some already held, some missing) enqueues EXACTLY the
    /// missing subset — never the held items, never zero.
    #[test]
    fn virtual_envelope_truthfulness_partial_batch_enqueues_exactly_missing_subset() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let member = proxy_member_repo();
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                h.artifacts.seed_package_version_status(
                    member_id,
                    "held_a",
                    vec![("1.0.0".into(), QuarantineStatus::Released)],
                );
                h.artifacts.seed_package_version_status(
                    member_id,
                    "held_b",
                    vec![("1.0.0".into(), QuarantineStatus::Released)],
                );
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(
                        &vkey,
                        vec![
                            item("held_a", Some("1.0.0")),
                            item("held_b", Some("1.0.0")),
                            item("missing", Some("1.0.0")),
                        ],
                        &actor,
                    )
                    .await
                    .expect("ok");
                assert_eq!(
                    outcome.skipped_already_held.len(),
                    2,
                    "both held items skip"
                );
                assert_eq!(
                    outcome.enqueued_job_ids.len(),
                    1,
                    "exactly the missing item enqueues"
                );
                let calls = h.jobs.enqueue_calls();
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].1["package"].as_str(), Some("missing"));
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    /// Envelope truthfulness, full-held end: every item already held →
    /// `skipped ≈ N, enqueued: 0` — no job rows at all.
    #[tokio::test]
    async fn virtual_envelope_truthfulness_full_held_set_enqueues_nothing() {
        let vroot = virtual_repo();
        let vroot_id = vroot.id;
        let vkey = vroot.key.clone();
        let member = proxy_member_repo();
        let member_id = member.id;
        let h = wire_with_repos(
            vec![vroot, member],
            evaluator_with_read_and_prefetch("dev", vroot_id),
        );
        h.repositories.seed_virtual_member(vroot_id, member_id);
        h.mappings.upsert(mapping(member_id)).await.unwrap();
        h.artifacts.seed_package_version_status(
            member_id,
            "a",
            vec![("1.0.0".into(), QuarantineStatus::Released)],
        );
        h.artifacts.seed_package_version_status(
            member_id,
            "b",
            vec![("1.0.0".into(), QuarantineStatus::Quarantined)],
        );
        let actor = caller_cli_session(&["dev"]);
        let outcome =
            h.uc.enqueue_self_service(
                &vkey,
                vec![item("a", Some("1.0.0")), item("b", Some("1.0.0"))],
                &actor,
            )
            .await
            .expect("ok");
        assert_eq!(outcome.skipped_already_held.len(), 2);
        assert!(outcome.enqueued_job_ids.is_empty());
        assert!(h.jobs.enqueue_calls().is_empty());
    }

    // ============================================================
    // Name ownership at target selection (ADR 0031 rule 2b)
    // ============================================================

    /// The shared name-ownership fixture: a virtual root with a hosted
    /// member (which can own a name) and a proxy member (which carries
    /// the catch-all mapping, so it is the enqueue target target
    /// selection picks). Returns the harness plus
    /// `(virtual_key, owner_id)`.
    ///
    /// `owner_visible` decides whether the caller holds `Read` on the
    /// hosted member. It is the only axis these tests vary, and the
    /// point of the whole finding: the refusal must not depend on it.
    /// The caller always holds `Read ∧ Prefetch` on the root and `Read`
    /// on the proxy, since without those there is no target to select.
    async fn wire_ownership_fixture(owner_visible: bool) -> (Harness, String, Uuid) {
        let vroot = virtual_repo();
        let vroot_id = vroot.id;
        let vkey = vroot.key.clone();
        let owner = hosted_member_repo();
        let owner_id = owner.id;
        let proxy = proxy_member_repo();
        let proxy_id = proxy.id;
        let mut grants = vec![
            grant("dev", vroot_id, Permission::Read),
            grant("dev", vroot_id, Permission::Prefetch),
            grant("dev", proxy_id, Permission::Read),
        ];
        if owner_visible {
            grants.push(grant("dev", owner_id, Permission::Read));
        }
        let h = wire_with_repos_member_read_enforced(
            vec![vroot, owner, proxy],
            evaluator_with_grants(grants),
        );
        // Priority order: the proxy holds the catch-all mapping, so it is
        // the target selection picked before the ownership probe existed.
        h.repositories.seed_virtual_member(vroot_id, proxy_id);
        h.repositories.seed_virtual_member(vroot_id, owner_id);
        h.mappings.upsert(mapping(proxy_id)).await.unwrap();
        (h, vkey, owner_id)
    }

    /// Seed `internal-lib@1.0.0` into the owning member — a version
    /// DIFFERENT from the `2.0.0` the tests request, so a per-version
    /// held check would not catch it even if it could see the member.
    fn seed_owned_name(h: &Harness, owner_id: Uuid) {
        h.artifacts.seed_package_version_status(
            owner_id,
            "internal-lib",
            vec![("1.0.0".into(), QuarantineStatus::Released)],
        );
    }

    /// A name owned by a member the caller **cannot see** is still
    /// refused.
    ///
    /// The caller holds Read + Prefetch on the virtual root and on its
    /// proxy member, and nothing at all on the hosted member that owns
    /// `internal-lib` — so that member is absent from every list this
    /// request's caller can produce, including the per-version held
    /// check. Before the ownership probe, this request enqueued an
    /// upstream pull of `internal-lib` into the proxy member: an
    /// upstream artifact created under a name a member owns.
    #[test]
    fn virtual_name_owned_by_an_invisible_member_is_still_refused() {
        let snap = capture(|| {
            Box::pin(async {
                let (h, vkey, owner_id) = wire_ownership_fixture(false).await;
                seed_owned_name(&h, owner_id);

                let actor = caller_cli_session(&["dev"]);
                let outcome = h
                    .uc
                    .enqueue_self_service(&vkey, vec![item("internal-lib", Some("2.0.0"))], &actor)
                    .await
                    .expect("ok");

                assert!(
                    outcome.enqueued_job_ids.is_empty(),
                    "no upstream copy of an owned name may be warmed: {outcome:?}",
                );
                assert_eq!(outcome.rejected_packages.len(), 1, "{outcome:?}");
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::NameOwnedByMember,
                );
                assert!(
                    h.jobs.enqueue_calls().is_empty(),
                    "the refusal happens before the enqueue, not after",
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    /// The invisible owner stays invisible: the refusal is the same
    /// shape whether the owning member is one the caller may Read or
    /// not, so the envelope carries no signal distinguishing the two
    /// and names no member either way.
    #[test]
    fn name_ownership_refusal_is_identical_for_a_visible_owner() {
        let refusal_with_visible_owner = capture(|| {
            Box::pin(async {
                // The one difference from the test above: the caller CAN
                // read the owning member.
                let (h, vkey, owner_id) = wire_ownership_fixture(true).await;
                seed_owned_name(&h, owner_id);

                let actor = caller_cli_session(&["dev"]);
                let outcome = h
                    .uc
                    .enqueue_self_service(&vkey, vec![item("internal-lib", Some("2.0.0"))], &actor)
                    .await
                    .expect("ok");
                assert_eq!(outcome.rejected_packages.len(), 1, "{outcome:?}");
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::NameOwnedByMember,
                );
                assert_eq!(outcome.rejected_packages[0].coords.package, "internal-lib");
                assert_eq!(
                    outcome.rejected_packages[0].coords.version.as_deref(),
                    Some("2.0.0"),
                    "the envelope echoes the caller's own coordinate and nothing \
                     about the owner",
                );
            })
        });
        assert_eq!(
            counter_value(
                &refusal_with_visible_owner,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1),
            "same metric bucket as the invisible-owner case",
        );
    }

    /// Counter-test: an ordinary self-service prefetch for an unowned
    /// name still succeeds. The fixture is the invisible-member one with
    /// a different package requested, so a probe that refused
    /// everything would fail here.
    #[test]
    fn virtual_unowned_name_still_enqueues() {
        let snap = capture(|| {
            Box::pin(async {
                let (h, vkey, owner_id) = wire_ownership_fixture(false).await;
                seed_owned_name(&h, owner_id);

                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("lodash", Some("4.17.21"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1, "{outcome:?}");
                assert!(outcome.rejected_packages.is_empty(), "{outcome:?}");
                assert_eq!(h.jobs.enqueue_calls().len(), 1);
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    /// A PROXY member holding the name is not ownership (ADR 0031 rule
    /// 2b: proxies never own). Otherwise the first warm of any public
    /// package would permanently refuse every later warm of it.
    #[test]
    fn a_proxy_member_holding_the_name_is_not_ownership() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let proxy = proxy_member_repo();
                let proxy_id = proxy.id;
                let h = wire_with_repos_member_read_enforced(
                    vec![vroot, proxy],
                    evaluator_with_grants(vec![
                        grant("dev", vroot_id, Permission::Read),
                        grant("dev", vroot_id, Permission::Prefetch),
                        grant("dev", proxy_id, Permission::Read),
                    ]),
                );
                h.repositories.seed_virtual_member(vroot_id, proxy_id);
                h.mappings.upsert(mapping(proxy_id)).await.unwrap();
                // The proxy already holds an earlier version of the name.
                h.artifacts.seed_package_version_status(
                    proxy_id,
                    "lodash",
                    vec![("4.17.20".into(), QuarantineStatus::Released)],
                );

                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("lodash", Some("4.17.21"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(
                    outcome.enqueued_job_ids.len(),
                    1,
                    "a proxy's own held version must not read as ownership: {outcome:?}",
                );
                assert!(outcome.rejected_packages.is_empty(), "{outcome:?}");
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    /// Fail-closed per member: a non-proxy member whose name lookup
    /// errored is a *potential* owner, so the item is refused. An
    /// outage of the trusted owner must not make its names warmable.
    #[test]
    fn a_members_failed_name_lookup_refuses_rather_than_warms() {
        let snap = capture(|| {
            Box::pin(async {
                let (h, vkey, _owner_id) = wire_ownership_fixture(false).await;
                // The hosted member's name lookup is the first the probe
                // makes, and it fails.
                h.artifacts
                    .fail_next_package_version_status(DomainError::Invariant("pool gone".into()));

                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&vkey, vec![item("lodash", Some("4.17.21"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty(), "{outcome:?}");
                assert_eq!(
                    outcome.rejected_packages[0].reason,
                    RejectionReason::NameOwnedByMember,
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "rejected_version"
            ),
            Some(1)
        );
    }

    /// A failure to LIST the members is different from a member failing:
    /// there is no member set to reason about at all, so no item can be
    /// judged and the whole call fails rather than enqueueing anything.
    #[test]
    fn a_failed_member_listing_surfaces_internal_not_an_enqueue() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let proxy = proxy_member_repo();
                let proxy_id = proxy.id;
                let h = wire_with_repos_member_read_enforced(
                    vec![vroot, proxy],
                    evaluator_with_grants(vec![
                        grant("dev", vroot_id, Permission::Read),
                        grant("dev", vroot_id, Permission::Prefetch),
                        grant("dev", proxy_id, Permission::Read),
                    ]),
                );
                h.repositories.seed_virtual_member(vroot_id, proxy_id);
                h.mappings.upsert(mapping(proxy_id)).await.unwrap();
                h.repositories
                    .fail_next_get_virtual_members(DomainError::Invariant("db down".into()));

                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.enqueue_self_service(&vkey, vec![item("lodash", Some("4.17.21"))], &actor)
                        .await
                        .expect_err("an unlistable member set fails the call");
                assert!(err.to_string().contains("db down"), "{err}");
                assert!(
                    h.jobs.enqueue_calls().is_empty(),
                    "nothing is enqueued against an unanswered ownership question",
                );
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    /// A virtual over one proxy member that declares a format the virtual's
    /// protocol does not speak, holding the catch-all mapping the enqueue
    /// target is chosen by. The member is a configuration the protocol
    /// cannot serve, so the call is refused before any item is classified —
    /// nothing is warmed into it.
    #[test]
    fn virtual_refuses_a_member_its_protocol_does_not_serve_as_the_enqueue_target() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let mut member = proxy_member_repo();
                member.format = RepositoryFormat::Pypi;
                let member_id = member.id;
                let h = wire_with_repos(
                    vec![vroot, member],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, member_id);
                h.mappings.upsert(mapping(member_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let err =
                    h.uc.enqueue_self_service(&vkey, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect_err("a virtual holding an unserved member is refused");
                assert!(
                    matches!(err, AppError::Domain(DomainError::Invariant(_))),
                    "{err:?}"
                );
                assert!(h.jobs.enqueue_calls().is_empty(), "nothing is enqueued");
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    /// The ownership half of the same rule: a non-proxy member owning the
    /// name, in a format the virtual's protocol does not speak, is not read
    /// as a member that lacks the name — the call is refused outright,
    /// before any ownership probe, and nothing is warmed into the proxy.
    #[test]
    fn virtual_refuses_an_owner_its_protocol_does_not_serve() {
        let snap = capture(|| {
            Box::pin(async {
                let vroot = virtual_repo();
                let vroot_id = vroot.id;
                let vkey = vroot.key.clone();
                let mut owner = hosted_member_repo();
                owner.format = RepositoryFormat::Pypi;
                let owner_id = owner.id;
                let proxy = proxy_member_repo();
                let proxy_id = proxy.id;
                let h = wire_with_repos(
                    vec![vroot, owner, proxy],
                    evaluator_with_read_and_prefetch("dev", vroot_id),
                );
                h.repositories.seed_virtual_member(vroot_id, owner_id);
                h.repositories.seed_virtual_member(vroot_id, proxy_id);
                h.mappings.upsert(mapping(proxy_id)).await.unwrap();
                seed_owned_name(&h, owner_id);
                let actor = caller_cli_session(&["dev"]);
                let err = h
                    .uc
                    .enqueue_self_service(&vkey, vec![item("internal-lib", Some("2.0.0"))], &actor)
                    .await
                    .expect_err("a virtual holding an unserved owner is refused");
                assert!(
                    matches!(err, AppError::Domain(DomainError::Invariant(_))),
                    "{err:?}"
                );
                assert!(h.jobs.enqueue_calls().is_empty(), "nothing is enqueued");
            })
        });
        assert!(counter_value(&snap, "hort_prefetch_self_service_total", "success").is_none());
    }

    /// A non-virtual target has no member set, so the ownership probe
    /// does not run and the single-repo path is untouched.
    #[test]
    fn non_virtual_target_is_unaffected_by_the_ownership_probe() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("lodash", Some("4.17.21"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1, "{outcome:?}");
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    // ============================================================
    // Direct POST to a mapping-less repo — rejected at POST time,
    // never silently absorbed at execution
    // ============================================================

    #[test]
    fn direct_post_explicit_version_no_mapping_rejects_at_post_time() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = npm_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                // No mapping seeded — hosted-only repo, explicit version
                // (NOT the `version=None` path, which already has its own
                // pinned `UpstreamNotFound` regression above).
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert!(outcome.enqueued_job_ids.is_empty());
                assert_eq!(outcome.failed.len(), 1);
                assert_eq!(
                    outcome.failed[0].error,
                    PrefetchItemError::NoUpstreamMapping
                );
                assert!(
                    h.jobs.enqueue_calls().is_empty(),
                    "rejected at POST time — never reaches the jobs port"
                );
            })
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_prefetch_self_service_total",
                "no_upstream_mapping"
            ),
            Some(1)
        );
    }

    /// Hard constraint regression pin: a direct POST against a `Proxy`-
    /// typed repo that DOES have a catch-all mapping behaves exactly as
    /// today — unaffected by the mapping-less-rejection guard above.
    #[test]
    fn direct_post_proxy_member_with_mapping_unaffected_by_no_upstream_mapping_guard() {
        let snap = capture(|| {
            Box::pin(async {
                let repo = proxy_member_repo();
                let repo_id = repo.id;
                let key = repo.key.clone();
                let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
                h.mappings.upsert(mapping(repo_id)).await.unwrap();
                let actor = caller_cli_session(&["dev"]);
                let outcome =
                    h.uc.enqueue_self_service(&key, vec![item("p", Some("1.0.0"))], &actor)
                        .await
                        .expect("ok");
                assert_eq!(outcome.enqueued_job_ids.len(), 1);
                assert!(outcome.failed.is_empty());
                let calls = h.jobs.enqueue_calls();
                assert_eq!(
                    calls[0].1["repository_id"].as_str(),
                    Some(repo_id.to_string().as_str()),
                );
            })
        });
        assert_eq!(
            counter_value(&snap, "hort_prefetch_self_service_total", "success"),
            Some(1)
        );
    }

    // -- get_prefetch_job_outcome ------------------------------------------

    fn sample_job_row(
        kind: &str,
        repository_id: Uuid,
        status: hort_domain::ports::jobs_repository::JobStatus,
        last_error: Option<&str>,
    ) -> hort_domain::ports::jobs_repository::JobRow {
        use hort_domain::ports::jobs_repository::KindFields;

        hort_domain::ports::jobs_repository::JobRow {
            id: Uuid::new_v4(),
            kind: kind.to_string(),
            status,
            params: Some(serde_json::json!({
                "repository_id": repository_id,
                "package": "serde",
                "version": "1.0.0",
            })),
            actor_id: None,
            priority: 0,
            trigger_source: "self_service".to_string(),
            attempts: 3,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            completed_at: Some(Utc::now()),
            last_error: last_error.map(str::to_string),
            result_summary: None,
            kind_fields: KindFields::Other,
        }
    }

    #[tokio::test]
    async fn get_prefetch_job_outcome_anonymous_is_unauthorized() {
        let repo = npm_repo();
        let key = repo.key.clone();
        let h = wire(repo, empty_evaluator());

        let err =
            h.uc.get_prefetch_job_outcome(&key, Uuid::new_v4(), None)
                .await
                .expect_err("anonymous must be rejected");
        assert!(matches!(err, AppError::Unauthorized(_)), "{err:?}");
    }

    /// A PAT is exactly what the POST rejects (Gate 1) — the GET must
    /// reject it identically.
    #[tokio::test]
    async fn get_prefetch_job_outcome_pat_is_forbidden() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_with_token_kind(&["dev"], Some(TokenKind::Pat));

        let err =
            h.uc.get_prefetch_job_outcome(&key, Uuid::new_v4(), Some(&actor))
                .await
                .expect_err("PAT must be rejected");
        assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
    }

    #[tokio::test]
    async fn get_prefetch_job_outcome_missing_permission_is_forbidden() {
        let repo = npm_repo();
        let key = repo.key.clone();
        let h = wire(repo, empty_evaluator());
        let actor = caller_cli_session(&["dev"]);

        let err =
            h.uc.get_prefetch_job_outcome(&key, Uuid::new_v4(), Some(&actor))
                .await
                .expect_err("no Read/Prefetch grant must be rejected");
        assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
    }

    #[tokio::test]
    async fn get_prefetch_job_outcome_unknown_repo_is_not_found() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let err =
            h.uc.get_prefetch_job_outcome("does-not-exist", Uuid::new_v4(), Some(&actor))
                .await
                .expect_err("unknown repo must 404");
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn get_prefetch_job_outcome_unknown_job_is_not_found() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let err =
            h.uc.get_prefetch_job_outcome(&key, Uuid::new_v4(), Some(&actor))
                .await
                .expect_err("unseeded job id must 404");
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "PrefetchJob",
                ..
            })
        ));
    }

    /// A job of a non-prefetch kind (e.g. `scan`) in the SAME repo must
    /// still 404 — this endpoint is prefetch-scoped, id-addressed only.
    #[tokio::test]
    async fn get_prefetch_job_outcome_wrong_kind_is_not_found() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let row = sample_job_row(
            "scan",
            repo_id,
            hort_domain::ports::jobs_repository::JobStatus::Completed,
            None,
        );
        let job_id = row.id;
        h.jobs.seed_get(row);

        let err =
            h.uc.get_prefetch_job_outcome(&key, job_id, Some(&actor))
                .await
                .expect_err("non-prefetch kind must 404");
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "PrefetchJob",
                ..
            })
        ));
    }

    /// A `prefetch` job that exists but belongs to a DIFFERENT
    /// repository must 404 — never a 403, never leaking any field of
    /// the other repo's job (anti-enumeration).
    #[tokio::test]
    async fn get_prefetch_job_outcome_cross_repo_is_not_found() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let other_repo_id = Uuid::new_v4();
        let row = sample_job_row(
            "prefetch",
            other_repo_id,
            hort_domain::ports::jobs_repository::JobStatus::Failed,
            Some("upstream: 503"),
        );
        let job_id = row.id;
        h.jobs.seed_get(row);

        let err =
            h.uc.get_prefetch_job_outcome(&key, job_id, Some(&actor))
                .await
                .expect_err("cross-repo job id must 404, never leak");
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "PrefetchJob",
                ..
            })
        ));
    }

    /// Happy path: a terminal `failed` leaf-ingest job in the caller's
    /// own repo surfaces its `status` + `last_error` verbatim.
    #[tokio::test]
    async fn get_prefetch_job_outcome_returns_terminal_failed_leaf() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let row = sample_job_row(
            "prefetch",
            repo_id,
            hort_domain::ports::jobs_repository::JobStatus::Failed,
            Some("upstream: 503 after 5 attempts"),
        );
        let job_id = row.id;
        h.jobs.seed_get(row);

        let outcome =
            h.uc.get_prefetch_job_outcome(&key, job_id, Some(&actor))
                .await
                .expect("same-repo prefetch job must be readable");
        assert_eq!(
            outcome.status,
            hort_domain::ports::jobs_repository::JobStatus::Failed
        );
        assert_eq!(
            outcome.last_error.as_deref(),
            Some("upstream: 503 after 5 attempts")
        );
        assert_eq!(outcome.kind, "prefetch");
    }

    /// A `prefetch-dependencies` cascade-driver job in the caller's own
    /// repo is readable too — the endpoint covers both prefetch kinds.
    #[tokio::test]
    async fn get_prefetch_job_outcome_returns_prefetch_dependencies_kind() {
        let repo = npm_repo();
        let repo_id = repo.id;
        let key = repo.key.clone();
        let h = wire(repo, evaluator_with_read_and_prefetch("dev", repo_id));
        let actor = caller_cli_session(&["dev"]);

        let row = sample_job_row(
            "prefetch-dependencies",
            repo_id,
            hort_domain::ports::jobs_repository::JobStatus::Completed,
            None,
        );
        let job_id = row.id;
        h.jobs.seed_get(row);

        let outcome =
            h.uc.get_prefetch_job_outcome(&key, job_id, Some(&actor))
                .await
                .expect("same-repo prefetch-dependencies job must be readable");
        assert_eq!(outcome.kind, "prefetch-dependencies");
    }
}
