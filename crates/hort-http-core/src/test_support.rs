//! Shared mock [`AppContext`] construction for router / handler tests.
//!
//! Gated behind the `test-support` Cargo feature. Downstream test sites
//! (`hort-server` router tests, every `hort-http-<format>` crate's test
//! module) pull this in via
//! `[dev-dependencies] hort-http-core = { ..., features = ["test-support"] }`
//! and call [`build_mock_ctx`] to get a fully-wired disabled-auth
//! [`AppContext`] backed by the `hort-app::use_cases::test_support` mocks.
//! The returned [`MockPorts`] struct exposes concrete `Arc<MockXxx>`
//! handles so callers can seed test fixtures (repos, artifacts, storage
//! content, ephemeral entries, …) after construction.
//!
//! Replaces the ~100-line AppContext wiring that would otherwise be
//! duplicated across every test module in the inbound-HTTP crates
//! (ADR 0008).

pub mod protocol_gate;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use metrics_exporter_prometheus::PrometheusHandle;

use hort_adapters_ephemeral_memory::{InMemoryEphemeralStore, MeteredEphemeralStore};
use hort_app::event_store_publisher::{wrap_for_test, EventStorePublisher};
use hort_app::pull_dedup::{PullDedup, PullDedupConfig};
use hort_app::use_cases::api_token_use_case::{ApiTokenIssuanceConfig, ApiTokenUseCase};
use hort_app::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
use hort_app::use_cases::artifact_use_case::ArtifactUseCase;
use hort_app::use_cases::content_reference::ContentReferenceUseCase;
// Curator decision authority. Wired into
// `AppContext.curation_use_case` so the HTTP decision handlers
// (`/api/v1/admin/curation/...`) can drive `waive` / `block` through the
// shared harness. The use case's three list ports are backed by the
// recording mocks ([`MockCurationQueueRepository`] etc.) defined below.
use hort_app::use_cases::curation_use_case::CurationUseCase;
// Repo-keyed discovery use case. Wired into the
// mock `AppContext` so the `hort-http-discovery` handler tests can drive
// `GET /api/v1/repositories/:repo_key/discovery/versions/:package` through
// the shared harness.
use hort_app::use_cases::discovery_use_case::DiscoveryUseCase;
use hort_app::use_cases::effective_permissions_use_case::EffectivePermissionsUseCase;
use hort_app::use_cases::effective_repository_config_use_case::EffectiveRepositoryConfigUseCase;
use hort_app::use_cases::event_visibility::EventVisibilityUseCase;
use hort_app::use_cases::held_set_use_case::HeldSetUseCase;
use hort_app::use_cases::ingest_use_case::IngestUseCase;
use hort_app::use_cases::manual_rescan_use_case::ManualRescanUseCase;
use hort_app::use_cases::patch_candidate_use_case::PatchCandidateUseCase;
use hort_app::use_cases::repository_inventory_use_case::RepositoryInventoryUseCase;
use hort_app::use_cases::scanner_worker_query_use_case::ScannerWorkerQueryUseCase;
// `PolicyUseCase` wired into the mock
// `AppContext` so the HTTP exclusion write endpoints
// (`/api/v1/admin/policies/:policy_id/exclusions[/:cve_id]`) drive the
// same use case the production composition root threads.
use hort_app::use_cases::policy_use_case::PolicyUseCase;
// Prefetch planner; wired into the mock
// `AppContext` so format-crate tests can drive the trigger path.
use hort_app::use_cases::prefetch_use_case::PrefetchUseCase;
use hort_app::use_cases::promotion_use_case::PromotionUseCase;
use hort_app::use_cases::provenance_misrejection_repair::ProvenanceMisrejectionRepairUseCase;
use hort_app::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use hort_app::use_cases::quarantine_use_case::QuarantineUseCase;
use hort_app::use_cases::rbac_resolve_use_case::RbacResolveUseCase;
use hort_app::use_cases::ref_use_case::RefUseCase;
use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
use hort_app::use_cases::repository_use_case::RepositoryUseCase;
use hort_app::use_cases::security_score_use_case::SecurityScoreUseCase;
use hort_app::use_cases::virtual_resolution::VirtualResolutionUseCase;
// Repo-keyed self-service prefetch use case.
// Wired into the mock `AppContext` so the `hort-http-discovery` handler
// tests can drive `POST /api/v1/repositories/:repo_key/prefetch` through
// the shared harness.
use hort_app::use_cases::list_deliverability::ListDeliverabilityUseCase;
use hort_app::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase;
use hort_app::use_cases::oci_index_child_enqueue::OciIndexChildEnqueueUseCase;
use hort_app::use_cases::self_service_prefetch_use_case::SelfServicePrefetchUseCase;
use hort_app::use_cases::subscription_use_case::{SubscriptionUseCase, SubscriptionUseCaseConfig};
use hort_app::use_cases::task_use_case::TaskUseCase;
use hort_app::use_cases::test_support::{
    MockApiTokenRepository, MockArtifactGroupLifecyclePort, MockArtifactGroupRepository,
    MockArtifactLifecycle, MockArtifactMetadataRepository, MockArtifactRepository,
    MockClaimMappingRepository, MockConstituentStatusReader, MockContentReferenceIndex,
    MockCurationRuleRepository, MockEventRepositoryResolver, MockEventStore, MockJobsRepository,
    MockListDeliverabilityCensus, MockPermissionGrantRepository, MockPolicyProjectionRepository,
    MockRefLifecyclePort, MockRefRegistryPort, MockRepoSecurityScoreRepository,
    MockRepositoryRepository, MockRepositoryUpstreamMappingRepository,
    MockStatefulUploadStagingPort, MockStoragePort, MockUpstreamMetadataPort, MockUpstreamProxy,
    MockUpstreamResolver, MockUserRepository,
};
use hort_app::use_cases::user_use_case::UserUseCase;
// PEP 658 `.metadata` read-path use case.
use hort_app::use_cases::wheel_metadata_use_case::WheelMetadataUseCase;

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::entities::subscription::{
    SsrfBlockReason, Subscription, SubscriptionFailure, SubscriptionId, SubscriptionState,
};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::curation_decisions_repository::{
    CurationDecisionEntry, CurationDecisionFilter, CurationDecisionsRepository,
};
use hort_domain::ports::curation_exclusions_repository::{
    CurationExclusionEntry, CurationExclusionFilter, CurationExclusionsRepository,
};
use hort_domain::ports::curation_queue_repository::{
    CurationQueueEntry, CurationQueueFilter, CurationQueueRepository,
};
use hort_domain::ports::event_store::EventStore;
use hort_domain::ports::held_set_reader::{
    ConstituentKindSets, HeldBucket, HeldCandidateBucket, HeldCandidateQuery, HeldCandidateRow,
    HeldSetReader,
};
use hort_domain::ports::metadata_mirror_store::{
    body_digest, require_supplied_digest, MetadataMirrorStore,
};
use hort_domain::ports::patch_candidate_repository::{
    PatchCandidate, PatchCandidateFilter, PatchCandidateRepository,
};
use hort_domain::ports::repository_inventory_reader::{
    RepositoryInventory, RepositoryInventoryReader,
};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::scanner_registry_repository::{
    ScannerRegistryEntry, ScannerRegistryRepository,
};
use hort_domain::ports::storage::StoragePort;
use hort_domain::ports::subscription_repository::{
    advance_delivered_position, retained_delivered_position, SubscriptionRepository,
};
use hort_domain::ports::upstream_proxy::{UpstreamProxy, UpstreamProxyByFormat};
use hort_domain::ports::webhook_target_guard::WebhookTargetGuard;
use hort_domain::ports::BoxFuture;
use hort_domain::serving::{ServedFormats, ServedFormatsByProtocol};
use hort_domain::types::{Page, PageRequest};
use uuid::Uuid;

use crate::context::{AppContext, AuthContext};
use crate::middleware::rate_limit::RateLimitConfig;
use crate::middleware::trust::TrustConfig;
use crate::url_resolver::UrlResolver;

/// Handler-layer mock for
/// [`PatchCandidateRepository`].
///
/// Lives here (not in `hort-app::use_cases::test_support`) because it is
/// only consumed by handler tests in `hort-http-core::handlers::admin`
/// and by downstream inbound-HTTP crates pulling
/// `hort-http-core/test-support` in dev-deps. The use-case layer has its
/// own inline private mock in
/// `crates/hort-app/src/use_cases/patch_candidate_use_case.rs`.
///
/// Recorded `list_candidates(filter)` calls are returned by [`Self::calls`];
/// the seeded rows are returned in insertion order, clamped at
/// `filter.limit` items.
pub struct MockPatchCandidateRepository {
    calls: Mutex<Vec<PatchCandidateFilter>>,
    rows: Mutex<Vec<PatchCandidate>>,
}

impl Default for MockPatchCandidateRepository {
    fn default() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            rows: Mutex::new(Vec::new()),
        }
    }
}

impl MockPatchCandidateRepository {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the rows returned by the next `list_candidates` call.
    /// Insertion order is preserved (the SQL adapter's `ORDER BY` is
    /// deterministic; tests rely on that).
    pub fn seed(&self, rows: Vec<PatchCandidate>) {
        *self.rows.lock().unwrap() = rows;
    }

    /// Recorded `list_candidates` calls (one entry per invocation, in
    /// call order). Tests assert on this to prove the use case was —
    /// or was not — reached.
    pub fn calls(&self) -> Vec<PatchCandidateFilter> {
        self.calls.lock().unwrap().clone()
    }
}

impl PatchCandidateRepository for MockPatchCandidateRepository {
    fn list_candidates<'a>(
        &'a self,
        filter: PatchCandidateFilter,
    ) -> BoxFuture<'a, DomainResult<Vec<PatchCandidate>>> {
        Box::pin(async move {
            let limit = filter.limit as usize;
            self.calls.lock().unwrap().push(filter);
            let rows = self.rows.lock().unwrap().clone();
            // Clamp on the seeded order — mirrors the adapter's
            // `LIMIT $n` semantics so handler tests can assert that
            // `limit` is honoured end-to-end.
            Ok(rows.into_iter().take(limit).collect())
        })
    }
}

/// Handler-layer mock for [`ScannerRegistryRepository`].
///
/// Lives here (not in `hort-app::use_cases::test_support`) because it is
/// only consumed by handler tests in `hort-http-core::handlers::admin` and
/// downstream inbound-HTTP crates pulling `hort-http-core/test-support`.
/// The use-case layer has its own inline private mock in
/// `crates/hort-app/src/use_cases/scanner_worker_query_use_case.rs`.
///
/// `list_all` returns the seeded rows in insertion order; the write methods
/// are no-ops (the admin read path never calls them).
pub struct MockScannerRegistryRepository {
    rows: Mutex<Vec<ScannerRegistryEntry>>,
}

impl Default for MockScannerRegistryRepository {
    fn default() -> Self {
        Self {
            rows: Mutex::new(Vec::new()),
        }
    }
}

impl MockScannerRegistryRepository {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the rows returned by the next `list_all` call.
    pub fn seed(&self, rows: Vec<ScannerRegistryEntry>) {
        *self.rows.lock().unwrap() = rows;
    }
}

impl ScannerRegistryRepository for MockScannerRegistryRepository {
    fn upsert_self<'a>(
        &'a self,
        _worker_id: &'a str,
        _backends: Vec<String>,
    ) -> BoxFuture<'a, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
    fn refresh_heartbeat<'a>(&'a self, _worker_id: &'a str) -> BoxFuture<'a, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
    fn list_all<'a>(&'a self) -> BoxFuture<'a, DomainResult<Vec<ScannerRegistryEntry>>> {
        Box::pin(async move { Ok(self.rows.lock().unwrap().clone()) })
    }
    fn prune_stale<'a>(
        &'a self,
        _older_than: std::time::Duration,
    ) -> BoxFuture<'a, DomainResult<u64>> {
        Box::pin(async { Ok(0) })
    }
}

// ---------------------------------------------------------------------------
// Recording curation list-port mocks
//
// The decision-endpoint handlers only call `waive` / `block`, but
// [`CurationUseCase`]'s three list ports are recording mocks — handler
// tests for `GET /api/v1/admin/curation/{queue,decisions,exclusions}`
// seed a result Vec and assert the filter the use case forwards to the
// port.
//
// Shape mirrors the use-case-layer mocks in
// `hort-app::use_cases::curation_use_case::tests` (`Mutex<Option<…>>` +
// `Mutex<Result<…, …>>`) so the same mental model carries across the
// two surfaces. The handles are exposed via [`MockPorts`] so tests do
// `mocks.curation_queue.set_result(...)` then drive the handler.
// ---------------------------------------------------------------------------

/// Recording mock for [`CurationQueueRepository`].
///
/// `set_result` seeds the next call's return value; `recorded_filters`
/// returns every filter the use case forwarded (Vec, FIFO). The default
/// result is `Ok(Vec::new())` — handlers that don't seed a result still
/// observe the empty-list happy path.
pub struct MockCurationQueueRepository {
    recorded: Mutex<Vec<CurationQueueFilter>>,
    result: Mutex<DomainResult<Vec<CurationQueueEntry>>>,
}

impl Default for MockCurationQueueRepository {
    fn default() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(Vec::new())),
        }
    }
}

impl MockCurationQueueRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_result(&self, result: DomainResult<Vec<CurationQueueEntry>>) {
        *self.result.lock().unwrap() = result;
    }

    pub fn recorded_filters(&self) -> Vec<CurationQueueFilter> {
        self.recorded.lock().unwrap().clone()
    }
}

impl CurationQueueRepository for MockCurationQueueRepository {
    fn list_queue<'a>(
        &'a self,
        filter: CurationQueueFilter,
    ) -> BoxFuture<'a, DomainResult<Vec<CurationQueueEntry>>> {
        self.recorded.lock().unwrap().push(filter);
        let result = match &*self.result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }
}

/// Recording mock for [`HeldSetReader`].
///
/// `set_aggregate` / `set_page` seed what the two reads return;
/// `aggregate_calls` and `recorded_page_queries` are what the handler
/// tests assert against. The default is `Ok(Vec::new())` for both, so a
/// handler that seeds nothing still observes the empty happy path.
///
/// Mirrors [`MockCurationQueueRepository`]'s shape.
pub struct MockHeldSetReader {
    aggregate_result: Mutex<DomainResult<Vec<HeldCandidateBucket>>>,
    page_result: Mutex<DomainResult<Vec<HeldCandidateRow>>>,
    aggregate_calls: Mutex<usize>,
    /// One entry per `list_candidates` call, FIFO.
    page_queries: Mutex<Vec<RecordedHeldQuery>>,
}

/// What one `HeldSetReader::list_candidates` call asked for, as a
/// handler test reads it back.
///
/// A named record rather than a tuple so an assertion says which field
/// it is checking: the bucket, the repository narrowing, the keyset
/// cursor and the page size are four values a reader must not confuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedHeldQuery {
    pub bucket: HeldBucket,
    pub repository_id: Option<Uuid>,
    pub after: Option<Uuid>,
    pub limit: u32,
}

impl Default for MockHeldSetReader {
    fn default() -> Self {
        Self {
            aggregate_result: Mutex::new(Ok(Vec::new())),
            page_result: Mutex::new(Ok(Vec::new())),
            aggregate_calls: Mutex::new(0),
            page_queries: Mutex::new(Vec::new()),
        }
    }
}

impl MockHeldSetReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_aggregate(&self, result: DomainResult<Vec<HeldCandidateBucket>>) {
        *self.aggregate_result.lock().unwrap() = result;
    }

    pub fn set_page(&self, result: DomainResult<Vec<HeldCandidateRow>>) {
        *self.page_result.lock().unwrap() = result;
    }

    pub fn aggregate_calls(&self) -> usize {
        *self.aggregate_calls.lock().unwrap()
    }

    pub fn recorded_page_queries(&self) -> Vec<RecordedHeldQuery> {
        self.page_queries.lock().unwrap().clone()
    }
}

impl HeldSetReader for MockHeldSetReader {
    fn aggregate_candidates<'a>(
        &'a self,
        _now: DateTime<Utc>,
        _kinds: ConstituentKindSets<'a>,
    ) -> BoxFuture<'a, DomainResult<Vec<HeldCandidateBucket>>> {
        *self.aggregate_calls.lock().unwrap() += 1;
        let result = match &*self.aggregate_result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }

    fn list_candidates<'a>(
        &'a self,
        query: HeldCandidateQuery<'a>,
    ) -> BoxFuture<'a, DomainResult<Vec<HeldCandidateRow>>> {
        self.page_queries.lock().unwrap().push(RecordedHeldQuery {
            bucket: query.bucket,
            repository_id: query.repository_id,
            after: query.after,
            limit: query.limit,
        });
        let result = match &*self.page_result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }
}

/// Recording mock for [`RepositoryInventoryReader`].
///
/// `set_inventory` seeds what the one read returns and `calls` is what
/// the handler tests assert against — a denial must not reach the port.
/// The default is `Ok(Vec::new())`, so a handler that seeds nothing
/// observes the empty-installation happy path.
///
/// Mirrors [`MockHeldSetReader`]'s shape. It round-trips nothing (there
/// is no stream behind it), so the validity rule for round-tripping
/// doubles does not apply.
pub struct MockRepositoryInventoryReader {
    result: Mutex<DomainResult<Vec<RepositoryInventory>>>,
    calls: Mutex<usize>,
}

impl Default for MockRepositoryInventoryReader {
    fn default() -> Self {
        Self {
            result: Mutex::new(Ok(Vec::new())),
            calls: Mutex::new(0),
        }
    }
}

impl MockRepositoryInventoryReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_inventory(&self, result: DomainResult<Vec<RepositoryInventory>>) {
        *self.result.lock().unwrap() = result;
    }

    pub fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl RepositoryInventoryReader for MockRepositoryInventoryReader {
    fn inventory(&self) -> BoxFuture<'_, DomainResult<Vec<RepositoryInventory>>> {
        *self.calls.lock().unwrap() += 1;
        let result = match &*self.result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }
}

/// Recording mock for [`CurationDecisionsRepository`].
/// Mirrors [`MockCurationQueueRepository`].
pub struct MockCurationDecisionsRepository {
    recorded: Mutex<Vec<CurationDecisionFilter>>,
    result: Mutex<DomainResult<Vec<CurationDecisionEntry>>>,
}

impl Default for MockCurationDecisionsRepository {
    fn default() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(Vec::new())),
        }
    }
}

impl MockCurationDecisionsRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_result(&self, result: DomainResult<Vec<CurationDecisionEntry>>) {
        *self.result.lock().unwrap() = result;
    }

    pub fn recorded_filters(&self) -> Vec<CurationDecisionFilter> {
        self.recorded.lock().unwrap().clone()
    }
}

impl CurationDecisionsRepository for MockCurationDecisionsRepository {
    fn list_decisions<'a>(
        &'a self,
        filter: CurationDecisionFilter,
    ) -> BoxFuture<'a, DomainResult<Vec<CurationDecisionEntry>>> {
        self.recorded.lock().unwrap().push(filter);
        let result = match &*self.result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }
}

/// Recording mock for [`CurationExclusionsRepository`].
/// Mirrors [`MockCurationQueueRepository`].
pub struct MockCurationExclusionsRepository {
    recorded: Mutex<Vec<CurationExclusionFilter>>,
    result: Mutex<DomainResult<Vec<CurationExclusionEntry>>>,
}

impl Default for MockCurationExclusionsRepository {
    fn default() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(Vec::new())),
        }
    }
}

impl MockCurationExclusionsRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_result(&self, result: DomainResult<Vec<CurationExclusionEntry>>) {
        *self.result.lock().unwrap() = result;
    }

    pub fn recorded_filters(&self) -> Vec<CurationExclusionFilter> {
        self.recorded.lock().unwrap().clone()
    }
}

impl CurationExclusionsRepository for MockCurationExclusionsRepository {
    fn list_exclusions<'a>(
        &'a self,
        filter: CurationExclusionFilter,
    ) -> BoxFuture<'a, DomainResult<Vec<CurationExclusionEntry>>> {
        self.recorded.lock().unwrap().push(filter);
        let result = match &*self.result.lock().unwrap() {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(e.clone()),
        };
        Box::pin(async move { result })
    }
}

// ---------------------------------------------------------------------------
// MockSubscriptionRepository / MockWebhookTargetGuard
//
// Inlined here (not imported from `hort-app::use_cases::test_support`)
// because the use-case-layer's mocks live inside the `#[cfg(test)]`
// inline `mod tests` of `subscription_use_case.rs` — they are not
// `pub` and therefore not reusable across crates, so the cleanest
// move is to keep one canonical pair here. The use-case tests keep their
// private copies — different test surfaces, different shapes, no
// shared invariant to break.
// ---------------------------------------------------------------------------

/// Handler-layer mock for
/// [`SubscriptionRepository`]. In-memory `HashMap` over
/// `SubscriptionId`; `find_by_name` collation matches the Postgres
/// adapter's `(owner_user_id, name)` unique key.
pub struct MockSubscriptionRepository {
    items: Mutex<HashMap<SubscriptionId, Subscription>>,
}

impl Default for MockSubscriptionRepository {
    fn default() -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
        }
    }
}

impl MockSubscriptionRepository {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed a row directly (bypasses the create-side audit event).
    /// Tests asserting GET / PATCH / DELETE shapes use this to set up
    /// the row without driving the full create flow.
    pub fn seed(&self, sub: Subscription) {
        self.items.lock().unwrap().insert(sub.id, sub);
    }

    /// Number of seeded / created rows currently in the mock.
    pub fn count(&self) -> usize {
        self.items.lock().unwrap().len()
    }

    /// Synchronous list of subscriptions for `owner` — convenience for
    /// tests that need to inspect / mutate the seeded state without
    /// going through the async port (which would force the test to
    /// run inside a future).
    pub fn list_for_owner_blocking(&self, owner: Uuid) -> Vec<Subscription> {
        self.items
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner_user_id == owner)
            .cloned()
            .collect()
    }
}

impl SubscriptionRepository for MockSubscriptionRepository {
    fn create(&self, s: &Subscription) -> BoxFuture<'_, DomainResult<()>> {
        // Mirror the Postgres adapter's `(owner_user_id, name)` unique
        // collation — duplicates surface as `DomainError::Conflict`,
        // which the use case maps to `DuplicateName`.
        let mut items = self.items.lock().unwrap();
        if items
            .values()
            .any(|existing| existing.owner_user_id == s.owner_user_id && existing.name == s.name)
        {
            return Box::pin(async {
                Err(DomainError::Conflict(
                    "duplicate (owner, name) on subscriptions row".into(),
                ))
            });
        }
        items.insert(s.id, s.clone());
        Box::pin(async { Ok(()) })
    }

    fn find_by_id(&self, id: SubscriptionId) -> BoxFuture<'_, DomainResult<Subscription>> {
        let result = self.items.lock().unwrap().get(&id).cloned();
        Box::pin(async move {
            result.ok_or(DomainError::NotFound {
                entity: "Subscription",
                id: id.0.to_string(),
            })
        })
    }

    fn find_by_name(
        &self,
        owner: Uuid,
        name: &str,
    ) -> BoxFuture<'_, DomainResult<Option<Subscription>>> {
        let needle = name.to_string();
        let result = self
            .items
            .lock()
            .unwrap()
            .values()
            .find(|s| s.owner_user_id == owner && s.name == needle)
            .cloned();
        Box::pin(async move { Ok(result) })
    }

    fn list_for_owner(
        &self,
        owner: Uuid,
        page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<Subscription>>> {
        let all: Vec<Subscription> = self
            .items
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner_user_id == owner)
            .cloned()
            .collect();
        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end = ((page.offset + page.limit) as usize).min(all.len());
        let items = all[start..end].to_vec();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn list_active(&self) -> BoxFuture<'_, DomainResult<Vec<Subscription>>> {
        let items: Vec<Subscription> = self
            .items
            .lock()
            .unwrap()
            .values()
            .filter(|s| matches!(s.state, SubscriptionState::Active))
            .cloned()
            .collect();
        Box::pin(async move { Ok(items) })
    }

    fn update(&self, s: &Subscription) -> BoxFuture<'_, DomainResult<()>> {
        let mut s = s.clone();
        let mut items = self.items.lock().unwrap();
        s.last_delivered_position =
            retained_delivered_position(items.get(&s.id), s.last_delivered_position);
        items.insert(s.id, s);
        drop(items);
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, id: SubscriptionId) -> BoxFuture<'_, DomainResult<()>> {
        self.items.lock().unwrap().remove(&id);
        Box::pin(async { Ok(()) })
    }

    fn update_last_delivered(
        &self,
        id: SubscriptionId,
        position: Option<u64>,
        last_failure: Option<&SubscriptionFailure>,
    ) -> BoxFuture<'_, DomainResult<()>> {
        let lf = last_failure.cloned();
        let mut items = self.items.lock().unwrap();
        if let Some(s) = items.get_mut(&id) {
            // Mirrors the adapter's `GREATEST`.
            s.last_delivered_position =
                advance_delivered_position(s.last_delivered_position, position);
            s.last_failure = lf;
        }
        Box::pin(async { Ok(()) })
    }
}

/// Handler-layer mock for
/// [`WebhookTargetGuard`]. Default constructor allows every URL; tests
/// asserting the SSRF reject path build via [`Self::deny`].
pub struct MockWebhookTargetGuard {
    result: Mutex<Result<(), SsrfBlockReason>>,
}

impl Default for MockWebhookTargetGuard {
    fn default() -> Self {
        Self::allow()
    }
}

impl MockWebhookTargetGuard {
    /// Guard that accepts every URL. The default used by `build_mock_ctx`.
    pub fn allow() -> Self {
        Self {
            result: Mutex::new(Ok(())),
        }
    }

    /// Guard that rejects every URL with the supplied reason. Tests
    /// asserting the `WebhookTargetNotRoutable` reject path build via
    /// this constructor.
    pub fn deny(reason: SsrfBlockReason) -> Self {
        Self {
            result: Mutex::new(Err(reason)),
        }
    }
}

impl WebhookTargetGuard for MockWebhookTargetGuard {
    fn check<'a>(&'a self, _url: &'a url::Url) -> BoxFuture<'a, Result<(), SsrfBlockReason>> {
        let r = *self.result.lock().unwrap();
        Box::pin(async move { r })
    }
}

/// `TrustConfig` with **no** pinned `public_base_url` and no trusted
/// proxies — used by handler tests that need the trust layer to fall
/// back to `Host` + `https` for untrusted peers. Distinct from
/// [`TrustConfig::default()`], which pins
/// `http://hort-server:8080` to match production docker-compose.
pub fn trust_config_untrusted_peer_fallback() -> TrustConfig {
    TrustConfig::new(
        None,
        Vec::new(),
        url::Url::parse("http://0.0.0.0:8080/").expect("valid test bind-address fallback URL"),
    )
}

/// In-memory [`MetadataMirrorStore`] mock for the raw
/// upstream-metadata mirror slot on [`AppContext::metadata_mirror`].
///
/// A logical-keyed `Mutex<HashMap<String, Vec<u8>>>`: `put` overwrites,
/// `get` streams back (or `None`), `delete` is idempotent. Tests that need
/// to assert mirror writes hold the same `Arc<MockMetadataMirror>` and
/// inspect it via [`MockMetadataMirror::get`] / [`MockMetadataMirror::keys`].
///
/// What `put` accepts is what `get` serves, so this double round-trips —
/// and a double that round-trips refuses what production refuses, or a
/// test standing on its acceptance proves a behaviour no producer can
/// reach. A mirror body is valid only *paired with its own digest*
/// (ADR 0026): `put` hashes the bytes it read and runs the port's own
/// [`require_supplied_digest`], so a mis-stated pair fails here with the
/// same error both backends return, and nothing is inserted. The frame
/// header the adapters write ahead of the body and strip again on read
/// is theirs alone — a `HashMap` keeps the digest as the key's admission
/// criterion rather than in the bytes — so the bodies themselves still
/// go in and come back out unchanged.
///
/// The one production outcome a plain `HashMap` cannot express is a
/// stored body that *stops* matching its recorded digest, which is why
/// [`Self::arm_digest_mismatch`] exists — without it a consumer's
/// fall-through on a refused mirror **read** has no way to be driven
/// from here. The two are different arms of the same port: this one
/// refuses a write that was never honest, that one a read of bytes that
/// have gone bad since.
#[derive(Default)]
pub struct MockMetadataMirror {
    data: Mutex<HashMap<String, Vec<u8>>>,
    refused: Mutex<HashSet<String>>,
}

impl MockMetadataMirror {
    /// All keys currently held, for test assertions.
    pub fn keys(&self) -> Vec<String> {
        self.data.lock().unwrap().keys().cloned().collect()
    }

    /// Make `key`'s reader fail the way the production adapters' does
    /// when the stored body no longer hashes to the digest recorded with
    /// it: the bytes stream out and the read then yields
    /// `io::ErrorKind::InvalidData` instead of EOF.
    ///
    /// The failure is on the **read**, not on `get`, because that is
    /// where it lands in production — the digest is only decidable at the
    /// last byte, so `get` hands back a verifying reader and the verdict
    /// arrives when the consumer drains it. A mock that failed `get`
    /// instead would exercise a different arm of the consumer than the
    /// one a real mismatch reaches.
    pub fn arm_digest_mismatch(&self, key: &str) {
        self.refused.lock().unwrap().insert(key.to_string());
    }
}

/// Yields `body`, then `io::ErrorKind::InvalidData` — the wire shape of a
/// mirror (or CAS) read whose streaming digest check fails at EOF.
struct RefusedAtEof {
    body: std::io::Cursor<Vec<u8>>,
}

impl tokio::io::AsyncRead for RefusedAtEof {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let pos = self.body.position() as usize;
        let take = {
            let inner = self.body.get_ref();
            let take = (inner.len() - pos).min(buf.remaining());
            buf.put_slice(&inner[pos..pos + take]);
            take
        };
        self.body.set_position((pos + take) as u64);
        if buf.filled().len() == before {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mock mirror digest mismatch",
            )));
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// Read a mirror key's bytes back through the
/// [`MetadataMirrorStore::get`] trait method (the mock has no sync byte
/// accessor beyond [`MockMetadataMirror::keys`]).
///
/// Hoisted here from the byte-identical `read_mirror` test helpers the npm /
/// cargo / pypi proxy-cache test modules each carried. Returns `None` when the
/// key is absent; otherwise the full body buffered into a `Vec<u8>`.
pub async fn read_mirror(mocks: &MockPorts, key: &str) -> Option<Vec<u8>> {
    let mut reader = mocks.metadata_mirror.get(key).await.unwrap()?;
    let mut buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut buf)
        .await
        .unwrap();
    Some(buf)
}

/// Seconds from now that the `NotFound` negative-cache record a pull-through
/// leg left under `key` expires, **read back out of the evictable store**
/// rather than inferred from the mapping the test seeded.
///
/// This is how a test shows a leg honours an upstream mapping's
/// `notFoundCacheSeconds`: a leg that dropped the override still writes a
/// record, and that record carries the deployment default instead. Panics
/// when there is no record, or when it is anything other than a `NotFound`
/// failure, so a test reading a window cannot be satisfied by the wrong
/// outcome.
///
/// The record is read where `key` keeps a miss — on a digest-keyed leg that
/// is the key's own request, not the election key every request for the
/// digest shares — so a leg whose key was built for another request than
/// the one it fetched finds nothing here.
pub async fn not_found_window_secs(mocks: &MockPorts, key: &hort_app::pull_dedup::DedupKey) -> u64 {
    use hort_domain::ports::ephemeral_store::EphemeralStore;
    let stored = mocks
        .ephemeral_evictable
        .get(key.miss_key_for_test())
        .await
        .expect("the negative-cache read must succeed");
    assert!(
        stored.is_some(),
        "a miss must leave a negative-cache record under {key:?}"
    );
    let bytes = stored.expect("presence asserted above");
    let record: serde_json::Value =
        serde_json::from_slice(&bytes).expect("the stored record is JSON");
    assert_eq!(record["kind"], "failed", "got {record}");
    assert_eq!(record["upstream_kind"], "not_found", "got {record}");
    let expires_at = record["expires_at"].as_u64();
    assert!(expires_at.is_some(), "no numeric expires_at in {record}");
    let expires_at = expires_at.expect("presence asserted above");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is after the epoch")
        .as_secs();
    expires_at.saturating_sub(now)
}

impl MetadataMirrorStore for MockMetadataMirror {
    fn put(
        &self,
        key: &str,
        mut body: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        supplied: hort_domain::types::ContentHash,
    ) -> BoxFuture<'_, DomainResult<()>> {
        let key = key.to_string();
        Box::pin(async move {
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut body, &mut buf)
                .await
                .map_err(|e| DomainError::Invariant(format!("mock mirror read: {e}")))?;
            // Before the insert, never after it with a rollback: the
            // filesystem backend never renames the staged file and the
            // object-store backend never completes the multipart, so a
            // refused write leaves the key exactly as it was — absent,
            // or holding the body it already held.
            require_supplied_digest(body_digest(&buf).as_ref(), &supplied, &key)?;
            self.data.lock().unwrap().insert(key, buf);
            Ok(())
        })
    }

    fn get(
        &self,
        key: &str,
    ) -> BoxFuture<'_, DomainResult<Option<Box<dyn tokio::io::AsyncRead + Send + Unpin>>>> {
        let value = self.data.lock().unwrap().get(key).cloned();
        let refused = self.refused.lock().unwrap().contains(key);
        Box::pin(async move {
            Ok(value.map(|v| {
                if refused {
                    Box::new(RefusedAtEof {
                        body: std::io::Cursor::new(v),
                    }) as Box<dyn tokio::io::AsyncRead + Send + Unpin>
                } else {
                    Box::new(std::io::Cursor::new(v))
                        as Box<dyn tokio::io::AsyncRead + Send + Unpin>
                }
            }))
        })
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, DomainResult<()>> {
        self.data.lock().unwrap().remove(key);
        Box::pin(async move { Ok(()) })
    }
}

/// Handles to every mock port wired into the [`AppContext`] returned by
/// [`build_mock_ctx`].
///
/// Each field is a concrete `Arc<Mock…>`, not a trait object, so test code
/// can call the mock's seeding methods (`insert`, `insert_content`, …)
/// directly without downcasting. The same `Arc` is also stored inside the
/// returned `AppContext` behind a `dyn Port` coercion, so seeds made on
/// the mock are visible to handlers driven through the context.
pub struct MockPorts {
    pub artifacts: Arc<MockArtifactRepository>,
    /// The constituent-deliverability reader wired into
    /// [`AppContext::manifest_deliverability_use_case`]. Serves from
    /// [`Self::artifacts`], so the ordinary way to drive it is to seed a
    /// constituent row; this handle is for the fail-closed arm, where a
    /// test arms the read to error via
    /// [`MockConstituentStatusReader::fail_next`].
    pub constituent_status: Arc<MockConstituentStatusReader>,
    /// The list-surface census wired into
    /// [`AppContext::list_deliverability_use_case`]. Serves from
    /// [`Self::artifacts`] and [`Self::content_references`], so the
    /// ordinary way to drive it is to seed an entry's membership edges
    /// and its constituents' statuses. This handle is for the
    /// fail-closed arm ([`MockListDeliverabilityCensus::fail_next`]) and
    /// for the batching assertions
    /// ([`MockListDeliverabilityCensus::calls`] /
    /// [`MockListDeliverabilityCensus::last_candidates`]).
    pub list_deliverability: Arc<MockListDeliverabilityCensus>,
    pub repositories: Arc<MockRepositoryRepository>,
    pub storage: Arc<MockStoragePort>,
    pub events: Arc<MockEventStore>,
    pub lifecycle: Arc<MockArtifactLifecycle>,
    pub users: Arc<MockUserRepository>,
    pub artifact_metadata: Arc<MockArtifactMetadataRepository>,
    pub artifact_groups: Arc<MockArtifactGroupRepository>,
    pub artifact_group_lifecycle: Arc<MockArtifactGroupLifecyclePort>,
    pub refs: Arc<MockRefRegistryPort>,
    pub ref_lifecycle: Arc<MockRefLifecyclePort>,
    /// Handle to the **evictable** in-memory
    /// [`EphemeralStore`](hort_domain::ports::ephemeral_store::EphemeralStore)
    /// wired into the mock [`AppContext`]. Routed to cache consumers
    /// (Cargo / PyPI / npm caches, pull-through dedup). Distinct from
    /// [`Self::ephemeral_durable`] — a write here is invisible from
    /// the durable handle and vice versa. This matches what
    /// production multi-Redis would do, preserving the
    /// keyspace-isolation invariant in tests by mechanical default.
    pub ephemeral_evictable: Arc<MeteredEphemeralStore<InMemoryEphemeralStore>>,
    /// Handle to the **durable** in-memory
    /// [`EphemeralStore`](hort_domain::ports::ephemeral_store::EphemeralStore)
    /// wired into the mock [`AppContext`]. Routed to durable consumers
    /// (auth lockout, PAT lockout, OCI upload session records, OCI
    /// session-count caps, auth-event throttle). Distinct from
    /// [`Self::ephemeral_evictable`] — see that field's doc.
    pub ephemeral_durable: Arc<MeteredEphemeralStore<InMemoryEphemeralStore>>,
    /// In-memory raw-metadata mirror wired into
    /// [`AppContext::metadata_mirror`]. The same `Arc` is held on the
    /// context (pointer-equal); tests asserting that a fetch path mirrored
    /// the raw upstream body inspect it via [`MockMetadataMirror::keys`] /
    /// [`MockMetadataMirror::get`].
    pub metadata_mirror: Arc<MockMetadataMirror>,
    /// `PullDedup` service constructed over the
    /// in-memory `ephemeral_evictable` store with
    /// [`PullDedupConfig::defaults()`]. Same `Arc` is held on
    /// `AppContext.pull_dedup` (pointer-equal — see the `Arc::ptr_eq`
    /// assertion in this module's tests). Choosing the real service
    /// over a mock matches the harness-wide mock pattern: tests pass
    /// on memory ⇒ tests pass on Redis. Tests asserting follower /
    /// leader Layer-B coordination drive both the `coalesce_*` API
    /// through `ctx.pull_dedup` AND inspect the underlying ephemeral
    /// state via `ephemeral_evictable` directly.
    pub pull_dedup: Arc<PullDedup>,
    /// Format-agnostic staging port. Tests
    /// that need Maven / LFS staging reach through the same handle.
    pub stateful_upload_staging: Arc<MockStatefulUploadStagingPort>,
    /// Content-reference projection mock.
    /// Tests seeding cross-artifact references drive this handle.
    pub content_references: Arc<MockContentReferenceIndex>,
    /// In-memory upstream-mapping CRUD mock.
    /// Tests seeding multi-upstream OCI mirrors drive this handle.
    pub repository_upstream_mappings: Arc<MockRepositoryUpstreamMappingRepository>,
    /// In-memory upstream resolver mock.
    /// Tests asserting longest-prefix routing through the live
    /// pull-through path drive this handle (insert mappings, then
    /// the OCI handler hits the resolver).
    pub upstream_resolver: Arc<MockUpstreamResolver>,
    /// In-memory upstream proxy mock.
    /// Tests preload blob/manifest payloads keyed by (path_prefix,
    /// upstream_name, ref) and assert the OCI pull path threads
    /// the mapping + name through correctly.
    pub upstream_proxy: Arc<MockUpstreamProxy>,
    /// `policy_projections` /
    /// `exclusion_projections` mock. Wired into
    /// `QuarantineUseCase` so handler tests can seed a
    /// repo-scoped or global policy + exclusions and observe the
    /// scan-result evaluation path. Empty by default — tests that
    /// don't touch policy enforcement see the `DefaultPolicy`
    /// "block on critical only" semantics.
    pub policy_projections: Arc<MockPolicyProjectionRepository>,
    /// `curation_rules` mock. Wired into
    /// `IngestUseCase` so handler tests can seed `Block` / `Warn`
    /// rules per repository and observe the pre-storage curation
    /// gate. Empty by default — tests that don't touch curation
    /// see the fast-path Allow.
    pub curation_rules: Arc<MockCurationRuleRepository>,
    /// Native API token repository mock
    /// wired into `ApiTokenUseCase`. Tests asserting issuance /
    /// revocation / listing read the recorded calls off this
    /// handle.
    pub api_tokens: Arc<MockApiTokenRepository>,
    /// `repo_security_scores` projection mock
    /// wired into `SecurityScoreUseCase`. Tests asserting the
    /// `/security-score` REST surface seed rows via this handle.
    pub security_scores: Arc<MockRepoSecurityScoreRepository>,
    /// `jobs` table mock wired into
    /// `TaskUseCase`. Tests asserting the `/api/v1/admin/tasks/*`
    /// REST surface seed rows and read enqueue calls via this handle.
    pub jobs: Arc<MockJobsRepository>,
    /// `patch_candidates` mock wired into
    /// `PatchCandidateUseCase`. Tests asserting the
    /// `GET /admin/quarantine/patch-candidates` surface seed rows via
    /// `seed(...)` and read recorded filters via `calls()`.
    pub patch_candidates: Arc<MockPatchCandidateRepository>,
    /// `scanner_registry` mock wired into
    /// `ScannerWorkerQueryUseCase`. Tests asserting the
    /// `GET /admin/workers` surface seed rows via `seed(...)`.
    pub scanner_workers: Arc<MockScannerRegistryRepository>,
    /// `PermissionGrantRepository` mock wired
    /// into `EffectivePermissionsUseCase` AND
    /// `RbacResolveUseCase`. Tests asserting
    /// `GET /admin/users/:user_id/effective-permissions` and
    /// `POST /admin/rbac/resolve` seed the grant set via `seed(...)`.
    pub permission_grants: Arc<MockPermissionGrantRepository>,
    /// `ClaimMappingRepository` mock wired into
    /// `RbacResolveUseCase`. Tests asserting `POST /admin/rbac/resolve`
    /// seed the group→claim mappings via `seed(...)`.
    pub claim_mappings: Arc<MockClaimMappingRepository>,
    /// In-memory `SubscriptionRepository` mock
    /// wired into `SubscriptionUseCase`. Tests driving the
    /// `/api/v1/subscriptions` surface seed rows via `seed(...)`.
    pub subscriptions: Arc<MockSubscriptionRepository>,
    /// `WebhookTargetGuard` mock wired into
    /// `SubscriptionUseCase`. Defaults to "allow every URL" (allow);
    /// tests asserting the SSRF reject path rebuild the context via a
    /// custom guard.
    pub webhook_guard: Arc<MockWebhookTargetGuard>,
    /// Recording mock for the curation-queue
    /// list port. Same `Arc` wired into `CurationUseCase`; tests drive
    /// `GET /api/v1/admin/curation/queue` then assert the filter the
    /// use case forwarded via [`MockCurationQueueRepository::recorded_filters`].
    pub curation_queue: Arc<MockCurationQueueRepository>,
    /// Recording mock for the held-set read port. Same `Arc` wired into
    /// `HeldSetUseCase`; tests seed cells via
    /// [`MockHeldSetReader::set_aggregate`] / rows via
    /// [`MockHeldSetReader::set_page`] then drive
    /// `GET /api/v1/admin/retention/{overview,held}`.
    pub held_set: Arc<MockHeldSetReader>,
    /// Recording mock for the repository-inventory read port. Same
    /// `Arc` wired into `RepositoryInventoryUseCase`; tests seed rows
    /// via [`MockRepositoryInventoryReader::set_inventory`] then drive
    /// `GET /api/v1/admin/inventory`.
    pub repository_inventory: Arc<MockRepositoryInventoryReader>,
    /// Recording mock for the curation-decisions
    /// list port. Tests seed events via
    /// [`MockCurationDecisionsRepository::set_result`] then drive
    /// `GET /api/v1/admin/curation/decisions`.
    pub curation_decisions: Arc<MockCurationDecisionsRepository>,
    /// Recording mock for the active-exclusions
    /// list port. Tests seed exclusion rows then drive
    /// `GET /api/v1/admin/curation/exclusions`.
    pub curation_exclusions: Arc<MockCurationExclusionsRepository>,
    /// In-memory mock for
    /// [`hort_app::ports::upstream_metadata::UpstreamMetadataPort`] wired
    /// into both `DiscoveryUseCase` and `SelfServicePrefetchUseCase`.
    /// Tests driving the `GET /discovery/...` + `POST /prefetch`
    /// endpoints seed per-`(format, package)` version lists via
    /// `mocks.upstream_metadata.insert_versions(...)`.
    pub upstream_metadata: Arc<MockUpstreamMetadataPort>,
}

/// Seed a permissive global `ScanPolicyProjection`
/// (`quarantine_duration_secs = 0`) onto the supplied projections
/// mock so existing HTTP-handler tests, which pre-date the
/// quarantine-by-default flip, keep their pre-flip baseline:
/// pull-through cache-miss ingests do NOT auto-quarantine and
/// `download_proxy_cache_miss` tests still return 200. Tests that
/// exercise the Default-policy fire or operator-strict quarantine
/// against the HTTP layer must clear / overwrite this seed via the
/// `policy_projections` handle on [`MockPorts`].
///
/// Mirrors the inline `seed_permissive_global_policy` helper in
/// `hort-app::use_cases::ingest_use_case::tests` (the unit-test
/// harness wires the same pre-seed for the same reason).
///
/// **Known blind spot.** This fixture
/// silently overrides the production default-policy posture; a NEW
/// HTTP-handler test that intends to assert default-policy quarantine
/// will not trip it unless it explicitly clears or replaces the seed.
/// HTTP-layer default-fire assertions are NOT the right surface —
/// prefer `hort-app::use_cases::ingest_use_case::tests` with
/// `make_scan_gated_use_case`, which deliberately seeds nothing. A
/// future inversion ("quarantine-by-default in fixtures, test opts
/// in to permissive") would close the blind spot but has not been
/// adopted.
pub fn seed_permissive_global_policy_for_tests(projections: &MockPolicyProjectionRepository) {
    use chrono::Utc;
    use hort_domain::entities::scan_policy::{
        NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection, SeverityThreshold,
    };
    use hort_domain::events::PolicyScope;
    let now = Utc::now();
    projections.insert(ScanPolicyProjection {
        policy_id: Uuid::from_u128(0x0046_0002_0000_0000_0000_0000_0000_0002),
        name: "permissive-http-test-default".to_string(),
        scope: PolicyScope::Global,
        severity_threshold: SeverityThreshold::Critical,
        quarantine_duration_secs: 0, // permissive — no quarantine on ingest
        require_approval: false,
        provenance_mode: ProvenanceMode::VerifyIfPresent,
        provenance_backends: vec!["cosign".to_string()],
        provenance_identities: Vec::new(),
        max_artifact_age_secs: None,
        license_policy: serde_json::Value::Null,
        archived: false,
        scan_backends: vec!["trivy".to_string()],
        rescan_interval_hours: 24,
        negligible_action: NegligibleAction::Ignore,
        enforcement: ScanEnforcement::Reject,
        stream_version: 0,
        created_at: now,
        updated_at: now,
    });
}

/// Does `text` contain something uuid-shaped (`8-4-4-4-12` hex)?
///
/// Hand-rolled rather than a `regex` dependency, and defined once rather
/// than per format, because the four content-route suites each need the
/// same answer and a per-crate copy of a security assertion is how the
/// assertion comes to differ per crate. Pinned in both directions by
/// `uuid_shape_tests` in this file, which is what a hand-rolled scanner
/// owes the reader of a *negative* assertion: a scan that never matches
/// is silently green forever.
fn uuid_shaped(text: &str) -> bool {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let bytes = text.as_bytes();
    (0..bytes.len()).any(|start| {
        let mut at = start;
        for (group, len) in GROUPS.iter().enumerate() {
            if group > 0 {
                if bytes.get(at) != Some(&b'-') {
                    return false;
                }
                at += 1;
            }
            if at + len > bytes.len() || !bytes[at..at + len].iter().all(u8::is_ascii_hexdigit) {
                return false;
            }
            at += len;
        }
        true
    })
}

/// Drive a format's own rejection-refusal fetcher over the **whole**
/// `RejectionReason` vocabulary and assert each variant reaches the wire
/// as its own `wire_kind()` token.
///
/// `refuse` takes the axis to seed on the artifact's event stream and
/// returns that format's `(status, parsed body)`. Everything
/// format-specific — which harness, which insert helper, which URL —
/// stays in the caller; what is shared is the contract, which is
/// precisely the part that must not differ between formats.
///
/// Iterating [`RejectionReason::ALL_KIND_SAMPLES`] rather than a
/// hand-written list is what makes a variant added tomorrow covered the
/// moment it joins that constant; the length assertion is what stops the
/// loop going vacuous if the corpus is ever emptied.
pub async fn assert_axis_is_the_wire_kind_for_every_variant<F, Fut>(refuse: F)
where
    F: Fn(Option<hort_domain::events::RejectionReason>) -> Fut,
    Fut: std::future::Future<Output = (axum::http::StatusCode, serde_json::Value)>,
{
    use hort_domain::events::RejectionReason;
    assert_eq!(
        RejectionReason::ALL_KIND_SAMPLES.len(),
        7,
        "the corpus is the vocabulary; a drop to zero would make this loop vacuous"
    );
    for sample in RejectionReason::ALL_KIND_SAMPLES {
        let (status, body) = refuse(Some(sample.clone())).await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{sample:?}");
        assert_eq!(body["error"], "artifact is rejected", "{sample:?}");
        assert_eq!(
            body["axis"],
            sample.wire_kind(),
            "axis for {sample:?} must be its wire_kind()"
        );
    }
}

/// The refusal is a diagnosis of an artifact, not a disclosure about a
/// person, a rule, or a weakness.
///
/// Asserted over every variant, which is what makes it meaningful:
/// `Curator { curator_id }` and `CurationRetroactive { rule_id }` are the
/// two that carry a uuid, so a body built from the payload rather than
/// the discriminator would leak here and nowhere else.
pub async fn assert_refusal_leaks_no_uuid_or_cve<F, Fut>(refuse: F)
where
    F: Fn(Option<hort_domain::events::RejectionReason>) -> Fut,
    Fut: std::future::Future<Output = (axum::http::StatusCode, serde_json::Value)>,
{
    use hort_domain::events::RejectionReason;
    for sample in RejectionReason::ALL_KIND_SAMPLES {
        let (_, body) = refuse(Some(sample.clone())).await;
        let text = body.to_string();
        assert!(
            !uuid_shaped(&text),
            "refusal body for {sample:?} carries a uuid: {text}"
        );
        assert!(
            !text.contains("CVE-"),
            "refusal body for {sample:?} carries a CVE identifier: {text}"
        );
    }
}

/// ADR 0039 D6's illegal state: the projection says `Rejected` and no
/// `ArtifactRejected` stands behind it on the stream.
///
/// The caller is still refused — but no axis field is emitted and no
/// `unknown` token is invented, because a token would make an
/// inconsistency read as a verdict and clients would key on it.
pub async fn assert_axis_less_refusal_emits_no_axis_field<F, Fut>(refuse: F)
where
    F: Fn(Option<hort_domain::events::RejectionReason>) -> Fut,
    Fut: std::future::Future<Output = (axum::http::StatusCode, serde_json::Value)>,
{
    let (status, body) = refuse(None).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "artifact is rejected");
    assert!(
        body.get("axis").is_none(),
        "an unrecoverable axis emits no axis field: {body}"
    );
}

/// A repo-scoped `ScanPolicyProjection` for the two quarantine-hold
/// shapes the content-route tests need, overriding the permissive global
/// seed above for `repo_id`.
///
/// The hold an artifact ends up in is a product of three things, and a
/// test that wants a specific one has to set all three: the policy's
/// window, the policy's provenance mode, and whether the artifact's
/// stream carries a `ProvenanceVerified`. This builder owns the first
/// two; the third is the caller's (an empty stream is `Pending`).
///
/// Shared rather than re-typed per format because all four content-route
/// suites need the same two policies to reach the same two holds, and a
/// per-crate copy is how the hold rule itself came to differ per format
/// in the first place.
fn repo_scoped_hold_policy(
    repo_id: Uuid,
    name: &str,
    quarantine_duration_secs: i64,
    provenance_mode: hort_domain::entities::scan_policy::ProvenanceMode,
) -> hort_domain::entities::scan_policy::ScanPolicyProjection {
    use chrono::Utc;
    use hort_domain::entities::scan_policy::{
        NegligibleAction, ScanEnforcement, ScanPolicyProjection, SeverityThreshold,
    };
    use hort_domain::events::PolicyScope;
    let now = Utc::now();
    ScanPolicyProjection {
        policy_id: Uuid::new_v4(),
        name: format!("{name}-{repo_id}"),
        scope: PolicyScope::Repository(repo_id),
        severity_threshold: SeverityThreshold::Critical,
        quarantine_duration_secs,
        require_approval: false,
        provenance_mode,
        provenance_backends: vec!["cosign".to_string()],
        provenance_identities: Vec::new(),
        max_artifact_age_secs: None,
        license_policy: serde_json::Value::Null,
        archived: false,
        scan_backends: vec!["trivy".to_string()],
        rescan_interval_hours: 24,
        negligible_action: NegligibleAction::Ignore,
        enforcement: ScanEnforcement::Reject,
        stream_version: 0,
        created_at: now,
        updated_at: now,
    }
}

/// Seed the policy that puts a quarantined artifact in `repo_id` into a
/// hold **the clock cannot resolve**: `provenance_mode: Required` with a
/// zero-length observation window, so the window reads as elapsed and
/// the read-path clearance is `Pending` for as long as the artifact's
/// stream carries no `ProvenanceVerified`. What such an artifact waits
/// for is a signature, an external event, which is why ADR 0039 D5 says
/// its `503` advertises no `Retry-After`.
///
/// Requires the caller to wire [`with_provenance_hold_hydration`]: the
/// flag is derived from the artifact's stream, and an unwired event-store
/// handle leaves it `false` with a `warn!`.
pub fn seed_indefinite_hold_policy(projections: &MockPolicyProjectionRepository, repo_id: Uuid) {
    use hort_domain::entities::scan_policy::ProvenanceMode;
    projections.insert(repo_scoped_hold_policy(
        repo_id,
        "indefinite-hold",
        0,
        ProvenanceMode::Required,
    ));
}

/// Seed the converse: a one-hour observation window, so a freshly
/// quarantined artifact in `repo_id` sits **inside** it. The hold
/// resolves itself with the passage of time, so its `503` carries a real
/// `Retry-After` and must keep it.
pub fn seed_timed_hold_policy(projections: &MockPolicyProjectionRepository, repo_id: Uuid) {
    use hort_domain::entities::scan_policy::ProvenanceMode;
    projections.insert(repo_scoped_hold_policy(
        repo_id,
        "timed-hold",
        3600,
        ProvenanceMode::VerifyIfPresent,
    ));
}

/// Build a fully-wired disabled-auth [`AppContext`] backed by in-memory
/// mocks, with `include_repository_label = true`.
///
/// The returned [`MockPorts`] exposes handles to every mock so tests can
/// seed fixtures before exercising the router. Defaults applied:
///
/// - `auth: AuthContext::Disabled`
/// - `trust_config: TrustConfig::default()` — tests that need a pinned
///   public URL should rebuild the trust-sensitive fields after calling
///   this helper via [`with_trust_config`]
/// - `rate_limit_config: RateLimitConfig::default()`
/// - `publish_body_limit_bytes: None`
/// - `include_repository_label: true`
///
/// Use [`with_auth`] to flip to `AuthContext::Enabled` without
/// reconstructing every port. Use [`build_mock_ctx_with_label_flag`]
/// when a test needs to exercise the `_all`-sentinel branch.
pub fn build_mock_ctx(handle: PrometheusHandle) -> (Arc<AppContext>, MockPorts) {
    build_mock_ctx_with_label_flag(handle, true)
}

/// The formats [`build_mock_ctx`]'s one mock upstream proxy answers for:
/// every inbound crate whose handler tests build their context here and
/// mount a read path that looks its instance up through
/// [`UpstreamProxyByFormat::for_format`].
///
/// The harness states what it serves, as the production composition root
/// does for its own registry. Each of those crates asserts its own entry
/// while its routes are built ([`UpstreamProxyByFormat::assert_wired`]), so
/// a crate missing here fails its first test that builds a router, naming
/// its format — not a request deep inside some handler test.
const MOCK_UPSTREAM_PROXY_FORMATS: [RepositoryFormat; 5] = [
    RepositoryFormat::Oci,
    RepositoryFormat::Npm,
    RepositoryFormat::Pypi,
    RepositoryFormat::Maven,
    RepositoryFormat::Cargo,
];

/// The served sets the harness's context carries: each serving protocol's
/// own format and every alias its handler declares.
///
/// The production composition root derives these from the handler
/// registry ([`ServedFormatsByProtocol::derive`]); this crate cannot reach
/// that registry, so it states them, and each serving crate's
/// `protocol_gate_tests` pins its own protocol's entry equal to the
/// derived one — a handler gaining an alias fails that pin until this
/// list follows it.
fn mock_served_formats() -> ServedFormatsByProtocol {
    use RepositoryFormat::{Cargo, Gradle, Maven, Npm, Oci, Pnpm, Poetry, Pypi, Yarn};
    ServedFormatsByProtocol::declared([
        ServedFormats::declared(Oci, [Oci]),
        ServedFormats::declared(Npm, [Npm, Yarn, Pnpm]),
        ServedFormats::declared(Pypi, [Pypi, Poetry]),
        ServedFormats::declared(Maven, [Maven, Gradle]),
        ServedFormats::declared(Cargo, [Cargo]),
    ])
}

/// Variant of [`build_mock_ctx`] that threads `include_repository_label`
/// through every use-case constructor so pypi/cargo/npm emission tests
/// can exercise both the real-label and `_all`-sentinel branches.
pub fn build_mock_ctx_with_label_flag(
    handle: PrometheusHandle,
    include_repository_label: bool,
) -> (Arc<AppContext>, MockPorts) {
    let artifacts = Arc::new(MockArtifactRepository::new());
    let repositories = Arc::new(MockRepositoryRepository::new());
    let events = Arc::new(MockEventStore::new());
    // Every use case (and AppContext.event_store)
    // takes `Arc<EventStorePublisher>`. The mock test harness wraps
    // the same underlying `MockEventStore` in a no-broadcast publisher;
    // both shapes share storage via the inner `Arc`, so test seeding +
    // assertions on `events.appended_batches()` continue to work
    // verbatim.
    let event_publisher = wrap_for_test(events.clone());
    let storage = Arc::new(MockStoragePort::new());
    // In-memory raw-metadata mirror for
    // `AppContext::metadata_mirror`.
    let metadata_mirror = Arc::new(MockMetadataMirror::default());
    let users = Arc::new(MockUserRepository::new());
    let artifact_metadata = Arc::new(MockArtifactMetadataRepository::new());
    // Hoisted ahead of the lifecycle so the same Arc threads into
    // `MockArtifactLifecycle::with_content_references` (the ingest's refcount
    // edges, which commit with the artifact), `IngestUseCase::new` (reads,
    // plus `register_by_hash`'s own edge) and `ContentReferenceUseCase::new`
    // (below).
    let content_references = Arc::new(MockContentReferenceIndex::new());
    // Wire the lifecycle through the metadata repo so a
    // `commit_transition(metadata: Some(_))` call lands in
    // `MockArtifactMetadataRepository` — same as the real Postgres
    // adapter's atomic artifact + metadata write. Without this,
    // pull-through ingest tests that read back the persisted
    // `oci_media_type` see only the no-metadata-row default.
    //
    // And through the reference index for the same reason, one table over:
    // the ingest's `primary_content` / `metadata_blob` / `wheel_metadata`
    // edges ride `commit_transition_with_enqueues`, so without the wiring
    // they land nowhere and the read paths see no row — the PEP 658
    // `.metadata` serve resolves its CAS hash from the `wheel_metadata` row.
    let lifecycle = Arc::new(
        MockArtifactLifecycle::new(artifacts.clone(), events.clone())
            .with_metadata_repo(artifact_metadata.clone())
            .with_content_references(content_references.clone()),
    );

    let jobs = Arc::new(MockJobsRepository::new());
    let repository_use_case = Arc::new(RepositoryUseCase::new(repositories.clone()));
    // `RepositoryAccessUseCase` for handler-side
    // visibility / authz checks. Mock harness defaults to
    // `RbacAccess::Disabled` (admit-everything) so existing tests that
    // never opt into RBAC keep working unchanged. Tests that need
    // enabled-RBAC semantics rebuild via [`with_repository_access`].
    let repository_access_use_case = Arc::new(RepositoryAccessUseCase::new(
        repositories.clone(),
        RbacAccess::Disabled,
        include_repository_label,
    ));
    // The content-level verdict read, over the SAME seeded
    // `MockArtifactRepository` the rest of the harness uses: a test that
    // seeds a row's status has already told both the manifest-closure
    // resolution and the download gate everything they need, and the
    // harness cannot drift into a state where the artifact store and the
    // gate disagree. A hash with no seeded row is absent, which is how
    // the cold-pull-through arm is reachable from a test.
    //
    // ONE instance for both consumers, as in production: the same
    // statement answers "is anything in this manifest's closure
    // terminal?" and "is a terminal verdict standing against these
    // bytes?".
    let constituent_status = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
    let artifact_use_case = Arc::new(
        ArtifactUseCase::new(
            artifacts.clone(),
            storage.clone(),
            repositories.clone(),
            include_repository_label,
        )
        .with_repository_access(repository_access_use_case.clone())
        .with_artifact_metadata(artifact_metadata.clone())
        // Wire the opt-in download-audit
        // gate to the same no-broadcast publisher every other use case
        // shares so format-crate tests can assert the captured
        // `ArtifactDownloaded` batch on `MockPorts.events`. Mirrors the
        // production composition wiring; no-op unless the served repo
        // sets `download_audit_enabled = true`.
        .with_audit_events(event_publisher.clone())
        // The content-level half of the download gate — a terminal
        // verdict withholds the bytes under every name that binds them.
        .with_constituent_status(constituent_status.clone()),
    );
    let artifact_groups = Arc::new(MockArtifactGroupRepository::new());
    let artifact_group_lifecycle =
        Arc::new(MockArtifactGroupLifecyclePort::new(artifact_groups.clone()));
    let artifact_group_use_case = Arc::new(ArtifactGroupUseCase::new(
        artifact_groups.clone(),
        artifact_group_lifecycle.clone(),
        include_repository_label,
    ));
    let curation_rules = Arc::new(MockCurationRuleRepository::new());
    // Same `policy_projections` Arc threads into
    // both `IngestUseCase::new` (ingest-time scan auto-enqueue) and
    // `QuarantineUseCase::new` below. Hoisted ahead of ingest for the
    // same reason `content_references` is hoisted.
    //
    // Seed a permissive global ScanPolicy so existing
    // HTTP-handler tests, which pre-date the quarantine-by-default
    // flip, keep their pre-flip baseline (no quarantine on
    // pull-through-cache-miss ingests; `download_proxy_cache_miss`
    // tests still return 200). Tests that exercise the Default-policy
    // fire or operator-strict quarantine must clear / overwrite this
    // seed.
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    seed_permissive_global_policy_for_tests(&policy_projections);
    // Hoisted above its own consumers (the resolver and the upstream
    // use cases further down) so ONE mapping mock serves both — a
    // handler test seeds `mocks.repository_upstream_mappings` once and
    // every reader of the `trust_upstream_publish_time` opt-in sees it.
    let repository_upstream_mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
    // ONE quarantine-anchor resolver over the harness's own ports,
    // shared by every use case that returns an artifact to the hold —
    // exactly as the composition root wires it. Sharing matters: a test
    // that seeds age evidence through `mocks.artifacts` must see the
    // same evidence whichever hold path it drives.
    let anchor_resolver = Arc::new(QuarantineAnchorResolver::new(
        artifacts.clone(),
        content_references.clone(),
        policy_projections.clone(),
        repository_upstream_mappings.clone(),
    ));
    let ingest_use_case = Arc::new(IngestUseCase::new(
        storage.clone(),
        lifecycle.clone(),
        artifacts.clone(),
        repositories.clone(),
        event_publisher.clone(),
        curation_rules.clone(),
        artifact_group_use_case.clone(),
        include_repository_label,
        HashMap::new(),
        0,
        content_references.clone(),
        policy_projections.clone(),
        jobs.clone(),
        hort_app::use_cases::test_support::provenance_capable_formats(),
    ));
    let user_use_case = Arc::new(UserUseCase::new(users.clone()));
    // `ApiTokenUseCase` for the native
    // token issuance / revocation / listing surface. Defaults to
    // both feature flags off (`HORT_TOKEN_ALLOW_ADMIN=false`,
    // `HORT_TOKEN_ALLOW_UNBOUNDED_SVC=false`); handler tests that
    // need the gated branches rebuild via [`with_api_token_config`].
    let api_tokens = Arc::new(MockApiTokenRepository::new());
    // Empty evaluator wrapped in `ArcSwap` to
    // match the production wiring: handler tests don't drive the
    // cap-vs-authority gate (admin-bearing principals short-circuit
    // through the evaluator's role check); tests that DO drive it
    // rebuild via the same `with_auth` flow below to seed grants.
    let api_token_rbac = Arc::new(arc_swap::ArcSwap::from_pointee(
        hort_app::rbac::RbacEvaluator::new(Vec::new()),
    ));
    let api_token_use_case = Arc::new(ApiTokenUseCase::new(
        api_tokens.clone(),
        users.clone(),
        event_publisher.clone(),
        api_token_rbac,
        ApiTokenIssuanceConfig::default(),
    ));
    // `policy_projections` was hoisted earlier (above
    // `IngestUseCase::new`) so the same Arc is shared between ingest
    // and quarantine. See the comment there.
    // `QuarantineUseCase::new` is the
    // sole constructor and takes the storage port unconditionally.
    // Even handler tests that don't drive the scan-result path must
    // wire a storage mock for it; cheap allocation, no behaviour
    // change for the non-scan paths.
    //
    // Per-finding-row persistence rides through the lifecycle
    // port; no separate ScanFindingsRepository handle on the use case.
    let quarantine_use_case = Arc::new(QuarantineUseCase::new(
        artifacts.clone(),
        event_publisher.clone(),
        lifecycle.clone(),
        repositories.clone(),
        policy_projections.clone(),
        // Reject paths sweep
        // `content_references` rows for the rejected source — same
        // refcount mock used by the ingest write path above.
        content_references.clone(),
        storage.clone(),
        // S4 provenance expiry backstop shares the same `jobs` mock.
        jobs.clone(),
        anchor_resolver.clone(),
    ));
    let promotion_use_case = Arc::new(PromotionUseCase::new(
        artifacts.clone(),
        repositories.clone(),
        event_publisher.clone(),
        lifecycle.clone(),
        policy_projections.clone(),
    ));

    let refs = Arc::new(MockRefRegistryPort::new());
    let ref_lifecycle = Arc::new(MockRefLifecyclePort::new(refs.clone()));
    let ref_use_case = Arc::new(RefUseCase::new(
        refs.clone(),
        ref_lifecycle.clone(),
        include_repository_label,
    ));

    let stateful_upload_staging = Arc::new(MockStatefulUploadStagingPort::new());
    // `repo_security_scores` projection mock
    // backing the `SecurityScoreUseCase`. Same `Arc` is exposed via
    // `MockPorts.security_scores` so handler tests can seed rows
    // directly without going through the use case.
    let security_scores = Arc::new(MockRepoSecurityScoreRepository::new());
    let security_score_use_case = Arc::new(SecurityScoreUseCase::new(
        security_scores.clone(),
        repositories.clone(),
        repository_access_use_case.clone(),
    ));
    // `ContentReferenceUseCase` composed over the
    // mock index + the access use case. Tests that need enabled-RBAC
    // semantics rebuild via [`with_repository_access`] (which also
    // rebuilds this use case) so the access policy stays consistent
    // across both surfaces.
    let content_reference_use_case = Arc::new(ContentReferenceUseCase::new(
        content_references.clone(),
        repository_access_use_case.clone(),
    ));
    let upstream_resolver = Arc::new(MockUpstreamResolver::new());
    let upstream_proxy = Arc::new(MockUpstreamProxy::new());
    let upstream_proxy_port: Arc<dyn UpstreamProxy> = upstream_proxy.clone();

    // Two distinct in-memory `EphemeralStore`
    // instances behind the production metrics wrapper, one per class
    // slot. Default behaviour preserves the keyspace-
    // isolation invariant: a write to `ephemeral_evictable` is invisible
    // from `ephemeral_durable` and vice versa. The "tests pass on
    // memory ⇒ tests pass on Redis" property holds by
    // mechanical default rather than per-test opt-in. Tests that
    // genuinely need the slots aliased call
    // [`build_mock_ctx_aliased_ephemeral`] instead.
    let ephemeral_evictable = Arc::new(MeteredEphemeralStore::new(
        Arc::new(InMemoryEphemeralStore::new()),
        hort_app::ephemeral_keyspace::EphemeralKeyspaceClass::Evictable,
    ));
    let ephemeral_durable = Arc::new(MeteredEphemeralStore::new(
        Arc::new(InMemoryEphemeralStore::new()),
        hort_app::ephemeral_keyspace::EphemeralKeyspaceClass::Durable,
    ));

    // Real `PullDedup` over the in-memory
    // `ephemeral_evictable` store. Matching the harness-wide pattern, tests
    // get the production service composition (not a mock) so behaviour
    // assertions on coalescing semantics carry through to Redis. The
    // `pull_dedup` Arc handed to `MockPorts` is the SAME Arc threaded
    // onto `AppContext.pull_dedup` (the no-double-construction
    // assertion in this module's tests pins the pointer-equality).
    let pull_dedup = Arc::new(PullDedup::new(
        ephemeral_evictable.clone(),
        PullDedupConfig::defaults(),
    ));

    // `TaskUseCase` wired with the mock jobs port
    // and mock event store. The default RBAC evaluator in mock contexts
    // is empty (deny-everything); handler tests that need to exercise the
    // RBAC-permit path build their own `CallerPrincipal` with the matching
    // role and use `AuthContext::Disabled` (which bypasses the middleware
    // guard) OR rebuild via `with_task_use_case`.
    let task_use_case = Arc::new(TaskUseCase::new(
        jobs.clone(),
        event_publisher.clone(),
        Arc::new(arc_swap::ArcSwap::from_pointee(
            hort_app::rbac::RbacEvaluator::new(Vec::new()),
        )),
    ));

    // `ManualRescanUseCase` for the
    // `POST /api/v1/artifacts/:id/rescan` endpoint. Wired with the
    // same mock artifact + jobs ports used elsewhere in the harness;
    // shares the same `RepositoryAccessUseCase` so the
    // anti-enumeration semantics observed by the security-score
    // surface apply uniformly here.
    let manual_rescan_use_case = Arc::new(ManualRescanUseCase::new(
        artifacts.clone(),
        jobs.clone(),
        repository_access_use_case.clone(),
    ));

    // `PatchCandidateUseCase` for the admin
    // patch-candidate read surface. Wired with the mock repository
    // exposed on `MockPorts.patch_candidates` so handler tests seed
    // rows via `mocks.patch_candidates.seed(...)` and assert the
    // recorded filter via `mocks.patch_candidates.calls()`.
    let patch_candidates = Arc::new(MockPatchCandidateRepository::new());
    let patch_candidate_use_case = Arc::new(PatchCandidateUseCase::new(
        patch_candidates.clone() as Arc<dyn PatchCandidateRepository>
    ));

    // `ScannerWorkerQueryUseCase` for the admin worker-list surface
    // (`GET /admin/workers`). Wired with the mock registry exposed on
    // `MockPorts.scanner_workers` so handler tests seed rows via
    // `mocks.scanner_workers.seed(...)`.
    let scanner_workers = Arc::new(MockScannerRegistryRepository::new());
    let scanner_worker_query_use_case = Arc::new(ScannerWorkerQueryUseCase::new(
        scanner_workers.clone() as Arc<dyn ScannerRegistryRepository>,
    ));

    // `EffectiveRepositoryConfigUseCase` for the admin
    // effective-config read surface's scan-policy leg
    // (`GET /admin/repositories/:key/effective-config`). Wired with the
    // SAME `policy_projections` mock every other quarantine/scan-policy
    // consumer above shares, so handler tests seed policies via
    // `mocks.policy_projections.insert(...)`.
    let effective_repository_config_use_case = Arc::new(EffectiveRepositoryConfigUseCase::new(
        policy_projections.clone(),
    ));

    // No gitops apply runs in a mock context, so the default is the
    // honest `None` — the same value a DSN-only boot produces. A handler
    // test that needs a recorded apply stores one on the `ArcSwap`
    // directly (`ctx.gitops_apply_status.store(Arc::new(Some(..)))`).
    let gitops_apply_status = Arc::new(arc_swap::ArcSwap::from_pointee(None));

    // `PrefetchUseCase` planner. Zero-cost unit
    // struct; the `Arc` mirrors the rest of the use-case surface.
    let prefetch_use_case = Arc::new(PrefetchUseCase::new());

    // `EffectivePermissionsUseCase` for the
    // admin effective-permissions read surface. Wired with the in-memory
    // user mock (shared with `user_use_case`) + a dedicated grant mock
    // exposed on `MockPorts.permission_grants` so handler tests seed
    // grants via `mocks.permission_grants.seed(...)`.
    let permission_grants = Arc::new(MockPermissionGrantRepository::new());
    let effective_permissions_use_case = Arc::new(EffectivePermissionsUseCase::new(
        users.clone(),
        permission_grants.clone(),
    ));

    // `RbacResolveUseCase` for the admin what-if
    // resolver (`POST /api/v1/admin/rbac/resolve`). Wired with a dedicated
    // `claim_mappings` mock (exposed on `MockPorts.claim_mappings` so tests
    // seed group→claim mappings via `mocks.claim_mappings.seed(...)`) and
    // the SAME `permission_grants` grant mock the effective-permissions use
    // case reads, so a handler test can seed one grant set and exercise both
    // admin surfaces.
    let claim_mappings = Arc::new(MockClaimMappingRepository::new());
    let rbac_resolve_use_case = Arc::new(RbacResolveUseCase::new(
        claim_mappings.clone(),
        permission_grants.clone(),
    ));

    // Subscription CRUD use case. Wired against
    // the in-memory `MockSubscriptionRepository` + `MockWebhookTargetGuard`
    // declared above. The default config has both `allow_plaintext_webhooks`
    // and `allow_nonroutable_webhook_targets = false` (production secure
    // defaults); tests asserting the plaintext / nonroutable opt-in
    // branches rebuild the context with a custom config.
    let subscriptions = Arc::new(MockSubscriptionRepository::new());
    let webhook_guard = Arc::new(MockWebhookTargetGuard::default());
    let subscription_rbac = Arc::new(arc_swap::ArcSwap::from_pointee(
        hort_app::rbac::RbacEvaluator::new(Vec::new()),
    ));
    let subscription_use_case = Arc::new(SubscriptionUseCase::new(
        subscriptions.clone(),
        users.clone(),
        event_publisher.clone(),
        subscription_rbac,
        repositories.clone(),
        webhook_guard.clone(),
        SubscriptionUseCaseConfig::default(),
    ));

    // The repository-visibility primitive. Resolves out of the SAME
    // seeded `MockArtifactRepository` / `MockArtifactGroupRepository`
    // rows the rest of the harness uses, so a test that seeds an
    // artifact has already told the events-read gate which repository
    // owns it — there is no second map to keep in sync. An artifact with
    // no seeded row stays unresolved, which is how the fail-closed arm
    // is reachable from a test.
    let event_repository_resolver = Arc::new(MockEventRepositoryResolver::new(
        artifacts.clone(),
        artifact_groups.clone(),
    ));
    let event_visibility_use_case = Arc::new(EventVisibilityUseCase::new(
        event_repository_resolver.clone(),
    ));

    let manifest_deliverability_use_case = Arc::new(ManifestDeliverabilityUseCase::new(
        storage.clone(),
        constituent_status.clone(),
    ));

    // The list-surface census, over the SAME seeded
    // `MockArtifactRepository` / `MockContentReferenceIndex`: a test
    // that seeds a referrer's config-blob edge and that blob's status
    // has already told the census everything it needs, and the harness
    // cannot drift into a state where the projection and the gate
    // disagree. A candidate with no seeded row is absent, which is how
    // the "absence is not a verdict" arm — a cold pull-through tag —
    // is reachable from a test.
    let list_deliverability = Arc::new(MockListDeliverabilityCensus::new(
        artifacts.clone(),
        content_references.clone(),
    ));
    let list_deliverability_use_case =
        Arc::new(ListDeliverabilityUseCase::new(list_deliverability.clone()));

    // `CurationUseCase` wired
    // with the same ports the production composition root threads
    // (events, artifacts, lifecycle, policy projections). The three
    // `list_*` ports are recording mocks — the GET handlers under
    // `/api/v1/admin/curation/` exercise them; tests seed results +
    // assert filters via the
    // `mocks.curation_{queue,decisions,exclusions}` handles.
    let curation_queue = Arc::new(MockCurationQueueRepository::new());
    // The held-set read port. `HeldSetUseCase` also takes the shared
    // event store and policy projections, so a handler test seeds the
    // per-row provenance authority through `mocks.events` /
    // `mocks.policy_projections` exactly as production resolves it.
    let held_set = Arc::new(MockHeldSetReader::new());
    let held_set_use_case = Arc::new(HeldSetUseCase::new(
        held_set.clone() as Arc<dyn HeldSetReader>,
        events.clone() as Arc<dyn EventStore>,
        policy_projections.clone()
            as Arc<
                dyn hort_domain::ports::policy_projection_repository::PolicyProjectionRepository,
            >,
    ));
    // The repository-inventory read port. One port, one use case: the
    // readout resolves no policy and reads no event stream, so there is
    // nothing else for a handler test to seed.
    let repository_inventory = Arc::new(MockRepositoryInventoryReader::new());
    let repository_inventory_use_case = Arc::new(RepositoryInventoryUseCase::new(
        repository_inventory.clone() as Arc<dyn RepositoryInventoryReader>,
    ));
    let curation_decisions = Arc::new(MockCurationDecisionsRepository::new());
    let curation_exclusions = Arc::new(MockCurationExclusionsRepository::new());
    let curation_use_case = Arc::new(CurationUseCase::new(
        event_publisher.clone(),
        artifacts.clone(),
        lifecycle.clone(),
        policy_projections.clone(),
        curation_queue.clone(),
        curation_decisions.clone(),
        curation_exclusions.clone(),
        // Mirror the production composition
        // root: thread the shared `RepositoryAccessUseCase` so the
        // curation emission sites can resolve repository keys for the
        // `hort_curation_decisions_total{repository}` label.
        repository_access_use_case.clone(),
        curation_rules.clone(),
        storage.clone(),
        HashMap::new(),
        anchor_resolver.clone(),
    ));

    // Admin-gated one-shot repair of the artifacts stranded `Rejected`
    // with no `ArtifactRejected` behind them (ADR 0039's 2026-09-12
    // amendment, D6). Shares the curation-queue mock, so a handler test
    // seeds candidates through the same `mocks.curation_queue` handle.
    let provenance_misrejection_repair_use_case =
        Arc::new(ProvenanceMisrejectionRepairUseCase::new(
            event_publisher.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            curation_queue.clone(),
            anchor_resolver.clone(),
        ));

    // `PolicyUseCase` wired with the same ports
    // the production composition root threads (event_publisher,
    // policy_projections, artifacts, lifecycle, storage). The
    // exclusion-write HTTP handlers under
    // `/api/v1/admin/policies/:policy_id/exclusions[/:cve_id]` drive
    // `add_exclusion` / `remove_exclusion` on this use case.
    let policy_use_case = Arc::new(PolicyUseCase::new(
        event_publisher.clone(),
        policy_projections.clone(),
        artifacts.clone(),
        lifecycle.clone(),
        storage.clone(),
        // Mirror the production composition: thread
        // the same `RepositoryAccessUseCase` so the curator-path
        // exclusion metric resolves `PolicyScope::Repository(id)` to
        // the repo key.
        repository_access_use_case.clone(),
        // ADR 0041 invariant #6 (c): the re-evaluation pass's
        // active-curation precondition reads live curation rules.
        curation_rules.clone(),
        // ADR 0041 Item 3: the exclusion-write handlers enqueue the
        // async `policy-reevaluation` task; share the mock jobs repo so
        // tests can assert the enqueue.
        jobs.clone(),
        HashMap::new(),
        anchor_resolver.clone(),
    ));

    // `WheelMetadataUseCase` composed over the
    // shared `ArtifactUseCase` (visibility-gate + status hydration),
    // the in-memory `MockContentReferenceIndex` (wheel_metadata PK
    // lookup), and the shared mock storage. Mirrors the production
    // composition root one-liner.
    let wheel_metadata_use_case = Arc::new(WheelMetadataUseCase::new(
        artifact_use_case.clone(),
        content_references.clone(),
        storage.clone(),
    ));

    // Discovery + self-service prefetch
    // use cases. Both consume the `UpstreamMetadataPort`;
    // the mock here is exposed on `MockPorts.upstream_metadata`
    // so handler tests seed per-(format, package) version lists. The
    // RBAC evaluator for these two use cases is wired from the same
    // production-composition pattern: an empty evaluator by default;
    // tests that exercise the token-kind / permission-denied gates
    // either flip `AuthContext::Disabled → Enabled` via `with_auth` and
    // supply grants, or pre-seed the underlying repositories.
    //
    // Both are built over one handler registry, as in production, so the
    // formats discovery admits are the formats self-service prefetch
    // admits.
    let upstream_metadata = Arc::new(MockUpstreamMetadataPort::new());
    let discovery_rbac = Arc::new(arc_swap::ArcSwap::from_pointee(
        hort_app::rbac::RbacEvaluator::new(Vec::new()),
    ));
    let format_handlers = hort_app::use_cases::test_support::participating_stub_registry();
    let discovery_use_case = Arc::new(DiscoveryUseCase::new(
        repositories.clone(),
        artifacts.clone(),
        repository_upstream_mappings.clone(),
        upstream_metadata.clone(),
        discovery_rbac.clone(),
        policy_projections.clone(),
        format_handlers.clone(),
    ));
    let virtual_resolution_use_case = Arc::new(VirtualResolutionUseCase::new(
        repositories.clone(),
        repository_access_use_case.clone(),
    ));

    let self_service_prefetch_use_case = Arc::new(SelfServicePrefetchUseCase::new(
        repositories.clone(),
        artifacts.clone(),
        repository_upstream_mappings.clone(),
        upstream_metadata.clone(),
        jobs.clone(),
        discovery_rbac.clone(),
        virtual_resolution_use_case.clone(),
        format_handlers,
    ));

    let mut ctx_inner = AppContext {
        repository_use_case,
        artifact_use_case,
        repository_access_use_case,
        virtual_resolution_use_case,
        content_reference_use_case,
        oci_index_child_enqueue_use_case: Arc::new(OciIndexChildEnqueueUseCase::new(jobs.clone())),
        ingest_use_case,
        user_use_case,
        api_token_use_case,
        quarantine_use_case,
        promotion_use_case,
        ref_use_case,
        // See field doc.
        security_score_use_case,
        // See field doc.
        task_use_case,
        // See field doc.
        manual_rescan_use_case,
        // See field doc.
        patch_candidate_use_case,
        held_set_use_case,
        // See field doc.
        repository_inventory_use_case,
        // See field doc.
        scanner_worker_query_use_case,
        // See field doc.
        effective_repository_config_use_case,
        // See field doc.
        gitops_apply_status,
        // See field doc.
        prefetch_use_case,
        // See field doc.
        effective_permissions_use_case,
        // See field doc.
        rbac_resolve_use_case,
        // See field doc.
        subscription_use_case,
        event_visibility_use_case,
        // See field doc.
        manifest_deliverability_use_case,
        // See field doc.
        list_deliverability_use_case,
        // See field doc.
        curation_use_case,
        provenance_misrejection_repair_use_case,
        // See field doc.
        policy_use_case,
        // See field doc.
        wheel_metadata_use_case,
        // The discovery + self-service
        // prefetch use case slots default to `None` (see
        // `AppContext::with_discovery_use_cases` docs). They are
        // populated below via the same helper the production
        // composition root invokes at boot time.
        discovery_use_case: None,
        self_service_prefetch_use_case: None,
        storage: storage.clone(),
        artifacts: artifacts.clone(),
        repositories: repositories.clone(),
        refs: refs.clone(),
        ref_lifecycle: ref_lifecycle.clone(),
        artifact_group_use_case,
        artifact_groups: artifact_groups.clone(),
        artifact_group_lifecycle: artifact_group_lifecycle.clone(),
        artifact_metadata: artifact_metadata.clone(),
        // See field doc.
        security_scores: security_scores.clone(),
        // Same `MockJobsRepository` shared with
        // `task_use_case` and `manual_rescan_use_case`.
        jobs: jobs.clone(),
        ephemeral_evictable: ephemeral_evictable.clone(),
        // In-memory raw-metadata mirror.
        metadata_mirror: metadata_mirror.clone(),
        pull_dedup: pull_dedup.clone(),
        ephemeral_durable: ephemeral_durable.clone(),
        event_store: event_publisher.clone(),
        // Federation validator. Mock contexts leave
        // it unset; the federation handler tests wire a
        // mock directly when exercising the federation path.
        federated_jwt_validator: None,
        // ServiceAccountRepository for the federation
        // branch's SA-resolution. Mock contexts leave it unset; the
        // federation handler tests wire a `MockServiceAccountRepository`
        // through a `with_federation_ports` helper.
        service_accounts: None,
        // OidcIssuerRepository for
        // resolving the matched issuer's `require_jti`. Mock contexts
        // leave it unset; the federation handler tests wire a mock via
        // `with_federation_ports`.
        oidc_issuers: None,
        // K8s Secret writer for the fallback-PAT
        // rotation reconciler. Mock contexts leave it unset; the
        // rotation-reconciler tests wire the mock writer directly
        // when exercising the rotation handler.
        k8s_secret_writer: None,
        stateful_upload_staging: stateful_upload_staging.clone(),
        content_references: content_references.clone(),
        repository_upstream_mappings: repository_upstream_mappings.clone(),
        upstream_resolver: upstream_resolver.clone(),
        // Every format the harness serves resolves to the SAME mock, so
        // a per-format handler test seeds `mocks.upstream_proxy` once
        // and reads it back through its crate's own format key.
        upstream_proxy: UpstreamProxyByFormat::uniform(
            MOCK_UPSTREAM_PROXY_FORMATS,
            &upstream_proxy_port,
        ),
        served_formats: mock_served_formats(),
        policy_projections: policy_projections.clone(),
        curation_rules: curation_rules.clone(),
        metrics_handle: handle,
        include_repository_label,
        // Default `true` mirrors the production
        // operator posture (per-SA breakdown until cardinality
        // pressure warrants flipping the toggle). Tests that need
        // to exercise the `_all`-sentinel branch construct the
        // context manually.
        include_service_account_label: true,
        url_resolver: UrlResolver,
        trust_config: TrustConfig::default(),
        rate_limit_config: RateLimitConfig::default(),
        concurrency_limit_config: crate::middleware::load_shed::ConcurrencyLimitConfig::default(),
        http_timeout_config: crate::middleware::request_timeout::HttpTimeoutConfig::defaults(),
        publish_body_limit_bytes: None,
        // Test default mirrors the production env-var
        // default (2 MiB). Tests that need to trip the projector cap
        // override this via `with_*` in the per-test wiring.
        upstream_projector_version_object_max_bytes: 2 * 1024 * 1024,
        // Test default is `0` (DISABLED) — deliberately NOT the
        // production default (10s). The bounded-await polls on a real
        // `tokio::time::sleep`, and most existing quarantine-shaped
        // fixtures across the test suite don't care about this feature
        // at all; defaulting it on would silently add up to a real
        // multi-second wall-clock delay to any test whose artifact
        // happens to be `Quarantined` with an elapsed window, without
        // that test ever asking for it. Tests exercising the #65
        // bounded-await set this explicitly to a short value via
        // `with_*`.
        oci_pullthrough_release_wait_secs: 0,
        // Seeded from the production default's one definition rather
        // than a literal, so a test that derives its expectation from
        // the same constant is asserting the operator's answer and not a
        // harness-local number that happens to agree with it today.
        quarantine_retry_after_floor_secs:
            crate::artifact_gate::DEFAULT_QUARANTINE_RETRY_AFTER_FLOOR_SECS,
        auth: AuthContext::Disabled,
        // Default to None in all mock contexts.
        // Tests that need to exercise extra-CA behaviour supply it directly.
        extra_trust_anchors: None,
        // Native-API-token cache. Mock
        // contexts default to `None` because the auth-middleware
        // tests don't drive PAT validation through the harness; the
        // validator is wired in `AuthContext::Enabled.authenticate`
        // directly when those tests need it.
        pat_cache: None,
        // Operator opt-in defaults to `false`; the
        // plaintext-PAT-refusal branch is reached by the
        // dedicated tests that flip this slot via `with_pat_over_http_allowed`.
        pat_over_http_allowed: false,
        // OCI `/v2/auth` slots default to None for
        // mock contexts. Tests that need to exercise the Bearer
        // challenge / mint path explicitly construct + thread the
        // signing key + use case via dedicated overrides.
        oci_token_exchange: None,
        oci_signing_key: None,
        oci_public_base_url: None,
        // `client_config` defaults to None in the
        // mock harness; the `well_known` handler tests construct their
        // own `Arc<AppContext>` with `client_config = Some(_)` to
        // exercise the served-document path.
        client_config: None,
    };
    // Populate the discovery + self-service
    // prefetch use case slots via the production-shaped helper. Same code
    // path the composition root invokes at boot.
    ctx_inner.with_discovery_use_cases(
        discovery_use_case.clone(),
        self_service_prefetch_use_case.clone(),
    );
    let ctx = Arc::new(ctx_inner);

    let mocks = MockPorts {
        artifacts,
        constituent_status,
        list_deliverability,
        repositories,
        storage,
        events,
        lifecycle,
        users,
        artifact_metadata,
        artifact_groups,
        artifact_group_lifecycle,
        refs,
        ref_lifecycle,
        ephemeral_evictable,
        metadata_mirror,
        pull_dedup,
        ephemeral_durable,
        stateful_upload_staging,
        content_references,
        repository_upstream_mappings,
        upstream_resolver,
        upstream_proxy,
        policy_projections,
        curation_rules,
        api_tokens,
        security_scores,
        jobs,
        patch_candidates,
        scanner_workers,
        permission_grants,
        claim_mappings,
        subscriptions,
        webhook_guard,
        curation_queue,
        held_set,
        repository_inventory,
        curation_decisions,
        curation_exclusions,
        upstream_metadata,
    };

    (ctx, mocks)
}

/// Opt-in helper that replaces the `AppContext`'s `ephemeral_durable`
/// slot with a caller-supplied store, leaving every other port on the
/// default mock wiring.
///
/// For tests that need to observe or perturb the durable store's call
/// sequence rather than only its final state — a decorator that
/// interleaves a second caller's write between another caller's `get`
/// and its own write, say. That interleaving cannot be reached from
/// outside, because the operation under test is a single `await`, so the
/// store is the only seam.
///
/// The returned `MockPorts.ephemeral_durable` still points at the
/// default in-memory store and is NOT the one the context uses; a test
/// reaching for this helper reads state through its own store handle.
pub fn build_mock_ctx_with_ephemeral_durable(
    handle: PrometheusHandle,
    durable: &Arc<dyn hort_domain::ports::ephemeral_store::EphemeralStore>,
) -> (Arc<AppContext>, MockPorts) {
    let (base, mocks) = build_mock_ctx(handle);
    let ctx = rebuild(&base, |ctx| {
        ctx.ephemeral_durable = Arc::clone(durable);
    });
    (ctx, mocks)
}

/// Opt-in helper that aliases both
/// `ephemeral_evictable` and `ephemeral_durable` slots (both on the
/// returned `AppContext` AND on both `MockPorts` handles) onto the
/// SAME `Arc<MeteredEphemeralStore<InMemoryEphemeralStore>>`.
///
/// **Use only when a test explicitly needs cross-class observability** —
/// for example, a regression test that wants to assert behaviour by
/// reading state through either handle interchangeably. Production
/// wiring constructs two distinct stores; the default
/// [`build_mock_ctx`] mirrors that. Calling THIS helper is a deliberate
/// signal that the test understands it is observing a single physical
/// store under two metric labels.
///
/// The single shared store is constructed with
/// [`EphemeralKeyspaceClass::Durable`](hort_app::ephemeral_keyspace::EphemeralKeyspaceClass::Durable)
/// — arbitrary; the metric label is purely cosmetic for tests that
/// reach for this helper.
pub fn build_mock_ctx_aliased_ephemeral(handle: PrometheusHandle) -> (Arc<AppContext>, MockPorts) {
    let (base, mut mocks) = build_mock_ctx_with_label_flag(handle, true);
    let aliased = Arc::new(MeteredEphemeralStore::new(
        Arc::new(InMemoryEphemeralStore::new()),
        hort_app::ephemeral_keyspace::EphemeralKeyspaceClass::Durable,
    ));
    mocks.ephemeral_evictable = aliased.clone();
    mocks.ephemeral_durable = aliased.clone();
    let ctx = rebuild(&base, |ctx| {
        ctx.ephemeral_evictable = aliased.clone();
        ctx.ephemeral_durable = aliased.clone();
    });
    (ctx, mocks)
}

/// Clone every field of `base` into a new [`AppContext`]. The callback
/// receives the fresh struct before it's wrapped in an `Arc`, so tests
/// can override one or two fields (e.g. `auth`, `trust_config`,
/// `publish_body_limit_bytes`) without duplicating the ~25-field clone
/// boilerplate.
fn rebuild(base: &Arc<AppContext>, mutate: impl FnOnce(&mut AppContext)) -> Arc<AppContext> {
    let mut next = AppContext {
        repository_use_case: base.repository_use_case.clone(),
        artifact_use_case: base.artifact_use_case.clone(),
        repository_access_use_case: base.repository_access_use_case.clone(),
        virtual_resolution_use_case: base.virtual_resolution_use_case.clone(),
        content_reference_use_case: base.content_reference_use_case.clone(),
        oci_index_child_enqueue_use_case: base.oci_index_child_enqueue_use_case.clone(),
        ingest_use_case: base.ingest_use_case.clone(),
        user_use_case: base.user_use_case.clone(),
        api_token_use_case: base.api_token_use_case.clone(),
        quarantine_use_case: base.quarantine_use_case.clone(),
        promotion_use_case: base.promotion_use_case.clone(),
        ref_use_case: base.ref_use_case.clone(),
        // Carry forward from base; tests
        // that need to swap the use case rebuild via a dedicated
        // helper if needed in future. The default mock-built
        // version reads from `MockPorts.security_scores`.
        security_score_use_case: base.security_score_use_case.clone(),
        // Carry forward the same `Arc<TaskUseCase>`.
        // Tests that need a different RBAC evaluator wired into the use
        // case use `with_task_use_case`.
        task_use_case: base.task_use_case.clone(),
        // Carry forward the same
        // `Arc<ManualRescanUseCase>`. Tests that swap the access policy
        // via `with_repository_access` rebuild this use case in the
        // helper itself so the cloned access propagates.
        manual_rescan_use_case: base.manual_rescan_use_case.clone(),
        // Carry forward. The patch-candidate
        // surface is admin-only and does not consume
        // `RepositoryAccessUseCase`, so no `with_*` helper rebuild is
        // needed when the access policy flips.
        patch_candidate_use_case: base.patch_candidate_use_case.clone(),
        held_set_use_case: base.held_set_use_case.clone(),
        // Carry forward. The inventory readout is admin-only and spans
        // every repository, so it does not consume
        // `RepositoryAccessUseCase` and needs no rebuild.
        repository_inventory_use_case: base.repository_inventory_use_case.clone(),
        // Carry forward. The worker-list surface is admin-only and does
        // not consume `RepositoryAccessUseCase`, so no rebuild is needed.
        scanner_worker_query_use_case: base.scanner_worker_query_use_case.clone(),
        // Carry forward. The effective-config
        // read surface is admin-only and does not consume
        // `RepositoryAccessUseCase`, so no `with_*` helper rebuild is
        // needed when the access policy flips.
        effective_repository_config_use_case: base.effective_repository_config_use_case.clone(),
        // Carry forward. The apply-status
        // surface is admin-only, in-memory, and does not consume
        // `RepositoryAccessUseCase`; sharing the `Arc` also keeps a
        // status installed before a rebuild visible after it.
        gitops_apply_status: base.gitops_apply_status.clone(),
        // Carry forward. The prefetch planner is
        // a stateless unit struct; rebuilding would yield the identical
        // instance, but threading the existing `Arc` keeps pointer
        // identity consistent across `with_*` helpers.
        prefetch_use_case: base.prefetch_use_case.clone(),
        // Carry forward. The effective-permissions
        // surface is admin-only and does not consume
        // `RepositoryAccessUseCase`, so no `with_*` helper rebuild is
        // needed when the access policy flips.
        effective_permissions_use_case: base.effective_permissions_use_case.clone(),
        // Carry forward. The what-if resolver is
        // admin-only and does not consume `RepositoryAccessUseCase`, so no
        // `with_*` helper rebuild is needed when the access policy flips.
        rbac_resolve_use_case: base.rbac_resolve_use_case.clone(),
        // Carry forward the same use case Arc;
        // tests that swap the RBAC evaluator or webhook guard
        // reconstruct the harness from scratch via `build_mock_ctx`
        // rather than mutating in place.
        subscription_use_case: base.subscription_use_case.clone(),
        event_visibility_use_case: base.event_visibility_use_case.clone(),
        manifest_deliverability_use_case: base.manifest_deliverability_use_case.clone(),
        // Carry forward. The census is read-only
        // and does not consume `RepositoryAccessUseCase` — the list
        // handlers resolve the repository themselves before they ask —
        // so no `with_*` helper rebuild is needed when the access
        // policy flips.
        list_deliverability_use_case: base.list_deliverability_use_case.clone(),
        // Carry forward the same
        // `Arc<CurationUseCase>`. The curation surface is admin-only
        // (gated by `CurateOrAdminPrincipal`) and does NOT consume
        // `RepositoryAccessUseCase`; no `with_*` helper rebuild is
        // needed when the access policy flips.
        curation_use_case: base.curation_use_case.clone(),
        provenance_misrejection_repair_use_case: base
            .provenance_misrejection_repair_use_case
            .clone(),
        // Carry forward the same
        // `Arc<PolicyUseCase>`. The HTTP exclusion write endpoints
        // mount under `/api/v1/admin/policies/:policy_id/exclusions`
        // gated by `CurateOrAdminPrincipal`; the use case is
        // permission-neutral so no `with_*` helper rebuild is required
        // when access policy flips.
        policy_use_case: base.policy_use_case.clone(),
        // Carry forward. The wheel-metadata
        // surface composes the shared `ArtifactUseCase` (which a
        // `with_repository_access` rebuild already swaps in the
        // helper itself), so a passive carry-forward keeps pointer
        // identity correct without per-helper rebuild logic.
        wheel_metadata_use_case: base.wheel_metadata_use_case.clone(),
        // Carry forward the discovery +
        // self-service prefetch use case `Option<Arc<_>>` slots. Same
        // pointer-identity preservation as every other use case here;
        // `with_auth` / `with_pat_cache` / … callers see the same
        // instances. Tests that need fresh use-case wiring rebuild via
        // `build_mock_ctx` from scratch.
        discovery_use_case: base.discovery_use_case.clone(),
        self_service_prefetch_use_case: base.self_service_prefetch_use_case.clone(),
        storage: base.storage.clone(),
        artifacts: base.artifacts.clone(),
        repositories: base.repositories.clone(),
        refs: base.refs.clone(),
        ref_lifecycle: base.ref_lifecycle.clone(),
        artifact_group_use_case: base.artifact_group_use_case.clone(),
        artifact_groups: base.artifact_groups.clone(),
        artifact_group_lifecycle: base.artifact_group_lifecycle.clone(),
        artifact_metadata: base.artifact_metadata.clone(),
        // Carry forward.
        security_scores: base.security_scores.clone(),
        // Carry forward the shared jobs port.
        jobs: base.jobs.clone(),
        ephemeral_evictable: base.ephemeral_evictable.clone(),
        // Carry forward the raw-metadata mirror.
        metadata_mirror: base.metadata_mirror.clone(),
        // Carry forward the same `Arc<PullDedup>`.
        // The service is constructed once in `build_mock_ctx_with_label_flag`
        // and shared across every `with_*` rebuild; tests that need to
        // override behaviour seed the underlying `ephemeral_evictable`
        // store rather than re-constructing the service.
        pull_dedup: base.pull_dedup.clone(),
        ephemeral_durable: base.ephemeral_durable.clone(),
        event_store: base.event_store.clone(),
        // Carry forward; tests that need to drive the
        // federation handler supply a mock through the
        // `with_federation_ports` helper.
        federated_jwt_validator: base.federated_jwt_validator.clone(),
        // Carry forward the optional SA repo. Tests
        // exercising the federation handler wire both this and the
        // validator via `with_federation_ports`.
        service_accounts: base.service_accounts.clone(),
        // Carry forward the optional
        // OidcIssuerRepository (federation handler resolves
        // `require_jti` from it).
        oidc_issuers: base.oidc_issuers.clone(),
        // Carry forward the optional k8s Secret writer.
        // The rotation-reconciler tests construct their own context with
        // `k8s_secret_writer = Some(_)` to drive the rotation path.
        k8s_secret_writer: base.k8s_secret_writer.clone(),
        stateful_upload_staging: base.stateful_upload_staging.clone(),
        content_references: base.content_references.clone(),
        repository_upstream_mappings: base.repository_upstream_mappings.clone(),
        upstream_resolver: base.upstream_resolver.clone(),
        upstream_proxy: base.upstream_proxy.clone(),
        served_formats: base.served_formats.clone(),
        policy_projections: base.policy_projections.clone(),
        curation_rules: base.curation_rules.clone(),
        metrics_handle: base.metrics_handle.clone(),
        include_repository_label: base.include_repository_label,
        include_service_account_label: base.include_service_account_label,
        url_resolver: base.url_resolver,
        trust_config: base.trust_config.clone(),
        rate_limit_config: base.rate_limit_config.clone(),
        concurrency_limit_config: base.concurrency_limit_config,
        http_timeout_config: base.http_timeout_config,
        publish_body_limit_bytes: base.publish_body_limit_bytes,
        upstream_projector_version_object_max_bytes: base
            .upstream_projector_version_object_max_bytes,
        oci_pullthrough_release_wait_secs: base.oci_pullthrough_release_wait_secs,
        quarantine_retry_after_floor_secs: base.quarantine_retry_after_floor_secs,
        auth: AuthContext::Disabled,
        // Carry forward from base; callers that need
        // to test with extra anchors override this field in the mutate closure.
        extra_trust_anchors: base.extra_trust_anchors.clone(),
        // Carry forward from base; tests that need to
        // exercise the PAT-over-HTTP branch override via
        // [`with_pat_over_http_allowed`] / [`with_pat_cache`].
        pat_cache: base.pat_cache.clone(),
        pat_over_http_allowed: base.pat_over_http_allowed,
        // OCI token-exchange slots carry forward.
        oci_token_exchange: base.oci_token_exchange.clone(),
        oci_signing_key: base.oci_signing_key.clone(),
        oci_public_base_url: base.oci_public_base_url.clone(),
        // Carry forward from base; tests that need
        // to exercise the discovery handler override directly.
        client_config: base.client_config.clone(),
    };
    // Preserve the incoming auth unless the caller overrides it. Cloning
    // AuthContext::Enabled's `Arc<ArcSwap<_>>` is cheap; cloning the
    // use-case Arc equally so.
    match &base.auth {
        AuthContext::Disabled => next.auth = AuthContext::Disabled,
        AuthContext::Enabled {
            authenticate,
            rbac,
            issuer_url,
        } => {
            next.auth = AuthContext::Enabled {
                authenticate: authenticate.clone(),
                rbac: rbac.clone(),
                issuer_url: issuer_url.clone(),
            };
        }
        AuthContext::BearerOnly { authenticate, rbac } => {
            next.auth = AuthContext::BearerOnly {
                authenticate: authenticate.clone(),
                rbac: rbac.clone(),
            };
        }
    }
    mutate(&mut next);
    Arc::new(next)
}

/// Build a new [`AppContext`] copying every field from `base` except
/// `auth`, which becomes `new_auth`.
///
/// Use to flip a disabled-auth context to `AuthContext::Enabled` (or vice
/// versa) without re-wiring every port.
pub fn with_auth(base: &Arc<AppContext>, new_auth: AuthContext) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.auth = new_auth)
}

/// Replace the upstream-proxy registry on an existing context.
///
/// Used by the tests that prove a read path refuses to be built over a
/// registry lacking its own format: the harness's registry answers for
/// every format it serves, so the refusal is only reachable with one
/// swapped in.
pub fn with_upstream_proxy(
    base: &Arc<AppContext>,
    registry: UpstreamProxyByFormat,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.upstream_proxy = registry)
}

/// Replace the served-format map on an existing context.
///
/// Used by the tests that prove a route tree refuses to be built over a
/// map lacking its own protocol, and by a serving crate that swaps in the
/// set it derives from the real handler registry.
pub fn with_served_formats(
    base: &Arc<AppContext>,
    served_formats: ServedFormatsByProtocol,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.served_formats = served_formats)
}

/// Replace the wired [`ApiTokenUseCase`] on an
/// existing context. Used by handler tests that need the use case
/// rebuilt with a SPECIFIC `RbacEvaluator` so cap-vs-authority checks
/// observe the seeded grants. The default use case from
/// [`build_mock_ctx`] holds an empty evaluator.
pub fn with_api_token_use_case(
    base: &Arc<AppContext>,
    new_uc: Arc<ApiTokenUseCase>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.api_token_use_case = new_uc)
}

/// Replace the wired [`SubscriptionUseCase`] on
/// an existing context. Used by handler tests that need the use case
/// rebuilt with a SPECIFIC `RbacEvaluator` so admin-scope checks
/// observe the seeded grants. Same pattern as
/// [`with_api_token_use_case`].
pub fn with_subscription_use_case(
    base: &Arc<AppContext>,
    new_uc: Arc<SubscriptionUseCase>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.subscription_use_case = new_uc)
}

/// Wire the federation-branch ports (the
/// `FederatedJwtValidator` and the `ServiceAccountRepository`) onto an
/// existing mock context. Used by the federation handler tests in
/// `handlers::exchange` to drive the `subject_token_type = jwt` path.
///
/// Mock contexts default both slots to `None` (the access_token-path
/// tests do not need them); this helper is the canonical override.
pub fn with_federation_ports(
    base: &Arc<AppContext>,
    validator: Arc<dyn hort_domain::ports::federated_jwt_validator::FederatedJwtValidator>,
    service_accounts: Arc<
        dyn hort_domain::ports::service_account_repository::ServiceAccountRepository,
    >,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.federated_jwt_validator = Some(validator);
        ctx.service_accounts = Some(service_accounts);
    })
}

/// Wire the `OidcIssuerRepository`
/// the federation handler uses to resolve the matched issuer's
/// `require_jti` flag. Defaults to `None` on mock contexts; the
/// federation handler treats a `None` slot as a composition bug and
/// fails CLOSED, so the replay-path handler tests wire this.
pub fn with_oidc_issuer_repo(
    base: &Arc<AppContext>,
    oidc_issuers: Arc<dyn hort_domain::ports::oidc_issuer_repository::OidcIssuerRepository>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.oidc_issuers = Some(oidc_issuers);
    })
}

/// Flip `pat_over_http_allowed` on a mock
/// context. Used by the plaintext-PAT-refusal middleware tests to
/// drive both branches without rebuilding every port.
pub fn with_pat_over_http_allowed(base: &Arc<AppContext>, allowed: bool) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.pat_over_http_allowed = allowed)
}

/// Override `publish_body_limit_bytes` on a mock context — the parsed
/// `HORT_PUBLISH_BODY_MAX_SIZE` slot. `None` is the harness default
/// ("operator set nothing"); `Some(0)` is the refuse-all-publishes kill
/// switch, which the composition root has to carry into every publish
/// subtree — the four hosted formats and OCI push — so each can apply
/// [`crate::limits::refuse_publishes_when_disabled`].
///
/// Every port `Arc` is carried forward, so repositories seeded through
/// the `MockPorts` handle obtained alongside the base context stay
/// visible on the rebuilt one.
pub fn with_publish_body_limit(base: &Arc<AppContext>, limit: Option<usize>) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.publish_body_limit_bytes = limit)
}

/// Override the #65 pull-through release bounded-await bound on a mock
/// context. The shared harness default is `0` (disabled) precisely so
/// this override is required to exercise the feature — see the field's
/// seed-site comment in [`build_mock_ctx`].
pub fn with_oci_pullthrough_release_wait_secs(
    base: &Arc<AppContext>,
    secs: u64,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.oci_pullthrough_release_wait_secs = secs)
}

/// Override the quarantine `Retry-After` floor
/// (`HORT_QUARANTINE_RETRY_AFTER_FLOOR_SECS`) on a mock context. The
/// harness seeds
/// [`crate::artifact_gate::DEFAULT_QUARANTINE_RETRY_AFTER_FLOOR_SECS`],
/// so a test reaches for this when it needs an answer that could not be
/// produced by a number baked into the arithmetic.
pub fn with_quarantine_retry_after_floor_secs(
    base: &Arc<AppContext>,
    secs: std::num::NonZeroU32,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.quarantine_retry_after_floor_secs = secs)
}

/// Wire the OCI signing-key handle on a mock
/// context. Used by the `/v2/*` challenge-middleware tests to drive
/// both branches (Bearer when wired, Basic when not).
pub fn with_oci_signing_key(
    base: &Arc<AppContext>,
    key: Option<Arc<hort_app::oci_token_signing::OciTokenSigningKey>>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.oci_signing_key = key)
}

/// Wire the OCI token-exchange use case on a
/// mock context. Pairs with [`with_oci_signing_key`] for tests that
/// drive `/v2/auth` end-to-end.
pub fn with_oci_token_exchange(
    base: &Arc<AppContext>,
    uc: Option<Arc<hort_app::use_cases::oci_token_exchange_use_case::OciTokenExchangeUseCase>>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.oci_token_exchange = uc)
}

/// Set the public base URL used to render the
/// `realm=…/v2/auth` value in the Bearer challenge.
pub fn with_oci_public_base_url(base: &Arc<AppContext>, url: Option<String>) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.oci_public_base_url = url)
}

/// Set the pre-rendered client-bootstrap
/// config used by `GET /.well-known/hort-client-config`. Tests pass
/// `Some(_)` to exercise the served-document path; `None` simulates
/// the composition-bug guard branch (route mounted with the field
/// unpopulated).
pub fn with_client_config(
    base: &Arc<AppContext>,
    cfg: Option<crate::handlers::well_known::ClientBootstrapConfig>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.client_config = cfg)
}

/// Build a new [`AppContext`] copying every field from `base` except
/// `trust_config`, which becomes `new_trust_config`. Used by handler
/// tests that need a specific trust profile — e.g. the cargo
/// `config.json` tests that assert host-header fallback behaviour and
/// therefore need `trust_config_untrusted_peer_fallback()` rather than
/// the pinned-URL `TrustConfig::default()`.
pub fn with_trust_config(base: &Arc<AppContext>, new_trust_config: TrustConfig) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.trust_config = new_trust_config)
}

/// Carry the content-verdict reader across an [`ArtifactUseCase`]
/// rebuild.
///
/// The download gate fails closed when that port is unwired — a use case
/// that cannot ask "is a terminal verdict standing against these bytes?"
/// refuses rather than serving past an unasked gate — so a rebuild that
/// dropped the reader would turn every download in the rebuilt context
/// into a composition error, which is a refusal that looks right for a
/// harness reason. Four helpers below rebuild the use case in order to
/// change exactly one other port; all four come through here, so the
/// carry is one call each rather than four chances to forget it.
fn carry_content_verdict(rebuilt: ArtifactUseCase, from: &ArtifactUseCase) -> ArtifactUseCase {
    match from.constituent_status() {
        Some(reader) => rebuilt.with_constituent_status(reader),
        None => rebuilt,
    }
}

/// Replace the wired
/// [`RepositoryAccessUseCase`] on an existing context. Used by handler
/// tests that need enabled-RBAC semantics (e.g. anonymous-on-private
/// regression tests) where the default [`RbacAccess::Disabled`]
/// admit-everything policy would mask the visibility check the test is
/// asserting.
///
/// The returned context's `artifact_use_case` is rebuilt to consume
/// the new access use case via
/// [`ArtifactUseCase::with_repository_access`] so
/// `find_visible_*` calls observe the same RBAC state.
///
/// **The rebuild re-wires every optional port the use case takes, not
/// just the access policy.** It composes the identical chain
/// [`with_provenance_hold_hydration`] does — `artifact_metadata`, the
/// policy projections and the artifact-stream event-store handle — all
/// read off the same [`AppContext`] fields, so the two helpers compose in
/// **either order** and neither silently discards what the other wired.
///
/// That matters because a rebuild cannot read back what the previous
/// `ArtifactUseCase` was holding: the builder's fields are private and
/// there is no getter. A chain that wired only the access policy
/// therefore did not "preserve the rest", it dropped it — calling this
/// helper after [`with_provenance_hold_hydration`] left the context
/// without the event-store handle, and the read-path fields derived from
/// the artifact's own stream (`Artifact::provenance_hold_indefinite`,
/// `Artifact::rejection_reason`) came back unset with a `warn!`. An
/// authz-shaped test about a withheld artifact needs both helpers at
/// once, and a documented call order is a footgun a reader has to
/// remember rather than a property the harness holds.
pub fn with_repository_access(
    base: &Arc<AppContext>,
    new_access: Arc<RepositoryAccessUseCase>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.repository_access_use_case = new_access.clone();
        let rebuilt = ArtifactUseCase::new(
            ctx.artifacts.clone(),
            ctx.storage.clone(),
            ctx.repositories.clone(),
            ctx.include_repository_label,
        )
        .with_repository_access(new_access.clone())
        .with_artifact_metadata(ctx.artifact_metadata.clone())
        .with_policy_projections(ctx.policy_projections.clone())
        .with_artifact_stream_events(ctx.event_store.clone());
        ctx.artifact_use_case = Arc::new(carry_content_verdict(rebuilt, &ctx.artifact_use_case));
        // Keep the content-reference use case in
        // sync with the new access policy. The OCI anonymous-on-private
        // referrers regression test relies on the visibility check
        // composed inside `find_by_visible_target`; if we left the old
        // (Disabled) access wired here, the test would route through a
        // permissive composition and silently regress.
        ctx.content_reference_use_case = Arc::new(ContentReferenceUseCase::new(
            ctx.content_references.clone(),
            new_access.clone(),
        ));
        // Same invariant for the security-score
        // use case. The use case composes a `RepositoryAccessUseCase`
        // for both `find_for_repo` and `list_with_access`; without this
        // rebuild, an anonymous-on-private regression test would route
        // through the original Disabled access and silently regress.
        ctx.security_score_use_case = Arc::new(SecurityScoreUseCase::new(
            ctx.security_scores.clone(),
            ctx.repositories.clone(),
            new_access.clone(),
        ));
        // Same invariant for the manual rescan
        // use case. The Write-arm enforcement and the anti-enumeration
        // collapse both consume the access policy; without rebuilding
        // here the new access value would not propagate and the
        // 404/403 handler tests would route through the original
        // Disabled access (silent regression).
        ctx.manual_rescan_use_case = Arc::new(ManualRescanUseCase::new(
            ctx.artifacts.clone(),
            ctx.jobs.clone(),
            new_access,
        ));
        // Same invariant for the wheel-metadata
        // use case. The use case composes the freshly-rebuilt
        // `ArtifactUseCase` (via `find_visible_by_path` for the
        // anti-enumeration hop); without rebuilding here the new
        // access would not propagate into the metadata serve path and
        // the anonymous-on-private metadata regression test (in the
        // pypi handler crate) would route through the original
        // Disabled access (silent regression).
        ctx.wheel_metadata_use_case = Arc::new(WheelMetadataUseCase::new(
            ctx.artifact_use_case.clone(),
            ctx.content_references.clone(),
            ctx.storage.clone(),
        ));
    })
}

/// Replace the wired [`TaskUseCase`] on an
/// existing context. Used by handler tests that need the use case
/// rebuilt with a specific `RbacEvaluator` so RBAC-permit assertions
/// on the invoke path work correctly (the default `build_mock_ctx`
/// wires an empty deny-all evaluator).
/// Rebuild the `AppContext` with freshly-wired
/// discovery + self-service prefetch use cases. Mirrors
/// [`with_task_use_case`] in shape; handler tests asserting the gate
/// matrix (token-kind / RBAC) need to inject a custom RBAC evaluator,
/// which requires rebuilding both use cases (they share the evaluator
/// via an internal `ArcSwap`).
///
/// Pass the same use case `Arc`s the test wired against the desired
/// evaluator. The resulting `AppContext` retains pointer identity for
/// every other field (auth, trust, ports, …) so subsequent `with_*`
/// callers see consistent state.
pub fn with_discovery_use_cases(
    base: &Arc<AppContext>,
    discovery: Arc<DiscoveryUseCase>,
    self_service_prefetch: Arc<SelfServicePrefetchUseCase>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.with_discovery_use_cases(discovery, self_service_prefetch);
    })
}

pub fn with_task_use_case(base: &Arc<AppContext>, new_uc: Arc<TaskUseCase>) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.task_use_case = new_uc)
}

/// Swap the wired [`IngestUseCase`] on a mock context, leaving every
/// other field pointer-identical.
///
/// The caller composes the use case, which is the whole point: the
/// shape this exists for is a *publish* path driven through real
/// outbound adapters, and [`IngestUseCase::new`] takes the
/// `ArtifactLifecyclePort` — which is owned by the use cases rather
/// than held in an [`AppContext`] slot, so no `with_*` helper can
/// reach it. [`with_storage`] rebuilds the use case here and therefore
/// has to name `MockPorts.lifecycle`; a test that needs the *Postgres*
/// lifecycle cannot be served that way and must hand in the whole use
/// case instead (same shape as [`with_task_use_case`]).
///
/// This is the seam `with_artifacts`'s doc comment says a publish-path
/// real-adapter test needs. It is narrower than driving
/// `hort_server::composition::build_app_context`: that function wants a
/// live OIDC issuer, an upstream resolver and ~30 further parameters, so
/// a test reaching for it to exercise one INSERT would be testing the
/// composition root instead of the path.
///
/// **The halves must agree.** Whatever the supplied use case reads and
/// writes — repository rows, artifact rows, event streams — has to be
/// the same universe the handler under test resolves against, because
/// nothing here cross-checks them. The established way to arrange that
/// is the hybrid `legacy_quarantine_status_fails_closed_real_db` uses:
/// insert the real rows the foreign keys need, and seed the mock
/// repository with entities carrying those same ids.
pub fn with_ingest_use_case(base: &Arc<AppContext>, new_uc: Arc<IngestUseCase>) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.ingest_use_case = new_uc)
}

/// Swap the wired [`ManifestDeliverabilityUseCase`] on a mock context,
/// leaving every other field pointer-identical.
///
/// The caller composes the use case, for the same reason
/// [`with_ingest_use_case`] takes one: its `ConstituentStatusReader` is
/// a constructor argument rather than an [`AppContext`] slot, so no
/// narrower helper can reach it.
///
/// The seam exists for one thing the harness reader deliberately cannot
/// do. [`MockConstituentStatusReader`] filters its answer through
/// `QuarantineStatus::is_terminal`, which is what makes it a faithful
/// stand-in for the Postgres statement — and therefore the one answer it
/// can never give is a **non-terminal** constituent, which is exactly
/// the port-contract violation both OCI manifest paths fail closed on.
/// Reaching that arm needs a double that lies, and this is where a test
/// hands one in.
pub fn with_manifest_deliverability_use_case(
    base: &Arc<AppContext>,
    new_uc: Arc<ManifestDeliverabilityUseCase>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.manifest_deliverability_use_case = new_uc)
}

/// Swap the wired
/// [`EventStore`] handle on a mock context. Used by the `/readyz`
/// handler test that drives the unhealthy branch by injecting a
/// failing event-store stub. The default mock (`MockEventStore`) is
/// always healthy.
pub fn with_event_store(base: &Arc<AppContext>, store: Arc<dyn EventStore>) -> Arc<AppContext> {
    let publisher = Arc::new(EventStorePublisher::without_broadcast(store));
    rebuild(base, |ctx| ctx.event_store = publisher)
}

/// Swap the
/// [`AppContext::repositories`] slot on a mock context. Used by the
/// `authz::extractors` tests that pass a custom `Arc<dyn
/// RepositoryRepository>` (e.g. a `SpyRepoRepo` that counts
/// `find_by_key` invocations) so the extractor under test reads from
/// the spy directly via `state.repositories.find_by_key(...)`.
///
/// The composed use cases retain their original wiring: extractor
/// tests never exercise them (the extractor reads
/// `state.repositories` directly, the `authorize` predicate consults
/// `state.auth`, and no test-asserted code path goes through
/// `RepositoryUseCase` / `RepositoryAccessUseCase`). Tests that DO
/// drive use cases through a custom repo should reach for a richer
/// helper or the `with_repository_access` chain instead.
pub fn with_repositories(
    base: &Arc<AppContext>,
    repos: Arc<dyn RepositoryRepository>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| ctx.repositories = repos)
}

/// Rebuild `artifact_use_case` with the two ports
/// [`ArtifactUseCase::hydrate_quarantine_deadline`] needs to resolve its
/// stream-derived read-path fields: the live policy projections (the
/// window duration **and** `provenance_mode`) and a read-only event-store
/// handle for the artifact's own stream.
///
/// That handle serves both of them, so this helper is also what a test
/// about a **`Rejected`** artifact's `Artifact::rejection_reason` opts
/// into — the axis is derived from the artifact's `ArtifactRejected`
/// event, so such a test seeds the stream (`persisted_artifact_rejected`)
/// and wires it here. The ADR 0039 D5 half is
/// `Artifact::provenance_hold_indefinite`: whether an already-expired
/// hold waits on a `ProvenanceVerified` rather than on the clock.
///
/// Deliberately opt-in rather than part of the default mock build. The
/// harness seeds a permissive global policy with
/// `quarantine_duration_secs = 0`, so wiring the projections by default
/// would collapse every quarantined artifact's computed deadline to its
/// anchor and rewrite the `Retry-After` every existing handler test
/// asserts. A test that wants the real resolution opts in here and seeds
/// the policy it means to exercise.
pub fn with_provenance_hold_hydration(base: &Arc<AppContext>) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        let rebuilt = ArtifactUseCase::new(
            ctx.artifacts.clone(),
            ctx.storage.clone(),
            ctx.repositories.clone(),
            ctx.include_repository_label,
        )
        .with_repository_access(ctx.repository_access_use_case.clone())
        .with_artifact_metadata(ctx.artifact_metadata.clone())
        .with_policy_projections(ctx.policy_projections.clone())
        .with_artifact_stream_events(ctx.event_store.clone());
        ctx.artifact_use_case = Arc::new(carry_content_verdict(rebuilt, &ctx.artifact_use_case));
        // The wheel-metadata use case composes an `ArtifactUseCase` by
        // value-held `Arc`, so it keeps whichever one it was built with:
        // without this rebuild a PEP 658 `.metadata` test that opts into
        // the hydration would still load through the un-hydrated use
        // case and see no axis and no indefinite-hold flag — a refusal
        // that looks right for a harness reason. Same rebuild, and the
        // same reason, as `with_repository_access` above.
        ctx.wheel_metadata_use_case = Arc::new(WheelMetadataUseCase::new(
            ctx.artifact_use_case.clone(),
            ctx.content_references.clone(),
            ctx.storage.clone(),
        ));
    })
}

/// Swap the wired
/// [`StoragePort`] on a mock context AND rebuild the two use cases
/// that consume storage on their hot path:
/// [`ArtifactUseCase`] (download) and [`IngestUseCase`] (publish).
/// Used by the pypi end-to-end metrics test which drives a real
/// [`hort_adapters_storage::FilesystemStorage`] adapter so the
/// `backend="filesystem"` storage-operations counter actually fires
/// (the default `MockStoragePort` does not emit those metrics).
///
/// The `mocks` argument supplies the
/// [`hort_app::use_cases::test_support::MockArtifactLifecycle`] handle
/// that `IngestUseCase::new` requires; it is not reachable from
/// [`AppContext`] directly because the lifecycle port is owned by
/// the use cases, not held in a free slot.
pub fn with_storage(
    base: &Arc<AppContext>,
    mocks: &MockPorts,
    storage: Arc<dyn StoragePort>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.storage = storage.clone();
        // Rebuild ArtifactUseCase so download() reads from the new
        // storage adapter. Mirror the composition shape used in
        // `build_mock_ctx_with_label_flag` — `with_repository_access`
        // and `with_artifact_metadata` carry forward.
        let rebuilt = ArtifactUseCase::new(
            ctx.artifacts.clone(),
            storage.clone(),
            ctx.repositories.clone(),
            ctx.include_repository_label,
        )
        .with_repository_access(ctx.repository_access_use_case.clone())
        .with_artifact_metadata(ctx.artifact_metadata.clone());
        ctx.artifact_use_case = Arc::new(carry_content_verdict(rebuilt, &ctx.artifact_use_case));
        // Rebuild IngestUseCase so publish() writes to the new
        // storage adapter. All other dependencies thread through from
        // the existing context / mocks.
        ctx.ingest_use_case = Arc::new(IngestUseCase::new(
            storage,
            mocks.lifecycle.clone(),
            ctx.artifacts.clone(),
            ctx.repositories.clone(),
            ctx.event_store.clone(),
            ctx.curation_rules.clone(),
            ctx.artifact_group_use_case.clone(),
            ctx.include_repository_label,
            HashMap::new(),
            0,
            ctx.content_references.clone(),
            // Thread the same policy_projections +
            // jobs Arcs that the initial IngestUseCase build received,
            // so any policy seeded by the test (or any enqueue
            // assertion) keeps pointing at the live mocks.
            ctx.policy_projections.clone(),
            ctx.jobs.clone(),
            hort_app::use_cases::test_support::provenance_capable_formats(),
        ));
    })
}

/// Swap the wired [`ArtifactRepository`] on a mock context AND rebuild
/// [`ArtifactUseCase`] over it, so the **read** paths — download, the
/// hosted index sources, the per-version status hydration — go through
/// the supplied repository.
///
/// The counterpart to [`with_storage`], and used the same way: to drive
/// a *real* adapter through the production handler stack. Its reason to
/// exist is the one thing a mock artifact repository structurally cannot
/// model — the column the real adapter decodes. `MockArtifactRepository`
/// stores a typed [`hort_domain::entities::artifact::QuarantineStatus`],
/// so a test built on it can only ever assert what the system does with
/// a status that already parsed. A row whose stored
/// `quarantine_status` the domain *cannot* classify is reachable only
/// with `hort_adapters_postgres::artifact_repo::PgArtifactRepository`
/// over a real database.
///
/// **Read-path only, deliberately.** `IngestUseCase` keeps the mock
/// artifact repository (and `ctx.artifacts` is swapped, so the two
/// disagree). Rebuilding ingest would need the lifecycle port, whose
/// Postgres implementation wants its own event store and unit of work —
/// a composition root, not a handler fixture. A test that needs to
/// *publish* through a real adapter should drive the real composition
/// root instead of reaching for this helper.
pub fn with_artifacts(
    base: &Arc<AppContext>,
    artifacts: Arc<dyn hort_domain::ports::artifact_repository::ArtifactRepository>,
) -> Arc<AppContext> {
    rebuild(base, |ctx| {
        ctx.artifacts = artifacts.clone();
        // Mirror the composition shape `build_mock_ctx_with_label_flag`
        // uses, so the rebuilt use case differs from the default in
        // exactly one port.
        let rebuilt = ArtifactUseCase::new(
            artifacts,
            ctx.storage.clone(),
            ctx.repositories.clone(),
            ctx.include_repository_label,
        )
        .with_repository_access(ctx.repository_access_use_case.clone())
        .with_artifact_metadata(ctx.artifact_metadata.clone());
        ctx.artifact_use_case = Arc::new(carry_content_verdict(rebuilt, &ctx.artifact_use_case));
    })
}

#[cfg(test)]
mod carry_tests {
    //! The carry's own two arms.
    //!
    //! The `Some` arm is exercised by every `with_*` helper below on a
    //! `build_mock_ctx` context, which always wires the reader. The
    //! `None` arm is not reachable that way — nothing in the harness
    //! builds an unwired context — so it is asserted directly here
    //! rather than left as the one branch of a fail-closed gate's
    //! harness that nothing has ever run.

    use std::sync::Arc;

    use hort_app::use_cases::artifact_use_case::ArtifactUseCase;
    use hort_app::use_cases::test_support::{
        MockArtifactRepository, MockConstituentStatusReader, MockRepositoryRepository,
        MockStoragePort,
    };

    use super::carry_content_verdict;

    fn bare() -> ArtifactUseCase {
        ArtifactUseCase::new(
            Arc::new(MockArtifactRepository::new()),
            Arc::new(MockStoragePort::new()),
            Arc::new(MockRepositoryRepository::new()),
            true,
        )
    }

    #[test]
    fn a_wired_reader_survives_the_rebuild_and_an_unwired_one_adds_nothing() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let wired =
            bare().with_constituent_status(Arc::new(MockConstituentStatusReader::new(artifacts)));
        assert!(
            carry_content_verdict(bare(), &wired)
                .constituent_status()
                .is_some(),
            "a rebuild must not drop the gate the source had"
        );
        assert!(
            carry_content_verdict(bare(), &bare())
                .constituent_status()
                .is_none(),
            "and must not invent one the source never had"
        );
    }
}

#[cfg(test)]
mod guard_tests {
    //! Regression guard.
    //!
    //! Asserts that `Arc::new(AppContext { ... })` does not appear in
    //! any production OR test code outside this file (the canonical
    //! mock-context construction site). Without this guard, the next
    //! field added to [`AppContext`] would silently trigger an inline
    //! fixture re-introduction somewhere else and the "Duplicated
    //! `AppContext` wiring" anti-pattern would creep back in. New
    //! test fixtures must compose [`build_mock_ctx`] + the `with_*`
    //! helper family instead.

    use std::path::PathBuf;
    use std::process::Command;

    /// Walk up from `CARGO_MANIFEST_DIR` (the crate root) to the
    /// workspace root. `Cargo.lock` lives at the workspace root and
    /// not in individual crates, so it serves as the marker.
    fn workspace_root() -> PathBuf {
        let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        loop {
            if dir.join("Cargo.lock").exists() {
                return dir;
            }
            if !dir.pop() {
                panic!(
                    "could not locate workspace root from CARGO_MANIFEST_DIR={:?}",
                    env!("CARGO_MANIFEST_DIR")
                );
            }
        }
    }

    #[test]
    fn no_hand_rolled_appcontext_outside_test_support() {
        let root = workspace_root();
        // Recursive grep across `crates/` only — all workspace code
        // lives under `crates/`.
        let output = Command::new("grep")
            .args([
                "-rn",
                "--include=*.rs",
                r"Arc::new(AppContext\s*{",
                "crates/",
            ])
            .current_dir(&root)
            .output()
            .expect("`grep` must be available in the test environment");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        // Only this file is allowed to mention the literal — the
        // canonical construction site for the mock harness. Add
        // further allow-listed paths here only with a comment naming
        // the deliberate exception.
        let allowed_substrings = ["hort-http-core/src/test_support.rs"];

        let unallowed: Vec<&str> = stdout
            .lines()
            .filter(|line| !line.is_empty())
            .filter(|line| !allowed_substrings.iter().any(|s| line.contains(s)))
            .collect();

        assert!(
            unallowed.is_empty(),
            "found `Arc::new(AppContext {{ ... }})` outside test_support.rs:\n{}\n\
             (stderr: {})\n\
             Use `hort_http_core::test_support::build_mock_ctx` + the `with_*` helpers \
             instead.",
            unallowed.join("\n"),
            stderr
        );
    }
}

#[cfg(test)]
mod pull_dedup_wiring_tests {
    //! The `AppContext.pull_dedup` slot must be
    //! populated by `build_mock_ctx` (and, by mechanical mirror, by
    //! `composition::build_app_context`) AND must be the SAME `Arc` as
    //! the one exposed on `MockPorts.pull_dedup` — no double
    //! construction. Pointer-equality is the cheapest possible
    //! assertion that "tests pass on memory" preserves "tests pass on
    //! Redis": both sides observe the same `EphemeralStore`-backed
    //! coordination state.
    //!
    //! The composition root in `hort-server::composition::build_app_context`
    //! follows the same shape (single `Arc::new(PullDedup::new(...))`
    //! threaded into `AppContextParts`); a hand-rolled production-side
    //! `Arc::ptr_eq` test would require constructing a full
    //! `BuildAppContextOutput`, which currently has no harness in
    //! `crates/hort-server/src/composition.rs::tests` (the existing tests
    //! cover helpers — `resolve_redis_url`, `build_ephemeral_stores`,
    //! `read_extra_ca_bundle`, `derive_oci_token_endpoint_strings`,
    //! `emit_pat_over_http_signal` — not full-context assembly).
    //! Adding such a harness would require an in-process Postgres
    //! fixture and is out of scope for this item; the mock-side check
    //! here pins the `AppContextParts → AppContext::new → ctx`
    //! identity transform that production also runs through.

    use super::*;
    use metrics_exporter_prometheus::PrometheusBuilder;

    /// Cross-check: the `Arc<PullDedup>` on `MockPorts.pull_dedup` is
    /// pointer-equal to the one on `ctx.pull_dedup`. Trips on any
    /// future refactor that re-constructs the service in either path.
    #[tokio::test]
    async fn ctx_and_mockports_share_same_pull_dedup_arc() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = build_mock_ctx(handle);
        assert!(
            Arc::ptr_eq(&ctx.pull_dedup, &mocks.pull_dedup),
            "ctx.pull_dedup and mocks.pull_dedup must reference the same Arc \
             (no double construction)"
        );
    }

    /// Cross-check: the `Arc<PullDedup>` carried over a `with_*`
    /// rebuild remains pointer-equal to the original. Confirms
    /// `rebuild` threads the field unchanged (acceptance line: "every
    /// `with_*` builder threads the field through").
    #[tokio::test]
    async fn pull_dedup_arc_survives_with_trust_config_rebuild() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (base, _mocks) = build_mock_ctx(handle);
        let original = base.pull_dedup.clone();
        let rebuilt = with_trust_config(&base, trust_config_untrusted_peer_fallback());
        assert!(
            Arc::ptr_eq(&original, &rebuilt.pull_dedup),
            "pull_dedup must survive a with_trust_config rebuild as the same Arc"
        );
    }

    /// The `AppContext.metadata_mirror` slot must be
    /// populated by `build_mock_ctx` so the per-format fetch
    /// paths can drive `ctx.metadata_mirror.as_ref()`. The `pub` field
    /// resolves through the [`MetadataMirrorStore`] trait object.
    #[tokio::test]
    async fn build_mock_ctx_has_metadata_mirror() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, _mocks) = build_mock_ctx(handle);
        let _: &Arc<dyn MetadataMirrorStore> = &ctx.metadata_mirror;
    }
}

#[cfg(test)]
mod artifact_use_case_composition_tests {
    //! The `with_*` helpers that rebuild
    //! [`AppContext::artifact_use_case`] must compose in **any order**.
    //!
    //! A rebuild cannot read back the optional ports the previous
    //! `ArtifactUseCase` was holding — the builder's fields are private —
    //! so each helper re-wires the whole chain off the [`AppContext`]
    //! fields. A helper that re-wired only its own concern would drop the
    //! others, and the symptom is silent: the read-path fields derived
    //! from the artifact's own event stream come back unset and the
    //! refusal that was supposed to name them says nothing. These tests
    //! drive the real hydration through both call orders so the property
    //! is measured rather than documented.

    use super::*;
    use hort_app::use_cases::test_support::{
        persisted_artifact_rejected, sample_artifact, sample_repository,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::events::{RejectionReason, StreamId};
    use metrics_exporter_prometheus::PrometheusBuilder;

    /// Seed a `Rejected` artifact plus the `ArtifactRejected` event the
    /// axis is derived from, and hand back the `(repo_key, path)` a
    /// `find_visible_by_path` needs.
    ///
    /// The axis is seeded on the **stream**, never on the fixture entity:
    /// `MockArtifactRepository`'s reads clear `Artifact::rejection_reason`
    /// exactly as `hort-adapters-postgres`'s one `row -> Artifact` mapper
    /// does, so a field set here would be gone before the use case saw
    /// it. Only the hydration can put it back, which is what makes this
    /// test about the composition rather than about the fixture.
    fn seed_rejected(mocks: &MockPorts) -> (String, String) {
        let repo = sample_repository();
        let repo_key = repo.key.clone();
        let repo_id = repo.id;
        mocks.repositories.insert(repo);

        let mut artifact = sample_artifact(QuarantineStatus::Rejected);
        artifact.repository_id = repo_id;
        artifact.path = "composed/axis".to_string();
        artifact.rejection_reason = None;
        let artifact_id = artifact.id;
        let path = artifact.path.clone();
        mocks.artifacts.insert(artifact);

        mocks.events.set_stream(
            &StreamId::artifact(artifact_id),
            vec![persisted_artifact_rejected(
                artifact_id,
                RejectionReason::Provenance,
                1,
            )],
        );
        (repo_key, path)
    }

    /// `with_repository_access` after `with_provenance_hold_hydration`:
    /// the order that used to discard the event-store handle, because the
    /// access helper rebuilt the use case and re-wired only the access
    /// policy.
    #[tokio::test]
    async fn repository_access_after_hold_hydration_still_hydrates_the_axis() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (base, mocks) = build_mock_ctx(handle);
        let (repo_key, path) = seed_rejected(&mocks);

        let ctx = with_provenance_hold_hydration(&base);
        let ctx = with_repository_access(&ctx, ctx.repository_access_use_case.clone());

        let (_repo, artifact) = ctx
            .artifact_use_case
            .find_visible_by_path(
                &hort_app::use_cases::test_support::serving(RepositoryFormat::Generic),
                &repo_key,
                &path,
                None,
            )
            .await
            .expect("seeded artifact resolves");
        assert_eq!(
            artifact.rejection_reason,
            Some(RejectionReason::Provenance),
            "with_repository_access must carry the artifact-stream event-store handle \
             forward, or the rejection axis it was wired for comes back unset"
        );
    }

    /// The reverse order, which always worked — asserted so the pair
    /// pins order-independence rather than just the broken direction.
    #[tokio::test]
    async fn hold_hydration_after_repository_access_still_hydrates_the_axis() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (base, mocks) = build_mock_ctx(handle);
        let (repo_key, path) = seed_rejected(&mocks);

        let ctx = with_repository_access(&base, base.repository_access_use_case.clone());
        let ctx = with_provenance_hold_hydration(&ctx);

        let (_repo, artifact) = ctx
            .artifact_use_case
            .find_visible_by_path(
                &hort_app::use_cases::test_support::serving(RepositoryFormat::Generic),
                &repo_key,
                &path,
                None,
            )
            .await
            .expect("seeded artifact resolves");
        assert_eq!(
            artifact.rejection_reason,
            Some(RejectionReason::Provenance),
            "hold hydration applied last must hydrate the rejection axis"
        );
    }

    /// `with_repository_access` **alone** hydrates too: it wires the
    /// chain off the context rather than relying on a prior
    /// `with_provenance_hold_hydration`. This is what makes the helper
    /// composable in any order instead of merely non-destructive in one.
    #[tokio::test]
    async fn repository_access_alone_hydrates_the_axis() {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (base, mocks) = build_mock_ctx(handle);
        let (repo_key, path) = seed_rejected(&mocks);

        let ctx = with_repository_access(&base, base.repository_access_use_case.clone());

        let (_repo, artifact) = ctx
            .artifact_use_case
            .find_visible_by_path(
                &hort_app::use_cases::test_support::serving(RepositoryFormat::Generic),
                &repo_key,
                &path,
                None,
            )
            .await
            .expect("seeded artifact resolves");
        assert_eq!(
            artifact.rejection_reason,
            Some(RejectionReason::Provenance),
            "with_repository_access wires the artifact-stream handle from the context, \
             so it hydrates without a prior with_provenance_hold_hydration"
        );
    }
}

#[cfg(test)]
mod uuid_shape_tests {
    use super::uuid_shaped;

    /// A hand-rolled shape scan owes the reader both halves: that it
    /// finds a uuid wherever one is, and that it does not call
    /// something else one. The second half is the load-bearing one —
    /// the refusal assertion it serves is a *negative* one, so a
    /// scanner that never matches is silently green forever.
    #[test]
    fn the_uuid_shape_scan_sees_a_uuid_and_only_a_uuid() {
        let nil = "00000000-0000-0000-0000-000000000000";
        for carrier in [
            nil.to_string(),
            format!("{{\"curator_id\":\"{nil}\"}}"),
            format!("prefix {} suffix", "9f8a7b6c-1D2E-3f40-A5b6-c7d8e9f0a1b2"),
        ] {
            assert!(uuid_shaped(&carrier), "missed a uuid in {carrier}");
        }
        for clean in [
            "",
            "{\"error\":\"artifact is rejected\",\"axis\":\"curation_retroactive\"}",
            // Near-miss groupings and a sha256 digest, all of which a
            // sloppier scan would claim as a uuid.
            "0000000-0000-0000-0000-0000000000000",
            "deadbeef-dead-beef-dead-beefdeadbee",
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ] {
            assert!(!uuid_shaped(clean), "false uuid match in {clean}");
        }
    }
}

#[cfg(test)]
mod mirror_double_tests {
    use super::{body_digest, MetadataMirrorStore, MockMetadataMirror};
    use hort_domain::error::DomainError;

    /// A realistic key, so the assertions run over the shape production
    /// uses rather than a bare string.
    fn key() -> String {
        hort_domain::ports::metadata_mirror_store::mirror_key(
            "npm",
            "11111111-1111-1111-1111-111111111111",
            "express",
        )
    }

    fn cursor(bytes: &[u8]) -> Box<dyn tokio::io::AsyncRead + Send + Unpin> {
        Box::new(std::io::Cursor::new(bytes.to_vec()))
    }

    async fn read_back(mirror: &MockMetadataMirror, key: &str) -> Option<Vec<u8>> {
        let mut reader = mirror.get(key).await.expect("get must not fail")?;
        let mut out = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut out)
            .await
            .expect("the double's reader does not fail unless armed");
        Some(out)
    }

    /// The pair every real producer supplies still round-trips — the
    /// refusal below is a refusal of impossible pairs, not a new
    /// obstacle in front of the fixtures.
    #[tokio::test]
    async fn an_honest_pair_round_trips() {
        let mirror = MockMetadataMirror::default();
        let body = br#"{"dist-tags":{"latest":"1.0.0"}}"#;

        mirror
            .put(&key(), cursor(body), body_digest(body))
            .await
            .expect("a body paired with its own digest must be accepted");

        assert_eq!(read_back(&mirror, &key()).await.as_deref(), Some(&body[..]));
    }

    /// **The refusal.** A digest of other bytes is the shape a caller
    /// that hashed one body and streamed another produces, and no
    /// production backend commits it — so neither does this double, with
    /// the port's own error.
    #[tokio::test]
    async fn a_mis_stated_pair_is_refused_with_the_ports_error() {
        let mirror = MockMetadataMirror::default();

        let err = mirror
            .put(
                &key(),
                cursor(b"the bytes that were streamed"),
                body_digest(b"the bytes the caller hashed"),
            )
            .await
            .expect_err("a mis-stated digest must be refused");

        assert!(
            matches!(&err, DomainError::Invariant(m) if m.contains("does not hash to")),
            "the error must be the port's own refusal; got: {err:?}"
        );
    }

    /// A refused `put` commits nothing: the check runs before the
    /// insert, so the key is still absent rather than holding a body no
    /// `get` should have served.
    #[tokio::test]
    async fn a_refused_put_inserts_nothing() {
        let mirror = MockMetadataMirror::default();

        mirror
            .put(&key(), cursor(b"body"), body_digest(b"other bytes"))
            .await
            .expect_err("refused");

        assert!(
            mirror.keys().is_empty(),
            "a refused put must leave the keyspace empty; got {:?}",
            mirror.keys()
        );
        assert!(
            read_back(&mirror, &key()).await.is_none(),
            "nothing may be readable under a refused key"
        );
    }

    /// A refused overwrite leaves the previous body readable. In
    /// production the live key is untouched until the commit — the
    /// staged file is never renamed, the multipart never completed — so
    /// a double that cleared the key and then refused would show a state
    /// no backend can reach.
    #[tokio::test]
    async fn a_refused_overwrite_leaves_the_previous_body_readable() {
        let mirror = MockMetadataMirror::default();
        let committed = b"the body the key already holds";

        mirror
            .put(&key(), cursor(committed), body_digest(committed))
            .await
            .expect("the honest first write is accepted");

        mirror
            .put(
                &key(),
                cursor(b"a replacement"),
                body_digest(b"not what follows"),
            )
            .await
            .expect_err("refused");

        assert_eq!(
            read_back(&mirror, &key()).await.as_deref(),
            Some(&committed[..]),
            "a refused overwrite must leave the committed body in place"
        );
    }
}
