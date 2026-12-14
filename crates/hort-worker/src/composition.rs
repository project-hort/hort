//! Composition root for `hort-worker`.
//!
//! Wires:
//! - Postgres pool (asserts schema is current; never runs migrations).
//! - Storage adapter (filesystem or S3 — same selector as `hort-server`
//!   so the worker reads the same CAS bytes the server wrote).
//! - Evictable Redis (or in-memory fallback) for the OSV advisory cache.
//! - Postgres-backed projection adapters: event store, jobs, scan
//!   findings, repo security score, scanner registry, repository
//!   repo, policy projections, content reference index, artifact
//!   metadata, artifact lifecycle.
//! - Scanner adapters: Trivy + OSV-scanner (each health-checked at
//!   startup; refuses to start if every backend fails its probe).
//! - Advisory adapter: OSV.dev with the evictable Redis cache.
//! - Format dispatch: same compiled-in handlers hort-server uses.
//! - `QuarantineUseCase::new` — the consumer side of the orchestrator's
//!   findings flow.
//! - `ScanOrchestrationUseCase` wiring.
//! - `scanner_registry` handle for the heartbeat task — the row's
//!   `upsert_self` happens on the heartbeat loop's first tick, NOT here,
//!   so the row's existence and the loop's liveness are inseparable.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use sqlx::postgres::PgPoolOptions;
use sqlx::Executor;
use sqlx::PgPool;

use hort_adapters_advisory_osv::{OsvAdvisoryAdapter, OsvAdvisoryConfig};
use hort_adapters_checkpoint_anchor::{ObjectStoreCheckpointAnchor, ObjectStoreCheckpointEmitter};
use hort_adapters_ephemeral_memory::InMemoryEphemeralStore;
use hort_adapters_ephemeral_redis::RedisEphemeralStore;
use hort_adapters_kubernetes::KubernetesSecretWriterImpl;
use hort_adapters_postgres::advisory_sync_state::PgAdvisorySyncStateRepository;
use hort_adapters_postgres::api_token_repo::PgApiTokenRepository;
use hort_adapters_postgres::artifact_group_lifecycle::PgArtifactGroupLifecycle;
use hort_adapters_postgres::artifact_group_repo::PgArtifactGroupRepository;
use hort_adapters_postgres::artifact_lifecycle::PgArtifactLifecycle;
use hort_adapters_postgres::artifact_metadata_repo::PgArtifactMetadataRepository;
use hort_adapters_postgres::artifact_repo::PgArtifactRepository;
// `SeedImportUseCase` depends on `IngestUseCase` which depends on the
// curation-rule projection (the pre-storage gate). Same adapter
// `hort-server` wires (`build_app_context`).
use hort_adapters_postgres::curation_rule_repo::PgCurationRuleRepository;
use hort_adapters_postgres::event_chain_head_reader::PgEventChainHeadReader;
use hort_adapters_postgres::event_store::PgEventStore;
use hort_adapters_postgres::jobs_repository::PgJobsRepository;
use hort_adapters_postgres::permission_grant_repo::PgPermissionGrantRepository;
use hort_adapters_postgres::pg_content_reference_repo::PgContentReferenceRepo;
use hort_adapters_postgres::policy_projection_repo::PgPolicyProjectionRepository;
// Release-sweep candidacy query adapter.
use hort_adapters_postgres::quarantine_release_candidates::PgQuarantineReleaseCandidatesRepository;
use hort_adapters_postgres::replay_guard_repo::PgReplayGuardRepository;
use hort_adapters_postgres::repository_repo::PgRepositoryRepository;
// The PrefetchTickHandler reads upstream mappings from the DB to
// resolve the catch-all proxy URL for each tracked package walk.
// Same Postgres adapter hort-server wires.
use hort_adapters_postgres::repository_upstream_mapping_repo::PgRepositoryUpstreamMappingRepo;
use hort_adapters_postgres::rescan_candidates::PgRescanCandidatesRepository;
use hort_adapters_postgres::sbom_components::PgSbomComponentRepository;
use hort_adapters_postgres::scan_findings_repository::PgScanFindingsRepository;
use hort_adapters_postgres::scanner_registry_repository::PgScannerRegistryRepository;
use hort_adapters_postgres::service_account_repo::PgServiceAccountRepository;
use hort_adapters_postgres::user_repo::PgUserRepository;
use hort_adapters_scanner_osv::{OsvScannerAdapter, OsvScannerConfig};
use hort_adapters_scanner_trivy::{TrivyAdapter, TrivyConfig};
use hort_adapters_storage::builders::{build_s3_object_store, build_s3_storage, S3StorageOpts};
use hort_adapters_storage::FilesystemStorage;
use hort_app::destructive_task_reauthorization::DestructiveTaskReauthorizer;
// The ONE shared event-chain anchoring predicate. The worker (writer)
// and `hort-server verify-event-chain` (reader) both derive their gate
// from it, so the two sides cannot disagree about whether this
// deployment has a checkpoint anchor.
use hort_app::event_chain_anchoring as anchoring;
use hort_app::event_store_publisher::EventStorePublisher;
use hort_app::rbac::RbacEvaluator;
use hort_app::scanning::ScanCoverage;
use hort_app::task_dispatcher::TaskDispatcher;
use hort_app::task_handlers::eventstore_checkpoint::BackfillBaselineConfig;
use hort_app::task_handlers::{
    AdvisoryWatchTickHandler, ApiTokenRetentionSweepHandler, CheckpointEmissionHook,
    CheckpointEmitterHookAdapter, CronRescanTickHandler, EventStoreArchiveHandler,
    EventstoreCheckpointHandler, JobsRowRetentionSweepHandler, NoopTaskHandler,
    OciIndexChildIngestHandler, OciMembershipEdgeBackfillHandler, PrefetchDependenciesHandler,
    PrefetchIngestHandler, PrefetchRowRetentionSweepHandler, PrefetchTickHandler,
    ProvenanceVerifyHandler, QuarantineReleaseSweepHandler, ReplaySeenPruneHandler,
    RetentionEvaluateHandler, RetentionPurgeHandler, ScanRowRetentionSweepHandler, ScanTaskHandler,
    ScannerRegistryPruneHandler, SeedImportHandler, ServiceAccountRotationHandler,
    WheelMetadataBackfillHandler,
};
use hort_app::use_cases::api_token_use_case::{ApiTokenIssuanceConfig, ApiTokenUseCase};
use hort_config::schema_compat::{
    register_from_rows, schema_rollback_floor, SchemaCompatRegister, SchemaCompatibility,
};
// IngestUseCase + ArtifactGroupUseCase are the dep subtree the worker
// side needs to construct the SeedImportUseCase the handler wraps.
// Mirrors the shape and ordering of
// `hort-server::composition::build_app_context`'s ingest wiring.
use hort_app::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
use hort_app::use_cases::ingest_use_case::IngestUseCase;
use hort_app::use_cases::prefetch_use_case::PrefetchUseCase;
use hort_app::use_cases::provenance_orchestration::ProvenanceOrchestrationUseCase;
use hort_app::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use hort_app::use_cases::quarantine_use_case::QuarantineUseCase;
use hort_app::use_cases::scan_orchestration::{ScanOrchestrationConfig, ScanOrchestrationUseCase};
use hort_app::use_cases::seed_import_use_case::SeedImportUseCase;
use hort_app::use_cases::ShadowObservationSink;
use hort_domain::ports::advisory::AdvisoryPort;
use hort_domain::ports::advisory_sync_state::AdvisorySyncStateRepository;
use hort_domain::ports::api_token_repository::ApiTokenRepository;
use hort_domain::ports::artifact_group_lifecycle::ArtifactGroupLifecyclePort;
use hort_domain::ports::artifact_group_repository::ArtifactGroupRepository;
use hort_domain::ports::artifact_lifecycle::ArtifactLifecyclePort;
use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::content_reference_index::ContentReferenceIndex;
// IngestUseCase's pre-storage curation gate port.
use hort_domain::ports::curation_rule_repository::CurationRuleRepository;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_domain::ports::event_store::EventStore;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::jobs_repository::JobsRepository;
use hort_domain::ports::kubernetes_secret_writer::KubernetesSecretWriter;
use hort_domain::ports::permission_grant_repository::PermissionGrantRepository;
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
// The cosign/Sigstore provenance verifier port.
use hort_domain::ports::provenance::{ProvenanceBackendClaim, ProvenancePort};
// Release-sweep ports.
use hort_domain::ports::quarantine_release::QuarantineReleasePort;
use hort_domain::ports::quarantine_release_candidates::QuarantineReleaseCandidatesRepository;
use hort_domain::ports::replay_seen_prune::ReplaySeenPrunePort;
use hort_domain::ports::repository_repository::RepositoryRepository;
// Port trait for the PrefetchTickHandler's mapping resolver dep +
// the HttpUpstreamProxy adapter.
use crate::config::{StorageConfig, WorkerConfig};
use crate::pg_identity;
use arc_swap::ArcSwap;
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMappingRepository;
use hort_domain::ports::rescan_candidates::RescanCandidatesRepository;
use hort_domain::ports::sbom_component_repository::SbomComponentRepository;
use hort_domain::ports::scan_findings_repository::ScanFindingsRepository;
use hort_domain::ports::scanner::{ScanBackendClaim, ScannerPort};
use hort_domain::ports::scanner_registry_repository::ScannerRegistryRepository;
use hort_domain::ports::secret_port::SecretPort;
use hort_domain::ports::service_account_repository::ServiceAccountRepository;
use hort_domain::ports::storage::StoragePort;
use hort_domain::ports::upstream_proxy::UpstreamProxy;
use hort_domain::ports::upstream_resolver::UpstreamResolver;
use hort_domain::ports::user_repository::UserRepository;

/// Output of [`build_app_context`] — the full set of handles the
/// heartbeat task (and any future operator tasks) share via `Arc`.
///
/// The `TaskDispatcher` is returned separately from `build_app_context`
/// (see the `BuildOutput` tuple) so it can be moved directly into the
/// dispatcher poll task without requiring an `Arc::try_unwrap` dance
/// (the dispatcher is `!Clone`).
pub struct WorkerContext {
    pub orchestration: Arc<ScanOrchestrationUseCase>,
    pub jobs: Arc<dyn JobsRepository>,
    pub scanner_registry: Arc<dyn ScannerRegistryRepository>,
    pub worker_id: String,
    /// The active scanner backend names, in declared order. The
    /// orchestrator's `default_scan_backends` is set from this list so
    /// every claimed job runs exactly the backends this worker has
    /// wired. Moving the scan-backend source onto `ScanPolicy.scan_backends`
    /// is tracked as a future change; no separate work here.
    pub scanners: Vec<String>,
    pub config: WorkerConfig,
    /// Held so the heartbeat loop can query `hort_scan_queue_depth` from
    /// the same pool the rest of the composition uses.
    pub pool: PgPool,
    /// The boot-time refcount-reconcile verdict the
    /// `RetentionPurgeHandler` start-gate was built from. Held so the
    /// heartbeat loop can restate a CLOSED gate every tick — the gate is
    /// decided once at boot and holds for the life of the process, so
    /// the boot log line alone would describe a live condition only in
    /// scrollback. See [`ReconcileGateState`].
    pub reconcile_gate: ReconcileGateState,
}

/// The full output of [`build_app_context`]: the shared context handle
/// and the ready-to-run `TaskDispatcher`.
pub struct BuildOutput {
    pub ctx: Arc<WorkerContext>,
    /// The multi-kind task dispatcher. Registered with a
    /// `ScanTaskHandler` wrapping the orchestration use case. The
    /// caller calls `dispatcher.run(cancel_token)` in a spawned task
    /// to start the generalised poll loop.
    pub dispatcher: TaskDispatcher,
}

/// The compiled-in format-handler registry, keyed by handler key.
///
/// Re-exported from [`hort_formats::compiled_in_format_handlers`] — the
/// crate that owns the handlers now owns the one list of them, because
/// `hort-server` wires the same registry and a second copy maintained
/// here would be free to drift. Kept as a function on this module so the
/// scanner-capability parity guard can ask the *actual* registry which
/// keys exist and what each handler declares; a guard that drifts with
/// the thing it guards proves nothing.
///
/// Constructing it opens nothing: every handler is a unit struct.
#[must_use]
pub fn compiled_in_format_handlers() -> HashMap<String, Arc<dyn FormatHandler>> {
    hort_formats::compiled_in_format_handlers()
}

/// Every scanner backend compiled into this build, as the claim its
/// adapter returns — read from the leaf crate each adapter consumes.
///
/// The scan run's capability map is joined over **these**, not over the
/// adapters this worker constructs: an operator enables a subset per
/// worker, and coverage is a property of the build. A backend missing from
/// the join reads as covering nothing, which turns a policy's inert
/// pairing with it into "no backend covers this format" and releases what
/// the pairing should hold. In `hort_app::scanning::KNOWN_SCAN_BACKENDS`
/// order; the parity guard pins each claim equal to its adapter's answers.
#[must_use]
pub fn scan_backend_claims() -> [ScanBackendClaim; 2] {
    [
        hort_scanner_claim_trivy::CLAIM,
        hort_scanner_claim_osv::CLAIM,
    ]
}

/// The scanner capability map the scan run pairs through:
/// [`scan_backend_claims`] joined with `handlers`, every alias under the
/// handler it resolves. A pure function of compiled-in values — the
/// worker's own registry is not read, so the map is the same whether or
/// not any worker has registered.
#[must_use]
pub fn scan_coverage(handlers: &HashMap<String, Arc<dyn FormatHandler>>) -> ScanCoverage {
    ScanCoverage::join(&scan_backend_claims(), handlers)
}

/// Every provenance verifier compiled into this build, as the claim its
/// adapter returns — read from the leaf crate each adapter consumes.
///
/// The ingest gate's set is joined over **these**, not over the verifiers
/// this worker constructs: an operator enables them per worker, and which
/// formats are verifiable is a property of the build — the server, which
/// constructs none, joins the same claims for apply and the push path.
/// The composition tests hold each claim to its verifier's answer over
/// every registry key, and pin the names the server pins.
#[must_use]
pub fn provenance_backend_claims() -> [ProvenanceBackendClaim; 2] {
    [
        hort_provenance_claim_cosign::CLAIM,
        hort_provenance_claim_cosign_key::CLAIM,
    ]
}

/// The registry keys some compiled-in verifier verifies:
/// [`provenance_backend_claims`] asked over `handlers`' keys, alias or not
/// ([`hort_app::provenance::provenance_capable_formats`]) — the question
/// the provenance orchestrator asks a verifier at runtime, so the set is
/// exactly the formats a `provenance-verify` job can reach one for.
#[must_use]
pub fn provenance_capable_formats(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
) -> HashSet<String> {
    hort_app::provenance::provenance_capable_formats(&provenance_backend_claims(), handlers)
}

/// Build the full worker context. Steps mirror `hort-server`'s
/// `build_app_context` shape but diverge at the leaf adapter layer
/// (scanner / advisory adapters here; HTTP / OIDC adapters there).
///
/// **Order is significant** — the migration assertion runs before any
/// other DB work so a stale schema fails the boot path before the
/// `hort_app_role` ever issues a write.
///
/// `extra_ca` is the parsed `HORT_EXTRA_CA_BUNDLE` content (or `None`
/// when unset). It's threaded into every reqwest-using adapter
/// constructed below — same shape as `hort-server`'s composition root,
/// where the binary reads the env var at boot and passes the parsed
/// anchors into composition rather than having composition reach
/// into the environment.
///
/// `subprocess_ca_bundle` is the on-disk path to the merged
/// (system + operator) trust store the spawned Trivy / osv-scanner
/// subprocesses consume via `SSL_CERT_FILE`. `None` when the
/// extra-CA bundle is unconfigured; the scanner adapters then fall
/// back to the OS default trust store.
///
/// Returns a [`BuildOutput`] containing the shared `WorkerContext`
/// and the ready-to-run [`TaskDispatcher`].
pub async fn build_app_context(
    cfg: &WorkerConfig,
    extra_ca: Option<&hort_config::ExtraTrustAnchors>,
    subprocess_ca_bundle: Option<&std::path::Path>,
) -> anyhow::Result<BuildOutput> {
    // -----------------------------------------------------------------
    // 1. Postgres pool + schema-version assertion.
    //
    // The main pool also carries the defense-in-depth `lock_timeout`
    // backstop (ADR 0020): the retention/archive `EventStorePublisher`
    // rides THIS pool when `HORT_RETENTION_DATABASE_URL` is unset (the
    // unset branch below), so `seal_and_remove`'s unbounded `StreamSealed`
    // append must be lock-wait-bounded here too.
    // -----------------------------------------------------------------
    tracing::info!(
        lock_timeout_ms = cfg.lock_timeout_ms,
        "worker pool lock_timeout backstop \
         (0 = disabled; default 120000 ms — single-flight \
         defense-in-depth, not reachable by a healthy sweep)"
    );
    let pool = apply_lock_timeout(
        PgPoolOptions::new().acquire_timeout(Duration::from_secs(10)),
        cfg.lock_timeout_ms,
    )
    .connect_with(pg_identity::connect_options(&cfg.minimal.database_url)?)
    .await
    .context("connecting to postgres")?;
    assert_schema_current(&pool)
        .await
        .context("verifying schema version (run `hort-server migrate` first)")?;

    // -----------------------------------------------------------------
    // 2. Ephemeral store — evictable Redis when configured, in-memory
    //    fallback otherwise. The OSV advisory adapter is the only
    //    consumer in the worker; losing the cache forces a re-fetch.
    // -----------------------------------------------------------------
    let ephemeral_evictable: Arc<dyn EphemeralStore> = if let Some(url) =
        cfg.redis_url_evictable.as_deref()
    {
        Arc::new(
            RedisEphemeralStore::connect(url)
                .await
                .context("connecting to evictable Redis (HORT_REDIS_URL_EVICTABLE)")?,
        )
    } else {
        tracing::warn!(
            "HORT_REDIS_URL_EVICTABLE not set — using in-memory advisory cache (single-process only)"
        );
        Arc::new(InMemoryEphemeralStore::new())
    };

    // -----------------------------------------------------------------
    // 3. Storage. Same selector as `hort-server::storage::build`; copy
    //    rather than depend on hort-server.
    // -----------------------------------------------------------------
    let storage: Arc<dyn StoragePort> = build_storage(&cfg.storage)?;

    // -----------------------------------------------------------------
    // 4. Postgres-backed ports.
    // -----------------------------------------------------------------
    let pg_event_store: Arc<PgEventStore> = Arc::new(
        PgEventStore::new(pool.clone())
            .await
            .context("constructing event store (is the immutability trigger installed?)")?,
    );
    let event_store: Arc<dyn EventStore> = pg_event_store.clone();
    // The worker process does NOT run the `NotificationDispatcher`
    // (that lives in `hort-server`). Wrap in a no-broadcast publisher
    // so use cases see the same trait shape and worker-side appends
    // remain pure pass-through. If a future change wants the worker to
    // broadcast scan-completion events, this is the slot to construct a
    // `broadcast::Sender` and hand it to the (then-co-located) dispatcher.
    let event_publisher = Arc::new(EventStorePublisher::without_broadcast(event_store.clone()));

    let artifacts_concrete: Arc<PgArtifactRepository> = Arc::new(PgArtifactRepository::new(
        pool.clone(),
        pg_event_store.clone(),
    ));
    let artifacts: Arc<dyn ArtifactRepository> = artifacts_concrete.clone();

    let metadata_concrete: Arc<PgArtifactMetadataRepository> =
        Arc::new(PgArtifactMetadataRepository::new(pool.clone()));

    let lifecycle_concrete: Arc<PgArtifactLifecycle> = Arc::new(PgArtifactLifecycle::new(
        pg_event_store.clone(),
        artifacts_concrete.clone(),
        metadata_concrete.clone(),
    ));
    let lifecycle: Arc<dyn ArtifactLifecyclePort> = lifecycle_concrete;

    let repositories: Arc<dyn RepositoryRepository> =
        Arc::new(PgRepositoryRepository::new(pool.clone()));

    let policy_projections: Arc<dyn PolicyProjectionRepository> =
        Arc::new(PgPolicyProjectionRepository::new(pool.clone()));

    let content_references: Arc<dyn ContentReferenceIndex> =
        Arc::new(PgContentReferenceRepo::new(pool.clone()));

    let jobs: Arc<dyn JobsRepository> = Arc::new(PgJobsRepository::new(pool.clone()));

    // The per-finding `scan_findings` projection rows are persisted
    // inside the lifecycle adapter's `commit_scan_result_with_score`
    // SQL transaction (via `insert_findings_in_tx`); the
    // QuarantineUseCase no longer holds a separate handle. The
    // trait-object wire below is kept around so a future admin/CLI
    // re-scan flow can read individual rows without re-routing through
    // the lifecycle.
    let _scan_findings: Arc<dyn ScanFindingsRepository> =
        Arc::new(PgScanFindingsRepository::new(pool.clone()));

    // Previous code constructed an `Arc<dyn RepoSecurityScoreRepository>`
    // here and dropped it immediately via a wildcard bind, which suggested
    // the use case would consume it. It does not —
    // `QuarantineUseCase::new_for_scan_results` does not take a
    // `RepoSecurityScoreRepository` argument
    // The projection write happens inside
    // `PgArtifactLifecycle::commit_scan_result_with_score` via the
    // `apply_delta_in_tx` helper that owns its own transaction
    // handle — no application-layer port handle is involved.
    // Constructing-and-dropping the trait object here was
    // misleading dead code, so the binding (and its
    // `PgRepoSecurityScoreRepository` import) is removed.

    let scanner_registry: Arc<dyn ScannerRegistryRepository> =
        Arc::new(PgScannerRegistryRepository::new(pool.clone()));

    // -----------------------------------------------------------------
    // 5. Advisory adapter (OSV.dev) backed by the evictable Redis cache.
    // -----------------------------------------------------------------
    let advisory = {
        // The bulk-diff URL and per-tick ecosystem set are wired here
        // so the same adapter feeds both the per-component
        // `AdvisoryPort::query` path AND the watch-tick
        // `pull_diff_since` path. Unset `advisory_watch_ecosystems`
        // propagates `None` so the adapter falls back to its built-in
        // default eight-ecosystem set (which uses OSV-canonical labels
        // — see `OsvAdvisoryConfig::default`).
        let mut acfg = OsvAdvisoryConfig {
            osv_batch_url: cfg.advisory_osv_url.clone(),
            osv_vulns_url: cfg.advisory_osv_vulns_url.clone(),
            bulk_url: cfg.advisory_osv_bulk_url.clone(),
            ..OsvAdvisoryConfig::default()
        };
        if let Some(ecos) = cfg.advisory_watch_ecosystems.clone() {
            acfg.ecosystems = ecos;
        }
        // Extra CA anchors come from the binary boundary (the boot path
        // reads `HORT_EXTRA_CA_BUNDLE` and passes the parsed anchors
        // into composition; composition stays free of env-var reads).
        // ADR 0010 — no `reqwest::Client::new()` in this path.
        let osv_advisory: Arc<dyn AdvisoryPort> = Arc::new(
            OsvAdvisoryAdapter::new(acfg, ephemeral_evictable.clone(), extra_ca)
                .map_err(|e| anyhow!("OSV advisory adapter construction failed: {e}"))?,
        );
        osv_advisory
    };

    // -----------------------------------------------------------------
    // 6. Scanner adapters — health-check each at startup. A health-check
    //    failure on ANY configured backend means that backend is "not
    //    deployable" and the worker "logs and exits non-zero." Earlier
    //    the worker tolerated a degraded boot as long as at least one
    //    backend remained
    //    healthy; that flexibility silently hid misconfigured runtime
    //    images. The strict fail-fast policy below matches the spec.
    // -----------------------------------------------------------------
    // The merged subprocess CA bundle path (when configured) is set as
    // `SSL_CERT_FILE` on every Trivy / osv-scanner Command spawn so
    // private-CA endpoints (operator's internal Trivy DB mirror, internal
    // osv mirror) keep working alongside public roots.
    let subprocess_ca = subprocess_ca_bundle.map(std::path::Path::to_path_buf);
    // The scan-*report* drain cap is shared across both scanner backends
    // and operator-tunable via the single `HORT_SCANNER_MAX_REPORT_SIZE`
    // knob; an unset/invalid value falls back to each adapter's config
    // default (256 MiB). Read once, applied to both
    // `trivy_cfg.max_report_size` and `osv_cfg.max_report_size`.
    //
    // Both caps are human-readable SIZE strings ("256Mi", "8Gi") via
    // `config::parse_byte_size`, not bare integers, so a multi-GiB value
    // can never round-trip through Helm's float64 coercion into scientific
    // notation (the rc.3 boot-crash class). A bare byte integer is still
    // accepted for backward shape.
    let trivy: Arc<dyn ScannerPort> = {
        // The artifact-size cap is operator-tunable via
        // `HORT_SCANNER_TRIVY_MAX_ARTIFACT_SIZE`; an unset/invalid
        // value falls back to `TrivyConfig::default().max_artifact_size`
        // (8 GiB), mirroring how `timeout` flows through the default.
        let trivy_default = TrivyConfig::default();
        let trivy_max_artifact_size = crate::config::parse_byte_size_or(
            "HORT_SCANNER_TRIVY_MAX_ARTIFACT_SIZE",
            trivy_default.max_artifact_size,
        );
        let trivy_max_report_size = crate::config::parse_byte_size_or(
            "HORT_SCANNER_MAX_REPORT_SIZE",
            trivy_default.max_report_size,
        );
        let trivy_cfg = TrivyConfig {
            trivy_bin: cfg.trivy_bin.clone(),
            db_dir: cfg.trivy_db_dir.clone(),
            subprocess_ca_bundle: subprocess_ca.clone(),
            max_artifact_size: trivy_max_artifact_size,
            max_report_size: trivy_max_report_size,
            ..TrivyConfig::default()
        };
        trivy_adapter(trivy_cfg, storage.clone())
    };
    let osv: Arc<dyn ScannerPort> = {
        let osv_cfg = OsvScannerConfig {
            osv_scanner_bin: cfg.osv_scanner_bin.clone(),
            subprocess_ca_bundle: subprocess_ca.clone(),
            max_report_size: crate::config::parse_byte_size_or(
                "HORT_SCANNER_MAX_REPORT_SIZE",
                OsvScannerConfig::default().max_report_size,
            ),
            ..OsvScannerConfig::default()
        };
        Arc::new(OsvScannerAdapter::new(osv_cfg))
    };

    // The `enabled` flags are load-bearing: a flag-DISABLED backend is
    // dropped here, BEFORE the `--version` health probe runs, so a
    // disabled backend is never registered regardless of whether its
    // binary is present. The probe (`health_check_all_or_fail`) is a
    // secondary health check that only sees the flag-enabled subset. This
    // closes the pre-release footgun where `scanner.trivy.enabled: false`
    // was "cosmetic only" and the probe was the real gate.
    let configured = select_enabled_scanners(&[(cfg.trivy_enabled, trivy), (cfg.osv_enabled, osv)]);
    if configured.is_empty() {
        return Err(anyhow!(
            "no scanner backend enabled — both HORT_SCANNER_TRIVY_ENABLED and \
             HORT_SCANNER_OSV_ENABLED are false (worker.scanner.{{trivy,osv}}.enabled). \
             A scanner worker with zero backends has nothing to scan; enable at \
             least one backend or disable the worker (worker.enabled=false)."
        ));
    }
    let healthy_names = health_check_all_or_fail(&configured).await?;
    let mut scanners_map: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    for s in configured {
        scanners_map.insert(s.name().to_string(), s);
    }

    // -----------------------------------------------------------------
    // 7. Format dispatch. Same compiled-in handlers hort-server uses.
    //    Until the WASM module loader lands, this is the canonical list.
    //
    //    The map is also consumed by the `SeedImportUseCase`
    //    registration below (step 12.f). The underlying
    //    `Arc<dyn FormatHandler>`s are cheap to clone; the `.clone()` at
    //    the orchestration call site preserves single-instance semantics
    //    for the scan path while handing a second handle to seed-import.
    //
    //    `maven` declares `VersionDiscovery`, so the transitive-dependency
    //    cascade reads a stored POM's own compile- and runtime-scope
    //    `<dependencies>` and warms them, and the scheduled
    //    `prefetch-tick` walks a Maven repo like any other participant —
    //    it plans with `MavenVersionOrdering`, the comparator the Maven
    //    handler answers through `VersionDiscovery::version_ordering`.
    //    The leaf-ingest `PrefetchIngestHandler` below is
    //    the consumer that needs the registration unconditionally: without
    //    it, the self-service prefetch endpoint's `prefetch` leaf-ingest
    //    rows for a Maven repo short-circuit as "no FormatHandler
    //    registered" before ever reaching the Maven pull-through arm.
    // -----------------------------------------------------------------
    let handlers = compiled_in_format_handlers();

    // -----------------------------------------------------------------
    // 8. QuarantineUseCase — the consumer of the orchestrator's
    //    findings. The constructor takes the storage port
    //    unconditionally; per-finding rows are persisted by the
    //    lifecycle port's `commit_scan_result_with_score` (PG
    //    transaction), so the use case no longer holds a separate
    //    `ScanFindingsRepository` handle.
    // -----------------------------------------------------------------
    // The one quarantine-anchor assembly every hold path shares (ADR
    // 0054). Built here because the first consumer is immediately below;
    // the mapping repo it reads for the `trust_upstream_publish_time`
    // opt-in is the same adapter the prefetch handlers take further down.
    let anchor_resolver = Arc::new(QuarantineAnchorResolver::new(
        artifacts.clone(),
        content_references.clone(),
        policy_projections.clone(),
        Arc::new(PgRepositoryUpstreamMappingRepo::new(pool.clone())),
    ));

    let quarantine = Arc::new(QuarantineUseCase::new(
        artifacts.clone(),
        event_publisher.clone(),
        lifecycle.clone(),
        repositories.clone(),
        policy_projections.clone(),
        content_references.clone(),
        storage.clone(),
        // S4 provenance expiry backstop: `release_expired` enqueues a
        // final `provenance-verify` for Required + Pending + expired
        // candidates via the shared `jobs` adapter.
        jobs.clone(),
        anchor_resolver.clone(),
    ));

    // -----------------------------------------------------------------
    // 8.bis The two upstream handles the composite scan path needs, built
    //       HERE because `ScanOrchestrationUseCase` below takes them.
    //
    //       A composed OCI image is the scan unit of an image manifest
    //       (ADR 0064 D1), and a pull-through manifest's layers are
    //       routinely not local: its constituent edges are registered by
    //       digest with no existence check, and the client pull that would
    //       warm them starts with the manifest whose verdict is being
    //       gated. So the scan job acquires them, for proxy repositories
    //       only.
    //
    //       The secret port is the smallest env+file dispatch, the same
    //       shape hort-server composes and the same instance the prefetch,
    //       provenance and index-child legs below take — it is built here
    //       rather than at its old site further down because it is now
    //       needed earlier, and one instance is correct for all of them.
    // -----------------------------------------------------------------
    let secrets_file_root: Option<std::path::PathBuf> =
        match std::env::var("HORT_SECRETS_FILE_ROOT") {
            Ok(s) if !s.is_empty() => Some(std::path::PathBuf::from(s)),
            _ => None,
        };
    let secret_port: Arc<dyn SecretPort> = Arc::new(hort_adapters_secrets::DispatchSecretPort {
        env: Arc::new(hort_adapters_secrets::EnvVarSecretAdapter),
        file: Arc::new(
            hort_adapters_secrets::MountedFileSecretAdapter::new_with_root(secrets_file_root),
        ),
    });
    // ONE resolver instance for every worker consumer that needs one —
    // the scan orchestrator here, the provenance orchestrator and the
    // eager index-child ingest further down. A second instance would
    // carry a second refresh clock, so two consumers could disagree about
    // which upstream serves a name for up to a refresh interval. Constructed
    // empty; the boot prime from
    // `RepositoryUpstreamMappingRepository::list_all` and the background
    // refresh task are wired where the mapping repo exists (step 12.g).
    let caching_resolver = Arc::new(hort_adapters_upstream_http::CachingResolver::new());
    // Its own `HttpUpstreamProxy`, NOT a clone of another leg's:
    // `format_label` is the metric label fired on every outbound fetch, so
    // cloning one subsystem's proxy into another mis-attributes its
    // `hort_upstream_fetch_*` series. Constituent acquisition is the one
    // outbound leg an operator did not ask for by issuing a request, which
    // makes keeping it separately attributable the point rather than a
    // nicety.
    let upstream_proxy_for_composite_scan: Arc<dyn UpstreamProxy> = {
        let cfg_for_proxy = hort_adapters_upstream_http::HttpUpstreamProxyConfig {
            extra_trust_anchors: extra_ca.cloned(),
            // Same upstream User-Agent as hort-server and the worker's
            // other outbound legs (HORT_UPSTREAM_USER_AGENT or the
            // built-in default), so a custom value applies uniformly.
            user_agent: hort_adapters_upstream_http::user_agent_from_env(),
            // Same upstream fetch deadline as hort-server
            // (HORT_UPSTREAM_TIMEOUT_SECS or the built-in default), resolved by
            // the shared adapter helper so both binaries agree. Fallible on
            // purpose — see `timeout_from_env`: a value the binary cannot use
            // aborts boot rather than leaving the operator who set it on the
            // default, which is the one place this knob departs from the
            // User-Agent beside it.
            timeout: hort_adapters_upstream_http::timeout_from_env()?,
            ..hort_adapters_upstream_http::HttpUpstreamProxyConfig::new("composite_scan")
        };
        Arc::new(hort_adapters_upstream_http::HttpUpstreamProxy::new(
            cfg_for_proxy,
            secret_port.clone(),
        )?)
    };

    // -----------------------------------------------------------------
    // 9. ScanOrchestrationUseCase. Default backends come from the wired
    //    scanner names; moving the source onto `ScanPolicy.scan_backends`
    //    is tracked as a future change.
    // -----------------------------------------------------------------
    let mut orch_cfg = ScanOrchestrationConfig::defaults_for_worker(cfg.worker_id.clone());
    orch_cfg.max_attempts = cfg.max_attempts;
    orch_cfg.default_scan_backends = healthy_names.clone();
    orch_cfg.allow_informed_downgrade = cfg.finding_merge_allow_informed_downgrade;

    let artifact_metadata: Arc<dyn ArtifactMetadataRepository> = metadata_concrete.clone();

    // The orchestrator no longer holds an EventStore handle; the
    // consumer (`QuarantineUseCase::record_scan_result`) owns the
    // event-store reads.
    let orchestration = Arc::new(ScanOrchestrationUseCase::new(
        jobs.clone(),
        artifacts.clone(),
        artifact_metadata,
        repositories.clone(),
        policy_projections.clone(),
        advisory.clone(),
        // Same CAS the Trivy adapter reads at scan time. Formats whose
        // handler declares `payload_sbom` (cargo) stream their stored
        // bytes through it to build a resolved-version SBOM, and only
        // for artifacts in a hosted repository; every other scan never
        // touches it.
        storage.clone(),
        // The composite path's constituent acquisition (ADR 0064 D1).
        upstream_proxy_for_composite_scan,
        caching_resolver.clone(),
        // The membership projection the layer-role resolver reads a
        // blob's nominating manifests out of (ADR 0064 D6), so a blob no
        // manifest composes an image from is not presented to a scanner
        // as a root filesystem. Read-only on this path.
        content_references.clone(),
        scanners_map,
        // Clone so the SeedImportUseCase below can consume the same
        // handler set. The `Arc<dyn FormatHandler>` values are cheap
        // clones; the SeedImportUseCase only reads
        // (`FormatHandler::format_key()` + handler lookup), so sharing
        // is safe.
        handlers.clone(),
        // The scanner capability map each configured backend is paired
        // with a row's format through — the map the server's apply path
        // validates a policy against, joined here over the build's
        // backend claims and the same handler registry.
        Arc::new(scan_coverage(&handlers)),
        // `quarantine` is also consumed by the
        // QuarantineReleaseSweepHandler registration below (Arc clone
        // preserves single-instance semantics).
        quarantine.clone(),
        // Where the composite path's shadow assessment leaves its
        // durable evidence (ADR 0064 D6). The orchestrator is handed the
        // sink, never the projection's repository: a shadow verdict's
        // table must not be reachable from the code that commits the
        // artifact's own scan result.
        Arc::new(ShadowObservationSink::new(Arc::new(
            hort_adapters_postgres::composite_scan_observations::PgCompositeScanObservationRepository::new(
                pool.clone(),
            ),
        ))),
        orch_cfg,
    ));

    // -----------------------------------------------------------------
    // 10. (Removed — composition root no longer writes the scanner_registry
    //     row. The heartbeat loop's first tick now owns `upsert_self` so
    //     the registry row's existence and the loop's liveness are
    //     inseparable. See `heartbeat::refresh_registry` for the write site.)
    // -----------------------------------------------------------------

    // -----------------------------------------------------------------
    // 11. TaskDispatcher + ScanTaskHandler.
    //
    // Wraps the orchestration use case in a `ScanTaskHandler` and
    // registers it with a `TaskDispatcher`. Concurrency is pinned at 1
    // per worker — scan jobs are CPU/IO heavy (Trivy invocations);
    // parallelism within a single worker instance is controlled by the
    // number of replicas, not by intra-process concurrency.
    // -----------------------------------------------------------------
    // Execution-time authority for the destructive kinds. The two
    // reads are the worker's live RBAC view: the composition-root
    // `RbacEvaluator` this crate builds elsewhere is deliberately empty,
    // so a destructive invocation's requester is re-checked against a
    // per-call evaluator built from the grant table — the same shape
    // `ServiceAccountRotationHandler` uses for its per-tick cap
    // derivation. Required by the constructor so no worker can dispatch
    // destructive work without it.
    let reauthorizer = Arc::new(DestructiveTaskReauthorizer::new(
        Arc::new(PgUserRepository::new(pool.clone())) as Arc<dyn UserRepository>,
        Arc::new(PgPermissionGrantRepository::new(pool.clone()))
            as Arc<dyn PermissionGrantRepository>,
    ));
    let mut dispatcher = TaskDispatcher::new(
        jobs.clone(),
        event_publisher.clone(),
        reauthorizer,
        cfg.worker_id.clone(),
        cfg.lock_duration,
        cfg.poll_interval.as_secs(),
        u16::try_from(cfg.batch_size).unwrap_or(u16::MAX),
        // The same `HORT_SCANNER_MAX_ATTEMPTS`-derived number the
        // orchestration config above was given, and that is the whole
        // point of passing it here. The two caps meet at one boundary:
        // the scan path spends its cap to decide the ARTIFACT's
        // terminal state and the dispatcher spends this one to decide
        // the ROW's. While the dispatcher carried a compile-time `5`
        // they agreed only at the default, so an operator who moved the
        // scan budget got a row failed on one number and an artifact
        // held on another.
        cfg.max_attempts,
        // The per-class reserved share, applied at both points where
        // the dispatcher allocates capacity: the claim batch and the
        // per-kind run permits (ADR 0066 D4).
        cfg.reserved_slots_per_class,
        // The threshold the per-class service audit answers at (ADR
        // 0066 D5). `hort-server` reads the same operator variable for
        // the gauge a scrape reaches; this is the worker-side trail's
        // half of it, and passing the configured value rather than a
        // local constant is what keeps the two from agreeing only at
        // the default.
        cfg.class_service_threshold,
    );
    dispatcher.register(
        Arc::new(ScanTaskHandler::new(orchestration.clone())),
        1, // max_concurrency = 1 per worker replica
    );

    // -----------------------------------------------------------------
    // 12. Register the cron-rescan, advisory-watch and NoopTaskHandler.
    //     Per-kind concurrency rationale:
    //
    //       scan                  → 1  (parallelism via replicas)
    //       cron-rescan-tick      → 1  (single-active; bulk-INSERT
    //                                   loops would fight on the
    //                                   partial unique index
    //                                   `(artifact_id) WHERE kind='scan'`)
    //       advisory-watch-tick   → 1  (per-ecosystem bulk-zip download
    //                                   monopolises bandwidth)
    //       noop                  → 16 (parallelism-tolerant; raised
    //                                   in production so the diagnostic
    //                                   canary doesn't head-of-line
    //                                   under load)
    //
    //     Single-active enforcement is two-layer: this semaphore is the
    //     second layer; k8s `concurrencyPolicy: Forbid` is the first.
    //
    //     `staging-sweep` is deliberately absent: it is an in-process
    //     kind (`IN_PROCESS_TASK_KINDS`) the server runs on the replica
    //     whose staging volume holds the bytes. A worker sweeping its own
    //     staging directory would enumerate a directory no upload writes.
    // -----------------------------------------------------------------
    let rescan_candidates: Arc<dyn RescanCandidatesRepository> =
        Arc::new(PgRescanCandidatesRepository::new(pool.clone()));
    let advisory_sync_state: Arc<dyn AdvisorySyncStateRepository> =
        Arc::new(PgAdvisorySyncStateRepository::new(pool.clone()));
    let sbom_components: Arc<dyn SbomComponentRepository> =
        Arc::new(PgSbomComponentRepository::new(pool.clone()));
    dispatcher.register(
        Arc::new(CronRescanTickHandler::new(rescan_candidates, jobs.clone())),
        1, // single-active — see table above
    );
    dispatcher.register(
        Arc::new(AdvisoryWatchTickHandler::new(
            advisory.clone(),
            sbom_components,
            jobs.clone(),
            advisory_sync_state,
            artifacts.clone(),
            repositories.clone(),
        )),
        1, // single-active — see table above
    );

    // -----------------------------------------------------------------
    // 12.d. Register the QuarantineReleaseSweepHandler (kind
    //       `quarantine-release-sweep`).
    //
    //       Unconditional: like cron-rescan-tick the handler only needs
    //       Postgres, which the worker always has — the candidacy query
    //       reads `policy_projections` + `artifacts` and hands the
    //       result to `QuarantineUseCase::release_expired` (ADR 0007
    //       fail-closed authority gate). The k8s CronJob enqueues via
    //       the runtime DSN through the `hort-server
    //       enqueue-quarantine-release-sweep` subcommand, bypassing the
    //       svc-token / `hort-cli` HTTP path.
    //
    //       Concurrency = 1 — single-active. Mirrors the cron-rescan-tick
    //       posture.
    // -----------------------------------------------------------------
    let quarantine_release_candidates: Arc<dyn QuarantineReleaseCandidatesRepository> =
        Arc::new(PgQuarantineReleaseCandidatesRepository::new(pool.clone()));
    // The `quarantine` use case (constructed above at step 8) implements
    // `QuarantineReleasePort` — the shim impl lives next to
    // `release_expired` in `crates/hort-app/src/use_cases/quarantine_use_case.rs`.
    let quarantine_release_port: Arc<dyn QuarantineReleasePort> = quarantine.clone();
    dispatcher.register(
        Arc::new(QuarantineReleaseSweepHandler::new(
            quarantine_release_candidates,
            quarantine_release_port,
        )),
        1, // single-active — see table above
    );

    // -----------------------------------------------------------------
    // 12.e. Register the PrefetchTickHandler (kind `prefetch-tick`).
    //
    //       Unconditional: like quarantine-release-sweep the handler only
    //       needs Postgres + the planner (zero-cost unit struct). Walks
    //       every repository whose `prefetch_policy.enabled = true` AND
    //       `triggers ⊃ Scheduled` and invokes
    //       `PrefetchUseCase::plan(... Scheduled ...)` per tracked
    //       package. The k8s CronJob enqueues via the runtime DSN
    //       through the `hort-server enqueue-prefetch-tick` subcommand,
    //       bypassing the svc-token / `hort-cli` HTTP path (same
    //       delivery contract as the quarantine-release-sweep).
    //
    //       Concurrency = 1 — single-active. Mirrors
    //       quarantine-release-sweep / cron-rescan-tick posture.
    //
    //       Default chart posture: `prefetchTick.enabled = false` (the
    //       CronJob existing-but-disabled-by-default lets operators flip
    //       a single chart value). When chart-disabled the handler still
    //       loads (no harm — no jobs are claimed of this kind).
    // -----------------------------------------------------------------
    // The handler needs UpstreamProxy + the upstream-mapping repo +
    // FormatHandler-by-key lookup so the per-tick walk can fetch
    // upstream metadata and extract the version set. The HTTP upstream
    // proxy adapter mirrors hort-server's wiring; the worker assembles
    // its own instance because it runs in its own process.
    //
    // Secret port: the shared `secret_port` built at step 8.bis (the
    // smallest env+file dispatch, same shape as hort-server::composition).
    // Phase-1 prefetch only targets the Anonymous catch-all mapping
    // (npm/cargo/pypi public registries) so the SecretPort is unused at
    // the call site, but the adapter constructor requires it.
    // HORT_SECRETS_FILE_ROOT is honoured the same way hort-server reads
    // it; the worker's pod likely has no mounted-file secrets configured,
    // in which case the file branch is never reached for Anonymous
    // mappings.
    let upstream_proxy_for_prefetch: Arc<dyn UpstreamProxy> = {
        let cfg_for_proxy = hort_adapters_upstream_http::HttpUpstreamProxyConfig {
            // `format_label` is the metric label fired on every
            // outbound fetch. The prefetch tick walks multiple
            // formats (npm/cargo/pypi) so a single static label here
            // would mis-attribute. Use a dedicated label so dashboards
            // can distinguish scheduled-prefetch traffic from the
            // OCI hot-path. The per-mapping `format` knowledge
            // never reaches the adapter (the adapter sees raw
            // mappings) — operators correlate cardinality at the
            // repo level via separate `hort_prefetch_*` metrics.
            extra_trust_anchors: extra_ca.cloned(),
            // Same upstream User-Agent as hort-server (HORT_UPSTREAM_USER_AGENT
            // or the built-in default) — worker prefetch + provenance fetches
            // carry the identical UA so a custom value applies uniformly.
            user_agent: hort_adapters_upstream_http::user_agent_from_env(),
            // Same deadline as every other upstream leg, resolved by the
            // shared adapter helper (`timeout_from_env`).
            timeout: hort_adapters_upstream_http::timeout_from_env()?,
            ..hort_adapters_upstream_http::HttpUpstreamProxyConfig::new("prefetch_tick")
        };
        Arc::new(hort_adapters_upstream_http::HttpUpstreamProxy::new(
            cfg_for_proxy,
            secret_port.clone(),
        )?)
    };
    let upstream_mappings_for_prefetch: Arc<dyn RepositoryUpstreamMappingRepository> =
        Arc::new(PgRepositoryUpstreamMappingRepo::new(pool.clone()));

    dispatcher.register(
        Arc::new(PrefetchTickHandler::new(
            repositories.clone(),
            artifacts.clone(),
            Arc::new(PrefetchUseCase::new()),
            // The tick now enqueues `prefetch` leaf rows via
            // `enqueue_prefetch_batch`; reuse the same jobs pool the cascade
            // triad uses.
            jobs.clone(),
            upstream_proxy_for_prefetch.clone(),
            upstream_mappings_for_prefetch.clone(),
            handlers.clone(),
        )),
        1, // single-active — see table above
    );

    // -----------------------------------------------------------------
    // 12.e.bis Register the cascade triad (kinds
    //          `prefetch-dependencies`, `prefetch`,
    //          `prefetch-row-retention-sweep`).
    //
    //          `PrefetchDependenciesHandler` — driver. Reads an
    //          ingested artifact's manifest, resolves runtime-dep
    //          ranges (hybrid: held-set first, upstream fetch for the
    //          cold cohort), and enqueues a `prefetch` ingest row + a
    //          child `prefetch-dependencies` row per not-already-held
    //          dep (bounded by `prefetch_policy.transitive_depth`).
    //          Dedup is the L3 partial unique on `jobs.target_key`
    //          keyed on the concrete version.
    //
    //          `PrefetchIngestHandler` — leaf-ingest. Per claimed
    //          `prefetch` row: resolves the AUTHORITATIVE upstream
    //          download URL (cargo from the index `config.json` `dl`
    //          field; npm from the packument `dist.tarball`; PyPI fans
    //          out per-distribution from the per-version JSON manifest),
    //          fetches via `UpstreamProxy::fetch_artifact`, and ingests
    //          via `IngestUseCase::ingest_verified`. `PullDedup`
    //          single-flights the prefetch-vs-client-pull race.
    //
    //          `PrefetchRowRetentionSweepHandler` — periodically
    //          deletes terminal `prefetch%` (minus `prefetch-tick`) and
    //          `oci-index-child-ingest` rows older than the handler's
    //          7-day `DEFAULT_HORIZON`. Enqueued by the
    //          `enqueue-prefetch-row-retention-sweep` hort-server
    //          subcommand.
    //
    //          Concurrency: all three single-active per-worker
    //          (`max_concurrency = 1`). The cascade walks idempotent
    //          cohorts (L3 dedup absorbs duplicates); raising
    //          concurrency buys no parallelism.
    //
    //          NOTE — `PrefetchIngestHandler` is registered AFTER
    //          `ingest_use_case` is constructed below. The cascade-
    //          driver registration stays here because it does not need
    //          `ingest_use_case`; only the leaf-pull does.
    // -----------------------------------------------------------------
    let cascade_jobs: Arc<dyn JobsRepository> = jobs.clone();
    // The provenance-orchestration use case's upstream referrer-fetch arm
    // gets its OWN `HttpUpstreamProxy`, NOT a clone of the prefetch proxy.
    // The prefetch proxy carries `format_label="prefetch_tick"` (it walks
    // npm/cargo/pypi), so cloning it would mis-attribute provenance
    // referrer/manifest/blob fetches to the prefetch subsystem on
    // `hort_upstream_fetch_*`. A dedicated `format_label="provenance"`
    // instance keeps the two distinguishable on dashboards.
    let upstream_proxy_for_provenance: Arc<dyn UpstreamProxy> = {
        let cfg = hort_adapters_upstream_http::HttpUpstreamProxyConfig {
            extra_trust_anchors: extra_ca.cloned(),
            // Same upstream User-Agent as hort-server (HORT_UPSTREAM_USER_AGENT
            // or the built-in default) — worker prefetch + provenance fetches
            // carry the identical UA so a custom value applies uniformly.
            user_agent: hort_adapters_upstream_http::user_agent_from_env(),
            // Same deadline as every other upstream leg, resolved by the
            // shared adapter helper (`timeout_from_env`).
            timeout: hort_adapters_upstream_http::timeout_from_env()?,
            ..hort_adapters_upstream_http::HttpUpstreamProxyConfig::new("provenance")
        };
        Arc::new(hort_adapters_upstream_http::HttpUpstreamProxy::new(
            cfg,
            secret_port.clone(),
        )?)
    };
    // The mapping repo the boot-primed provenance resolver consumes
    // (`list_all` at boot + on every refresh tick). Cloned here, before
    // `upstream_mappings_for_prefetch` is moved into the prefetch handlers
    // below, so it survives to the resolver-prime + refresh-task wiring at
    // the `register_provenance_verify` call site.
    let upstream_mappings_for_provenance = upstream_mappings_for_prefetch.clone();
    // Share the upstream-proxy + mapping-repo handles
    // across BOTH the cascade driver and the leaf-pull handler.
    let prefetch_proxy_for_leaf = upstream_proxy_for_prefetch.clone();
    let prefetch_mappings_for_leaf = upstream_mappings_for_prefetch.clone();
    let prefetch_handlers_for_leaf = handlers.clone();
    dispatcher.register(
        Arc::new(PrefetchDependenciesHandler::new(
            repositories.clone(),
            artifacts.clone(),
            storage.clone(),
            cascade_jobs.clone(),
            upstream_proxy_for_prefetch,
            upstream_mappings_for_prefetch,
            handlers.clone(),
        )),
        1,
    );
    dispatcher.register(
        Arc::new(PrefetchRowRetentionSweepHandler::new(cascade_jobs)),
        1,
    );

    // Terminal `kind='scan'` row retention sweep — unrelated to the
    // prefetch cascade above (registered here only for proximity to its
    // sibling row-retention sweep); single-active per worker replica,
    // same as every other sweep in this file.
    dispatcher.register(Arc::new(ScanRowRetentionSweepHandler::new(jobs.clone())), 1);

    // General terminal-`jobs`-row retention sweep — the horizon for every
    // kind the two sweeps above do not reach (`kind NOT LIKE 'prefetch%'
    // AND kind NOT IN ('scan', 'oci-index-child-ingest')`). Retains per
    // kind the newest `completed` row and the newest terminal row, so the
    // boot-time liveness gauges and the prefetch rotation cursor keep the
    // rows they read. Single-active per worker replica, same as every
    // other sweep in this file.
    dispatcher.register(Arc::new(JobsRowRetentionSweepHandler::new(jobs.clone())), 1);

    // Credential-store retention sweep — the first in this family whose
    // DELETE lands outside `public.jobs`. Deletes an `api_tokens` row
    // whose own `expires_at` or `revoked_at` is more than 90 days in the
    // past; a row with both marks NULL is a durable identity and matches
    // neither disjunct. Registered unconditionally: the table grows on
    // every deployment from day one (one row per issued credential, plus
    // one per federated workload exchange) and had no horizon at all
    // before this handler.
    //
    // Its own `ApiTokenRepository` rather than the one
    // `register_service_account_rotation` builds: that one is scoped to
    // the rotation handler's conditional registration (it returns early
    // without `HORT_ROTATION_NAMESPACES` / `HORT_PUBLIC_REGISTRY_HOST`),
    // and this sweep must run whether or not rotation is configured.
    //
    // Concurrency = 1 — single-active per worker replica, same as every
    // other sweep in this file. Two concurrent runs would be harmless
    // (the second `DELETE` finds the first one's rows already gone) but
    // there is nothing to gain from one.
    dispatcher.register(
        Arc::new(ApiTokenRetentionSweepHandler::new(Arc::new(
            PgApiTokenRepository::new(pool.clone()),
        ))),
        1,
    );

    // -----------------------------------------------------------------
    // 12.e.tris Register the WheelMetadataBackfillHandler (kind
    //          `wheel-metadata-backfill`).
    //
    //          Operator-opt-in retrofit for PyPI wheels that were
    //          ingested before wheel metadata extraction was available.
    //          Walks `artifacts.path LIKE '%.whl' AND NOT EXISTS
    //          content_references kind='wheel_metadata'` in batches;
    //          per artifact: stream wheel from CAS → invoke
    //          `extract_wheel_metadata_bytes` → persist to CAS + insert
    //          `wheel_metadata` ContentReference row. Resumable by
    //          construction.
    //
    //          Unconditional registration: the handler only needs ports
    //          already wired (artifacts, storage, content_references,
    //          PyPI FormatHandler). Enqueued via `hort-server
    //          enqueue-wheel-metadata-backfill`, bypassing the
    //          svc-token / `hort-cli` HTTP path.
    //
    //          Concurrency = 1 — single-active. Mirrors
    //          `quarantine-release-sweep` / `prefetch-tick` posture.
    //
    //          Default chart posture: `wheelMetadataBackfill.enabled =
    //          false`. The backfill is a one-shot retrofit; operators
    //          flip it once after the upgrade and back off when
    //          `artifacts_walked = 0` consistently.
    // -----------------------------------------------------------------
    let pypi_handler_for_backfill: Arc<dyn FormatHandler> = handlers
        .get("pypi")
        .expect(
            "hort-worker composition: `pypi` FormatHandler must be registered for \
             WheelMetadataBackfillHandler (it is the only format that produces \
             wheel METADATA bytes)",
        )
        .clone();
    dispatcher.register(
        Arc::new(WheelMetadataBackfillHandler::new(
            artifacts.clone(),
            content_references.clone(),
            storage.clone(),
            pypi_handler_for_backfill,
        )),
        1, // single-active — see rationale above
    );

    // -----------------------------------------------------------------
    // 12.e.quater Register the OciMembershipEdgeBackfillHandler (kind
    //             `oci-membership-edge-backfill`).
    //
    //             One-shot retrofit for OCI single-image manifest rows
    //             minted before the write path registered
    //             `content_references` membership edges on every
    //             manifest PUT/pull-through. Walks
    //             `artifacts.path LIKE 'manifests/%'` (image-
    //             typed only) with no `oci_config` row; per row: stream
    //             the manifest from CAS → invoke
    //             `extract_oci_manifest_blob_refs` → insert the missing
    //             `oci_config`/`oci_layer` edges. Resumable by
    //             construction.
    //
    //             Unconditional registration: the handler only needs
    //             ports already wired (artifacts, storage,
    //             content_references, OCI FormatHandler). No CronJob —
    //             deliberately (see the handler's module doc); manual
    //             admin-tasks invocation only.
    //
    //             Concurrency = 1 — single-active. Mirrors
    //             `wheel-metadata-backfill` posture.
    // -----------------------------------------------------------------
    let oci_handler_for_backfill: Arc<dyn FormatHandler> = handlers
        .get("oci")
        .expect(
            "hort-worker composition: `oci` FormatHandler must be registered for \
             OciMembershipEdgeBackfillHandler (it is the only format that produces \
             OCI manifest membership edges)",
        )
        .clone();
    dispatcher.register(
        Arc::new(OciMembershipEdgeBackfillHandler::new(
            artifacts.clone(),
            content_references.clone(),
            storage.clone(),
            oci_handler_for_backfill,
        )),
        1, // single-active — see rationale above
    );

    // -----------------------------------------------------------------
    // 12.f. Register the SeedImportHandler (kind `seed-import`,
    //       see explanation/prefetch-pipeline.md).
    //
    //       Dependency subtree (mirrors `hort-server::composition::
    //       build_app_context`'s ingest wiring; no new ports, no port
    //       contract changes):
    //         - `IngestUseCase` (the `register_existing_cas_blob` path
    //           the use case calls into) — needs the
    //           `CurationRuleRepository` + `ArtifactGroupUseCase`
    //           deps for full constructor parity, plus a few
    //           operator-cardinality defaults (see below).
    //         - `ArtifactGroupUseCase` — group-membership classifier
    //           the post-commit hook in `register_by_hash` invokes.
    //         - `SeedImportUseCase` — the actual cutover orchestrator
    //           (per-item dedup, backdated-anchor stamping, run
    //           summary).
    //
    //       Operator-cardinality defaults (deviation-rationale per
    //       Implementation Discipline):
    //         - `include_repository_label = true` — matches the
    //           hort-server default; the seed-import use case is a
    //           one-shot operator command, so the metric volume is
    //           bounded (operator-driven cutover, not steady-state
    //           traffic). The relevant `METRICS_INCLUDE_REPOSITORY_LABEL`
    //           env-var plumbing is not added to `WorkerConfig` here
    //           because no other worker code path consumes it today;
    //           collapsing it to a const default keeps the surface
    //           minimal until a second consumer appears.
    //         - `metadata_caps = empty` — operator overrides for
    //           per-format upload-payload metadata size caps are
    //           hort-server's surface (each format's `FormatHandler`
    //           declares the cap; the operator override layer is
    //           an edge concern). The seed-import path goes through
    //           `register_existing_cas_blob`, which bypasses the
    //           multi-stream metadata write entirely.
    //         - `metadata_blob_max_bytes = 10 MB` — mirrors the
    //           `hort-server` default. The seed-import path doesn't
    //           exercise the HashReference strategy, so this is
    //           inert; the value is supplied to satisfy the
    //           constructor signature.
    //
    //       Concurrency = 1 — single-active. Seed-import is operator-
    //       driven and one-shot; two concurrent runs of the same TSV
    //       would race on the per-item dedup query (the use case
    //       handles the race correctly — duplicates surface as
    //       `already_imported` — but the wasted CAS lookups have no
    //       benefit). Mirrors the quarantine-release-sweep posture.
    // -----------------------------------------------------------------
    let curation_rules: Arc<dyn CurationRuleRepository> =
        Arc::new(PgCurationRuleRepository::new(pool.clone()));
    let artifact_group_repo: Arc<dyn ArtifactGroupRepository> =
        Arc::new(PgArtifactGroupRepository::new(pool.clone()));
    // `PgArtifactGroupLifecycle::new` takes the concrete `Arc<PgEventStore>`
    // (not the trait object) so the lifecycle adapter can call into
    // pg-specific transactional helpers; `pg_event_store` is the concrete
    // handle constructed at step 4. Mirrors hort-server's wiring.
    let artifact_group_lifecycle: Arc<dyn ArtifactGroupLifecyclePort> =
        Arc::new(PgArtifactGroupLifecycle::new(pg_event_store.clone()));
    let artifact_group_use_case = Arc::new(ArtifactGroupUseCase::new(
        artifact_group_repo,
        artifact_group_lifecycle,
        // See the cardinality-default rationale block above.
        true,
    ));
    let ingest_use_case = Arc::new(IngestUseCase::new(
        storage.clone(),
        lifecycle.clone(),
        artifacts.clone(),
        repositories.clone(),
        event_publisher.clone(),
        // Cloned so the `PolicyUseCase` (PolicyReEvaluationHandler,
        // ADR 0041) below shares the same curation-rule projection for
        // its active-curation release precondition (invariant #6 (c)).
        curation_rules.clone(),
        artifact_group_use_case,
        // See the cardinality-default rationale block above.
        true,
        // Empty operator overrides; seed-import doesn't exercise the
        // per-format metadata-cap surface (rationale above).
        HashMap::new(),
        // `hort-server` default (10 MB); inert on the seed-import path.
        10 * 1024 * 1024,
        content_references.clone(),
        policy_projections.clone(),
        jobs.clone(),
        // The formats some verifier compiled into this build verifies, joined
        // from every verifier's leaf claim over this registry — whatever subset
        // an operator enabled here — so the worker's enqueue gate and late-joiner
        // clearance read the set the server's do.
        Arc::new(provenance_capable_formats(&handlers)),
    ));
    // Register the leaf `PrefetchIngestHandler` here (AFTER
    // `ingest_use_case` is constructed; it needs the use case for
    // `ingest_verified`). The cascade-driver + retention-sweep were
    // registered earlier in the same triad block; the leaf-pull lands
    // here so its dependency on `ingest_use_case` resolves cleanly.
    dispatcher.register(
        Arc::new(PrefetchIngestHandler::new(
            repositories.clone(),
            prefetch_proxy_for_leaf,
            prefetch_mappings_for_leaf,
            prefetch_handlers_for_leaf,
            ingest_use_case.clone(),
        )),
        1,
    );

    // The eager index-child ingest handler is registered further down, at
    // the point where the live `UpstreamResolver` exists — it resolves each
    // child through the same resolver the rest of the worker uses. Its
    // dependency on `ingest_use_case` is carried there by this clone, taken
    // before `SeedImportUseCase` below consumes the original.
    let ingest_use_case_for_index_child = ingest_use_case.clone();

    let seed_import_use_case = Arc::new(SeedImportUseCase::new(
        ingest_use_case,
        policy_projections.clone(),
        repositories.clone(),
        artifacts.clone(),
        handlers.clone(),
    ));
    dispatcher.register(
        Arc::new(SeedImportHandler::new(seed_import_use_case)),
        1, // single-active — see the call-site rationale.
    );
    tracing::info!(
        "SeedImportHandler registered (single-active per worker replica) \
         — seed-import jobs now claim → dispatch → \
         register-by-hash → ArtifactIngested/ArtifactQuarantined events"
    );

    // -----------------------------------------------------------------
    // Register the PolicyReEvaluationHandler (kind `policy-reevaluation`,
    // ADR 0041 Item 3).
    //
    //       Unconditional: the handler only needs Postgres ports already
    //       wired (policy projections, artifacts, lifecycle, storage,
    //       curation rules, repositories). Enqueued by `PolicyUseCase` on
    //       every gate-affecting scan-policy mutation (gitops apply +
    //       the HTTP curator exclusion edits) — one row per mutation —
    //       and the worker re-derives the in-scope population's verdicts
    //       from stored findings under the bumped policy, transitioning
    //       in both directions.
    //
    //       Concurrency = 1 — single-active per worker replica. The pass
    //       is verdict-idempotent and `commit_transition` carries
    //       event-version optimistic concurrency, so a second concurrent
    //       pass is safe; pinning at 1 simply avoids two replicas walking
    //       the same population for no benefit (mirrors the other sweep
    //       postures). NOT a destructive task (ADR 0028) — no idempotency
    //       key, no seal-pool.
    //
    //       The `PolicyUseCase` here reuses the worker's existing ports;
    //       RBAC is `Disabled` for the `RepositoryAccessUseCase` (the
    //       pass only calls `metric_label` / `repository_format`, never
    //       an authz gate — the gitops apply boundary owns authorization).
    // -----------------------------------------------------------------
    {
        use hort_app::use_cases::policy_use_case::PolicyUseCase;
        use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};

        let repository_access_for_policy = Arc::new(RepositoryAccessUseCase::new(
            repositories.clone(),
            RbacAccess::Disabled,
            true,
        ));
        let policy_use_case = Arc::new(PolicyUseCase::new(
            event_publisher.clone(),
            policy_projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            repository_access_for_policy,
            curation_rules.clone(),
            jobs.clone(),
            // The same compiled-in registry the scan orchestrator holds:
            // both directions of the re-evaluation pass resolve an
            // artifact's kind through it, so a verdict re-taken over
            // stored findings reads the row's role the way the scan run
            // read it (ADR 0064 D2).
            handlers.clone(),
            // The same anchor assembly the quarantine use case above
            // takes: the pass's re-quarantine arm returns an artifact to
            // the hold, and one artifact gets one anchor whichever path
            // puts it there.
            anchor_resolver.clone(),
        ));
        dispatcher.register(
            Arc::new(hort_app::task_handlers::PolicyReEvaluationHandler::new(
                policy_use_case,
            )),
            1, // single-active — see the call-site rationale.
        );
        tracing::info!(
            "PolicyReEvaluationHandler registered (single-active per worker replica) \
             — policy-reevaluation jobs now claim → dispatch → \
             run_policy_re_evaluation_pass (ADR 0041)"
        );
    }

    // -----------------------------------------------------------------
    // Register the ServiceAccountRotationHandler when the optional
    // `KubernetesSecretWriter` adapter wires successfully AND
    // `HORT_PUBLIC_REGISTRY_HOST` is set.
    //
    //      The adapter's `try_in_cluster` falls back to a kubeconfig
    //      so dev-laptop runs ALSO succeed when ~/.kube/config exists;
    //      operators who want the worker to be a no-op on bare-metal
    //      simply leave `HORT_ROTATION_TARGET_NAMESPACES` empty (the
    //      handler then runs but every SA gets `namespace_not_authorized`).
    //
    //      Concurrency = 1 — server-side apply is idempotent but
    //      parallel writes to the same Secret coordinates would
    //      double-mint PATs. Single-active per worker replica.
    // -----------------------------------------------------------------
    register_service_account_rotation(&mut dispatcher, &pool, &event_store, cfg).await;

    // -----------------------------------------------------------------
    // Register the EventstoreCheckpointHandler when storage is S3
    // AND both anchor key files are present (the operator-
    // provisioned signing/verifying keypair).
    //
    //       Concurrency = 1 — checkpoint emission is single-active; the
    //       external CronJob uses `concurrencyPolicy: Forbid` as layer 1.
    //       If storage is filesystem OR a key file is absent the helper
    //       logs an `info!` and does NOT register (the admin-task route
    //       then 404s, mirroring the service-account-rotation skip
    //       pattern).
    //
    //       The same `Enabled` branch also yields the
    //       `CheckpointEmissionHook` the `eventstore-archive` sweep
    //       anchors its seals with. Producing both from one branch is
    //       what keeps them from drifting: there is no wiring in which
    //       the checkpoint handler is registered and the sweep still
    //       leaves its `StreamSealed` tombstones for the next hourly
    //       tick to pick up.
    // -----------------------------------------------------------------
    let checkpoint_hook =
        register_eventstore_checkpoint(&mut dispatcher, &pool, cfg, extra_ca).await;

    // -----------------------------------------------------------------
    // Register the ReplaySeenPruneHandler (federated-JWT
    // replay-guard seen-set TTL cleanup, ADR 0018 §4).
    //
    //       Unconditional: unlike eventstore-checkpoint (which needs S3
    //       + operator anchor keys) the prune only needs the Postgres
    //       pool — the `jwt_replay_seen` table lives in the same
    //       database. The handler is always registered (like
    //       cron-rescan-tick) and
    //       `/api/v1/admin/tasks/replay-seen-prune` is always live.
    //
    //       Concurrency = 1 — a single `DELETE … WHERE expires_at <
    //       now()` per tick; two concurrent ticks would only contend on
    //       the same already-expired rows for no benefit. Single-active
    //       per worker replica matches the other cleanup/cron tasks; the
    //       external CronJob uses `concurrencyPolicy: Forbid` as the
    //       first layer.
    //
    //       The handler degrades SAFE on a prune failure: a missed prune
    //       only grows the table — the seen-set never forgets a recorded
    //       replay within TTL — so the handler returns
    //       `Failed { retry: true }` (warn!, retried next tick), never a
    //       hard worker failure.
    // -----------------------------------------------------------------
    let replay_seen_prune: Arc<dyn ReplaySeenPrunePort> =
        Arc::new(PgReplayGuardRepository::new(pool.clone()));
    dispatcher.register(
        Arc::new(ReplaySeenPruneHandler::new(replay_seen_prune)),
        1, // single-active — see the call-site rationale.
    );
    tracing::info!(
        "ReplaySeenPruneHandler registered (single-active per worker replica) \
         — jwt_replay_seen TTL cleanup wired (default-ENABLED CronJob)"
    );

    // -----------------------------------------------------------------
    // Register the ScannerRegistryPruneHandler (worker-registry
    // housekeeping). Reuses the same `scanner_registry` handle the
    // heartbeat task holds — the prune is a single
    // `DELETE … WHERE last_heartbeat < now() - 7d` per tick. Always
    // registered (only needs the Postgres pool); concurrency = 1 (two
    // concurrent ticks would contend on the same stale rows for no
    // benefit). Degrades SAFE: a missed prune only grows the table —
    // liveness flags are recomputed from `last_heartbeat` on every read,
    // independent of pruning — so `Failed { retry: true }`, never a hard
    // worker failure.
    // -----------------------------------------------------------------
    dispatcher.register(
        Arc::new(ScannerRegistryPruneHandler::new(scanner_registry.clone())),
        1, // single-active — see the call-site rationale.
    );
    tracing::info!(
        "ScannerRegistryPruneHandler registered (single-active per worker replica) \
         — scanner_registry stale-row cleanup wired (default-ENABLED CronJob)"
    );

    // -----------------------------------------------------------------
    // Run the refcount-reconcile boot sweep and decide the purge gate.
    // Kept ahead of the retention block (rather than inside it) so the
    // verdict — not just the boolean the gate reads — is in scope for
    // `WorkerContext`: the heartbeat loop re-asserts a CLOSED gate for
    // as long as the process holds it, which is the only signal an
    // operator has when the worker `/metrics` listener is off.
    // -----------------------------------------------------------------
    let reconcile_gate_state = run_boot_reconcile_sweep(cfg, &pool).await;

    // -----------------------------------------------------------------
    // Register the three retention TaskHandlers +
    // in-process RefcountReconcileGate + optional hort_retention_role
    // pool (ADR 0020). Registered unconditionally: a handler whose
    // Helm CronJob is `enabled:false` is simply never invoked —
    // the volume control is Helm, not composition.
    //
    //       Concurrency = 1 for all three: destructive sweeps, single-
    //       active per worker replica. k8s `concurrencyPolicy: Forbid`
    //       is layer 1, this semaphore is layer 2.
    // -----------------------------------------------------------------
    {
        use hort_adapters_postgres::purge_gc::PgPurgeGcPort;
        use hort_adapters_postgres::retention_candidate_reader::PgRetentionCandidateReader;
        use hort_adapters_postgres::retention_policy_projection_repo::PgRetentionPolicyProjectionRepository;
        use hort_adapters_postgres::retention_preview::PgRetentionPreview;
        use hort_adapters_postgres::retention_scan_reader::PgRetentionScanReader;
        use hort_adapters_postgres::terminal_stream_reader::PgTerminalStreamReader;
        use hort_app::use_cases::eventstore_retention_use_case::{
            canonical_retention_rules, EventStoreRetentionUseCase, StreamRetentionModeRef,
        };
        use hort_app::use_cases::purge_use_case::{PurgeUseCase, RefcountReconcileGate};
        use hort_app::use_cases::retention_use_case::RetentionUseCase;
        use hort_domain::ports::purge_gc::PurgeGcPort;
        use hort_domain::ports::retention_candidate_reader::RetentionCandidateReader;
        use hort_domain::ports::retention_policy_projection_repository::RetentionPolicyProjectionRepository;
        use hort_domain::ports::retention_preview::RetentionPreview;
        use hort_domain::ports::retention_scan_reader::RetentionScanReader;
        use hort_domain::ports::terminal_stream_reader::TerminalStreamReader;

        // -- In-process gate over the hoisted boot verdict -------------
        struct InProcessReconcileGate(bool);
        impl RefcountReconcileGate for InProcessReconcileGate {
            fn is_converged(&self) -> bool {
                self.0
            }
        }
        let reconcile_gate: Arc<dyn RefcountReconcileGate> =
            Arc::new(InProcessReconcileGate(reconcile_gate_state.is_open()));

        // -- RetentionEvaluateHandler ---------------------------------
        let retention_policy_projections: Arc<dyn RetentionPolicyProjectionRepository> =
            Arc::new(PgRetentionPolicyProjectionRepository::new(pool.clone()));
        let retention_candidates: Arc<dyn RetentionCandidateReader> =
            Arc::new(PgRetentionCandidateReader::new(pool.clone()));
        let retention_scan_reader: Arc<dyn RetentionScanReader> =
            Arc::new(PgRetentionScanReader::new(pool.clone()));
        let retention_preview: Arc<dyn RetentionPreview> =
            Arc::new(PgRetentionPreview::new(pool.clone()));
        let retention_uc = Arc::new(RetentionUseCase::new(
            event_publisher.clone(),
            retention_scan_reader,
        ));
        dispatcher.register(
            Arc::new(RetentionEvaluateHandler::new(
                retention_policy_projections,
                retention_candidates,
                retention_uc,
                retention_preview,
                storage.clone(),
                jobs.clone(),
            )),
            1,
        );

        // -- RetentionPurgeHandler (reconcile gate injected) ----------
        let purge_gc: Arc<dyn PurgeGcPort> =
            Arc::new(PgPurgeGcPort::new(pool.clone(), pg_event_store.clone()));
        let purge_uc = Arc::new(PurgeUseCase::new(purge_gc, storage.clone(), reconcile_gate));
        dispatcher.register(Arc::new(RetentionPurgeHandler::new(purge_uc)), 1);

        // -- EventStoreArchiveHandler (hort_retention_role pool) ---------
        // When HORT_RETENTION_DATABASE_URL is set, build a second pool
        // connected as hort_retention_role (the DELETE-capable role) and
        // route the archive use case's EventStorePublisher over it so
        // delete_stream can actually remove sealed rows.
        // When unset: use the hort_app_role event_publisher — every
        // delete_stream fails fail-safe via the still-active
        // events_immutable trigger (seal-tombstone-first transaction
        // rolls back, zero rows removed; one fewer branch).
        let archive_publisher: Arc<EventStorePublisher> =
            if let Some(retention_dsn) = cfg.retention_database_url.as_deref() {
                // This pool actually runs `seal_and_remove`'s DELETE as
                // `hort_retention_role`.
                // The `lock_timeout` backstop (ADR 0020) is most
                // load-bearing here (the unset branch fails fail-safe
                // on the trigger before any row-lock wait), so apply
                // the same bound the main pool carries.
                let retention_pool = apply_lock_timeout(
                    PgPoolOptions::new().acquire_timeout(Duration::from_secs(10)),
                    cfg.lock_timeout_ms,
                )
                .connect_with(pg_identity::connect_options(retention_dsn)?)
                .await
                .context("connecting to HORT_RETENTION_DATABASE_URL (hort_retention_role)")?;
                let retention_event_store: Arc<dyn EventStore> = Arc::new(
                    PgEventStore::new(retention_pool)
                        .await
                        .context("constructing hort_retention_role event store")?,
                );
                tracing::info!(
                    "HORT_RETENTION_DATABASE_URL set — \
                     EventStoreArchiveHandler uses the hort_retention_role pool \
                     (delete_stream can remove sealed rows)"
                );
                Arc::new(EventStorePublisher::without_broadcast(
                    retention_event_store,
                ))
            } else {
                tracing::info!(
                    "HORT_RETENTION_DATABASE_URL unset — \
                     EventStoreArchiveHandler uses the hort_app_role pool; \
                     every delete_stream fails fail-safe via the \
                     events_immutable trigger (zero rows removed)"
                );
                event_publisher.clone()
            };
        let terminal_reader: Arc<dyn TerminalStreamReader> =
            Arc::new(PgTerminalStreamReader::new(pool.clone()));
        // The retention floors resolved in WorkerConfig (same env vars +
        // MIN clamps as hort-server) fed positionally into the canonical
        // builder (AuthAttempts, Artifact, DownloadAudit, TokenUse). The
        // other artifact-lifecycle categories share the artifact_lifecycle
        // floor; RetentionPolicy streams are unregistered (skipped) in
        // v1 — low-volume policy audit, never sealed.
        let floors = &cfg.audit_retention_floors;
        let rules = canonical_retention_rules(
            chrono_duration(floors.authentication),
            chrono_duration(floors.artifact_lifecycle),
            chrono_duration(floors.artifact_downloaded),
            chrono_duration(floors.api_token_used),
        );
        // `RetentionStreamMode::Archive` cannot reach here: config
        // parsing refuses `HORT_RETENTION_STREAM_MODE=archive` while the
        // cold-storage writer is deferred post-v1 (the archive path would
        // delete the stream and report it archived). The arm is kept so
        // the mapping does not have to be reconstructed with the writer;
        // it is unreachable in a shipped deployment, not dead by
        // accident.
        let mode = match &cfg.retention_stream_mode {
            crate::config::RetentionStreamMode::Delete => StreamRetentionModeRef::Delete,
            crate::config::RetentionStreamMode::Archive { target_prefix } => {
                StreamRetentionModeRef::Archive {
                    target_prefix: target_prefix.clone(),
                }
            }
        };
        let archive_uc = Arc::new(EventStoreRetentionUseCase::new(
            terminal_reader,
            archive_publisher,
            rules,
            mode,
        ));
        dispatcher.register(
            Arc::new(EventStoreArchiveHandler::new(archive_uc, checkpoint_hook)),
            1,
        );

        tracing::info!(
            "retention-evaluate / retention-purge / \
             eventstore-archive handlers registered (single-active; \
             Helm enabled:false is the volume control)"
        );
    }

    // -----------------------------------------------------------------
    // Register the ProvenanceVerifyHandler (kind `provenance-verify`),
    // gated on the load-bearing `worker.provenance.cosign.enabled`
    // flag (ADR 0027).
    //
    //          The flag is the enabling gate, NOT a probe. When off:
    //          no `ProvenancePort` is constructed, the handler is NOT
    //          registered, and `provenance-verify` jobs sit unclaimed
    //          (a `Required` artifact stays `Pending` → never timer-
    //          releases — fail-closed).
    //
    //          The port's `health_check()` runs at startup; failure ⇒
    //          worker exits non-zero. The check verifies the cached
    //          trust root is loaded + fresh — it does NOT probe live
    //          Rekor/Fulcio (the verify path is offline).
    //
    //          Concurrency = 1 — single-active per worker replica.
    //
    // The orchestration use case also takes `UpstreamProxy` +
    // `UpstreamResolver` for the proxy referrer-fetch arm. The resolver
    // is built empty, primed at boot from
    // `RepositoryUpstreamMappingRepository::list_all`, and kept fresh by
    // a background refresh task — `list_all` every
    // `HORT_UPSTREAM_RESOLVER_REFRESH_SECS` (default 60s, floor 5s) →
    // `reload`. With a primed resolver the proxy referrer-fetch arm fires
    // for proxy-scoped repos; hosted-repo provenance is unaffected.
    //
    // This ONE instance serves every worker consumer that needs it — the
    // scan orchestrator's composite-scan constituent acquisition (step
    // 8.bis, where it is constructed, because that use case takes it), the
    // provenance orchestrator below and the eager index-child ingest handler
    // registered just after it. A second instance would carry a second
    // refresh clock, so the three could disagree about which upstream serves
    // a name for up to a refresh interval.
    //
    // Boot-prime from the same mapping repo the prefetch path uses. A
    // prime failure is logged but does NOT abort boot — an operator with
    // no upstream mappings configured (or a transient DB hiccup) sees an
    // empty resolver, which is correct for the hosted-only deployment
    // shape; the background refresh task re-primes on its next tick.
    match upstream_mappings_for_provenance.list_all().await {
        Ok(snapshot) => {
            let n = caching_resolver.reload(snapshot);
            tracing::info!(
                mappings_loaded = n,
                "worker upstream resolver primed from initial snapshot"
            );
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "worker upstream resolver initial prime failed; \
                 cache stays empty until next refresh tick"
            );
        }
    }
    // Background refresh task — mirrors `hort-server::cli::serve`'s
    // resolver-refresh loop: poll `list_all` on the interval and swap the
    // snapshot atomically. Same env var + default + floor as the server
    // (`HORT_UPSTREAM_RESOLVER_REFRESH_SECS`). The
    // worker composition does not own the process `CancellationToken` (it
    // is created in `main.rs` after composition), so this is a detached
    // loop dropped when the runtime shuts down on process exit — a
    // stateless cache refresh has no cleanup obligation, unlike the
    // dispatcher / heartbeat loops which carry shutdown tokens.
    {
        let resolver = caching_resolver.clone();
        let mappings = upstream_mappings_for_provenance.clone();
        let interval = worker_resolver_refresh_interval();
        tracing::info!(
            interval_secs = interval.as_secs(),
            "worker upstream resolver refresh task enabled"
        );
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                match mappings.list_all().await {
                    Ok(snapshot) => {
                        let n = resolver.reload(snapshot);
                        tracing::debug!(
                            mappings_loaded = n,
                            "worker upstream resolver snapshot refreshed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "worker upstream resolver refresh failed; previous snapshot retained"
                        );
                    }
                }
            }
        });
    }
    // -----------------------------------------------------------------
    // Register the OciIndexChildIngestHandler (kind
    // `oci-index-child-ingest`). Registered HERE, after the boot-primed +
    // background-refreshed `CachingResolver` above, so the handler resolves a
    // child through the SAME resolver instance the rest of the worker uses
    // rather than a second one with its own refresh clock. Its other
    // dependency — `ingest_use_case`, for `ingest_verified` — is carried down
    // from the leaf-prefetch block as `ingest_use_case_for_index_child`.
    //
    // Resolution is by the row's CLIENT-FACING requested name, which is what
    // makes an eager child ingest fetch through exactly the mapping a lazy
    // client pull of that child would use: the longest matching prefix, on a
    // multi-upstream proxy whose mappings may all be prefix-scoped.
    //
    // One claimed row = one child manifest an OCI image index declared.
    // The handler performs, up front, the verified upstream pull a later
    // lazy client GET would have performed, so a multi-arch image's index
    // quarantine window and its children's windows run concurrently
    // instead of back to back. It shortens no window — the anchor still
    // comes from `first_seen_for_checksum` (ADR 0054).
    //
    // Its own `HttpUpstreamProxy`, NOT a clone of the prefetch or
    // provenance instance: `format_label` is the metric label fired on
    // every outbound fetch, and cloning one subsystem's proxy into another
    // mis-attributes its `hort_upstream_fetch_*` series (see
    // docs/metrics-catalog.md — the worker's subsystem-labelled instances).
    //
    // Concurrency = 1 — single-active per worker replica, matching every
    // other handler in this file. The per-row dedupe key already
    // single-flights a given (repository, child digest), so raising
    // concurrency buys parallelism only across distinct children, at the
    // cost of N concurrent upstream fetches from one replica.
    // -----------------------------------------------------------------
    let upstream_proxy_for_index_child: Arc<dyn UpstreamProxy> = {
        let cfg = hort_adapters_upstream_http::HttpUpstreamProxyConfig {
            extra_trust_anchors: extra_ca.cloned(),
            // Same upstream User-Agent as hort-server and the worker's other
            // outbound legs (HORT_UPSTREAM_USER_AGENT or the built-in
            // default), so a custom value applies uniformly.
            user_agent: hort_adapters_upstream_http::user_agent_from_env(),
            // Same deadline as every other upstream leg, resolved by the
            // shared adapter helper (`timeout_from_env`).
            timeout: hort_adapters_upstream_http::timeout_from_env()?,
            ..hort_adapters_upstream_http::HttpUpstreamProxyConfig::new("oci_index_child_ingest")
        };
        Arc::new(hort_adapters_upstream_http::HttpUpstreamProxy::new(
            cfg,
            secret_port.clone(),
        )?)
    };
    let oci_handler_for_index_child: Arc<dyn FormatHandler> = handlers
        .get("oci")
        .expect(
            "hort-worker composition: `oci` FormatHandler must be registered for \
             OciIndexChildIngestHandler (it re-derives the ingested child's OCI \
             membership edges)",
        )
        .clone();
    dispatcher.register(
        Arc::new(OciIndexChildIngestHandler::new(
            repositories.clone(),
            artifacts.clone(),
            upstream_proxy_for_index_child,
            caching_resolver.clone(),
            jobs.clone(),
            storage.clone(),
            oci_handler_for_index_child,
            ingest_use_case_for_index_child,
        )),
        1, // single-active — see rationale above
    );

    let upstream_resolver_for_provenance: Arc<dyn UpstreamResolver> = caching_resolver;
    register_provenance_verify(
        &mut dispatcher,
        cfg,
        artifacts.clone(),
        repositories.clone(),
        policy_projections.clone(),
        content_references.clone(),
        storage.clone(),
        lifecycle.clone(),
        event_publisher.clone(),
        upstream_proxy_for_provenance,
        upstream_resolver_for_provenance,
        // The provenance orchestrator asks the repo's handler one
        // question: is this artifact a provenance constituent (a row that
        // can never carry its own attestation)? Last consumer of the map,
        // so it takes ownership.
        handlers,
    )
    .await?;

    dispatcher.register(Arc::new(NoopTaskHandler), 16);

    let ctx = Arc::new(WorkerContext {
        orchestration,
        jobs,
        scanner_registry,
        worker_id: cfg.worker_id.clone(),
        scanners: healthy_names,
        config: cfg.clone(),
        pool,
        reconcile_gate: reconcile_gate_state,
    });

    Ok(BuildOutput { ctx, dispatcher })
}

// -----------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------

/// The Trivy adapter over `config` and `storage`, as the scan path's
/// registry holds it.
///
/// Pulled out of [`build_app_context`] so the wiring is unit-testable
/// without Postgres. Which rows the adapter produces a verdict for is its
/// own leaf crate's claim, so nothing about the formats is wired here.
pub(crate) fn trivy_adapter(
    config: TrivyConfig,
    storage: Arc<dyn StoragePort>,
) -> Arc<dyn ScannerPort> {
    Arc::new(TrivyAdapter::new(config, storage))
}

/// Apply the load-bearing scanner `enabled` flags BEFORE the `--version`
/// health probe.
///
/// Takes the `(enabled, adapter)` pairs in declared order and returns
/// only the flag-enabled adapters, preserving order. A flag-disabled
/// backend is dropped here so it is never health-probed and never
/// registered — the flag is the enabling gate, not the probe. This
/// closes the pre-release "cosmetic only" `enabled` flag footgun (the
/// probe used to be the real gate, so `enabled: false` did not reliably
/// disable a backend whose binary was present).
///
/// Pure (no I/O, no probe) so the flag-gates-registration invariant is
/// unit-testable without a live Postgres connection or a real Trivy /
/// osv-scanner binary on PATH (see the `select_enabled_scanners_*`
/// tests).
pub(crate) fn select_enabled_scanners(
    pairs: &[(bool, Arc<dyn ScannerPort>)],
) -> Vec<Arc<dyn ScannerPort>> {
    pairs
        .iter()
        .filter(|(enabled, _)| *enabled)
        .map(|(_, adapter)| adapter.clone())
        .collect()
}

/// The boot-time refcount-reconcile verdict the `RetentionPurgeHandler`
/// start-gate is derived from, carried on [`WorkerContext`] so the
/// heartbeat loop can re-assert a CLOSED gate for as long as this
/// process holds one.
///
/// # Why the verdict outlives the boot log line
///
/// The gate is decided once, at boot, and never re-decided: a closed
/// gate holds for the life of the pod. A single boot log line therefore
/// records the decision at the instant it is made and then scrolls out
/// of every retention window, while the condition it describes is still
/// live — and the condition is "destructive storage reclamation is
/// refused", which an operator has to be able to find *while it
/// persists*. Keeping the verdict (and its reason) addressable is what
/// lets the 60-second heartbeat tick restate it; see
/// `heartbeat::reassert_reconcile_gate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileGateState {
    /// The boot sweep converged, or the operator opted out of it on an
    /// upgrade install with authoritative state. `PurgeUseCase` may
    /// run.
    Open,
    /// The boot sweep did not converge. `PurgeUseCase` refuses every
    /// invocation until this process is replaced by one whose sweep
    /// converges. `reason` is the operator-facing summary of what held
    /// it closed, restated on every heartbeat tick.
    Closed {
        /// Why the gate is closed, phrased for the operator who is
        /// asking why nothing is being purged.
        reason: String,
    },
}

impl ReconcileGateState {
    /// `true` iff the purge start-gate is satisfied.
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Open)
    }
}

/// Run the refcount-reconcile boot sweep (or honour the operator's
/// opt-out) and return the purge start-gate verdict.
///
/// Mirrors `hort-server`'s `serve.rs` boot sweep — the adapter is
/// constructed inline from the pool, a one-shot boot step with no
/// serving-path coupling. Unlike `serve.rs` this one also *decides*,
/// because only the worker hosts the `RetentionPurgeHandler`.
///
/// Boot never aborts on this path: a drifted projection is a hold on
/// destructive GC, not a reason to refuse service.
async fn run_boot_reconcile_sweep(cfg: &WorkerConfig, pool: &PgPool) -> ReconcileGateState {
    use hort_adapters_postgres::refcount_reconcile::PgRefcountReconcile;
    use hort_app::use_cases::refcount_reconcile_use_case::RefcountReconcileUseCase;
    use hort_domain::ports::refcount_reconcile::RefcountReconcilePort;

    if !cfg.refcount_reconcile_on_startup {
        tracing::info!(
            "refcount-reconcile boot sweep skipped \
             (HORT_REFCOUNT_RECONCILE_ON_STARTUP=false — upgrade-install \
             opt-out; projection assumed authoritative — gate OPEN)"
        );
        return ReconcileGateState::Open;
    }

    tracing::info!("refcount-reconcile boot sweep starting (ADR 0020)");
    let port: Arc<dyn RefcountReconcilePort> = Arc::new(PgRefcountReconcile::new(pool.clone()));
    let outcome = RefcountReconcileUseCase::new(port).sweep_drift().await;
    reconcile_gate_verdict(&outcome)
}

/// Map a boot sweep's outcome onto the purge start-gate verdict, and log
/// it.
///
/// Three outcomes, **two** postures:
///
/// - converged (`Ok`, zero errors) → gate OPEN;
/// - **incomplete** (`Ok`, `errors > 0`) → gate CLOSED;
/// - failed (`Err`) → gate CLOSED.
///
/// The incomplete case shares the failed case's posture rather than
/// inventing a third: the purge refuses and retries, and boot does not
/// abort. `sweep_drift` returns `Ok` after skipping a repository it
/// could not scan or a repair it could not apply, so `Ok` alone says
/// only that the pass ran to the end — a `primary_content` edge that
/// should exist may still be missing in the part it skipped. Opening
/// the gate on that lets the GC walk read the projection as
/// authoritative: the artifact whose edge is missing contributes
/// nothing to its hash's cross-`kind` count, so purging a retired
/// sibling that shares the hash drives the count to zero and deletes a
/// live artifact's bytes.
///
/// Split out from [`run_boot_reconcile_sweep`] so the verdict — the part
/// that has to be right — is exercised without a Postgres pool.
fn reconcile_gate_verdict(
    outcome: &hort_app::error::AppResult<
        hort_app::use_cases::refcount_reconcile_use_case::ReconcileSummary,
    >,
) -> ReconcileGateState {
    match outcome {
        Ok(summary) if summary.converged() => {
            tracing::info!(
                repos_swept = summary.repos_swept,
                drift_repaired = summary.drift_repaired,
                errors = summary.errors,
                "refcount-reconcile boot sweep converged — \
                 RetentionPurgeHandler gate OPEN"
            );
            ReconcileGateState::Open
        }
        // Partial failure. Same fail-safe posture as a whole-sweep
        // failure below; the log line must not claim the convergence
        // that did not happen.
        Ok(summary) => {
            let reason = format!(
                "the boot sweep recorded {} repository-scan/repair failure(s) \
                 across {} repositories, so the content_references refcount \
                 projection may still be missing edges",
                summary.errors, summary.repos_swept
            );
            tracing::warn!(
                repos_swept = summary.repos_swept,
                drift_repaired = summary.drift_repaired,
                errors = summary.errors,
                "refcount-reconcile boot sweep INCOMPLETE (did NOT converge) — \
                 RetentionPurgeHandler gate CLOSED (purge refuses + retries; \
                 not a boot failure)"
            );
            ReconcileGateState::Closed { reason }
        }
        // Fail-safe: the gate stays closed; the purge handler refuses +
        // retries next invocation. Boot does NOT abort (the projection
        // is eventually authoritative; the next worker boot retries).
        Err(e) => {
            tracing::warn!(
                error = %e,
                "refcount-reconcile boot sweep FAILED — \
                 RetentionPurgeHandler gate CLOSED (purge refuses + \
                 retries; not a boot failure)"
            );
            ReconcileGateState::Closed {
                reason: format!("the boot sweep failed outright: {e}"),
            }
        }
    }
}

/// A configured scanner backend's binary did not answer its startup
/// health probe.
///
/// Carried as a typed error in the [`build_app_context`] failure chain
/// because the remediation differs in kind from every other boot
/// failure. A pool that will not connect, a schema behind the binary, a
/// Redis that is down: those are environment or rollout faults, usually
/// transient, and the operator's move is to fix the environment and let
/// the pod restart. A missing scanner binary is an **image** fault — the
/// runtime image was built without it, or `HORT_SCANNER_TRIVY_BIN` /
/// `HORT_SCANNER_OSV_BIN` point at a path that does not exist — and no
/// number of restarts changes it.
///
/// Either way the worker refuses to boot; the distinction is for the
/// caller that has to say *why*. Downcast for it:
///
/// ```ignore
/// match build_app_context(&cfg, None, None).await {
///     Ok(out) => out,
///     Err(e) if e.downcast_ref::<ScannerUnavailable>().is_some() => { /* image fault */ }
///     Err(e) => return Err(e),
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[error(
    "scanner backend {backend:?} failed its health check: {reason}. \
     Refusing to start — verify the binary is on PATH or set \
     HORT_SCANNER_TRIVY_BIN / HORT_SCANNER_OSV_BIN to a discoverable \
     binary, or rebuild the runtime image with the missing binary \
     included."
)]
pub struct ScannerUnavailable {
    /// The backend's `ScannerPort::name()` — `"trivy"`, `"osv"`, ….
    pub backend: String,
    /// The health probe's own error, rendered.
    pub reason: String,
}

/// Probe every configured scanner backend's `health_check` and refuse
/// to start if ANY backend fails. Returns the ordered list of healthy
/// backend names.
///
/// Probe every configured scanner backend's `health_check` and refuse
/// to start if ANY backend fails. "Failure means the backend is not
/// deployable; the worker logs and exits non-zero." The previous
/// implementation only failed when every backend was missing, hiding
/// silently misconfigured runtime images (an operator who accidentally
/// dropped the `osv-scanner` binary from the image would not learn until
/// a `ScanPolicy.scan_backends=["osv"]` job was claimed and failed).
/// Strict fail-fast surfaces the misconfig at pod-boot time.
pub(crate) async fn health_check_all_or_fail(
    scanners: &[Arc<dyn ScannerPort>],
) -> anyhow::Result<Vec<String>> {
    let mut healthy_names = Vec::with_capacity(scanners.len());
    for s in scanners {
        let name = s.name().to_string();
        match s.health_check().await {
            Ok(()) => {
                tracing::info!(scanner = %name, "scanner health check OK");
                healthy_names.push(name);
            }
            Err(e) => {
                tracing::error!(
                    scanner = %name,
                    error = %e,
                    "scanner backend failed its health check; refusing to start"
                );
                return Err(anyhow!(ScannerUnavailable {
                    backend: name,
                    reason: e.to_string(),
                }));
            }
        }
    }
    Ok(healthy_names)
}

/// Wire the cosign/Sigstore `ProvenanceVerifyHandler` into the dispatcher,
/// gated on the load-bearing `worker.provenance.cosign.enabled`
/// (`HORT_PROVENANCE_COSIGN_ENABLED`). See ADR 0027.
///
/// When the flag is **off** (the default): logs an `info!`, registers
/// nothing, returns `Ok(())`. Provenance verification is fully inert —
/// `provenance-verify` jobs sit unclaimed; a `Required`-mode artifact
/// stays `Pending` (fail-closed). The flag is the enabling gate, not a
/// probe.
///
/// When the flag is **on**:
/// 1. Resolves the **pinned** `trusted_root.json` path
///    (`HORT_PROVENANCE_TRUSTED_ROOT_FILE`). A missing/unset/unreadable
///    path is a **hard boot error** (`Err`). Trust-root provisioning uses
///    a pinned file with **NO live fetch**: bytes are loaded from disk via
///    `CachedTrustRoot::from_trusted_root_json`. The trust root rotates
///    via Hort releases (ADR 0010 — no live TUF client on the verify
///    path). The adapter's `refresh_trusted_root_json` live-refresh
///    method is deliberately **unreferenced** by this composition.
/// 2. Asserts the root is usable for both halves of the offline check —
///    a non-empty Rekor key map, and a root an offline verifier can
///    actually be built from — because a root that fails either one
///    holds every artifact in the scope on *our* provisioning rather
///    than rejecting any, which is a silent stall. Then constructs the
///    `SigstoreProvenanceAdapter` as the single
///    `Arc<dyn ProvenancePort>`.
/// 3. Runs the port's `health_check()` — failure ⇒ `Err`. The check
///    verifies the cached trust root is loaded + within its refresh
///    window; it does NOT probe live Rekor/Fulcio (offline verify path).
/// 4. Builds the `ProvenanceOrchestrationUseCase` and registers the
///    `ProvenanceVerifyHandler` (single-active, concurrency = 1).
#[allow(clippy::too_many_arguments)]
async fn register_provenance_verify(
    dispatcher: &mut TaskDispatcher,
    cfg: &WorkerConfig,
    artifacts: Arc<dyn ArtifactRepository>,
    repositories: Arc<dyn RepositoryRepository>,
    policy_projections: Arc<dyn PolicyProjectionRepository>,
    content_references: Arc<dyn ContentReferenceIndex>,
    storage: Arc<dyn StoragePort>,
    lifecycle: Arc<dyn ArtifactLifecyclePort>,
    event_publisher: Arc<EventStorePublisher>,
    // The two orchestration deps for the proxy referrer-fetch arm.
    // `upstream_proxy` reuses the prefetch adapter; `upstream_resolver`
    // decides whether a repo is a proxy scope.
    upstream_proxy: Arc<dyn UpstreamProxy>,
    upstream_resolver: Arc<dyn UpstreamResolver>,
    // Format dispatch, for `FormatHandler::is_provenance_constituent`.
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> anyhow::Result<()> {
    let keyed_keys_file = cfg.provenance_cosign_public_keys_file.clone();
    if !cfg.provenance_cosign_enabled && keyed_keys_file.is_none() {
        tracing::info!(
            "ProvenanceVerifyHandler not registered: neither HORT_PROVENANCE_COSIGN_ENABLED \
             (keyless cosign) nor HORT_PROVENANCE_COSIGN_PUBLIC_KEYS_FILE (keyed cosign-key) is \
             set (worker.provenance.cosign.{{enabled,publicKeysFile}}). Provenance verification is \
             inert — provenance-verify jobs dispatch to no handler. A repository policy with \
             provenance_mode: required on a verifiable format then leaves artifacts Pending \
             (fail-closed); enable a backend to activate enforcement."
        );
        return Ok(());
    }

    let mut provenance_ports: Vec<Arc<dyn ProvenancePort>> = Vec::new();

    // ---- Keyless cosign (Sigstore v0.3 bundle) — ADR 0027 ----
    if cfg.provenance_cosign_enabled {
        // The pinned trust-root path is REQUIRED. A missing / unset /
        // unreadable path is a hard boot failure.
        let trusted_root_path = cfg.provenance_trusted_root_file.as_ref().ok_or_else(|| {
            anyhow!(
                "HORT_PROVENANCE_COSIGN_ENABLED is true but HORT_PROVENANCE_TRUSTED_ROOT_FILE is \
                 unset (worker.provenance.cosign.trustedRootFile). The cosign verifier loads a \
                 PINNED Sigstore trusted_root.json (no live fetch); set the path to the mounted \
                 trust-root file and rotate it through the image/release pipeline."
            )
        })?;
        let trusted_root_bytes = std::fs::read(trusted_root_path).map_err(|e| {
            anyhow!(
                "failed to read the pinned Sigstore trust root at {}: {e}. \
                 Provision worker.provenance.cosign.trustedRootFile (a mounted trusted_root.json) \
                 before enabling the cosign verifier.",
                trusted_root_path.display()
            )
        })?;
        let cached_trust_root =
            hort_adapters_provenance_sigstore::CachedTrustRoot::from_trusted_root_json(
                &trusted_root_bytes,
            )
            .map_err(|e| {
                anyhow!(
                    "the pinned Sigstore trust root at {} did not parse as a trusted_root.json: {e}",
                    trusted_root_path.display()
                )
            })?;

        // Fail-closed boot assertion (ADR 0027): the verify path
        // cryptographically verifies the Rekor Merkle inclusion proof +
        // checkpoint signature against the trust root's Rekor public key. A
        // trust root with no (time-valid) Rekor key can verify NO bundle, and
        // a key we failed to provision is a fault on our side rather than a
        // finding about anyone's artifact — so every artifact in the scope
        // would be held indefinitely, a scope-wide stall with nothing
        // terminal to point at. Catch the misprovisioned root here at boot
        // instead.
        let rekor_keys = cached_trust_root.rekor_keys().map_err(|e| {
            anyhow!(
                "the pinned Sigstore trust root at {} could not be read for its Rekor keys: {e}",
                trusted_root_path.display()
            )
        })?;
        if rekor_keys.is_empty() {
            return Err(anyhow!(
                "the pinned Sigstore trust root at {} carries no Rekor public key (empty/expired \
                 `tlogs`). Provenance verification now requires a Rekor key to verify the Merkle \
                 inclusion proof + checkpoint signature (ADR 0027); without one no bundle can be \
                 verified and every artifact in the scope would be held indefinitely. Provision a \
                 current trusted_root.json with a valid Rekor key (rotated via the Hort \
                 image/release pipeline).",
                trusted_root_path.display()
            ));
        }

        // The symmetric assertion on the Fulcio half (ADR 0027 §8). A root
        // carrying no Fulcio certs / CTFE keys parses cleanly and then
        // fails at `Verifier::new`, which the verify path calls per
        // bundle — so every well-formed bundle in the scope is held on our
        // own provisioning (`Indeterminate{TrustRootUnusable}`: the
        // publisher's chain is never examined, so there is nothing to
        // condemn). The two halves make the same scope-wide stall out of
        // the same class of fault, and a stall with no terminal state and
        // no event to point at is harder to notice than the wave of
        // rejections it replaced — which makes failing fast here more
        // necessary, not less. Probes `Verifier::new` itself rather than
        // counting certificates, so it cannot drift from what the verify
        // path requires.
        cached_trust_root.ensure_builds_verifier().map_err(|e| {
            anyhow!(
                "the pinned Sigstore trust root at {} cannot build an offline verifier \
                 (no Fulcio certs / CTFE keys?): {e}. Without one, no bundle's certificate \
                 chain can be checked at all and every artifact in the scope would be held \
                 indefinitely — nothing about those artifacts would be wrong, and nothing \
                 would be terminal to point at. Provision a current trusted_root.json \
                 (rotated via the Hort image/release pipeline).",
                trusted_root_path.display()
            )
        })?;

        let port: Arc<dyn ProvenancePort> = Arc::new(
            hort_adapters_provenance_sigstore::SigstoreProvenanceAdapter::new(cached_trust_root),
        );
        port.health_check().await.map_err(|e| {
            anyhow!(
                "cosign provenance verifier {:?} failed its startup health check: {e}. \
                 The pinned trust root is missing or stale (outside its refresh window). \
                 Refusing to start — provision a current trusted_root.json (rotated via the \
                 Hort image/release pipeline).",
                port.name()
            )
        })?;
        tracing::info!(
            backend = %port.name(),
            trusted_root_path = %trusted_root_path.display(),
            "cosign provenance verifier health check OK (pinned trust root loaded + fresh)"
        );
        provenance_ports.push(port);
    }

    // ---- Keyed cosign (pinned public key, simplesigning) — ADR 0039 ----
    if let Some(keys_path) = keyed_keys_file.as_ref() {
        let pem_blob = std::fs::read_to_string(keys_path).map_err(|e| {
            anyhow!(
                "failed to read the pinned cosign public-key file at {}: {e}. Provision \
                 worker.provenance.cosign.publicKeysFile (a mounted file of one or more PEM \
                 `-----BEGIN PUBLIC KEY-----` blocks) before enabling the keyed backend.",
                keys_path.display()
            )
        })?;
        let pems = split_pem_public_keys(&pem_blob);
        if pems.is_empty() {
            return Err(anyhow!(
                "the cosign public-key file at {} contains no PEM `-----BEGIN PUBLIC KEY-----` \
                 block. Provision at least one ECDSA P-256 public key (cosign `cosign.pub`).",
                keys_path.display()
            ));
        }
        let verifier = hort_adapters_provenance_cosign_key::CosignKeyVerifier::from_pem_keys(&pems)
            .map_err(|e| {
                anyhow!(
                    "a pinned cosign public key in {} failed to parse: {e}",
                    keys_path.display()
                )
            })?;
        let key_count = verifier.key_count();
        let port: Arc<dyn ProvenancePort> = Arc::new(verifier);
        port.health_check().await.map_err(|e| {
            anyhow!(
                "keyed cosign verifier {:?} failed its startup health check: {e}",
                port.name()
            )
        })?;
        tracing::info!(
            backend = %port.name(),
            keys = key_count,
            "keyed cosign-key provenance verifier health check OK (pinned public-key set loaded)"
        );
        provenance_ports.push(port);
    }

    let orchestration = Arc::new(ProvenanceOrchestrationUseCase::new(
        artifacts,
        repositories,
        policy_projections,
        content_references,
        storage,
        lifecycle,
        event_publisher,
        provenance_ports,
        upstream_proxy,
        upstream_resolver,
        format_handlers,
    ));
    dispatcher.register(
        Arc::new(ProvenanceVerifyHandler::new(orchestration)),
        1, // single-active per worker replica — parallelism via replicas
    );
    tracing::info!(
        "ProvenanceVerifyHandler registered (single-active per worker replica) \
         — cosign / cosign-key OCI provenance verification is now wired"
    );
    Ok(())
}

/// Split a file of one-or-more concatenated PEM `-----BEGIN PUBLIC KEY-----`
/// blocks into individual PEM strings (ADR 0039 §3 — the keyed-cosign pinned
/// key *set*, for rotation overlap). Whitespace/comment content between blocks
/// is ignored; each returned string is a single trimmed PEM block.
fn split_pem_public_keys(blob: &str) -> Vec<String> {
    const END: &str = "-----END PUBLIC KEY-----";
    blob.split_inclusive(END)
        .map(str::trim)
        .filter(|chunk| chunk.contains("-----BEGIN PUBLIC KEY-----") && chunk.ends_with(END))
        .map(str::to_string)
        .collect()
}

/// The worker's upstream-resolver refresh interval.
///
/// Mirrors `hort-server`'s `HORT_UPSTREAM_RESOLVER_REFRESH_SECS`:
/// same env var, same 60s default, same 5s floor. The worker
/// `WorkerConfig` does not carry a typed slot for this
/// (no other worker code path consumes it), so the composition reads it
/// directly — the same env-var-read-in-composition shape the worker
/// already uses for `HORT_SECRETS_FILE_ROOT` / the `HORT_SCANNER_*` size
/// knobs. An unset/invalid/below-floor value collapses to the default,
/// so a misconfigured value degrades to the safe interval rather than a
/// boot failure (the server rejects below-floor at config parse; the
/// worker's lighter-weight read clamps instead — the refresh interval is
/// a freshness knob, not a security boundary, so clamping is benign).
fn worker_resolver_refresh_interval() -> Duration {
    const DEFAULT_SECS: u64 = 60;
    const FLOOR_SECS: u64 = 5;
    let secs = std::env::var("HORT_UPSTREAM_RESOLVER_REFRESH_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s >= FLOOR_SECS)
        .unwrap_or(DEFAULT_SECS);
    Duration::from_secs(secs)
}

/// Apply the defense-in-depth Postgres `lock_timeout` (in ms) to a
/// worker pool builder via `.after_connect` (ADR 0020).
///
/// `seal_and_remove`'s chained `StreamSealed` append has *no internal
/// wait bound*, safe only under the single-flight precondition.
/// This connection-level `lock_timeout` is the backstop: if single-flight
/// is violated, a contended-slot wait degrades to a fail-safe
/// (`Err` → `errors += 1` → retry next sweep) rather than an unbounded
/// sweep stall.
///
/// `lock_timeout`, **not** `statement_timeout` — deliberate: it bounds
/// only lock-acquisition wait, so it fires on the pathological "blocked
/// on a peer's uncommitted unique slot" case and never aborts a
/// legitimately slow large-stream `DELETE`.
///
/// `ms == 0` → the backstop is disabled (Postgres default); the
/// builder is returned unchanged with no `after_connect` hook
/// registered. Otherwise the mirror of `serve.rs:257` exactly: a
/// per-connection `SET` failure is logged via `warn!` and surfaced as
/// `Err` so the operator sees the configured bound is not in force on
/// that connection. `ms: u64` is parsed from an env var by
/// `WorkerConfig::from_env`, not user input — interpolating it into
/// the `SET` string is safe (Postgres rejects bind params for `SET`).
fn apply_lock_timeout(pool_options: PgPoolOptions, ms: u64) -> PgPoolOptions {
    if ms == 0 {
        return pool_options;
    }
    pool_options.after_connect(move |conn, _meta| {
        Box::pin(async move {
            // `ms: u64` — safe to interpolate; see fn doc.
            let sql = format!("SET lock_timeout = '{ms}'");
            if let Err(err) = conn.execute(sqlx::AssertSqlSafe(sql)).await {
                tracing::warn!(
                    lock_timeout_ms = ms,
                    error = %err,
                    "failed to apply lock_timeout on new connection"
                );
                return Err(err);
            }
            Ok(())
        })
    })
}

/// `std::time::Duration` → `chrono::Duration` for
/// `canonical_retention_rules` (which takes `chrono::Duration`s). The
/// Worker config holds the retention floors as `std::time::Duration`
/// (env parsing); the canonical builder is `chrono`-typed. The day-count
/// floors are far below `i64::MAX` milliseconds, so the conversion is
/// lossless; a pathological overflow saturates rather than panics.
fn chrono_duration(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

fn build_storage(cfg: &StorageConfig) -> anyhow::Result<Arc<dyn StoragePort>> {
    match cfg {
        StorageConfig::Filesystem { root } => Ok(Arc::new(FilesystemStorage::new(root.clone()))),
        StorageConfig::S3 {
            bucket,
            region,
            endpoint,
            force_path_style,
            allow_http,
            access_key_id,
            secret_access_key,
        } => {
            let opts = S3StorageOpts {
                bucket,
                region,
                endpoint: endpoint.as_deref(),
                force_path_style: *force_path_style,
                allow_http: *allow_http,
                access_key: access_key_id,
                secret_key: secret_access_key,
                extra_trust_anchors: None,
                sse_mode: None,
            };
            let adapter = build_s3_storage(&opts).context("building S3 storage adapter")?;
            Ok(Arc::new(adapter))
        }
    }
}

/// Wire the `ServiceAccountRotationHandler` into the dispatcher when the
/// `KubernetesSecretWriter` adapter constructs successfully AND
/// `HORT_PUBLIC_REGISTRY_HOST` is set.
///
/// Failure modes (each surfaces as a `tracing::info!` and returns
/// without registering — the rest of the worker keeps booting):
/// - `try_in_cluster()` fails — no kube credentials / not in-cluster
///   AND no kubeconfig. The handler is not registered; admin POSTs
///   to `/api/v1/admin/tasks/service-account-rotation` get a 404
///   from the kind-dispatch table.
/// - `HORT_PUBLIC_REGISTRY_HOST` not set — the
///   `dockerconfigjson.auths` payload would have nowhere to point.
///   Refuse to register rather than write empty hosts.
async fn register_service_account_rotation(
    dispatcher: &mut TaskDispatcher,
    pool: &PgPool,
    event_store: &Arc<dyn EventStore>,
    cfg: &WorkerConfig,
) {
    let writer = match KubernetesSecretWriterImpl::try_in_cluster().await {
        Ok(w) => w,
        Err(err) => {
            tracing::info!(
                error = %err,
                "ServiceAccountRotationHandler not registered: kube::Client::try_default failed \
                 (no in-cluster auth and no kubeconfig); the worker is running on a non-k8s host",
            );
            return;
        }
    };
    let Some(registry_host) = cfg.public_registry_host.clone() else {
        tracing::info!(
            "ServiceAccountRotationHandler not registered: HORT_PUBLIC_REGISTRY_HOST is unset; \
             set it to the operator-facing registry hostname (e.g. \"registry.example.test\") \
             to enable rotation",
        );
        return;
    };

    let secret_writer: Arc<dyn KubernetesSecretWriter> = Arc::new(writer);
    let service_accounts: Arc<dyn ServiceAccountRepository> =
        Arc::new(PgServiceAccountRepository::new(pool.clone()));
    let api_tokens_repo: Arc<dyn ApiTokenRepository> =
        Arc::new(PgApiTokenRepository::new(pool.clone()));
    let users_repo: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(pool.clone()));
    // The handler reads the live grant set once per tick and derives
    // each minted token's `declared_permissions` cap from it (the
    // effective-grants snapshot at issuance).
    let grants_repo: Arc<dyn PermissionGrantRepository> =
        Arc::new(PgPermissionGrantRepository::new(pool.clone()));

    // The system-mint path on `ApiTokenUseCase` skips the
    // cap-vs-authority gate, so the evaluator is structurally
    // required by the constructor but never consulted on the
    // rotation tick (the handler builds its own per-tick evaluator
    // from `grants_repo`). An empty evaluator keeps the wiring honest
    // (any future use case that landed on the same `Arc` would
    // see a correctly-typed but-empty RBAC view).
    let rbac = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(Vec::new())));
    // The worker does not run the notification dispatcher (that is
    // hort-server's role), so a non-broadcasting transparent wrapper is
    // the correct shape here.
    let event_publisher = Arc::new(EventStorePublisher::without_broadcast(event_store.clone()));
    let api_tokens = Arc::new(ApiTokenUseCase::new(
        api_tokens_repo,
        users_repo,
        event_publisher,
        rbac,
        ApiTokenIssuanceConfig::default(),
    ));

    let handler = ServiceAccountRotationHandler::new(
        service_accounts,
        secret_writer,
        api_tokens,
        event_store.clone(),
        grants_repo,
        cfg.rotation_namespaces.clone(),
        registry_host,
    )
    // Mirror `cfg.include_service_account_label` (parsed from
    // `METRICS_INCLUDE_SERVICE_ACCOUNT_LABEL`, same as hort-server's
    // `Config`) into the rotation handler so the per-SA dimension on
    // `hort_rotation_lag_seconds` and
    // `hort_service_account_authenticated_total` stay in lock-step
    // under operator-flipped cardinality control.
    .with_include_service_account_label(cfg.include_service_account_label);
    dispatcher.register(Arc::new(handler), 1);
    tracing::info!(
        target_namespace_count = cfg.rotation_namespaces.len(),
        "ServiceAccountRotationHandler registered (single-active per worker replica)",
    );
}

/// Wire the `EventstoreCheckpointHandler` into the dispatcher.
///
/// Registers only when the shared write-gate
/// [`checkpoint_emission_status`](hort_app::event_chain_anchoring::checkpoint_emission_status)
/// resolves to `Enabled`; otherwise logs an `info!` and returns without
/// registering (the `/api/v1/admin/tasks/eventstore-checkpoint` route
/// then 404s — the same graceful-skip posture as
/// `register_service_account_rotation`).
///
/// That gate is the shared, verifier-observable anchoring predicate —
/// S3 storage (Object-Lock WORM anchoring has nowhere to live on a
/// filesystem backend) **and** the operator-provisioned Ed25519 SPKI
/// **public** key, the same file `hort-server verify-event-chain` reads
/// (here it derives the next monotonic `checkpoint_seq` and the
/// first-post-migration test via the read adapter) — **plus** this
/// side's extra requirement: the matching Ed25519 PKCS#8 **private**
/// key, because this side *writes* anchors. Stating the base condition
/// once is what keeps the writer and the reader from drifting apart; a
/// malformed private key still fails adapter construction below,
/// loudly — never a silent unsigned checkpoint.
///
/// The store is built via `build_s3_object_store` so the ADR 0010 TLS
/// posture applies (no `reqwest::Client::new()`).
///
/// The `backfill_baseline` honesty caveat is sourced from
/// `HORT_EVENT_CHAIN_BACKFILL_MAX_GLOBAL_POSITION` +
/// `HORT_EVENT_CHAIN_MIGRATION_TIMESTAMP` (operator-provisioned — the
/// in-migration backfill recorded these). Absent ⇒ no baseline is
/// stamped (a green-field deploy with no pre-chain history; correct).
///
/// Returns the [`CheckpointEmissionHook`] the `eventstore-archive`
/// sweep anchors its seals with — `Some` exactly when this function
/// registered the handler, `None` on every skip path. Returning it from
/// here rather than rebuilding it at the sweep's call site is what
/// couples the two: the sweep cannot be wired to anchor where emission
/// is off, and emission cannot be on while the sweep leaves its
/// `StreamSealed` tombstones for the next hourly tick to pick up.
async fn register_eventstore_checkpoint(
    dispatcher: &mut TaskDispatcher,
    pool: &PgPool,
    cfg: &WorkerConfig,
    extra_ca: Option<&hort_config::ExtraTrustAnchors>,
) -> Option<Arc<dyn CheckpointEmissionHook>> {
    let read_public_key = read_anchor_key_file(anchoring::ANCHOR_PUBLIC_KEY_FILE_ENV);
    let read_signing_key = read_anchor_key_file(anchoring::ANCHOR_SIGNING_KEY_FILE_ENV);

    let (public_key_pem, signing_key_pem) = match anchoring::checkpoint_emission_status(
        cfg.storage.effective_backend(),
        read_public_key.as_deref(),
        read_signing_key.as_deref(),
    ) {
        anchoring::CheckpointEmissionStatus::Enabled {
            anchor_public_key,
            anchor_signing_key,
        } => (anchor_public_key, anchor_signing_key),
        anchoring::CheckpointEmissionStatus::Disabled(gap) => {
            tracing::info!(
                reason = gap.reason(),
                "EventstoreCheckpointHandler not registered — checkpoint emission is \
                 off. The /api/v1/admin/tasks/eventstore-checkpoint route will 404 \
                 until this is resolved. An unanchored deployment is a supported \
                 posture: `verify-event-chain` still verifies the per-stream hash \
                 chain and expects no anchor.",
            );
            return None;
        }
    };

    let StorageConfig::S3 {
        bucket,
        region,
        endpoint,
        force_path_style,
        allow_http,
        access_key_id,
        secret_access_key,
    } = &cfg.storage
    else {
        // Not reachable: the gate above only resolves to `Enabled` for an
        // S3 effective backend. Written as a guard rather than an unwrap
        // so a future storage variant degrades to "handler not
        // registered" instead of panicking the worker at boot.
        return None;
    };

    let opts = S3StorageOpts {
        bucket,
        region,
        endpoint: endpoint.as_deref(),
        force_path_style: *force_path_style,
        allow_http: *allow_http,
        access_key: access_key_id,
        secret_key: secret_access_key,
        extra_trust_anchors: extra_ca,
        sse_mode: None,
    };
    let store = match build_s3_object_store(&opts) {
        Ok(s) => s,
        Err(e) => {
            tracing::info!(
                error = %e,
                "EventstoreCheckpointHandler not registered: building the S3 anchor \
                 object store failed.",
            );
            return None;
        }
    };

    let reader = match ObjectStoreCheckpointAnchor::new(store.clone(), public_key_pem) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            tracing::info!(
                error = %e,
                "EventstoreCheckpointHandler not registered: the anchor public-key \
                 PEM did not parse as an Ed25519 SPKI key.",
            );
            return None;
        }
    };
    let emitter = match ObjectStoreCheckpointEmitter::new(store, signing_key_pem) {
        Ok(e) => Arc::new(e),
        Err(e) => {
            // A malformed signing key fails HERE (loudly), never a
            // silent unsigned checkpoint.
            tracing::info!(
                error = %e,
                "EventstoreCheckpointHandler not registered: the anchor signing-key \
                 PEM did not parse as an Ed25519 PKCS#8 private key.",
            );
            return None;
        }
    };

    let heads = Arc::new(PgEventChainHeadReader::new(pool.clone()));

    // Backfill-baseline honesty caveat — operator-provisioned. Both env
    // vars must be present together; a malformed value disables the
    // baseline (the first checkpoint then carries none) but still
    // registers the handler — the chain is still emitted, only the
    // honesty caveat is omitted, which a startup `info!` surfaces.
    let backfill_baseline = read_backfill_baseline();

    // One handler instance backs both the periodic tick and the
    // post-sweep hook, so there is exactly one emission code path (same
    // metric, log and signature contract — an anchor written after a
    // retention sweep is indistinguishable from a scheduled one to the
    // verifier, which is what the seal needs).
    let handler = Arc::new(EventstoreCheckpointHandler::new(
        heads,
        reader,
        emitter,
        backfill_baseline.clone(),
    ));
    dispatcher.register(
        handler.clone(),
        1, // single-active — see the call-site rationale.
    );
    tracing::info!(
        bucket = %bucket,
        backfill_baseline = backfill_baseline.is_some(),
        "EventstoreCheckpointHandler registered (single-active per worker replica) \
         — checkpoint emission wired, and the eventstore-archive sweep anchors \
         the seals it makes through the same handler",
    );
    Some(Arc::new(CheckpointEmitterHookAdapter::new(handler)))
}

/// Read an operator-provisioned anchor key file named by `env_var`.
///
/// `None` means "this half of the key material is not provisioned" —
/// either the variable is unset (a deliberate unanchored posture) or the
/// path it names could not be read. The second case gets its own `warn!`
/// because a set-but-unreadable path is a misconfiguration rather than a
/// posture, and the shared anchoring predicate cannot tell the two
/// apart from the resulting `None`.
fn read_anchor_key_file(env_var: &str) -> Option<String> {
    let path = std::env::var(env_var).ok()?;
    match std::fs::read_to_string(&path) {
        Ok(pem) => Some(pem),
        Err(e) => {
            tracing::warn!(
                error = %e,
                env_var,
                path,
                "anchor key file is set but unreadable — treating this key material \
                 as absent",
            );
            None
        }
    }
}

/// Read the backfill-baseline honesty-caveat inputs from the operator
/// env. Returns `None` (no baseline stamped on the first checkpoint)
/// when either var is absent or unparseable — a green-field deploy with
/// no pre-chain history, or a misconfiguration the caller surfaces via
/// `info!`. The values were recorded by the in-migration backfill.
fn read_backfill_baseline() -> Option<BackfillBaselineConfig> {
    let max_gp: u64 = std::env::var("HORT_EVENT_CHAIN_BACKFILL_MAX_GLOBAL_POSITION")
        .ok()?
        .parse()
        .ok()?;
    let migration_timestamp = std::env::var("HORT_EVENT_CHAIN_MIGRATION_TIMESTAMP")
        .ok()?
        .parse::<chrono::DateTime<chrono::Utc>>()
        .ok()?;
    Some(BackfillBaselineConfig {
        baseline_max_global_position: max_gp,
        migration_timestamp,
    })
}

/// Schema-version assertion. Mirrors `hort-server::migrate::assert_current`
/// shape exactly (does NOT create the bookkeeping table — the runtime
/// `hort_app_role` does not have `CREATE TABLE` privilege). The migration
/// set is embedded here rather than depended on so the worker does not
/// pull in `hort-server`; the *rule* about which (binary, schema) pairs
/// may boot is not duplicated — both binaries ask
/// [`hort_config::schema_compat::SchemaCompatibility`], so a rolled-back
/// worker and a rolled-back server accept exactly the same schemas.
///
/// The schema compatibility register is read here for the same reason:
/// the *rule* the register feeds lives in `hort_config::schema_compat`,
/// so a rolled-back worker refuses exactly the schemas a rolled-back
/// server refuses. Only the `SELECT` is mirrored, and it stays a
/// `SELECT` — the worker holds the runtime DSN and issues no DDL, so it
/// never writes a register row (ADR 0009).
///
/// Public so the boot gate can be driven directly from an integration
/// test against a throwaway database, the way the server's counterpart
/// is; `build_app_context` needs far more of the environment than the
/// gate itself does.
pub async fn assert_schema_current(pool: &PgPool) -> anyhow::Result<()> {
    static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
    let embedded: BTreeSet<i64> = MIGRATOR.iter().map(|m| m.version).collect();

    // SELECT only — the runtime DSN is least-privilege (ADR 0009).
    let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.code().as_deref() == Some("42P01") => {
                anyhow!(
                    "_sqlx_migrations not found — run `hort-server migrate` (or wait for the chart's \
                     migrate Job) before starting the scanner worker"
                )
            }
            sqlx::Error::Database(db) if db.code().as_deref() == Some("42501") => anyhow!(
                "permission denied reading _sqlx_migrations — grant SELECT on _sqlx_migrations \
                 to the runtime role (see docs/architecture/how-to/deploy/postgres-roles.md)"
            ),
            other => other.into(),
        })?;
    let applied: BTreeSet<i64> = versions.into_iter().collect();
    let register = read_schema_compat_register(pool).await?;

    let compatibility = SchemaCompatibility::evaluate(
        &applied,
        &embedded,
        &register,
        // Same workspace-inherited version the `pg_stat_activity`
        // identity stamps, and the same one `hort-server` compares.
        env!("CARGO_PKG_VERSION"),
    );
    // `boot_refusal` is `None` for exactly one verdict — the bootable one.
    if let Some(refusal) = compatibility.boot_refusal() {
        anyhow::bail!("{refusal}");
    }

    let applied_version = applied.iter().next_back().copied().unwrap_or(0);
    let expected_version = embedded.iter().next_back().copied().unwrap_or(0);
    // "How far back does this schema tolerate a binary" — reported on the
    // surface that already carries the applied and expected versions.
    let tolerates_binaries_from = schema_rollback_floor(&applied, &register);
    match compatibility {
        SchemaCompatibility::Supported { newer_applied } if !newer_applied.is_empty() => {
            // Warn, not info: an operator running a rolled-back binary
            // against a migrated schema needs to see that state without
            // going looking for it.
            tracing::warn!(
                applied_version,
                expected_version,
                newer_applied = ?newer_applied,
                tolerates_binaries_from = %tolerates_binaries_from,
                "serving against a schema newer than this binary's embedded migration set; \
                 supported by the expand/contract discipline (ADR 0030), but the fleet is not \
                 on the schema's own release"
            );
        }
        _ => {
            tracing::info!(
                applied_version,
                expected_version,
                tolerates_binaries_from = %tolerates_binaries_from,
                "schema version OK"
            );
        }
    }
    Ok(())
}

/// Read the schema compatibility register — the oldest binary version
/// each applied migration tolerates.
///
/// `SELECT` only (ADR 0009). A missing table means this database was last
/// migrated by a binary from before the register shipped: that yields an
/// empty register, on which every applied migration the worker does not
/// embed is unregistered and `SchemaCompatibility`'s fail-closed rule
/// refuses. Treating the missing table as a hard error instead would
/// refuse boots the structural gate already handles correctly.
async fn read_schema_compat_register(pool: &PgPool) -> anyhow::Result<SchemaCompatRegister> {
    match sqlx::query_as::<_, (i64, Option<String>)>(
        "SELECT version, min_binary_version FROM schema_compat_register",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => Ok(register_from_rows(rows)),
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => {
            Ok(SchemaCompatRegister::new())
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42501") => Err(anyhow!(
            "permission denied reading schema_compat_register — grant SELECT on \
             schema_compat_register to the runtime role (see \
             docs/architecture/how-to/deploy/postgres-roles.md)"
        )),
        Err(other) => Err(other.into()),
    }
}

#[cfg(test)]
mod tests {
    //! Composition-time tests are limited to the parts that don't
    //! need a live Postgres connection. The full
    //! [`build_app_context`] path is exercised in
    //! `tests/composition_smoke.rs` (DATABASE_URL-gated).

    use super::*;
    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::ports::scanner::{EvidenceBasis, ScanAnalysis, ScanTarget};
    use hort_domain::ports::BoxFuture;
    use hort_domain::types::RowShape;
    use hort_domain::types::Sbom;
    use tracing_test::traced_test;

    // -----------------------------------------------------------------
    // The refcount-reconcile purge start-gate verdict.
    //
    // Three sweep outcomes, TWO postures: converged opens the gate,
    // and both the partially-failed and the wholly-failed sweep close
    // it. The partial case is the one that shipped wrong — `sweep_drift`
    // returns `Ok` after skipping a repository it could not scan, and
    // reading that `Ok` as convergence opens the destructive GC walk
    // over a projection that may still be missing edges.
    // -----------------------------------------------------------------

    use hort_app::use_cases::refcount_reconcile_use_case::ReconcileSummary;

    #[test]
    fn verdict_opens_the_gate_on_a_clean_sweep() {
        let outcome = Ok(ReconcileSummary {
            repos_swept: 4,
            drift_repaired: 0,
            errors: 0,
        });
        assert_eq!(reconcile_gate_verdict(&outcome), ReconcileGateState::Open);
    }

    #[test]
    fn verdict_opens_the_gate_when_every_repair_landed() {
        // Drift found and fully healed is convergence — the gate must
        // not read "we had to fix something" as "we are unsure".
        let outcome = Ok(ReconcileSummary {
            repos_swept: 4,
            drift_repaired: 11,
            errors: 0,
        });
        assert!(reconcile_gate_verdict(&outcome).is_open());
    }

    #[test]
    fn verdict_closes_the_gate_on_a_partially_failed_sweep() {
        let outcome = Ok(ReconcileSummary {
            repos_swept: 6,
            drift_repaired: 3,
            errors: 1,
        });
        let verdict = reconcile_gate_verdict(&outcome);
        assert!(
            !verdict.is_open(),
            "one unrepaired drift case is enough to hold destructive GC"
        );
        let ReconcileGateState::Closed { reason } = verdict else {
            panic!("expected Closed, got {verdict:?}");
        };
        // The reason travels to every heartbeat tick, so it has to say
        // what happened without the operator reading the boot log.
        assert!(
            reason.contains('1'),
            "reason names the failure count: {reason}"
        );
        assert!(
            reason.contains("content_references"),
            "reason names what may still be drifted: {reason}"
        );
    }

    #[test]
    fn verdict_closes_the_gate_on_a_wholly_failed_sweep() {
        let outcome: hort_app::error::AppResult<ReconcileSummary> =
            Err(hort_app::error::AppError::Domain(DomainError::Invariant(
                "repo list failed".to_owned(),
            )));
        let verdict = reconcile_gate_verdict(&outcome);
        let ReconcileGateState::Closed { reason } = verdict else {
            panic!("expected Closed, got {verdict:?}");
        };
        assert!(
            reason.contains("repo list failed"),
            "reason carries the underlying failure: {reason}"
        );
    }

    /// The acceptance criterion in its own right: the partial-failure
    /// log line must not claim the convergence that did not happen.
    /// Before the fix an operator read `errors=1` and `converged — gate
    /// OPEN` on the same line.
    #[traced_test]
    #[test]
    fn partial_failure_log_line_does_not_claim_convergence() {
        let outcome = Ok(ReconcileSummary {
            repos_swept: 2,
            drift_repaired: 0,
            errors: 1,
        });
        let _ = reconcile_gate_verdict(&outcome);
        assert!(
            logs_contain("gate CLOSED"),
            "the partial case must announce a closed gate"
        );
        assert!(
            !logs_contain("gate OPEN"),
            "no line may announce an open gate for a sweep that did not converge"
        );
        assert!(
            !logs_contain("boot sweep converged"),
            "no line may claim convergence for a sweep that recorded errors"
        );
    }

    #[traced_test]
    #[test]
    fn clean_sweep_log_line_announces_convergence() {
        let outcome = Ok(ReconcileSummary {
            repos_swept: 2,
            drift_repaired: 1,
            errors: 0,
        });
        let _ = reconcile_gate_verdict(&outcome);
        assert!(logs_contain("boot sweep converged"));
        assert!(logs_contain("gate OPEN"));
    }

    #[test]
    fn split_pem_public_keys_splits_multiple_blocks_for_rotation_overlap() {
        let blob = "\
-----BEGIN PUBLIC KEY-----
AAAA
-----END PUBLIC KEY-----
# a rotation-overlap second key, with a comment in between
-----BEGIN PUBLIC KEY-----
BBBB
-----END PUBLIC KEY-----
";
        let keys = split_pem_public_keys(blob);
        assert_eq!(keys.len(), 2);
        assert!(keys[0].starts_with("-----BEGIN PUBLIC KEY-----"));
        assert!(keys[0].ends_with("-----END PUBLIC KEY-----"));
        assert!(keys[0].contains("AAAA"));
        assert!(keys[1].contains("BBBB"));
    }

    #[test]
    fn split_pem_public_keys_ignores_non_key_content() {
        assert!(split_pem_public_keys("no keys here").is_empty());
        assert!(split_pem_public_keys("").is_empty());
        // A dangling BEGIN without END is not a usable block.
        assert!(split_pem_public_keys("-----BEGIN PUBLIC KEY-----\nincomplete").is_empty());
    }
    use std::path::PathBuf;

    #[test]
    fn build_storage_filesystem_constructs_adapter() {
        let cfg = StorageConfig::Filesystem {
            root: PathBuf::from("/tmp/hort-test"),
        };
        let storage = build_storage(&cfg).expect("filesystem storage builds");
        // Cheap shape check — the trait object is constructed.
        let _: Arc<dyn StoragePort> = storage;
    }

    /// The worker's Trivy adapter is the one the scan path asks, and it
    /// answers with its leaf's claim: the composition by role, a row
    /// without a layout not at all.
    #[test]
    fn the_trivy_adapter_answers_with_its_leaf_claim() {
        use hort_domain::types::{CompositionRole, RowShape};

        let storage = build_storage(&StorageConfig::Filesystem {
            root: PathBuf::from("/tmp/hort-test"),
        })
        .expect("filesystem storage builds");
        let trivy = trivy_adapter(TrivyConfig::default(), storage);
        assert_eq!(trivy.name(), "trivy");
        for (shape, expected) in [
            (RowShape::new(CompositionRole::Composition, None), true),
            (RowShape::new(CompositionRole::Neither, None), false),
        ] {
            assert_eq!(trivy.produces_verdict_for(&shape), expected, "{shape:?}");
            assert_eq!(
                hort_scanner_claim_trivy::produces_verdict_for(&shape),
                expected
            );
        }
    }

    /// Each verifier this worker can register answers with the claim the
    /// ingest gate's set is joined from — by name, and by `applies_to` over
    /// every registry key, aliases included — so the set holds exactly the
    /// keys a `provenance-verify` job dispatches some verifier for.
    #[test]
    fn each_verifier_answers_every_registry_key_with_its_claim() {
        let trust_root =
            hort_adapters_provenance_sigstore::CachedTrustRoot::from_trusted_root_json(
                br#"{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "tlogs":[],"certificateAuthorities":[],"ctlogs":[],"timestampAuthorities":[]}"#,
            )
            .expect("an empty trusted root parses");
        let keyless = hort_adapters_provenance_sigstore::SigstoreProvenanceAdapter::new(trust_root);
        let keyed = hort_adapters_provenance_cosign_key::CosignKeyVerifier::from_pem_keys(&[])
            .expect("an empty key set constructs");
        let verifiers: [&dyn ProvenancePort; 2] = [&keyless, &keyed];

        let claims = provenance_backend_claims();
        let names: Vec<&str> = claims.iter().map(|c| c.name).collect();
        assert_eq!(names, ["cosign", "cosign-key"]);

        let handlers = compiled_in_format_handlers();
        for (verifier, claim) in verifiers.iter().zip(claims) {
            assert_eq!(verifier.name(), claim.name);
            for key in handlers.keys() {
                assert_eq!(
                    verifier.applies_to(key),
                    (claim.applies_to)(key),
                    "{} on {key}",
                    claim.name
                );
            }
        }

        let set = provenance_capable_formats(&handlers);
        for key in handlers.keys() {
            let dispatched = verifiers.iter().any(|v| v.applies_to(key));
            assert_eq!(set.contains(key), dispatched, "{key}");
        }
        assert_eq!(set, std::iter::once("oci".to_owned()).collect());
    }

    /// The claims the scan run's map is joined over are every compiled-in
    /// backend, in `KNOWN_SCAN_BACKENDS` order — whatever subset an
    /// operator enables on this worker — and the map joined from them over
    /// the registry covers each alias where it covers its protocol.
    #[test]
    fn the_scan_coverage_is_joined_over_every_compiled_in_backend() {
        let names: Vec<&str> = scan_backend_claims().iter().map(|c| c.name).collect();
        assert_eq!(names, hort_app::scanning::KNOWN_SCAN_BACKENDS);

        let map = scan_coverage(&compiled_in_format_handlers());
        assert!(map.backends().eq(names));
        assert_eq!(map.covering("oci"), ["trivy"]);
        for (alias, protocol) in [
            ("gradle", "maven"),
            ("yarn", "npm"),
            ("pnpm", "npm"),
            ("poetry", "pypi"),
        ] {
            assert_eq!(map.covering(alias), map.covering(protocol), "{alias}");
            assert_eq!(map.covering(alias), ["trivy", "osv"], "{alias}");
        }
    }

    /// `MockScanner` — minimal `ScannerPort` carrying a name + a
    /// programmable health-check outcome. `scan` is unused for the
    /// health-check tests below.
    struct MockScanner {
        name: String,
        healthy: bool,
    }

    impl ScannerPort for MockScanner {
        fn name(&self) -> &str {
            &self.name
        }
        fn produces_verdict_for(&self, _shape: &RowShape) -> bool {
            // The health-check tests below never dispatch, so the
            // claim is irrelevant to them. The parity guard uses the
            // real adapters, not this mock.
            true
        }
        fn evidence_basis(&self) -> EvidenceBasis {
            // Same: nothing here tags a finding, so the basis is inert.
            EvidenceBasis::MaterialisedPayload
        }
        fn scan<'a>(
            &'a self,
            _target: &'a ScanTarget<'a>,
            _sbom: Option<&'a Sbom>,
        ) -> BoxFuture<'a, DomainResult<ScanAnalysis>> {
            Box::pin(async { Ok(ScanAnalysis::clean()) })
        }
        fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
            let healthy = self.healthy;
            let name = self.name.clone();
            Box::pin(async move {
                if healthy {
                    Ok(())
                } else {
                    Err(DomainError::Invariant(format!(
                        "{name} binary not found on PATH"
                    )))
                }
            })
        }
    }

    /// Every backend healthy → returns the full ordered name list.
    #[tokio::test]
    async fn health_check_all_or_fail_returns_all_names_when_healthy() {
        let scanners: Vec<Arc<dyn ScannerPort>> = vec![
            Arc::new(MockScanner {
                name: "trivy".into(),
                healthy: true,
            }),
            Arc::new(MockScanner {
                name: "osv".into(),
                healthy: true,
            }),
        ];
        let names = health_check_all_or_fail(&scanners)
            .await
            .expect("all-healthy must succeed");
        assert_eq!(names, vec!["trivy".to_string(), "osv".to_string()]);
    }

    /// Even a SINGLE unhealthy backend must propagate `Err` — the worker
    /// logs and exits non-zero. The previous "tolerate degraded boot if
    /// at least one is healthy" behaviour is removed.
    #[tokio::test]
    async fn health_check_all_or_fail_propagates_err_when_any_backend_unhealthy() {
        let scanners: Vec<Arc<dyn ScannerPort>> = vec![
            Arc::new(MockScanner {
                name: "trivy".into(),
                healthy: true,
            }),
            // OSV's binary missing — the strict spec says this whole
            // worker must refuse to boot.
            Arc::new(MockScanner {
                name: "osv".into(),
                healthy: false,
            }),
        ];
        let err = health_check_all_or_fail(&scanners)
            .await
            .expect_err("single failure must propagate Err under fail-fast policy");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("\"osv\""),
            "error must name the failing backend: {msg}"
        );
        assert!(
            msg.contains("Refusing to start"),
            "error must signal refusal-to-start: {msg}"
        );
    }

    /// The failure is typed, not just worded: a caller supervising the
    /// boot has to tell "the image is missing a scanner binary" from
    /// every other reason `build_app_context` can fail, and a substring
    /// match on the message is not that.
    #[tokio::test]
    async fn health_check_failure_downcasts_to_scanner_unavailable() {
        let scanners: Vec<Arc<dyn ScannerPort>> = vec![Arc::new(MockScanner {
            name: "osv".into(),
            healthy: false,
        })];
        let err = health_check_all_or_fail(&scanners)
            .await
            .expect_err("an unhealthy backend must propagate Err");
        let typed = err
            .downcast_ref::<ScannerUnavailable>()
            .expect("the boot failure must be classifiable as ScannerUnavailable");
        assert_eq!(typed.backend, "osv");
        assert!(
            typed.reason.contains("binary not found on PATH"),
            "the probe's own error must ride along: {}",
            typed.reason
        );
    }

    /// Every backend unhealthy is also fatal (was the prior boundary
    /// case — kept to lock the regression).
    #[tokio::test]
    async fn health_check_all_or_fail_propagates_err_when_all_backends_unhealthy() {
        let scanners: Vec<Arc<dyn ScannerPort>> = vec![
            Arc::new(MockScanner {
                name: "trivy".into(),
                healthy: false,
            }),
            Arc::new(MockScanner {
                name: "osv".into(),
                healthy: false,
            }),
        ];
        let err = health_check_all_or_fail(&scanners)
            .await
            .expect_err("all-unhealthy must propagate Err");
        // The first backend in the list (trivy) reports first.
        let msg = format!("{err:#}");
        assert!(
            msg.contains("\"trivy\""),
            "error must name the FIRST failing backend (early-exit): {msg}"
        );
    }

    /// Empty backend list returns `Ok(empty)` — purely structural;
    /// the orchestrator's downstream "no backends" path is the right
    /// place to handle "no backends configured."
    #[tokio::test]
    async fn health_check_all_or_fail_handles_empty_backend_list() {
        let scanners: Vec<Arc<dyn ScannerPort>> = Vec::new();
        let names = health_check_all_or_fail(&scanners)
            .await
            .expect("empty list is structurally OK");
        assert!(names.is_empty());
    }

    // -- Load-bearing scanner `enabled` flag tests ------------------------
    //
    // The flag gates registration BEFORE the probe; a flag-disabled
    // backend is dropped even when its binary probe would pass. These
    // tests stub the probe to "available" (`healthy: true`) and assert
    // the flag still wins.

    /// The Trivy flag DISABLED drops Trivy from the configured set
    /// **even though its probe would pass** (`healthy: true`) — the flag
    /// is the gate, not the probe. OSV (flag enabled) survives and would
    /// be the only backend health-probed.
    #[tokio::test]
    async fn select_enabled_scanners_disabled_trivy_dropped_despite_healthy_probe() {
        let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "trivy".into(),
            // The probe WOULD pass — proving the flag, not the probe, is
            // the enabling gate.
            healthy: true,
        });
        let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "osv".into(),
            healthy: true,
        });
        // trivy flag = false, osv flag = true.
        let configured = select_enabled_scanners(&[(false, trivy), (true, osv)]);
        let names: Vec<String> = configured.iter().map(|s| s.name().to_string()).collect();
        assert_eq!(
            names,
            vec!["osv".to_string()],
            "a flag-disabled Trivy must be dropped even when its probe would pass"
        );
        // And the surviving (flag-enabled) backend still goes through the
        // unchanged probe path.
        let healthy = health_check_all_or_fail(&configured)
            .await
            .expect("the flag-enabled OSV backend probes healthy");
        assert_eq!(healthy, vec!["osv".to_string()]);
    }

    /// Symmetric: the OSV flag DISABLED drops OSV despite a healthy
    /// probe; Trivy (flag enabled) survives.
    #[tokio::test]
    async fn select_enabled_scanners_disabled_osv_dropped_despite_healthy_probe() {
        let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "trivy".into(),
            healthy: true,
        });
        let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "osv".into(),
            healthy: true,
        });
        let configured = select_enabled_scanners(&[(true, trivy), (false, osv)]);
        let names: Vec<String> = configured.iter().map(|s| s.name().to_string()).collect();
        assert_eq!(
            names,
            vec!["trivy".to_string()],
            "a flag-disabled OSV must be dropped even when its probe would pass"
        );
    }

    /// Both flags ENABLED → the probe behaviour is unchanged: every
    /// flag-enabled backend is health-probed and registered in declared
    /// order.
    #[tokio::test]
    async fn select_enabled_scanners_both_enabled_preserves_probe_path() {
        let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "trivy".into(),
            healthy: true,
        });
        let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "osv".into(),
            healthy: true,
        });
        let configured = select_enabled_scanners(&[(true, trivy), (true, osv)]);
        let healthy = health_check_all_or_fail(&configured)
            .await
            .expect("both flag-enabled, both probe healthy");
        assert_eq!(
            healthy,
            vec!["trivy".to_string(), "osv".to_string()],
            "both flags enabled must preserve the unchanged probe path + order"
        );
    }

    /// Both flags DISABLED → an empty configured set. The composition
    /// root turns this into a hard boot error (see `build_app_context`);
    /// the selector itself just returns the empty vec.
    #[test]
    fn select_enabled_scanners_both_disabled_is_empty() {
        let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "trivy".into(),
            healthy: true,
        });
        let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner {
            name: "osv".into(),
            healthy: true,
        });
        let configured = select_enabled_scanners(&[(false, trivy), (false, osv)]);
        assert!(
            configured.is_empty(),
            "both flags disabled selects no backends"
        );
    }
}
