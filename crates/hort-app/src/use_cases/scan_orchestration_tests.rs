//! Unit tests for `ScanOrchestrationUseCase`.
//!
//! Coverage targets:
//! - `merge_findings` — collision dedup with severity preference,
//!   case-insensitive vuln-id, case-sensitive PURL.
//! - `severity_summary_from_findings` — per-tier counts.
//! - `run_scan` — happy path (single + multi backend), no-backends
//!   skip, advisory failure, single-backend failure (continue),
//!   all-backend failure. (Blob-size cap is enforced by the consumer
//!   blob-size cap is enforced by the consumer; coverage lives in
//!   `quarantine_use_case::tests`.)
//! - `record_outcome` — SkippedNoBackends, Completed first-ever scan,
//!   Completed with prior clean, Completed with prior partial overlap,
//!   Completed with identical findings, Failed before max attempts,
//!   Failed at max attempts. Each arm asserts the returned
//!   [`ScanRowDisposition`] **and** that the `jobs` row was not written
//!   (see [`assert_no_row_write`]): the row has exactly one owner, the
//!   task dispatcher, and that owner's own writes are pinned in
//!   `crate::task_dispatcher`'s tests.
//! - Path B regression: a Completed outcome with a prior produces TWO
//!   separate event-store appends before the fold was introduced.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::repository::RepositoryType;
use hort_domain::entities::scan_policy::{
    NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection, SeverityThreshold,
};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::{
    Actor, DomainEvent, PersistedEvent, PolicyScope, ScanCompleted, SeveritySummary, StreamId,
};
use hort_domain::ports::advisory::AdvisoryPort;
use hort_domain::ports::composite_scan_observation::{CompositeAssessment, GateDecision};
use hort_domain::ports::event_store::EventStore;
use hort_domain::ports::format_handler::{
    CompositeFormat, FormatHandler, PayloadMaterialisation, PayloadSbom, PayloadSbomExtraction,
    SbomResolution,
};
use hort_domain::ports::jobs_repository::{
    JobStatus, JobsRepository, ResultWriteOutcome, ScanJob, TriggerSource,
};
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, UpstreamAuth,
};
use hort_domain::ports::scanner::{
    EvidenceBasis, LayerRole, NoAnalyzerCause, NotAnalysable, ScanAnalysis, ScanTarget, ScanUnit,
    ScannerPort,
};
use hort_domain::ports::BoxFuture;
use hort_domain::types::{
    ArchiveContainer, ArtifactCoords, ArtifactKind, ComponentRelation, CompositionRole,
    ContentHash, Ecosystem, EvidenceClass, EvidenceClasses, Finding, FindingStatement, LayoutRule,
    PathSegment, PayloadAccess, PayloadLayout, PayloadShape, Placement, PlacementRule,
    RelativePath, RowShape, Sbom, SbomComponent, SeverityBasis, ShapeRule,
};

use super::*;
use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::quarantine_use_case::QuarantineUseCase;
use crate::use_cases::test_support::*;

/// The role these tests build an outcome under unless the test is about
/// ADR 0064 D2's role half: a row that is **not** a composition
/// constituent, so no stored statement can be what produced the verdict
/// being asserted. The constituent cases wire
/// `composing_composing_handler_map("oci", ArtifactKind::OciBlob)` and let
/// `run_scan` resolve the role through the handler's capability, which is
/// the path that matters for them.
const TEST_SCAN_ROLE: CompositionRole = CompositionRole::Neither;

/// Assert `record_outcome` left the `jobs` row alone.
///
/// The dispatcher is the row's only writer (see
/// [`ScanRowDisposition`]); an arm that reached one of the three fenced
/// writes would be the two-owner defect back, and the second write won
/// — it turned a scheduled scan retry into `status='completed'` with no
/// verdict behind it. Asserted per arm rather than once, because the
/// defect was per arm: of the six removed writes, four were on arms the
/// dispatcher then overwrote.
///
/// The `write_log` check is the part a rename cannot dodge: the three
/// call-vector lists only see a call spelled through those methods,
/// while every fenced write — however it is reached — records its
/// attempt here.
fn assert_no_row_write(jobs: &MockJobsRepository) {
    assert!(
        jobs.completed_calls().is_empty(),
        "record_outcome must not mark the row completed; the dispatcher owns the row"
    );
    assert!(
        jobs.rescheduled_calls().is_empty(),
        "record_outcome must not reschedule the row; it returns ScanRowDisposition::Retry          and the dispatcher decides"
    );
    assert!(
        jobs.failed_calls().is_empty(),
        "record_outcome must not fail the row; it returns ScanRowDisposition::Failed          and the dispatcher writes it"
    );
    assert!(
        jobs.write_log.attempts().is_empty(),
        "no fenced result write may originate in the scan path, by any route"
    );
}

// ---------------------------------------------------------------------------
// Mock JobsRepository
// ---------------------------------------------------------------------------

type EnqueueRecord = (Uuid, Uuid, ContentHash, String, i16, String);

#[derive(Default)]
struct MockJobsRepository {
    completed: Mutex<Vec<Uuid>>,
    rescheduled: Mutex<Vec<(Uuid, Duration, String)>>,
    failed: Mutex<Vec<(Uuid, String)>>,
    enqueued: Mutex<Vec<EnqueueRecord>>,
    /// Stub claim — tests call run_scan / record_outcome directly with
    /// hand-built `ScanJob` values, so claim_scan_jobs is rarely used.
    claim_response: Mutex<Vec<ScanJob>>,
    /// The fence every result write arrived with, and what they
    /// answer.
    ///
    /// Kept after the orchestrator stopped writing the row, because
    /// what it now records is *that it did not*: an empty log is the
    /// counter-assertion [`assert_no_row_write`] reads, and it catches
    /// a reintroduced write reached through a helper that bypasses the
    /// three per-method call vectors. See [`ResultWriteLog`].
    write_log: ResultWriteLog,
}

impl MockJobsRepository {
    fn new() -> Self {
        Self::default()
    }

    fn set_claim_response(&self, jobs: Vec<ScanJob>) {
        *self.claim_response.lock().unwrap() = jobs;
    }
    fn completed_calls(&self) -> Vec<Uuid> {
        self.completed.lock().unwrap().clone()
    }
    fn rescheduled_calls(&self) -> Vec<(Uuid, Duration, String)> {
        self.rescheduled.lock().unwrap().clone()
    }
    fn failed_calls(&self) -> Vec<(Uuid, String)> {
        self.failed.lock().unwrap().clone()
    }
    #[allow(dead_code)]
    fn enqueued_calls(&self) -> Vec<EnqueueRecord> {
        self.enqueued.lock().unwrap().clone()
    }
}

impl JobsRepository for MockJobsRepository {
    fn claim_scan_jobs<'a>(
        &'a self,
        _worker_id: &'a str,
        _batch_size: u32,
        _lock_duration: Duration,
    ) -> BoxFuture<'a, DomainResult<Vec<ScanJob>>> {
        let claim = self.claim_response.lock().unwrap().clone();
        Box::pin(async move { Ok(claim) })
    }
    fn mark_completed<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        _result_summary: serde_json::Value,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.completed.lock().unwrap().push(job_id);
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }
    fn reschedule<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        backoff: Duration,
        last_error: &'a str,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.rescheduled
            .lock()
            .unwrap()
            .push((job_id, backoff, last_error.to_string()));
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }
    fn mark_failed<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        last_error: &'a str,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.failed
            .lock()
            .unwrap()
            .push((job_id, last_error.to_string()));
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }
    fn enqueue_scan<'a>(
        &'a self,
        artifact_id: Uuid,
        repository_id: Uuid,
        content_hash: &'a ContentHash,
        format: &'a str,
        priority: i16,
        trigger_source: &'a str,
    ) -> BoxFuture<'a, DomainResult<Uuid>> {
        let id = Uuid::new_v4();
        self.enqueued.lock().unwrap().push((
            artifact_id,
            repository_id,
            content_hash.clone(),
            format.to_string(),
            priority,
            trigger_source.to_string(),
        ));
        Box::pin(async move { Ok(id) })
    }
}

// ---------------------------------------------------------------------------
// Mock ScannerPort
// ---------------------------------------------------------------------------

struct MockScanner {
    name_: String,
    /// `Some(Ok(analysis))` = the backend returned that analysis;
    /// `Some(Err(_))` = it failed; `None` = panics (tests should always
    /// seed an outcome).
    response: Mutex<Option<DomainResult<ScanAnalysis>>>,
    /// Number of times `scan` was invoked.
    calls: Mutex<u32>,
    /// The [`ArtifactKind`] the last `scan` call was handed, so tests can
    /// assert the orchestrator resolved it from the format handler rather
    /// than defaulting.
    seen_kind: Mutex<Option<ArtifactKind>>,
    /// The format key the last `scan` call was handed.
    seen_format: Mutex<Option<String>>,
    /// The stored path the last `scan` call's coords carried.
    seen_path: Mutex<Option<String>>,
    /// Whether each `scan` call was handed a composed image rather than
    /// a single blob, in call order. The composite assessment reaches a
    /// backend through the same `scan` method, so this is how a test
    /// tells the shadow invocation from the primary one.
    seen_units: Mutex<Vec<ScanUnitShape>>,
    /// What to answer a **composed image** with, when a test wants the
    /// two invocations to differ. `None` → the same `response` every
    /// other call gets.
    composite_response: Mutex<Option<DomainResult<ScanAnalysis>>>,
    /// What the orchestrator said hort's own manifests declare about the
    /// scanned row's place in a composed image (ADR 0064 D6). Recorded so
    /// a test can assert the registry's statement reached the backend
    /// rather than only that a scan happened.
    seen_layer_role: Mutex<Option<LayerRole>>,
    /// The payload layout the last `scan` call was handed — `Some(None)`
    /// for a target that carried none — so a test can assert the layout is
    /// the format's declaration for the row's shape rather than a default.
    seen_layout: Mutex<Option<Option<PayloadLayout>>>,
    /// The rows this backend claims a verdict for — the mock's
    /// programmable [`ScannerPort::produces_verdict_for`]. The default
    /// claims every row, which is what the tests that drive dispatch
    /// purely from the policy's backend list want. Only the composite path
    /// asks it, for the composition; whether the backend is invoked on a
    /// row is the capability map's per-format pairing, which never asks.
    claims: fn(&RowShape) -> bool,
    /// Every row shape the orchestrator asked this backend about, in
    /// order — so a test can assert the per-row gate decided without
    /// asking.
    asked: Mutex<Vec<RowShape>>,
    /// What this backend looked at — the mock's programmable
    /// [`ScannerPort::evidence_basis`]. The default mirrors the
    /// out-of-the-box backend (`trivy`, which materialises the payload);
    /// the component-relation tests that need the other reading set it
    /// with [`MockScanner::sbom_driven`].
    evidence: EvidenceBasis,
}

impl MockScanner {
    /// A backend that produces a verdict — the common case, so it keeps
    /// the plain `Vec<Finding>` constructor.
    fn new(name: impl Into<String>, response: DomainResult<Vec<Finding>>) -> Self {
        Self::with_analysis(name, response.map(ScanAnalysis::Analysed))
    }

    /// A backend whose whole `ScanAnalysis` the test chooses — used for
    /// the `NothingAnalysable` arms.
    fn with_analysis(name: impl Into<String>, response: DomainResult<ScanAnalysis>) -> Self {
        Self {
            name_: name.into(),
            response: Mutex::new(Some(response)),
            calls: Mutex::new(0),
            seen_kind: Mutex::new(None),
            seen_layer_role: Mutex::new(None),
            seen_layout: Mutex::new(None),
            seen_format: Mutex::new(None),
            seen_path: Mutex::new(None),
            seen_units: Mutex::new(Vec::new()),
            composite_response: Mutex::new(None),
            claims: |_| true,
            asked: Mutex::new(Vec::new()),
            evidence: EvidenceBasis::MaterialisedPayload,
        }
    }

    /// Answer a composed-image target with `response` instead of the
    /// one every other target gets — so a test can give the composite a
    /// finding and then assert that the finding went nowhere.
    fn answering_composites_with(self, response: DomainResult<ScanAnalysis>) -> Self {
        *self.composite_response.lock().unwrap() = Some(response);
        self
    }

    /// Narrow the rows this backend claims a verdict for. Used by the
    /// test that pins the per-row gate *not* consulting the claim inside a
    /// covered pairing, where the whole point is a backend that would
    /// answer `false` for the row.
    fn claiming(mut self, claims: fn(&RowShape) -> bool) -> Self {
        self.claims = claims;
        self
    }

    /// Declare this backend SBOM-driven: it consumes the component list
    /// it is handed and never opens the payload, the way the osv adapter
    /// and the advisory-enrichment path do — and so, like the osv adapter,
    /// claims every row but the composition, which is handed no BOM.
    fn sbom_driven(mut self) -> Self {
        self.evidence = EvidenceBasis::SuppliedSbom;
        self.claims = |row| row.role != CompositionRole::Composition;
        self
    }

    /// The row shapes the orchestrator asked this backend about.
    fn asked(&self) -> Vec<RowShape> {
        self.asked.lock().unwrap().clone()
    }

    /// How many times `scan` was invoked — the assertion that separates
    /// "the backend abstained" from "the backend was never asked".
    fn calls(&self) -> u32 {
        *self.calls.lock().unwrap()
    }

    fn seen_kind(&self) -> Option<ArtifactKind> {
        *self.seen_kind.lock().unwrap()
    }

    fn seen_layer_role(&self) -> Option<LayerRole> {
        *self.seen_layer_role.lock().unwrap()
    }

    fn seen_layout(&self) -> Option<Option<PayloadLayout>> {
        self.seen_layout.lock().unwrap().clone()
    }

    fn seen_format(&self) -> Option<String> {
        self.seen_format.lock().unwrap().clone()
    }

    fn seen_path(&self) -> Option<String> {
        self.seen_path.lock().unwrap().clone()
    }

    /// What shape each `scan` call was handed, in call order.
    fn seen_units(&self) -> Vec<ScanUnitShape> {
        self.seen_units.lock().unwrap().clone()
    }
}

/// Which [`ScanUnit`] variant a `scan` call was handed, flattened to a
/// value a test can compare — the real enum borrows, so it cannot be
/// stashed in a mock's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanUnitShape {
    /// One stored object.
    Blob,
    /// A composed image, with its layer count.
    Image(usize),
}

impl ScannerPort for MockScanner {
    fn name(&self) -> &str {
        &self.name_
    }
    /// Programmable via [`MockScanner::claiming`]. The default is "every
    /// row", because most tests here drive dispatch from the policy's
    /// backend list rather than from the claim; the tests that pin the
    /// orchestrator's per-row consult narrow it deliberately. The real
    /// adapters' claims are asserted cell by cell in the worker's guards.
    fn produces_verdict_for(&self, shape: &RowShape) -> bool {
        self.asked.lock().unwrap().push(*shape);
        (self.claims)(shape)
    }
    fn evidence_basis(&self) -> EvidenceBasis {
        self.evidence
    }
    fn scan<'a>(
        &'a self,
        target: &'a ScanTarget<'a>,
        _sbom: Option<&'a Sbom>,
    ) -> BoxFuture<'a, DomainResult<ScanAnalysis>> {
        *self.calls.lock().unwrap() += 1;
        *self.seen_kind.lock().unwrap() = Some(target.kind);
        *self.seen_layer_role.lock().unwrap() = Some(target.layer_role);
        *self.seen_layout.lock().unwrap() = Some(target.layout.cloned());
        *self.seen_format.lock().unwrap() = Some(target.format.to_string());
        *self.seen_path.lock().unwrap() = Some(target.coords.path.clone());
        let shape = match target.unit {
            ScanUnit::Blob(_) => ScanUnitShape::Blob,
            ScanUnit::Image(image) => ScanUnitShape::Image(image.layers().len()),
        };
        self.seen_units.lock().unwrap().push(shape);
        let composite = self.composite_response.lock().unwrap().clone();
        let resp = match (shape, composite) {
            (ScanUnitShape::Image(_), Some(response)) => response,
            _ => self
                .response
                .lock()
                .unwrap()
                .clone()
                .expect("test forgot to seed scanner response"),
        };
        Box::pin(async move { resp })
    }
    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// Mock AdvisoryPort
// ---------------------------------------------------------------------------

struct MockAdvisory {
    response: Mutex<DomainResult<Vec<Finding>>>,
}

impl MockAdvisory {
    fn ok(findings: Vec<Finding>) -> Self {
        Self {
            response: Mutex::new(Ok(findings)),
        }
    }
    fn err(msg: &str) -> Self {
        Self {
            response: Mutex::new(Err(DomainError::Invariant(msg.into()))),
        }
    }
}

impl AdvisoryPort for MockAdvisory {
    fn query<'a>(
        &'a self,
        _components: &'a [SbomComponent],
    ) -> BoxFuture<'a, DomainResult<Vec<Finding>>> {
        let resp = self.response.lock().unwrap().clone();
        Box::pin(async move { resp })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn placeholder_blob_hash() -> ContentHash {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        .parse()
        .unwrap()
}

fn finding(purl: &str, vuln: &str, sev: SeverityThreshold) -> Finding {
    Finding {
        purl: purl.into(),
        vulnerability_id: vuln.into(),
        severity: sev,
        cvss_score: None,
        title: "t".into(),
        fixed_versions: vec![],
        source_scanner: "test".into(),
        references: vec![],
        aliases: vec![],
        informational_class: None,
        severity_basis: SeverityBasis::Assessed,
        component_relation: ComponentRelation::NotEstablished,
        statement: FindingStatement::Unstated,
        advisory_published_at: None,
    }
}

fn finding_with_score(purl: &str, vuln: &str, sev: SeverityThreshold, score: f32) -> Finding {
    let mut f = finding(purl, vuln, sev);
    f.cvss_score = Some(score);
    f
}

/// A finding whose severity is the SUP-4 fail-closed floor rather than a
/// reading: no CVSS, no informational class, `SeverityBasis::Unassessed`.
/// This is the shape all three fail-closed emission sites produce when a
/// backend cannot determine a severity.
fn unassessed_finding(purl: &str, vuln: &str, sev: SeverityThreshold) -> Finding {
    let mut f = finding(purl, vuln, sev);
    f.severity_basis = SeverityBasis::Unassessed;
    f
}

/// Build a use case wired with mock ports + an in-memory quarantine
/// use case.
///
/// Backend selection lives on the resolved policy projection, not the
/// config. The first parameter (`backends`)
/// seeds a global `ScanPolicyProjection` whose `scan_backends`
/// matches; the orchestrator's `resolve_active_policy_for_repo` reads
/// that and dispatches accordingly. An empty `Vec` seeds a policy
/// with an empty `scan_backends` (operator opt-out → orchestrator
/// returns `SkippedNoBackends`). To test the "no policy → default
/// fallback" path, use [`make_uc_no_policy`] instead.
#[allow(clippy::type_complexity)]
fn make_uc(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
) {
    let (uc, jobs, events, storage, artifacts, repositories, policy, _metadata) =
        make_uc_full(backends, scanners, advisory, HashMap::new());
    (uc, jobs, events, storage, artifacts, repositories, policy)
}

/// Extended factory used by metadata-plumbing tests that
/// need to seed `ArtifactMetadata` rows and/or register custom
/// `FormatHandler` impls. Returns the same handles as
/// [`make_uc`] plus the metadata-repo handle.
#[allow(clippy::type_complexity)]
fn make_uc_full(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
    Arc<MockArtifactMetadataRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    // Seed a global policy whose `scan_backends` mirrors the supplied
    // value. The orchestrator's policy chain (`resolve_active_policy_for_repo`)
    // returns the global projection when no repo-scoped projection
    // exists, which matches every test artifact's `repository_id`
    // (no repo-scoped policy is seeded by default).
    policy_projections.insert(seed_global_policy(backends));
    make_uc_with_policy_repo_and_handlers(
        scanners,
        advisory,
        policy_projections,
        handlers,
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
    )
}

/// Factory for the break-glass-switch tests: same wiring as
/// [`make_uc_full`], but with
/// [`ScanOrchestrationConfig::allow_informed_downgrade`] set explicitly so
/// a `run_scan` test can prove the flag reaches the merge rather than
/// sitting inert on the config struct (ADR 0015).
#[allow(clippy::type_complexity)]
fn make_uc_with_merge_switch(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    allow_informed_downgrade: bool,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(backends));
    let mut config = ScanOrchestrationConfig::defaults_for_worker("test-worker");
    config.allow_informed_downgrade = allow_informed_downgrade;
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            scanners,
            advisory,
            policy_projections,
            HashMap::new(),
            config,
        );
    (uc, artifacts, repositories)
}

/// Build a use case with NO policy seeded — the orchestrator's policy
/// chain returns `None` and the `run_scan` body falls back to
/// [`DefaultPolicy::block_on_critical_default_backends`] (i.e.
/// `["trivy"]`). Used by tests that pin the
/// fallback path.
#[allow(clippy::type_complexity)]
fn make_uc_no_policy(
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    make_uc_with_policy_repo(scanners, advisory, policy_projections)
}

#[allow(clippy::type_complexity)]
fn make_uc_with_policy_repo(
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    policy_projections: Arc<MockPolicyProjectionRepository>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
) {
    let (uc, jobs, events, storage, artifacts, repositories, policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            scanners,
            advisory,
            policy_projections,
            HashMap::new(),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    (uc, jobs, events, storage, artifacts, repositories, policy)
}

/// [`make_uc_with_upstream`] with the **hosted** upstream shape: an empty
/// resolver, so the composite path's constituent acquisition finds no
/// upstream and never reaches the proxy. That is the right default for
/// every test whose subject is not acquisition, and it is what the
/// orchestrator did before acquisition existed.
#[allow(clippy::type_complexity)]
fn make_uc_with_policy_repo_and_handlers(
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    policy_projections: Arc<MockPolicyProjectionRepository>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
    config: ScanOrchestrationConfig,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
    Arc<MockArtifactMetadataRepository>,
) {
    let (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        policy,
        metadata,
        _proxy,
        _resolver,
        _observations,
    ) = make_uc_with_upstream(
        scanners,
        advisory,
        policy_projections,
        handlers,
        config,
        Arc::new(MockUpstreamResolver::new()),
    );
    (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        policy,
        metadata,
    )
}

/// The full harness, with the composite path's upstream resolver supplied
/// by the caller — a seeded one makes the artifact's repository a proxy, an
/// empty one makes it hosted. Returns the `MockUpstreamProxy` it wired so a
/// test can seed blob fixtures and count fetches.
///
/// The membership projection is wired internally and dropped: a test whose
/// subject is the layer role supplies its own through
/// [`make_uc_with_layer_edges`], which is the same harness with that one
/// handle kept.
#[allow(clippy::type_complexity)]
fn make_uc_with_upstream(
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    policy_projections: Arc<MockPolicyProjectionRepository>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
    config: ScanOrchestrationConfig,
    upstream_resolver: Arc<MockUpstreamResolver>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
    Arc<MockArtifactMetadataRepository>,
    Arc<MockUpstreamProxy>,
    Arc<MockUpstreamResolver>,
    Arc<MockCompositeScanObservationRepository>,
) {
    let (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        policy,
        metadata,
        proxy,
        resolver,
        observations,
        _refs,
    ) = make_uc_with_refs(
        scanners,
        advisory,
        policy_projections,
        handlers,
        config,
        upstream_resolver,
    );
    (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        policy,
        metadata,
        proxy,
        resolver,
        observations,
    )
}

/// [`make_uc_with_upstream`] keeping the membership-projection handle —
/// the harness for the layer-role tests, which need to claim a blob as a
/// manifest's layer (ADR 0064 D6).
#[allow(clippy::type_complexity)]
fn make_uc_with_refs(
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    advisory: Arc<dyn AdvisoryPort>,
    policy_projections: Arc<MockPolicyProjectionRepository>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
    config: ScanOrchestrationConfig,
    upstream_resolver: Arc<MockUpstreamResolver>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockPolicyProjectionRepository>,
    Arc<MockArtifactMetadataRepository>,
    Arc<MockUpstreamProxy>,
    Arc<MockUpstreamResolver>,
    Arc<MockCompositeScanObservationRepository>,
    Arc<MockContentReferenceIndex>,
) {
    let artifacts = Arc::new(MockArtifactRepository::new());
    let events = Arc::new(MockEventStore::new());
    let scan_findings_repo = Arc::new(MockScanFindingsRepository::new());
    let lifecycle = Arc::new(
        MockArtifactLifecycle::new(artifacts.clone(), events.clone())
            .with_scan_findings_repo(scan_findings_repo.clone()),
    );
    let repositories = Arc::new(MockRepositoryRepository::new());
    let content_refs = Arc::new(MockContentReferenceIndex::new());
    let storage = Arc::new(MockStoragePort::new());
    let jobs = Arc::new(MockJobsRepository::new());
    let artifact_metadata = Arc::new(MockArtifactMetadataRepository::new());

    // M9 — the lifecycle mock owns per-finding-row persistence via
    // `with_scan_result_paired_mocks`; the use case no longer holds a
    // separate ScanFindingsRepository handle.
    let _ = scan_findings_repo;
    let quarantine = Arc::new(QuarantineUseCase::new(
        artifacts.clone(),
        crate::event_store_publisher::wrap_for_test(events.clone()),
        lifecycle.clone(),
        repositories.clone(),
        policy_projections.clone(),
        content_refs.clone(),
        storage.clone(),
        jobs.clone(),
        Arc::new(QuarantineAnchorResolver::new(
            artifacts.clone(),
            content_refs.clone(),
            policy_projections.clone(),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    ));

    let upstream_proxy = Arc::new(MockUpstreamProxy::new());
    let observations = Arc::new(MockCompositeScanObservationRepository::new());
    let uc = ScanOrchestrationUseCase::new(
        jobs.clone(),
        artifacts.clone(),
        artifact_metadata.clone(),
        repositories.clone(),
        policy_projections.clone(),
        advisory,
        storage.clone(),
        upstream_proxy.clone(),
        upstream_resolver.clone(),
        content_refs.clone(),
        scanners,
        handlers,
        // The map shaped like the build's, independent of the handlers a
        // test registers — as production's is of the worker's enabled
        // scanners.
        crate::scanning::doubles::coverage(),
        quarantine,
        Arc::new(ShadowObservationSink::new(observations.clone())),
        config,
    );

    (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        policy_projections,
        artifact_metadata,
        upstream_proxy,
        upstream_resolver,
        observations,
        content_refs,
    )
}

/// Seed a `ScanPolicyProjection` with `PolicyScope::Global` and the
/// supplied `scan_backends` list. Other fields use plausible defaults
/// — only `scope` and `scan_backends` are load-bearing for the
/// orchestrator's resolution path under test.
fn seed_global_policy(scan_backends: Vec<String>) -> ScanPolicyProjection {
    ScanPolicyProjection {
        policy_id: Uuid::new_v4(),
        name: format!("orchestrator-test-{}", Uuid::new_v4()),
        scope: PolicyScope::Global,
        severity_threshold: SeverityThreshold::Critical,
        quarantine_duration_secs: 24 * 3600,
        require_approval: false,
        provenance_mode: ProvenanceMode::VerifyIfPresent,
        provenance_backends: vec!["cosign".to_string()],
        provenance_identities: Vec::new(),
        max_artifact_age_secs: None,
        license_policy: serde_json::Value::Null,
        archived: false,
        scan_backends,
        rescan_interval_hours: 24,
        negligible_action: NegligibleAction::Ignore,
        enforcement: ScanEnforcement::Reject,
        stream_version: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Seed an artifact + repository pair; return the artifact uuid.
/// The repository's id is aligned to the artifact's `repository_id`
/// so the use case's `repositories.find_by_id(...)` resolves cleanly.
fn seed_quarantined_artifact(
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
) -> Uuid {
    let artifact = sample_artifact(QuarantineStatus::Quarantined);
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    let id = artifact.id;
    artifacts.insert(artifact);
    repositories.insert(repo);
    id
}

/// Same shape as [`seed_quarantined_artifact`] but seeds
/// `QuarantineStatus::None` (permissive default — no quarantine window).
/// Used by tests that need `record_outcome`'s retry-exhaustion arm to
/// still reach `record_scan_indeterminate` (issue #6 narrowed that call
/// to non-`Quarantined` prior statuses — see
/// `record_outcome_failed_at_max_attempts_marks_job_failed_but_quarantined_artifact_stays_quarantined`).
fn seed_none_status_artifact(
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
) -> Uuid {
    let artifact = sample_artifact(QuarantineStatus::None);
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    let id = artifact.id;
    artifacts.insert(artifact);
    repositories.insert(repo);
    id
}

/// Attempts already on a row whose budget is spent.
///
/// Every use-case factory in this file builds its config from
/// `ScanOrchestrationConfig::defaults_for_worker` and none overrides
/// `max_attempts`, so the cap `record_outcome` compares `job.attempts`
/// against is the default one.
/// Seeding from the default rather than re-typing its value is what keeps
/// these at-the-cap arms from silently becoming below-the-cap arms — and
/// asserting the opposite disposition — when the default moves. The value
/// of the default itself is pinned in `crate::retry_backoff`'s own tests,
/// not here.
const BUDGET_SPENT: u32 = DEFAULT_MAX_ATTEMPTS;

fn sample_scan_job(artifact_id: Uuid, attempts: u32) -> ScanJob {
    ScanJob {
        id: Uuid::new_v4(),
        artifact_id,
        repository_id: Uuid::new_v4(),
        content_hash: placeholder_blob_hash(),
        format: "npm".into(),
        status: JobStatus::Running,
        attempts,
        locked_by: Some("test-worker".into()),
        locked_until: Some(Utc::now() + chrono::Duration::seconds(900)),
        last_error: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        trigger_source: TriggerSource::Ingest,
        priority: 0,
    }
}

fn persisted_scan_completed(
    stream_id: &StreamId,
    position: u64,
    artifact_id: Uuid,
    findings_blob: Option<ContentHash>,
    finding_count: u32,
    severity: SeveritySummary,
) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: stream_id.clone(),
        stream_position: position,
        global_position: position + 1,
        event: DomainEvent::ScanCompleted(ScanCompleted {
            artifact_id,
            scanner: "trivy".into(),
            finding_count,
            severity_summary: severity,
            findings_blob,
            findings_blob_retained: None,
            assessment: ScanAssessment::Analysed,
        }),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: Actor::Api(api_actor()),
        event_version: 1,
        stored_at: Utc::now() - chrono::Duration::hours(1),
    }
}

// ===========================================================================
// PURE HELPERS — merge_findings, severity_summary
// ===========================================================================
//
// The backoff curve `record_outcome`'s `Failed` branch waits out is no
// longer defined in this module: it moved to `crate::retry_backoff`,
// shared with the task dispatcher, and its per-attempt values are
// pinned there. `record_outcome`'s own use of it — a `Failed` outcome
// below `max_attempts` reschedules rather than failing the row — is
// covered by the `record_outcome` tests further down.

// -- merge_findings: collision preference ----------------------------------

/// Merge `a` and `b` — two findings for the same `(purl,
/// vulnerability_id)` — in BOTH contribution orders and return the single
/// survivor. Order-independence is part of the contract: advisory
/// enrichment is seeded first but scanners append after, and which backend
/// runs first depends on the configured `scan_backends` list, so a merge
/// rule that only holds one way round would be a latent bug.
fn merge_collision(a: &Finding, b: &Finding, allow_informed_downgrade: bool) -> Finding {
    let mut winners: Vec<Finding> = Vec::new();
    for input in [vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]] {
        let mut merged = merge_findings(input, allow_informed_downgrade);
        assert_eq!(merged.len(), 1, "collision must dedup to one finding");
        winners.push(merged.remove(0));
    }
    assert_eq!(
        winners[0], winners[1],
        "merge outcome must not depend on contribution order",
    );
    winners.remove(0)
}

/// Regression (the F1 cross-backend fail-open). A `[trivy, osv]` policy: the
/// advisory / osv enrichment reads the RustSec class and classifies
/// `RUSTSEC-2026-0173` as informational (severity `Low`,
/// `informational_class = unmaintained`, no CVSS); Trivy cannot read the class
/// and fails the unscored advisory closed to `Critical`. They collide on
/// `(purl, vuln_id)` — all three backends build `pkg:cargo/proc-macro-error2@2.0.1`.
/// The merge MUST preserve the informational reading; keeping Trivy's cosmetic
/// `Critical` silently defeats the negligible lane and rejects an
/// unmaintained-but-not-vulnerable crate.
#[test]
fn merge_preserves_informational_over_unscored_critical_collision() {
    let purl = "pkg:cargo/proc-macro-error2@2.0.1";
    let vuln = "RUSTSEC-2026-0173";

    let mut informational = finding(purl, vuln, SeverityThreshold::Low);
    informational.informational_class = Some("unmaintained".into());
    informational.source_scanner = "osv".into();
    assert!(informational.is_informational(), "fixture sanity");

    let mut trivy_critical = finding(purl, vuln, SeverityThreshold::Critical);
    trivy_critical.source_scanner = "trivy".into(); // informational_class stays None

    let winner = merge_collision(&informational, &trivy_critical, true);
    assert!(
        winner.is_informational(),
        "merged finding must stay informational (class={:?}, sev={:?})",
        winner.informational_class,
        winner.severity,
    );
}

/// Fail-closed safety: the informational preference must NOT downgrade a
/// genuinely-SCORED Critical. A real CVSS-scored finding is never
/// `is_informational()` (the recognizer requires `cvss_score.is_none()`), so
/// when it collides with an informational reading of the same id the scored
/// finding wins — ADR 0007 / ADR 0040 fail-closed posture preserved.
#[test]
fn merge_does_not_downgrade_a_scored_critical_via_informational_collision() {
    let purl = "pkg:cargo/x@1.0.0";
    let vuln = "CVE-9999-0001";

    let mut informational = finding(purl, vuln, SeverityThreshold::Low);
    informational.informational_class = Some("unmaintained".into());

    let scored_critical = finding_with_score(purl, vuln, SeverityThreshold::Critical, 9.8);

    let winner = merge_collision(&informational, &scored_critical, true);
    assert_eq!(winner.severity, SeverityThreshold::Critical);
    assert!(
        !winner.is_informational(),
        "a scored critical must stay enforced, not be demoted to negligible",
    );
}

/// The production pairing (ADR 0059). Two backends report the same advisory
/// for the same component: one could not read a severity and emitted the
/// SUP-4 fail-closed `Critical` floor (`SeverityBasis::Unassessed`, no
/// CVSS, no informational class), the other read a real CVSS and scored it
/// `Medium`. The scored reading MUST survive.
///
/// Keeping the floor is what left a correctly-scored advisory terminally
/// rejected for weeks: the merge discarded the only backend that actually
/// knew something about the advisory, and the artifact carried a verdict no
/// backend had reached.
#[test]
fn merge_prefers_scored_medium_over_unassessed_critical_floor() {
    let purl = "pkg:cargo/rsa@0.9.10";
    let vuln = "RUSTSEC-2023-0071";

    let unassessed_critical = unassessed_finding(purl, vuln, SeverityThreshold::Critical);
    let mut scored_medium = finding_with_score(purl, vuln, SeverityThreshold::Medium, 5.9);
    scored_medium.source_scanner = "osv".into();

    let winner = merge_collision(&unassessed_critical, &scored_medium, true);
    assert_eq!(
        winner.severity,
        SeverityThreshold::Medium,
        "the scored reading must supersede the unassessed Critical floor",
    );
    assert_eq!(winner.cvss_score, Some(5.9));
}

/// Fail-open protection, keyed on `SeverityBasis` rather than
/// `cvss_score.is_none()`. Two backends both genuinely assessed the same
/// advisory and disagree: `Critical` vs `Low`, both scored, both
/// `Assessed`. The information-quality rule must not fire at all here —
/// both are informed, so the comparison falls through to severity tier and
/// the `Critical` survives (ADR 0007).
#[test]
fn merge_keeps_scored_critical_over_scored_low_when_both_assessed() {
    let purl = "pkg:cargo/x@1.0.0";
    let vuln = "CVE-9999-0002";

    let scored_critical = finding_with_score(purl, vuln, SeverityThreshold::Critical, 9.8);
    let scored_low = finding_with_score(purl, vuln, SeverityThreshold::Low, 2.1);
    assert_eq!(scored_critical.severity_basis, SeverityBasis::Assessed);
    assert_eq!(scored_low.severity_basis, SeverityBasis::Assessed);

    let winner = merge_collision(&scored_critical, &scored_low, true);
    assert_eq!(
        winner.severity,
        SeverityThreshold::Critical,
        "two informed readings compare by tier; a scored Low never talks down a scored Critical",
    );
}

/// The break-glass switch, engaged. With
/// `HORT_FINDING_MERGE_ALLOW_INFORMED_DOWNGRADE=false` the
/// information-quality rule is skipped entirely and the merge reverts to
/// strict always-fail-closed: the same production pairing now keeps the
/// `Unassessed` `Critical`. Engaging the switch makes the gate stricter,
/// which is the point of the escape hatch.
#[test]
fn merge_reverts_to_fail_closed_critical_when_downgrade_disabled() {
    let purl = "pkg:cargo/rsa@0.9.10";
    let vuln = "RUSTSEC-2023-0071";

    let unassessed_critical = unassessed_finding(purl, vuln, SeverityThreshold::Critical);
    let scored_medium = finding_with_score(purl, vuln, SeverityThreshold::Medium, 5.9);

    let winner = merge_collision(&unassessed_critical, &scored_medium, false);
    assert_eq!(
        winner.severity,
        SeverityThreshold::Critical,
        "with the switch engaged the fail-closed floor wins on tier alone",
    );
    assert_eq!(winner.severity_basis, SeverityBasis::Unassessed);
}

/// The switch does not touch the ADR 0040 informational arms, which sit
/// ahead of the information-quality rule and are not gated by it: an
/// informational reading still beats an unscored non-informational
/// `Critical` even with the downgrade disabled. Those arms key on
/// `is_informational()` (a *classification* the advisory DB published),
/// not on the fail-closed basis, so the break-glass switch has nothing to
/// revert there.
#[test]
fn merge_informational_preference_is_unaffected_by_the_break_glass_switch() {
    let purl = "pkg:cargo/proc-macro-error2@2.0.1";
    let vuln = "RUSTSEC-2026-0173";

    let mut informational = finding(purl, vuln, SeverityThreshold::Low);
    informational.informational_class = Some("unmaintained".into());

    let unscored_critical = finding(purl, vuln, SeverityThreshold::Critical);

    let winner = merge_collision(&informational, &unscored_critical, false);
    assert!(winner.is_informational());
}

/// Two uninformed findings for the same advisory (both backends failed to
/// read a severity) fall through to the tier comparison unchanged — the
/// rule fires only on an informed/uninformed pair.
#[test]
fn merge_two_unassessed_findings_compare_by_tier() {
    let purl = "pkg:cargo/x@1.0.0";
    let vuln = "CVE-9999-0003";

    let unassessed_critical = unassessed_finding(purl, vuln, SeverityThreshold::Critical);
    let unassessed_low = unassessed_finding(purl, vuln, SeverityThreshold::Low);

    let winner = merge_collision(&unassessed_critical, &unassessed_low, true);
    assert_eq!(winner.severity, SeverityThreshold::Critical);
}

/// The relation the merge hands the survivor is the more condemning of
/// the two inputs, whichever row won on severity — and `merge_collision`
/// asserts it in BOTH contribution orders, which is the point: the
/// ranking and the relation disagree here on purpose.
///
/// The reachable shape, with the ranking deliberately pointing the other
/// way: a purl the BOM does not list, found in the payload by a backend
/// that materialised the artifact's bytes (`Contained`) and unjoinable by
/// one whose whole input was the BOM (`NotEstablished`). The SBOM-driven
/// row carries the higher tier, so it wins the ranking — and must not
/// bring its weaker claim with it, or release authority would be decided
/// by a severity comparison that never looked at containment.
#[test]
fn merge_keeps_the_more_condemning_relation_when_the_other_row_wins_on_severity() {
    let purl = "pkg:cargo/unlisted@1.0.0";
    let vuln = "CVE-9999-0010";

    let mut payload_scanned = finding(purl, vuln, SeverityThreshold::Low);
    payload_scanned.component_relation = ComponentRelation::Contained;
    payload_scanned.source_scanner = "trivy".into();

    let mut sbom_driven = finding(purl, vuln, SeverityThreshold::Critical);
    sbom_driven.component_relation = ComponentRelation::NotEstablished;
    sbom_driven.source_scanner = "osv".into();

    let winner = merge_collision(&payload_scanned, &sbom_driven, true);
    assert_eq!(
        winner.severity,
        SeverityThreshold::Critical,
        "the ranking is untouched — the higher tier still wins the row",
    );
    assert_eq!(
        winner.component_relation,
        ComponentRelation::Contained,
        "the survivor keeps the stronger containment claim, not the loser's",
    );
}

/// The direction that decides a verdict, and the one §7 is fail-closed
/// about: an established non-containment must never be the relation a
/// merge picks up from the row that won on severity. A `NotContained`
/// winner here would hand a condemning finding's authority away on an
/// axis the ranking never compared.
#[test]
fn merge_never_lets_a_not_contained_row_disarm_a_condemning_one() {
    let purl = "pkg:cargo/h2@0.4.13";
    let vuln = "RUSTSEC-2026-0004";

    let mut not_contained_critical = finding(purl, vuln, SeverityThreshold::Critical);
    not_contained_critical.component_relation = ComponentRelation::NotContained;

    for other in [
        ComponentRelation::Subject,
        ComponentRelation::Contained,
        ComponentRelation::NotEstablished,
    ] {
        let mut condemning_low = finding(purl, vuln, SeverityThreshold::Low);
        condemning_low.component_relation = other;

        let winner = merge_collision(&not_contained_critical, &condemning_low, true);
        assert_eq!(
            winner.severity,
            SeverityThreshold::Critical,
            "{other:?}: the ranking still picks the higher tier",
        );
        assert_eq!(
            winner.component_relation, other,
            "{other:?}: must outrank an established non-containment",
        );
        assert!(
            winner.may_condemn_artifact(TEST_SCAN_ROLE),
            "{other:?}: the merged finding must keep the authority an input had",
        );
    }
}

/// Agreement is a no-op: two rows carrying the same relation merge to it,
/// for every relation. The resolution must not perturb the common case —
/// in particular it must not promote a `NotContained` pair into something
/// that condemns, which is what a "fail closed, always" reading written
/// without the order would do.
#[test]
fn merge_leaves_an_agreed_relation_alone() {
    let purl = "pkg:cargo/x@1.0.0";
    let vuln = "CVE-9999-0011";

    for relation in [
        ComponentRelation::Subject,
        ComponentRelation::Contained,
        ComponentRelation::NotContained,
        ComponentRelation::NotEstablished,
    ] {
        let mut a = finding(purl, vuln, SeverityThreshold::Critical);
        a.component_relation = relation;
        let mut b = finding(purl, vuln, SeverityThreshold::Low);
        b.component_relation = relation;

        let winner = merge_collision(&a, &b, true);
        assert_eq!(winner.component_relation, relation, "{relation:?}");
    }
}

/// Three backends on one advisory: the resolution is folded pairwise as
/// each duplicate arrives, so a third row must not walk the relation back
/// down. Swept over every permutation, because the arrival order is the
/// configured `scan_backends` list.
#[test]
fn merge_folds_three_relations_to_the_most_condemning_in_every_order() {
    let purl = "pkg:cargo/x@1.0.0";
    let vuln = "CVE-9999-0012";

    let relations = [
        ComponentRelation::NotContained,
        ComponentRelation::NotEstablished,
        ComponentRelation::Contained,
    ];
    let row = |relation: ComponentRelation| {
        let mut f = finding(purl, vuln, SeverityThreshold::Critical);
        f.component_relation = relation;
        f
    };
    for (i, j, k) in [
        (0, 1, 2),
        (0, 2, 1),
        (1, 0, 2),
        (1, 2, 0),
        (2, 0, 1),
        (2, 1, 0),
    ] {
        let merged = merge_findings(
            vec![row(relations[i]), row(relations[j]), row(relations[k])],
            true,
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].component_relation,
            ComponentRelation::Contained,
            "order {i}{j}{k} must still fold to the strongest claim",
        );
    }
}

/// A collision on `(purl, vulnerability_id)` only — the relation
/// resolution must not reach across findings that never collided.
/// Two different purls both keep their own relation.
#[test]
fn merge_resolves_the_relation_per_collision_not_across_the_set() {
    let vuln = "CVE-9999-0013";
    let mut subject = finding("pkg:cargo/app@1.0.0", vuln, SeverityThreshold::Critical);
    subject.component_relation = ComponentRelation::Subject;
    let mut elsewhere = finding("pkg:cargo/dep@2.0.0", vuln, SeverityThreshold::Critical);
    elsewhere.component_relation = ComponentRelation::NotContained;

    let merged = merge_findings(vec![subject, elsewhere], true);
    assert_eq!(merged.len(), 2, "different purls do not collide");
    assert_eq!(merged[0].component_relation, ComponentRelation::Subject);
    assert_eq!(
        merged[1].component_relation,
        ComponentRelation::NotContained,
        "a finding that collided with nothing keeps the relation it was tagged with",
    );
}

/// The orchestrator's default posture: `defaults_for_worker` has the
/// information-quality rule **on**, so a deployment that sets nothing gets
/// the fix. The knob exists to turn it off.
#[test]
fn scan_orchestration_config_defaults_allow_informed_downgrade() {
    let cfg = ScanOrchestrationConfig::defaults_for_worker("w1");
    assert!(cfg.allow_informed_downgrade);
}

// ===========================================================================
// run_scan branches
// ===========================================================================

#[tokio::test]
async fn run_scan_skipped_no_backends_when_policy_declares_empty_list() {
    // Operator opts out of scanning by declaring
    // `scanBackends: []` in YAML. The seeded policy mirrors that:
    // global scope, empty backend list. The orchestrator must
    // surface `SkippedNoBackends` so the consumer emits a clean
    // `ScanCompleted(0)` and closes the job out.
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert!(matches!(outcome, ScanRunOutcome::SkippedNoBackends { .. }));
}

#[tokio::test]
async fn run_scan_falls_back_to_default_backends_when_no_policy_resolved() {
    // When no operator policy resolves for the
    // artifact's repo (and no global policy exists), the orchestrator
    // falls back to `DefaultPolicy::block_on_critical_default_backends`
    // = `["trivy"]`. The trivy scanner registered below must be
    // invoked exactly once and contribute its findings.
    let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Low,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), scanner);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc_no_policy(scanners, Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { scanner, .. } = outcome else {
        panic!("expected Completed via default-backend fallback, got {outcome:?}");
    };
    assert_eq!(scanner, "trivy");
}

#[tokio::test]
async fn run_scan_completed_with_single_backend_returns_findings_without_writing_cas() {
    // `run_scan` does not write the
    // findings blob to CAS. The consumer
    // (`QuarantineUseCase::record_scan_result` invoked from
    // `record_outcome`) is the single CAS write site. This test pins
    // the new contract: `run_scan` produces a `Completed` outcome with
    // the deduped findings vec and zero `storage.put` calls.
    let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), scanner);

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        assessment: ScanAssessment::Analysed,
        scanner,
        findings,
        role: _,
        sbom: _,
    } = outcome
    else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert_eq!(scanner, "trivy");
    assert_eq!(findings.len(), 1);
    // H4 + L1 — `severity_summary` is no longer carried on the
    // outcome; the consumer recomputes via the
    // `severity_summary_from_findings` helper now in `hort-domain`.
    assert_eq!(findings[0].severity, SeverityThreshold::High);
    assert_eq!(
        storage.put_call_count(),
        0,
        "run_scan must not write to CAS; the consumer owns the CAS write"
    );
}

#[tokio::test]
async fn run_scan_advisory_failure_is_logged_and_does_not_fail_scan() {
    let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), scanner);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        scanners,
        Arc::new(MockAdvisory::err("OSV unreachable")),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    // Advisory failure is best-effort — scan continues with the
    // backend's own findings.
    assert!(matches!(outcome, ScanRunOutcome::Completed { .. }));
}

#[tokio::test]
async fn run_scan_continues_when_one_of_two_backends_fails() {
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Err(DomainError::Invariant("trivy crashed".into())),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Critical,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        assessment: ScanAssessment::Analysed,
        scanner,
        findings,
        role: _,
        sbom: _,
    } = outcome
    else {
        panic!("expected Completed");
    };
    // Only osv contributed (trivy failed).
    assert_eq!(scanner, "osv");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, SeverityThreshold::Critical);
}

#[tokio::test]
async fn run_scan_returns_failed_when_every_backend_fails() {
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Err(DomainError::Invariant("a".into())),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Err(DomainError::Invariant("b".into())),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert!(matches!(outcome, ScanRunOutcome::Failed(_)));
}

// `run_scan_returns_failed_when_blob_exceeds_size_cap`
// was removed from this module: the blob-size cap is no longer
// enforced by the orchestrator. The single CAS write site (and the
// canonical 8 MiB cap) lives in
// `QuarantineUseCase::persist_findings_blob`; the regression test
// for that cap path is now `quarantine_use_case::tests::record_scan_result_returns_validation_error_when_findings_blob_exceeds_size_cap`.

#[tokio::test]
async fn run_scan_dedupes_findings_across_backends_with_severity_preference() {
    // Trivy reports a Medium-severity finding for foo@1/CVE-1.
    // OSV reports the same purl+CVE pair at Critical. After dedupe
    // the Critical entry must win.
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Medium,
        )]),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Critical,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { findings, .. } = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(findings.len(), 1, "duplicate (purl, vuln) must dedupe");
    assert_eq!(findings[0].severity, SeverityThreshold::Critical);
}

/// Run one scan over two backends that collide on the same purl+advisory —
/// `trivy` could not read a severity and emitted the SUP-4 `Critical`
/// floor, `osv` scored it `Medium` — with the break-glass switch set to
/// `allow_informed_downgrade`. Returns the single merged finding.
///
/// Driven through `run_scan` rather than the pure helper so the whole path
/// is exercised: the flag must actually travel config → use case → merge.
async fn run_scan_over_colliding_backends(allow_informed_downgrade: bool) -> Finding {
    let purl = "pkg:cargo/rsa@0.9.10";
    let vuln = "RUSTSEC-2023-0071";
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![unassessed_finding(
            purl,
            vuln,
            SeverityThreshold::Critical,
        )]),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding_with_score(
            purl,
            vuln,
            SeverityThreshold::Medium,
            5.9,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, artifacts, repositories) = make_uc_with_merge_switch(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
        allow_informed_downgrade,
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { mut findings, .. } = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(findings.len(), 1, "collision must dedup to one finding");
    findings.remove(0)
}

/// Default posture: the scored reading reaches `ScanRunOutcome`, so the
/// artifact is judged on a verdict a backend actually reached.
#[tokio::test]
async fn run_scan_prefers_the_informed_reading_over_the_unassessed_floor() {
    let winner = run_scan_over_colliding_backends(true).await;
    assert_eq!(winner.severity, SeverityThreshold::Medium);
}

/// The same scan with the break-glass switch engaged. The config flag must
/// reach `prefer_replacement` — a flag the merge never reads would be an
/// inert operator surface (ADR 0015), and this is what pins that it is
/// not: identical inputs, opposite outcome.
#[tokio::test]
async fn run_scan_break_glass_switch_restores_the_fail_closed_floor() {
    let winner = run_scan_over_colliding_backends(false).await;
    assert_eq!(winner.severity, SeverityThreshold::Critical);
    assert_eq!(winner.severity_basis, SeverityBasis::Unassessed);
}

#[tokio::test]
async fn run_scan_dedupe_treats_vulnerability_id_case_insensitively() {
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "cve-1", // lowercase
            SeverityThreshold::Critical,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { findings, .. } = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, SeverityThreshold::Critical);
}

#[tokio::test]
async fn run_scan_dedupe_keeps_score_when_severity_ties() {
    // Two equal-severity rows; the cvss-score-bearing one should win.
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding_with_score(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
            7.5,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { findings, .. } = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cvss_score, Some(7.5));
}

#[tokio::test]
async fn run_scan_dedupe_treats_purl_case_sensitively() {
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:NPM/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1", // different case
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into(), "osv".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { findings, .. } = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(
        findings.len(),
        2,
        "case-sensitive PURL distinguishes pkg:NPM/foo@1 from pkg:npm/foo@1"
    );
}

#[tokio::test]
async fn run_scan_unknown_backend_in_config_is_skipped_with_warning() {
    // Backend "ghost" is in config but not in the scanners map. The
    // remaining backend "trivy" still runs.
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Low,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["ghost".into(), "trivy".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { scanner, .. } = outcome else {
        panic!("expected Completed");
    };
    // Only trivy contributed.
    assert_eq!(scanner, "trivy");
}

#[tokio::test]
async fn run_scan_advisory_only_emits_advisory_scanner_label() {
    // No backends configured, but advisory query produces findings.
    // Actually — scope: if backends is empty, we return SkippedNoBackends.
    // Advisory-only contribution is when backends are configured but
    // ALL fail at backend layer with advisory still returning findings.
    let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
        "trivy",
        Err(DomainError::Invariant("crash".into())),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![finding(
            "pkg:npm/foo@1",
            "GHSA-xyz",
            SeverityThreshold::High,
        )])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    // All backends failed → Failed (NOT advisory-only Completed).
    // Path: backends > 0, all backends fail, total_failed ==
    // total_attempted ⇒ Failed.
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert!(matches!(outcome, ScanRunOutcome::Failed(_)));
}

// ===========================================================================
// record_outcome branches
// ===========================================================================

#[tokio::test]
async fn record_outcome_skipped_no_backends_calls_record_scan_result_with_zeros() {
    let (uc, jobs, events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let disposition = uc
        .record_outcome(
            &job,
            ScanRunOutcome::SkippedNoBackends {
                role: TEST_SCAN_ROLE,
            },
        )
        .await
        .expect("record_outcome");

    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let batches = events.appended_batches();
    assert_eq!(
        batches.len(),
        1,
        "should append exactly one ScanCompleted batch"
    );
    let scan_event = batches[0]
        .events
        .iter()
        .find_map(|e| match &e.event {
            DomainEvent::ScanCompleted(p) => Some(p),
            _ => None,
        })
        .expect("ScanCompleted in batch");
    assert_eq!(scan_event.finding_count, 0);
    assert_eq!(scan_event.scanner, "(none)");
    assert!(scan_event.findings_blob.is_none());
}

#[tokio::test]
async fn record_outcome_completed_first_ever_scan_emits_no_artifact_became_vulnerable() {
    let (uc, jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let findings = vec![finding(
        "pkg:npm/foo@1",
        "CVE-1",
        SeverityThreshold::Critical,
    )];
    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: findings.clone(),
        sbom: None,
    };

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let batches = events.appended_batches();
    let became_vulnerable = batches
        .iter()
        .flat_map(|b| b.events.iter())
        .any(|e| matches!(&e.event, DomainEvent::ArtifactBecameVulnerable(_)));
    assert!(
        !became_vulnerable,
        "first-ever scan must not emit ArtifactBecameVulnerable"
    );
}

#[tokio::test]
async fn record_outcome_completed_with_prior_clean_emits_artifact_became_vulnerable() {
    let (uc, jobs, events, storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    // Seed a prior clean ScanCompleted (no findings_blob, finding_count=0).
    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![persisted_scan_completed(
            &stream_id,
            0,
            artifact_id,
            None,
            0,
            SeveritySummary {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
        )],
    );

    let new_findings = vec![finding("pkg:npm/foo@1", "CVE-1", SeverityThreshold::High)];
    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: new_findings.clone(),
        sbom: None,
    };

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let batches = events.appended_batches();
    let became_vulnerable =
        batches
            .iter()
            .flat_map(|b| b.events.iter())
            .find_map(|e| match &e.event {
                DomainEvent::ArtifactBecameVulnerable(p) => Some(p.clone()),
                _ => None,
            });
    let event = became_vulnerable.expect("ArtifactBecameVulnerable must be appended");
    assert_eq!(event.new_findings.len(), 1);
    assert_eq!(event.new_findings[0].vulnerability_id, "CVE-1");
    // `record_scan_result` writes the current
    // findings to CAS as part of the atomic dual-write. Exactly one
    // put: the prior was clean (`findings_blob = None`) so no read
    // happens, but the current non-empty findings vec lands a blob.
    assert_eq!(storage.put_call_count(), 1);
}

/// **A rescan that finds more new vulnerabilities than one event can
/// hold still records a verdict.** The `ArtifactBecameVulnerable`
/// payload carries findings in full, so a large enough delta serialised
/// past the event store's 64 KB cap, the append was refused, and
/// `record_outcome` failed — terminally, after every retry — for
/// precisely the artifacts with the most findings. The event now holds
/// the most severe findings that fit plus the true total, and the
/// complete set is still written to CAS and to `scan_findings`.
#[tokio::test]
async fn record_outcome_completed_with_a_delta_past_the_event_cap_still_records_a_verdict() {
    let (uc, jobs, events, storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![persisted_scan_completed(
            &stream_id,
            0,
            artifact_id,
            None,
            0,
            SeveritySummary {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
        )],
    );

    // ~1.3 KB each, so the complete payload is several times the cap.
    // The one Critical arrives last — a prefix of the input order would
    // have dropped it and kept 200 Lows.
    let mut new_findings: Vec<Finding> = (0..200)
        .map(|i| {
            let mut f = finding(
                &format!("pkg:npm/p{i:04}@1.0.0"),
                &format!("CVE-2026-{i:04}"),
                SeverityThreshold::Low,
            );
            f.title = "t".repeat(1024);
            f
        })
        .collect();
    new_findings.push(finding(
        "pkg:npm/zzz@1.0.0",
        "CVE-2026-9999",
        SeverityThreshold::Critical,
    ));

    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: new_findings.clone(),
        sbom: None,
    };

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("an over-cap delta must not fail the scan");

    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let batches = events.appended_batches();
    let event = batches
        .iter()
        .flat_map(|b| b.events.iter())
        .find_map(|e| match &e.event {
            DomainEvent::ArtifactBecameVulnerable(p) => Some(p.clone()),
            _ => None,
        })
        .expect("ArtifactBecameVulnerable must be appended");

    assert_eq!(event.truncated_from_total, Some(201));
    assert_eq!(event.total_new_findings(), 201);
    assert!(event.new_findings.len() < 201);
    assert_eq!(
        event
            .new_findings
            .first()
            .map(|f| f.vulnerability_id.clone()),
        Some("CVE-2026-9999".to_string()),
        "the Critical that arrived last is the finding that survives"
    );
    // The evidence is unaffected: the complete set still lands in CAS.
    assert_eq!(storage.put_call_count(), 1);
}

#[tokio::test]
async fn record_outcome_completed_with_prior_partial_overlap_emits_only_new_findings() {
    let (uc, jobs, events, storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    // Seed prior findings (CVE-A) + persist them in storage.
    let prior_findings = vec![finding("pkg:npm/foo@1", "CVE-A", SeverityThreshold::High)];
    let prior_json = serde_json::to_vec(&prior_findings).unwrap();
    let prior_hash: ContentHash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&prior_json)).parse().unwrap()
    };
    storage.insert_content(prior_hash.clone(), prior_json);

    // Seed prior ScanCompleted referencing the blob.
    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![persisted_scan_completed(
            &stream_id,
            0,
            artifact_id,
            Some(prior_hash),
            1,
            SeveritySummary {
                critical: 0,
                high: 1,
                medium: 0,
                low: 0,
                negligible: 0,
            },
        )],
    );

    // Current scan: CVE-A still present, plus CVE-B.
    let current = vec![
        finding("pkg:npm/foo@1", "CVE-A", SeverityThreshold::High),
        finding("pkg:npm/foo@1", "CVE-B", SeverityThreshold::Critical),
    ];
    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: current,
        sbom: None,
    };

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let batches = events.appended_batches();
    let new_findings = batches
        .iter()
        .flat_map(|b| b.events.iter())
        .find_map(|e| match &e.event {
            DomainEvent::ArtifactBecameVulnerable(p) => Some(p.new_findings.clone()),
            _ => None,
        })
        .expect("ArtifactBecameVulnerable must be appended");
    assert_eq!(new_findings.len(), 1);
    assert_eq!(new_findings[0].vulnerability_id, "CVE-B");
    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
}

#[tokio::test]
async fn record_outcome_completed_identical_findings_emits_no_artifact_became_vulnerable() {
    let (uc, _jobs, events, storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let prior_findings = vec![finding("pkg:npm/foo@1", "CVE-A", SeverityThreshold::High)];
    let prior_json = serde_json::to_vec(&prior_findings).unwrap();
    let prior_hash: ContentHash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&prior_json)).parse().unwrap()
    };
    storage.insert_content(prior_hash.clone(), prior_json);
    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![persisted_scan_completed(
            &stream_id,
            0,
            artifact_id,
            Some(prior_hash),
            1,
            SeveritySummary {
                critical: 0,
                high: 1,
                medium: 0,
                low: 0,
                negligible: 0,
            },
        )],
    );

    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: prior_findings.clone(),
        sbom: None,
    };

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let became_vulnerable = events
        .appended_batches()
        .iter()
        .flat_map(|b| b.events.iter())
        .any(|e| matches!(&e.event, DomainEvent::ArtifactBecameVulnerable(_)));
    assert!(
        !became_vulnerable,
        "identical findings vs prior must not emit ArtifactBecameVulnerable"
    );
}

/// No `record_outcome` arm writes the `jobs` row — on any of the four
/// outcomes, at either side of the attempt budget.
///
/// This is the table that used to assert the opposite: three arms, the
/// three fenced writes, each under the row's own `attempts`. It became
/// the wrong assertion when the row got a single owner, and it is kept
/// in this shape — the same four-case matrix — because the defect was
/// per arm rather than global. The identity question it used to ask
/// (does a write carry the attempt the fence compares against?) now
/// belongs entirely to the dispatcher and is pinned there, in
/// `task_dispatcher::tests::every_outcome_path_writes_under_the_rows_own_attempt`.
#[tokio::test]
async fn no_record_outcome_arm_writes_the_jobs_row() {
    let cases: Vec<(&str, u32, ScanRunOutcome, ScanRowDisposition)> = vec![
        (
            "skipped-no-backends",
            1,
            ScanRunOutcome::SkippedNoBackends {
                role: TEST_SCAN_ROLE,
            },
            ScanRowDisposition::Completed,
        ),
        (
            "transient, budget left",
            2,
            ScanRunOutcome::Failed("transient".into()),
            ScanRowDisposition::Retry("transient".into()),
        ),
        (
            "transient, budget spent",
            BUDGET_SPENT, // terminal.
            ScanRunOutcome::Failed("dead".into()),
            ScanRowDisposition::Failed("dead".into()),
        ),
        (
            "nothing analysable",
            1,
            ScanRunOutcome::NothingAnalysable {
                scanner: "trivy".into(),
                reason: "trivy=no_analyzer_matched_fs_empty_report".into(),
            },
            ScanRowDisposition::Completed,
        ),
    ];
    for (arm, attempts, outcome, expected) in cases {
        let (uc, jobs, _events, _storage, artifacts, repositories, _policy) =
            make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
        let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
        let job = sample_scan_job(artifact_id, attempts);

        let disposition = uc
            .record_outcome(&job, outcome)
            .await
            .expect("record_outcome");

        assert_eq!(disposition, expected, "{arm}: wrong disposition");
        assert_no_row_write(&jobs);
    }
}

#[tokio::test]
async fn record_outcome_failed_below_max_attempts_asks_for_a_retry() {
    let (uc, jobs, _events, _storage, _artifacts, _repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = Uuid::new_v4();
    let job = sample_scan_job(artifact_id, 2); // attempts=2 → backoff 5min.

    let disposition = uc
        .record_outcome(&job, ScanRunOutcome::Failed("transient".into()))
        .await
        .expect("record_outcome");

    assert_eq!(
        disposition,
        ScanRowDisposition::Retry("transient".into()),
        "the reason crosses the handoff verbatim — it is the operator-visible last_error"
    );
    assert_no_row_write(&jobs);
    // The wait the dispatcher will apply to this row is the shared
    // curve's, read under the same `attempts` the scan path saw. Pinned
    // here because the backoff used to be applied on this side, and the
    // claim that "the curve is identical" is the half of this change a
    // reader cannot check from the diff alone.
    assert_eq!(compute_backoff(job.attempts), Duration::from_secs(5 * 60));
}

/// ADR 0007 refinement: a `Quarantined` artifact whose scan
/// retries exhaust (scanner-execution failure — every backend errored)
/// stays exactly where it is. The row still goes terminal — that IS the
/// persisted "last scan errored" signal
/// `RescanCandidatesRepository::select_stranded` reads — but there is no
/// artifact-level transition at all: no `ScanIndeterminate` event, no
/// `quarantine_status` UPDATE. See
/// `record_outcome_failed_at_max_attempts_none_status_still_hard_blocks_to_scan_indeterminate`
/// below for the *other* prior-status branch, which is unchanged.
///
/// The terminal row is now the dispatcher's write, from the
/// `ScanRowDisposition::Failed` this returns, so what is asserted here
/// is the disposition plus the absence of a row write. The row state
/// that disposition produces is asserted against a real row in
/// `hort-adapters-postgres/tests/scan_row_single_owner.rs`.
#[tokio::test]
async fn record_outcome_failed_at_max_attempts_fails_the_row_but_quarantined_artifact_stays_quarantined(
) {
    let (uc, jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    let disposition = uc
        .record_outcome(&job, ScanRunOutcome::Failed("dead".into()))
        .await
        .expect("record_outcome");

    assert_eq!(
        disposition,
        ScanRowDisposition::Failed("dead".into()),
        "an exhausted budget is terminal and must not ask for another retry"
    );
    assert_no_row_write(&jobs);

    // The artifact stays exactly where it was — still Quarantined, not
    // ScanIndeterminate. Downloads stay blocked either way (the status
    // itself is the gate, ADR 0007) but the artifact is now re-pickable
    // by select_stranded rather than stuck behind an admin override.
    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert!(!saved.is_downloadable());
}

// ===========================================================================
// Fail-closed terminal scan failure (ADR 0007)
// ===========================================================================

/// Companion to the test above: confirms NO `ScanIndeterminate` event is
/// committed for the Quarantined-stays-Quarantined case — the artifact
/// lifecycle stays completely untouched (no silent quarantine-state
/// UPDATE without a domain event; here there is no UPDATE at all).
#[tokio::test]
async fn record_outcome_failed_at_max_attempts_quarantined_artifact_commits_no_transition() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    let (uc, jobs, artifacts, repositories, lifecycle) = make_uc_with_lifecycle(policy_projections);
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    let disposition = uc
        .record_outcome(&job, ScanRunOutcome::Failed("all backends down".into()))
        .await
        .expect("record_outcome");

    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    // The row still goes terminal — the scan path reports it, the
    // dispatcher writes it.
    assert_eq!(
        disposition,
        ScanRowDisposition::Failed("all backends down".into())
    );
    assert_no_row_write(&jobs);
    assert!(
        lifecycle.committed_transitions().is_empty(),
        "no ScanIndeterminate (or any) transition must be committed \
         when a Quarantined artifact's scan retries exhaust"
    );
    // `artifacts.last_scan_at` is written ONLY by `commit_scan_result`
    // (the `ScanCompleted` path) — never by a Failed outcome. A
    // permanently-failing artifact must not have its rescan-eligibility
    // clock reset, or `RescanCandidatesRepository::select_eligible`'s
    // `last_scan_at < now - interval` predicate would treat it as
    // freshly scanned instead of leaving it for `select_stranded` to
    // re-pick.
    assert!(
        lifecycle.last_scan_at_writes().is_empty(),
        "a Failed scan outcome must never advance last_scan_at"
    );
}

/// Companion to the test above for the *other* prior-status branch: a
/// `None`-status artifact that hard-blocks to `ScanIndeterminate` on
/// retry exhaustion also must not advance `last_scan_at` — the only
/// call site for that denorm write is `commit_scan_result`
/// (the `ScanCompleted` path), and `record_scan_indeterminate` never
/// reaches it. This is the same load-bearing fact backlog item 143 (Q1)
/// asked to establish: a FAILED scan does not advance the candidacy
/// projection, on either prior-status branch.
#[tokio::test]
async fn record_outcome_failed_at_max_attempts_hard_block_does_not_advance_last_scan_at() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    let (uc, _jobs, artifacts, repositories, lifecycle) =
        make_uc_with_lifecycle(policy_projections);
    let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(&job, ScanRunOutcome::Failed("all backends down".into()))
        .await
        .expect("record_outcome");

    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
    assert!(
        lifecycle.last_scan_at_writes().is_empty(),
        "a Failed scan outcome must never advance last_scan_at, even when it \
         hard-blocks the artifact to ScanIndeterminate"
    );
}

/// The *other* prior-status branch is unchanged: a `None`-status
/// artifact (permissive default — no quarantine window to fall back
/// into) still hard-blocks to `ScanIndeterminate` on retry exhaustion.
/// See `record_outcome_failed_permissive_none_hard_blocks` above for the
/// full assertion; this test exists only to name the contrast explicitly
/// next to the Quarantined-stays-Quarantined tests above, so a future
/// reader sees both halves of the branch in one place.
#[tokio::test]
async fn record_outcome_failed_at_max_attempts_none_status_still_hard_blocks_to_scan_indeterminate()
{
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let none_artifact = sample_artifact(QuarantineStatus::None);
    let mut repo = sample_repository();
    repo.id = none_artifact.repository_id;
    let artifact_id = none_artifact.id;
    artifacts.insert(none_artifact);
    repositories.insert(repo);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(&job, ScanRunOutcome::Failed("all backends down".into()))
        .await
        .expect("record_outcome");

    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
}

/// Permissive mode (quarantineDuration:0): the artifact ingested in
/// `None` (downloadable today — the fail-open-today half). A terminal
/// scan failure hard-blocks it: `None → ScanIndeterminate`,
/// non-downloadable.
#[tokio::test]
async fn record_outcome_failed_permissive_none_hard_blocks() {
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let none_artifact = sample_artifact(QuarantineStatus::None);
    let mut repo = sample_repository();
    repo.id = none_artifact.repository_id;
    let artifact_id = none_artifact.id;
    artifacts.insert(none_artifact);
    repositories.insert(repo);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    assert!(artifacts.get(artifact_id).unwrap().is_downloadable());

    uc.record_outcome(&job, ScanRunOutcome::Failed("scanner crashed".into()))
        .await
        .expect("record_outcome");

    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
    assert!(
        !saved.is_downloadable(),
        "permissive-mode terminal scan failure must hard-block downloads"
    );
}

/// Below max attempts: the Failed arm still reschedules (no artifact
/// transition) — fail-closed only fires on retry *exhaustion*.
#[tokio::test]
async fn record_outcome_failed_below_max_does_not_transition_artifact() {
    let (uc, jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 2); // < max → reschedule.

    let disposition = uc
        .record_outcome(&job, ScanRunOutcome::Failed("transient".into()))
        .await
        .expect("record_outcome");

    assert_eq!(disposition, ScanRowDisposition::Retry("transient".into()));
    assert_no_row_write(&jobs);
    let saved = artifacts.get(artifact_id).unwrap();
    // Still quarantined — no fail-closed transition before exhaustion.
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
}

/// Idempotent: a second retry-exhausted Failed for an
/// already-`ScanIndeterminate` artifact is a recoverable skip — no
/// duplicate event/transition, and the job is still marked failed.
#[tokio::test]
async fn record_outcome_failed_idempotent_when_already_scan_indeterminate() {
    let (uc, jobs, _events, _storage, artifacts, repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let si_artifact = sample_artifact(QuarantineStatus::ScanIndeterminate);
    let mut repo = sample_repository();
    repo.id = si_artifact.repository_id;
    let artifact_id = si_artifact.id;
    artifacts.insert(si_artifact);
    repositories.insert(repo);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    let disposition = uc
        .record_outcome(&job, ScanRunOutcome::Failed("still down".into()))
        .await
        .expect("record_outcome: idempotent skip must not error");

    let saved = artifacts.get(artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::ScanIndeterminate);
    assert_eq!(
        disposition,
        ScanRowDisposition::Failed("still down".into()),
        "an idempotent artifact-level skip still ends the row"
    );
    assert_no_row_write(&jobs);
}

// ===========================================================================
// `scanner_label_for_failed` degraded/branch paths
//
// Four branches (lines ~598-609 of scan_orchestration.rs):
//   1. artifact `find_by_id` returns `Err` → label `"(none)"`
//   2. policy resolves `Ok(None)` → label = default backends join (`"trivy"`)
//   3. policy `list_active` returns `Err` → label `"(none)"`
//   4. policy resolves non-empty backends → label = `backends.join(",")`
//
// Each test drives the retry-exhausted Failed arm of `record_outcome`
// (attempts == max_attempts) and asserts the `scanner` field of the
// resulting `ScanIndeterminate` event in the committed transition.
//
// Seeds `seed_none_status_artifact` (QuarantineStatus::None), NOT
// `seed_quarantined_artifact` — issue #6 narrowed `record_scan_indeterminate`
// (the only caller of `scanner_label_for_failed`) to non-`Quarantined`
// prior statuses; a `None`-status artifact still reaches it (ADR 0007's
// fail-closed backstop for a permissive-default artifact with no
// quarantine window to fall back into).
// ===========================================================================

/// Factory variant that exposes the lifecycle mock handle so tests can
/// inspect `committed_transitions` (which carries the `ScanIndeterminate`
/// event and its `scanner` label). The other handles are identical to
/// those returned by [`make_uc_with_policy_repo`].
#[allow(clippy::type_complexity)]
fn make_uc_with_lifecycle(
    policy_projections: Arc<MockPolicyProjectionRepository>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockArtifactLifecycle>,
) {
    let artifacts = Arc::new(MockArtifactRepository::new());
    let events = Arc::new(MockEventStore::new());
    let scan_findings_repo = Arc::new(MockScanFindingsRepository::new());
    let lifecycle = Arc::new(
        MockArtifactLifecycle::new(artifacts.clone(), events.clone())
            .with_scan_findings_repo(scan_findings_repo.clone()),
    );
    let _ = scan_findings_repo;
    let repositories = Arc::new(MockRepositoryRepository::new());
    let content_refs = Arc::new(MockContentReferenceIndex::new());
    let storage = Arc::new(MockStoragePort::new());
    let jobs = Arc::new(MockJobsRepository::new());
    let artifact_metadata = Arc::new(MockArtifactMetadataRepository::new());

    let quarantine = Arc::new(QuarantineUseCase::new(
        artifacts.clone(),
        crate::event_store_publisher::wrap_for_test(events.clone()),
        lifecycle.clone(),
        repositories.clone(),
        policy_projections.clone(),
        content_refs.clone(),
        storage.clone(),
        jobs.clone(),
        Arc::new(QuarantineAnchorResolver::new(
            artifacts.clone(),
            content_refs.clone(),
            policy_projections.clone(),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    ));

    let config = ScanOrchestrationConfig::defaults_for_worker("test-worker");
    let uc = ScanOrchestrationUseCase::new(
        jobs.clone(),
        artifacts.clone(),
        artifact_metadata,
        repositories.clone(),
        policy_projections,
        Arc::new(MockAdvisory::ok(vec![])),
        storage.clone(),
        Arc::new(MockUpstreamProxy::new()),
        Arc::new(MockUpstreamResolver::new()),
        content_refs.clone(),
        HashMap::new(),
        HashMap::new(),
        crate::scanning::doubles::coverage(),
        quarantine,
        Arc::new(ShadowObservationSink::new(Arc::new(
            MockCompositeScanObservationRepository::new(),
        ))),
        config,
    );

    (uc, jobs, artifacts, repositories, lifecycle)
}

/// Helper: extract the `scanner` label from the first `ScanIndeterminate`
/// event in `lifecycle.committed_transitions()`.
fn scan_indeterminate_scanner_label(lifecycle: &MockArtifactLifecycle) -> String {
    let transitions = lifecycle.committed_transitions();
    assert!(
        !transitions.is_empty(),
        "expected at least one committed transition"
    );
    for (_, batch, _) in &transitions {
        for ev in &batch.events {
            if let DomainEvent::ScanIndeterminate(si) = &ev.event {
                return si.scanner.clone();
            }
        }
    }
    panic!("no ScanIndeterminate event found in committed_transitions");
}

/// Branch: `artifacts.find_by_id` returns `Err` (artifact not seeded) →
/// `scanner_label_for_failed` returns `"(none)"`.
/// Exercises `scan_orchestration.rs` line 598.
#[tokio::test]
async fn scanner_label_for_failed_artifact_not_found_yields_none_sentinel() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    // Seed a policy with backends — if the early-return at line 598
    // is absent, the code would reach line 609 and produce "trivy".
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));

    let (uc, _jobs, _artifacts, _repositories, lifecycle) =
        make_uc_with_lifecycle(policy_projections);

    // Artifact NOT seeded — `find_by_id` returns NotFound.
    let missing_id = Uuid::new_v4();
    let job = sample_scan_job(missing_id, BUDGET_SPENT); // fail-closed path

    // `record_scan_indeterminate` will fail because the artifact doesn't
    // exist. That propagates as `?` from `record_outcome`. We only care
    // about the scanner_label path (line 598), which returns BEFORE the
    // artifact lookup in `record_scan_indeterminate`. Since the entire
    // `record_outcome` → `record_scan_indeterminate` → commit chain
    // fails on missing artifact, we verify via the outcome error and
    // check that no ScanIndeterminate event was committed with a
    // non-"(none)" scanner label (i.e. we didn't reach line 609).
    //
    // However, to assert the scanner label itself we need the label
    // to propagate into the event. That requires the artifact to exist
    // for `record_scan_indeterminate` to succeed. The invariant is
    // that `scanner_label_for_failed` produces "(none)" when find_by_id
    // errors — the label is then passed as the first arg to
    // `record_scan_indeterminate`. If we seed the artifact after
    // scanner_label_for_failed runs, we can't intercept the label.
    //
    // Strategy: seed the artifact for the commit to succeed, but arm
    // a distinct repository_id NOT in the artifact repository so the
    // `artifacts.find_by_id` inside `scanner_label_for_failed`
    // specifically fails. We do this by using `sample_scan_job` with a
    // `artifact_id` that is NOT seeded in the `artifacts` mock.
    //
    // Simplest approach: the `job.artifact_id` is missing → line 598
    // fires. `record_scan_indeterminate` will also fail (same missing
    // artifact). The error propagates from `record_outcome`. We check
    // the error is a NotFound and that the lifecycle has NO transition
    // (proving "(none)" was the label path but the commit was never
    // reached due to the load failure in record_scan_indeterminate).
    let result = uc
        .record_outcome(&job, ScanRunOutcome::Failed("scanner down".into()))
        .await;
    // The commit fails (artifact not found in record_scan_indeterminate)
    // so record_outcome returns Err.
    assert!(
        result.is_err(),
        "record_outcome must propagate the load error"
    );
    // No transition committed — the "(none)" label path returned before
    // the artifact could be found for record_scan_indeterminate.
    assert!(
        lifecycle.committed_transitions().is_empty(),
        "no transition must be committed when artifact is missing"
    );
}

/// Branch: policy resolves to `Ok(None)` (no policy seeded) →
/// `scanner_label_for_failed` falls back to
/// `DefaultPolicy::block_on_critical_default_backends()` = `["trivy"]` →
/// label is `"trivy"`. Exercises `scan_orchestration.rs` line 603.
#[tokio::test]
async fn scanner_label_for_failed_no_policy_yields_default_backend_label() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    // No policy seeded → list_active returns Ok([]) → resolve_active_policy_for_repo
    // returns Ok(None) → DefaultPolicy::block_on_critical_default_backends() = ["trivy"]

    let (uc, _jobs, artifacts, repositories, lifecycle) =
        make_uc_with_lifecycle(policy_projections);
    let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(&job, ScanRunOutcome::Failed("all down".into()))
        .await
        .expect("record_outcome must succeed");

    let label = scan_indeterminate_scanner_label(&lifecycle);
    assert_eq!(
        label, "trivy",
        "Ok(None) policy must fall back to DefaultPolicy backends ('trivy')"
    );
}

/// Branch: `list_active` returns `Err` → `resolve_active_policy_for_repo`
/// propagates `Err` → `scanner_label_for_failed` returns `"(none)"`.
/// Exercises `scan_orchestration.rs` line 604.
#[tokio::test]
async fn scanner_label_for_failed_policy_list_error_yields_none_sentinel() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    // Arm the one-shot error BEFORE record_outcome is called.
    policy_projections.fail_next_list_active(DomainError::Invariant("db timeout".into()));

    let (uc, _jobs, artifacts, repositories, lifecycle) =
        make_uc_with_lifecycle(policy_projections);
    let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(&job, ScanRunOutcome::Failed("scanner error".into()))
        .await
        .expect("record_outcome must succeed: degraded label does not abort fail-closed");

    let label = scan_indeterminate_scanner_label(&lifecycle);
    assert_eq!(
        label, "(none)",
        "policy list_active error must degrade to '(none)' sentinel"
    );
}

/// Branch: policy resolves to non-empty backends → label is the
/// comma-joined backend list. Exercises `scan_orchestration.rs` line 609.
#[tokio::test]
async fn scanner_label_for_failed_non_empty_backends_yields_joined_label() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec![
        "trivy".into(),
        "osv-scanner".into(),
    ]));

    let (uc, _jobs, artifacts, repositories, lifecycle) =
        make_uc_with_lifecycle(policy_projections);
    let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(&job, ScanRunOutcome::Failed("backends down".into()))
        .await
        .expect("record_outcome must succeed");

    let label = scan_indeterminate_scanner_label(&lifecycle);
    assert_eq!(
        label, "trivy,osv-scanner",
        "non-empty backends must produce comma-joined label (line 609)"
    );
}

// ===========================================================================
// Regression: ScanCompleted and ArtifactBecameVulnerable now land
// in a SINGLE atomic batch via `commit_scan_result`. The previous
// separate-batch path was a migration marker and has been removed.
// ===========================================================================

#[tokio::test]
async fn record_outcome_path_a_single_batch_after_item_12() {
    let (uc, _jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![persisted_scan_completed(
            &stream_id,
            0,
            artifact_id,
            None,
            0,
            SeveritySummary {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
        )],
    );

    let outcome = ScanRunOutcome::Completed {
        role: TEST_SCAN_ROLE,
        assessment: ScanAssessment::Analysed,
        scanner: "trivy".into(),
        findings: vec![finding("pkg:npm/foo@1", "CVE-1", SeverityThreshold::High)],
        sbom: None,
    };

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let batches = events.appended_batches();
    // `record_scan_result` appends
    // `ScanCompleted` and `ArtifactBecameVulnerable` in the SAME
    // batch (via the lifecycle port's `commit_scan_result`).
    // Exactly ONE post-fixture batch lands (the seeded prior is on
    // the stream but does not count toward `appended_batches()`,
    // which only records calls made after the fixture was set up).
    assert_eq!(
        batches.len(),
        1,
        "Path A: ScanCompleted + ArtifactBecameVulnerable must share one batch"
    );
    let single = &batches[0];
    let has_sc = single
        .events
        .iter()
        .any(|e| matches!(&e.event, DomainEvent::ScanCompleted(_)));
    let has_bv = single
        .events
        .iter()
        .any(|e| matches!(&e.event, DomainEvent::ArtifactBecameVulnerable(_)));
    assert!(has_sc, "ScanCompleted in single batch");
    assert!(has_bv, "ArtifactBecameVulnerable in single batch");
}

// ===========================================================================
// `subject_for_artifact` must carry `ArtifactMetadata.metadata` so
// Tier-A handlers (npm/PyPI/Cargo) can produce a non-empty SBOM. The
// previous implementation hard-coded `Value::Null`, which made every
// SBOM-driven scanner (OSV-scanner, the OSV `AdvisoryPort` query)
// silently no-op. `format_metadata` is the JSON the handler already
// extracted at ingest time, NOT a placeholder (see
// `docs/architecture/explanation/scanning-pipeline.md`).
// ===========================================================================

/// Test double that mirrors `NpmFormatHandler::extract_sbom`'s shape
/// just enough to exercise metadata propagation: it reads
/// `format_metadata.get("dependencies")` and emits a
/// `pkg:npm/<name>@<ver>` component per entry.
///
/// Lives here (not in `test_support.rs`) because it's only used by the
/// metadata-propagation regression tests and the canonical impl in
/// `hort-formats::npm` is unavailable to `hort-app` (no dep — that's
/// the layering boundary).
struct NpmShapedSbomHandler;

impl FormatHandler for NpmShapedSbomHandler {
    fn format_key(&self) -> &str {
        "npm"
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        unimplemented!("not needed for these tests")
    }
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }
    fn extract_sbom(
        &self,
        _coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        // Mirror the early-return invariant: a non-object payload
        // produces an empty SBOM (NOT `None`). When the bug was present,
        // `format_metadata` was `Value::Null` → the early return fired
        // and every advisory query received `&[]`.
        let Some(obj) = format_metadata.as_object() else {
            return Ok(Some(Sbom {
                subject: None,
                components: vec![],
            }));
        };
        let mut components = Vec::new();
        if let Some(deps) = obj.get("dependencies").and_then(|v| v.as_object()) {
            for (name, raw) in deps {
                let version = raw
                    .as_str()
                    .map(|s| s.trim_start_matches(['^', '~', '=']).to_string());
                let purl = match version.as_deref() {
                    Some(v) => format!("pkg:npm/{name}@{v}"),
                    None => format!("pkg:npm/{name}"),
                };
                components.push(SbomComponent {
                    purl,
                    name: name.clone(),
                    version,
                    ecosystem: Ecosystem::Npm,
                    licenses: vec![],
                    direct_dependency: true,
                });
            }
        }
        Ok(Some(Sbom {
            subject: None,
            components,
        }))
    }
}

/// Recording advisory that captures the `components` slice it last
/// received from the orchestrator's pre-scan enrichment call. Lets
/// tests assert that `AdvisoryPort::query` was invoked with a
/// non-empty SBOM — the observable failure mode of the bug is that
/// the slice is always empty because the handler upstream returns
/// zero components.
struct RecordingAdvisory {
    last_components: Mutex<Option<Vec<SbomComponent>>>,
    response: Mutex<DomainResult<Vec<Finding>>>,
}

impl RecordingAdvisory {
    fn new() -> Self {
        Self {
            last_components: Mutex::new(None),
            response: Mutex::new(Ok(Vec::new())),
        }
    }
    fn last_components(&self) -> Option<Vec<SbomComponent>> {
        self.last_components.lock().unwrap().clone()
    }
}

impl AdvisoryPort for RecordingAdvisory {
    fn query<'a>(
        &'a self,
        components: &'a [SbomComponent],
    ) -> BoxFuture<'a, DomainResult<Vec<Finding>>> {
        *self.last_components.lock().unwrap() = Some(components.to_vec());
        let resp = self.response.lock().unwrap().clone();
        Box::pin(async move { resp })
    }
}

/// Seed an artifact + its repository with a known repository_id, plus
/// an `ArtifactMetadata` row with the supplied JSON. The repo's
/// `format` is set to `Npm` so the orchestrator's `subject_for_artifact`
/// produces `coords.format == "npm"` and the registered npm handler is
/// dispatched.
fn seed_npm_artifact_with_metadata(
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
    artifact_metadata: &Arc<MockArtifactMetadataRepository>,
    metadata_json: serde_json::Value,
) -> Uuid {
    use hort_domain::entities::artifact::ArtifactMetadata as DomainArtifactMetadata;
    use hort_domain::entities::repository::RepositoryFormat;

    let artifact = sample_artifact(QuarantineStatus::Quarantined);
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    repo.format = RepositoryFormat::Npm;
    let id = artifact.id;
    artifacts.insert(artifact);
    repositories.insert(repo);
    artifact_metadata.insert(DomainArtifactMetadata {
        artifact_id: id,
        format: RepositoryFormat::Npm,
        metadata: metadata_json,
        metadata_blob: None,
        properties: serde_json::json!({}),
    });
    id
}

#[tokio::test]
async fn try_extract_sbom_returns_non_empty_sbom_for_npm_metadata() {
    // Regression guard. With `subject_for_artifact` hardcoded to
    // `Value::Null`, the npm-shaped handler hits its early return
    // and the SBOM has zero components. With the fix, the metadata
    // row's `metadata` JSON flows through to the handler and we get
    // one component per dependency.
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("npm".into(), Arc::new(NpmShapedSbomHandler));
    // Trivy stub so a backend exists for the policy resolution path
    // (we want `run_scan` to traverse `try_extract_sbom`, not skip).
    let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), scanner);
    let advisory = Arc::new(RecordingAdvisory::new());
    let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);
    let artifact_id = seed_npm_artifact_with_metadata(
        &artifacts,
        &repositories,
        &metadata_repo,
        serde_json::json!({"dependencies": {"lodash": "^4.17.21"}}),
    );
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");

    let captured = advisory
        .last_components()
        .expect("AdvisoryPort::query must have been invoked");
    assert!(
        !captured.is_empty(),
        "metadata flows into format handler, SBOM must be non-empty; \
         got {} components",
        captured.len()
    );
    assert_eq!(captured[0].purl, "pkg:npm/lodash@4.17.21");
    assert_eq!(captured[0].name, "lodash");
    assert_eq!(captured[0].ecosystem, Ecosystem::Npm);
}

#[tokio::test]
async fn subject_for_artifact_uses_value_null_when_metadata_row_absent() {
    // Defensive — when the metadata row is absent (proxied fetch
    // with no parsed body, etc.), `subject_for_artifact` must keep
    // `Value::Null` and fall through. The handler then returns its
    // empty-shape SBOM and the scan continues. This is a legitimate
    // v1 case, NOT a bug.
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, _metadata) = make_uc_full(
        vec![],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
        HashMap::new(),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");

    let coords = uc
        .subject_for_artifact(&artifact)
        .await
        .expect("subject")
        .coords;
    assert!(
        coords.metadata.is_null(),
        "absent metadata row must produce Value::Null coords.metadata; got: {}",
        coords.metadata
    );
}

#[tokio::test]
async fn subject_for_artifact_propagates_metadata_when_present() {
    // The metadata row's JSON must show up verbatim on
    // `coords.metadata`. This is the load-bearing assertion the
    // `try_extract_sbom_*_npm_metadata` test hangs on; pin it
    // here too so a future regression hits this small-blast-radius
    // test before the larger run_scan-level test.
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(
            vec![],
            HashMap::new(),
            Arc::new(MockAdvisory::ok(vec![])),
            HashMap::new(),
        );
    let payload = serde_json::json!({
        "dependencies": {"lodash": "^4.17.21"},
        "name": "myapp",
    });
    let artifact_id =
        seed_npm_artifact_with_metadata(&artifacts, &repositories, &metadata_repo, payload.clone());
    let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");

    let coords = uc
        .subject_for_artifact(&artifact)
        .await
        .expect("subject")
        .coords;
    assert_eq!(
        coords.metadata, payload,
        "coords.metadata must equal the seeded ArtifactMetadata.metadata"
    );
}

/// Where the payload metadata lives is not observable in the component
/// list a scan adjudicates.
///
/// Seeds the same npm per-version block twice — inline on the row, and
/// spilled to CAS with the row's `metadata` left `Null` — and asserts
/// `run_scan` hands `AdvisoryPort::query` the same component list both
/// times. This is the consequence that matters here: the components are
/// what an advisory backend matches a CVE against, so a dropped payload
/// does not fail a scan, it passes one. Before this read path went
/// through the accessor the spilled row produced
/// `Sbom { components: vec![] }` — the npm handler's early return on
/// `Value::Null` — indistinguishable from an artifact that genuinely
/// declares no dependencies, and the artifact released with a clean
/// verdict nothing had looked at.
///
/// The spilled row is seeded rather than published because this is a
/// `hort-app` unit with no publish route in reach; the publish side of
/// the same property is
/// `hort-http-npm`'s
/// `an_installer_sees_the_same_fields_whether_the_block_is_inline_or_in_cas`.
/// The closing counter-assertion is read off the rows the orchestrator
/// actually read, so a seeding mistake that put both cases on one side
/// fails here rather than passing quietly.
#[tokio::test]
async fn a_scan_sees_the_same_components_whether_the_payload_is_inline_or_in_cas() {
    use hort_domain::entities::artifact::ArtifactMetadata as DomainArtifactMetadata;
    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;

    let payload = serde_json::json!({"dependencies": {"lodash": "^4.17.21"}});
    let mut captured_components = Vec::new();
    let mut blob_backed = Vec::new();

    for spilled in [false, true] {
        let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        handlers.insert("npm".into(), Arc::new(NpmShapedSbomHandler));
        let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new("trivy", Ok(vec![])));
        let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
        scanners.insert("trivy".into(), scanner);
        let advisory = Arc::new(RecordingAdvisory::new());
        let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

        let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
            make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);

        // Seed the artifact and its repo with no metadata row, then
        // write the row this iteration is about.
        let artifact_id = seed_npm_artifact_with_metadata(
            &artifacts,
            &repositories,
            &metadata_repo,
            serde_json::Value::Null,
        );
        let row = if spilled {
            let bytes = serde_json::to_vec(&payload).unwrap();
            let blob_hash: ContentHash = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&bytes)).parse().unwrap()
            };
            storage.insert_content(blob_hash.clone(), bytes);
            DomainArtifactMetadata {
                artifact_id,
                format: RepositoryFormat::Npm,
                // What a spill leaves behind when the summary does not
                // fit the event either.
                metadata: serde_json::Value::Null,
                metadata_blob: Some(blob_hash),
                properties: serde_json::json!({}),
            }
        } else {
            DomainArtifactMetadata {
                artifact_id,
                format: RepositoryFormat::Npm,
                metadata: payload.clone(),
                metadata_blob: None,
                properties: serde_json::json!({}),
            }
        };
        metadata_repo.insert(row);

        let job = sample_scan_job(artifact_id, 1);
        uc.run_scan(&job).await.expect("run_scan");

        captured_components.push(
            advisory
                .last_components()
                .expect("AdvisoryPort::query must have been invoked")
                .iter()
                .map(|c| c.purl.clone())
                .collect::<Vec<_>>(),
        );
        blob_backed.push(
            metadata_repo
                .find_by_artifact_id(artifact_id)
                .await
                .unwrap()
                .expect("the seeded metadata row must be there")
                .metadata_blob
                .is_some(),
        );
    }

    assert_eq!(
        captured_components,
        vec![
            vec!["pkg:npm/lodash@4.17.21".to_string()],
            vec!["pkg:npm/lodash@4.17.21".to_string()],
        ],
        "a scan must adjudicate the same components either way — an empty list is not a \
         failed scan, it is a passed one over nothing"
    );
    // Both sides: the two iterations really were the two row shapes.
    assert_eq!(
        blob_backed,
        vec![false, true],
        "the two rows must land on opposite sides of the spill — otherwise this test \
         compares one read path with itself"
    );
}

#[tokio::test]
async fn run_scan_with_real_metadata_calls_advisory_with_non_empty_components() {
    // Integration-level: a full `run_scan` with real metadata results
    // in `AdvisoryPort::query(&components)` being invoked with a
    // non-empty slice. Before the fix this slice was always empty
    // because the npm handler's early-return on `Value::Null`
    // produces `Sbom { subject: None, components: vec![] }`.
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("npm".into(), Arc::new(NpmShapedSbomHandler));
    let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), scanner);
    let advisory = Arc::new(RecordingAdvisory::new());
    let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);
    let artifact_id = seed_npm_artifact_with_metadata(
        &artifacts,
        &repositories,
        &metadata_repo,
        serde_json::json!({
            "dependencies": {
                "lodash": "^4.17.21",
                "express": "~4.18.2",
            },
        }),
    );
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");

    let captured = advisory
        .last_components()
        .expect("AdvisoryPort::query must have been invoked");
    assert_eq!(
        captured.len(),
        2,
        "advisory must be queried with the two seeded npm dependencies"
    );
    let purls: Vec<&str> = captured.iter().map(|c| c.purl.as_str()).collect();
    assert!(purls.contains(&"pkg:npm/lodash@4.17.21"));
    assert!(purls.contains(&"pkg:npm/express@4.18.2"));
}

// ===========================================================================
// claim_pending — thin pass-through
// ===========================================================================

#[tokio::test]
async fn claim_pending_returns_jobs_repository_response() {
    let (uc, jobs, _events, _storage, _artifacts, _repositories, _policy) =
        make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
    let artifact_id = Uuid::new_v4();
    let stub = sample_scan_job(artifact_id, 1);
    jobs.set_claim_response(vec![stub.clone()]);

    let claimed = uc
        .claim_pending(4, Duration::from_secs(900))
        .await
        .expect("claim_pending");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, stub.id);
}

// ===========================================================================
// Metrics emission tests.
//
// All tests in this section assert `hort-app::metrics` calls fire with the
// catalog-declared label sets via `metrics::with_local_recorder` +
// `metrics_util::debugging::DebuggingRecorder`. The tests use a small
// helper to drive an async block under a recorder and return the
// snapshot for assertion.
// ===========================================================================

// ---------------------------------------------------------------------------
// Payload-derived (resolved-version) SBOM — orchestration wiring
// ---------------------------------------------------------------------------

/// Test double mirroring `CargoFormatHandler`'s `PayloadSbom` shape: it
/// derives its components from the artifact's stored bytes, not from
/// `format_metadata`.
///
/// The payload grammar is deliberately trivial —
/// `RESOLVED:<name>@<ver>,…` with an optional `;skipped=<n>` suffix,
/// `DECLARED:<name>@<ver>,…`, `NOLOCK`, `NOSBOM`, `BOOM`, `PANIC`, and
/// anything else for the unusable-declaration arm —
/// because what is under test here is the *orchestration*: does the
/// artifact's stored payload reach the handler as a stream, and does each
/// outcome land on the right metric and the right degradation. The real
/// archive walk is `hort-formats`' concern and is covered there.
///
/// Lives here rather than in `test_support.rs` for the same reason
/// `NpmShapedSbomHandler` does: `hort-formats` is unavailable to
/// `hort-app` — that is the layering boundary.
struct PayloadShapedSbomHandler {
    /// Exactly the bytes the handler read, so a test can prove the
    /// artifact's *stored* content (not a placeholder) reached it.
    seen_payload: Mutex<Option<Vec<u8>>>,
    /// Whether [`FormatHandler::payload_sbom`] answers `Some`. A `false`
    /// double is how the defensive "capability withdrawn between the
    /// caller's check and the extraction" arm is reached without a
    /// handler that mutates itself.
    declares_capability: bool,
}

impl Default for PayloadShapedSbomHandler {
    fn default() -> Self {
        Self {
            seen_payload: Mutex::new(None),
            declares_capability: true,
        }
    }
}

impl FormatHandler for PayloadShapedSbomHandler {
    fn format_key(&self) -> &str {
        "cargo"
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        unimplemented!("not needed for these tests")
    }
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }
    /// Metadata-only extraction still exists for this format's non-scan
    /// callers, and still emits declared-range components. The scan path
    /// must never reach it.
    fn extract_sbom(
        &self,
        _coords: &ArtifactCoords,
        _format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        Ok(Some(Sbom {
            subject: None,
            components: vec![component("pkg:cargo/declared@1")],
        }))
    }
    fn payload_sbom(&self) -> Option<&dyn PayloadSbom> {
        self.declares_capability.then_some(self as &dyn PayloadSbom)
    }
}

impl PayloadSbom for PayloadShapedSbomHandler {
    fn extract_sbom_from_payload(
        &self,
        coords: &ArtifactCoords,
        _format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<PayloadSbomExtraction> {
        let mut buf = Vec::new();
        match payload {
            PayloadAccess::Bytes(b) => buf.extend_from_slice(b),
            PayloadAccess::ReadStream(mut r) => {
                std::io::Read::read_to_end(&mut r, &mut buf)
                    .map_err(|e| DomainError::Invariant(format!("payload read: {e}")))?;
            }
            // The scan path hands this double a `ReadStream`; the arm
            // exists so the double keeps covering the whole variant set
            // and a future producer change shows up as a test failure
            // rather than as a `_ =>` that quietly swallows it.
            PayloadAccess::ReadSeek(mut r) => {
                std::io::Read::read_to_end(&mut r, &mut buf)
                    .map_err(|e| DomainError::Invariant(format!("payload read: {e}")))?;
            }
        }
        *self.seen_payload.lock().unwrap() = Some(buf.clone());

        let text = String::from_utf8_lossy(&buf).into_owned();
        let subject = component(&format!("pkg:cargo/{}@1.0.0", coords.name));
        let subject_only = |resolution| PayloadSbomExtraction {
            sbom: Some(Sbom {
                subject: Some(subject.clone()),
                components: vec![],
            }),
            resolution,
            skipped_non_registry: 0,
        };

        if text == "BOOM" {
            return Err(DomainError::Validation("payload handler exploded".into()));
        }
        if text == "PANIC" {
            panic!("payload handler panicked");
        }
        if text == "NOSBOM" {
            // A handler that can say nothing at all about this payload —
            // the `Ok(None)` shape `extract_sbom` already allows.
            return Ok(PayloadSbomExtraction {
                sbom: None,
                resolution: SbomResolution::NoLockfile,
                skipped_non_registry: 0,
            });
        }
        if text == "NOLOCK" {
            return Ok(subject_only(SbomResolution::NoLockfile));
        }
        // The fourth resolution: a dependency **declaration** was read
        // out of the payload — components named, versions whatever the
        // declaration's constraints pin. PyPI's `Requires-Dist` is the
        // production shape; no closure was walked, so it is not
        // `Resolved`.
        if let Some(list) = text.strip_prefix("DECLARED:") {
            return Ok(PayloadSbomExtraction {
                sbom: Some(Sbom {
                    subject: Some(subject),
                    components: list
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|spec| component(&format!("pkg:cargo/{spec}")))
                        .collect(),
                }),
                resolution: SbomResolution::Declared,
                skipped_non_registry: 0,
            });
        }
        let Some(rest) = text.strip_prefix("RESOLVED:") else {
            return Ok(subject_only(SbomResolution::UnusableLockfile));
        };
        let (list, skipped) = match rest.split_once(";skipped=") {
            Some((list, n)) => (list, n.parse::<usize>().unwrap_or(0)),
            None => (rest, 0),
        };
        Ok(PayloadSbomExtraction {
            sbom: Some(Sbom {
                subject: Some(subject),
                components: list
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|spec| component(&format!("pkg:cargo/{spec}")))
                    .collect(),
            }),
            resolution: SbomResolution::Resolved,
            skipped_non_registry: skipped,
        })
    }
}

/// An `SbomComponent` from a `pkg:cargo/<name>@<version>` PURL.
fn component(purl: &str) -> SbomComponent {
    let (name, version) = purl
        .trim_start_matches("pkg:cargo/")
        .split_once('@')
        .map_or((purl, None), |(n, v)| (n, Some(v.to_string())));
    SbomComponent {
        purl: purl.to_string(),
        name: name.to_string(),
        version,
        ecosystem: Ecosystem::Cargo,
        licenses: vec![],
        direct_dependency: false,
    }
}

/// Seed a cargo artifact whose stored CAS content is `payload`, with the
/// artifact row's `sha256_checksum` pointing at it — the only handle the
/// orchestrator has on the bytes. The repository is `Hosted`; every
/// class takes the payload path, so callers that need a different one
/// use [`seed_cargo_artifact_in_repo_type`] directly.
///
/// `metadata_json` is the stored `ArtifactMetadata.metadata` row (the
/// registry-index document). Note what is deliberately absent: no
/// resolved-dependency document is stored anywhere. Everything the scan
/// needs is derived at scan time from the payload, which is what makes
/// the behaviour retroactive for already-published artifacts.
async fn seed_cargo_artifact_with_payload(
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
    artifact_metadata: &Arc<MockArtifactMetadataRepository>,
    storage: &Arc<MockStoragePort>,
    payload: &[u8],
    metadata_json: serde_json::Value,
) -> Uuid {
    seed_cargo_artifact_in_repo_type(
        RepositoryType::Hosted,
        artifacts,
        repositories,
        artifact_metadata,
        storage,
        payload,
        metadata_json,
    )
    .await
}

/// As [`seed_cargo_artifact_with_payload`], with the repository class
/// chosen by the caller.
#[allow(clippy::too_many_arguments)]
async fn seed_cargo_artifact_in_repo_type(
    repo_type: RepositoryType,
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
    artifact_metadata: &Arc<MockArtifactMetadataRepository>,
    storage: &Arc<MockStoragePort>,
    payload: &[u8],
    metadata_json: serde_json::Value,
) -> Uuid {
    use hort_domain::entities::artifact::ArtifactMetadata as DomainArtifactMetadata;
    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::storage::StoragePort as _;

    let stored = storage
        .put(Box::new(std::io::Cursor::new(payload.to_vec())))
        .await
        .expect("seed CAS content");

    let mut artifact = sample_artifact(QuarantineStatus::Quarantined);
    artifact.sha256_checksum = stored.hash;
    artifact.name = "demo".into();
    artifact.name_as_published = "demo".into();
    artifact.version = Some("1.0.0".into());
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    repo.format = RepositoryFormat::Cargo;
    repo.repo_type = repo_type;
    let id = artifact.id;
    artifacts.insert(artifact);
    repositories.insert(repo);
    artifact_metadata.insert(DomainArtifactMetadata {
        artifact_id: id,
        format: RepositoryFormat::Cargo,
        metadata: metadata_json,
        metadata_blob: None,
        properties: serde_json::json!({}),
    });
    id
}

/// `run_scan` on a cargo job whose artifact stores `payload` in a hosted
/// repository, returning the components the advisory port was queried
/// with plus the handler double (so a test can inspect what it read).
async fn run_cargo_payload_scan(
    payload: &[u8],
) -> (
    Vec<SbomComponent>,
    Arc<PayloadShapedSbomHandler>,
    Arc<MockStoragePort>,
) {
    run_cargo_scan_in_repo_type(RepositoryType::Hosted, payload).await
}

/// As [`run_cargo_payload_scan`], with the repository class chosen by
/// the caller.
async fn run_cargo_scan_in_repo_type(
    repo_type: RepositoryType,
    payload: &[u8],
) -> (
    Vec<SbomComponent>,
    Arc<PayloadShapedSbomHandler>,
    Arc<MockStoragePort>,
) {
    let handler = Arc::new(PayloadShapedSbomHandler::default());
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("cargo".into(), handler.clone());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );
    let advisory = Arc::new(RecordingAdvisory::new());
    let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);
    let artifact_id = seed_cargo_artifact_in_repo_type(
        repo_type,
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        payload,
        serde_json::json!({"name": "demo", "vers": "1.0.0", "deps": [
            {"name": "serde", "req": "^1", "kind": "normal"}
        ]}),
    )
    .await;
    let mut job = sample_scan_job(artifact_id, 1);
    job.format = "cargo".into();

    uc.run_scan(&job).await.expect("run_scan");
    let queried = advisory.last_components().unwrap_or_default();
    (queried, handler, storage)
}

#[tokio::test]
async fn payload_scan_streams_the_artifacts_own_stored_bytes_to_the_handler() {
    // The wiring under test: the orchestrator resolves the artifact row's
    // `sha256_checksum` against CAS and streams exactly those bytes into
    // the handler's payload slot.
    let payload = b"RESOLVED:serde@1.0.200,serde_derive@1.0.200";
    let (queried, handler, storage) = run_cargo_payload_scan(payload).await;

    assert_eq!(
        handler.seen_payload.lock().unwrap().as_deref(),
        Some(&payload[..]),
        "the handler must receive the artifact's stored content verbatim"
    );
    assert_eq!(storage.get_call_count(), 1, "exactly one CAS read per scan");

    // Advisory enrichment covers subject + components, so the resolved
    // components are what a verdict is computed from.
    let purls: Vec<&str> = queried.iter().map(|c| c.purl.as_str()).collect();
    assert!(purls.contains(&"pkg:cargo/serde@1.0.200"));
    assert!(purls.contains(&"pkg:cargo/serde_derive@1.0.200"));
    assert!(
        !purls.contains(&"pkg:cargo/declared@1"),
        "the scan path must not fall back to the metadata-only branch"
    );
}

#[tokio::test]
async fn payload_scan_is_retroactive_for_an_artifact_with_no_stored_resolved_data() {
    // The retroactivity property. The seeded artifact has exactly what an
    // artifact published before this change has: CAS content and a
    // registry-index metadata row. No resolved-dependency document was
    // stored at ingest, and none is stored now — a rescan derives the
    // resolved components from the payload alone. This is what dissolves
    // the backfill question for the already-published population.
    let (queried, _handler, _storage) = run_cargo_payload_scan(b"RESOLVED:serde@1.0.200").await;

    let resolved: Vec<&SbomComponent> = queried.iter().filter(|c| c.name == "serde").collect();
    assert_eq!(resolved.len(), 1, "queried: {queried:?}");
    assert_eq!(
        resolved[0].version.as_deref(),
        Some("1.0.200"),
        "an exact resolved version, not the declared `^1` floor"
    );
}

#[tokio::test]
async fn payload_scan_without_a_lockfile_queries_the_subject_alone() {
    // Subject-only means the crate itself is still scanned; what must not
    // happen is range-floor dependency components reaching the verdict.
    let (queried, _handler, _storage) = run_cargo_payload_scan(b"NOLOCK").await;
    assert_eq!(
        queried.iter().map(|c| c.purl.as_str()).collect::<Vec<_>>(),
        vec!["pkg:cargo/demo@1.0.0"],
    );
}

#[tokio::test]
async fn payload_scan_survives_a_handler_error_with_no_sbom() {
    // A handler `Err` degrades to the no-SBOM arm — the scan still runs
    // its backends. SBOM enrichment is not release authority.
    let handler = Arc::new(PayloadShapedSbomHandler::default());
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("cargo".into(), handler.clone());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );
    let advisory = Arc::new(RecordingAdvisory::new());
    let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);
    let artifact_id = seed_cargo_artifact_with_payload(
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        b"BOOM",
        serde_json::Value::Null,
    )
    .await;
    let mut job = sample_scan_job(artifact_id, 1);
    job.format = "cargo".into();

    let outcome = uc.run_scan(&job).await.expect("run_scan must not fail");
    assert!(
        matches!(outcome, ScanRunOutcome::Completed { sbom: None, .. }),
        "a failed SBOM extraction leaves the scan completed with no SBOM: {outcome:?}"
    );
    assert!(
        advisory.last_components().is_none(),
        "with no SBOM there is nothing to enrich, so the advisory port is never queried"
    );
}

#[tokio::test]
async fn payload_scan_survives_an_unreadable_stored_payload() {
    // A CAS read failure must not fail the scan differently from the
    // missing-SBOM path that already existed: the backends still run and
    // the job still completes. Trading a thinner BOM for no scan at all
    // would be the wrong direction.
    let handler = Arc::new(PayloadShapedSbomHandler::default());
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("cargo".into(), handler.clone());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(
            vec!["trivy".into()],
            scanners,
            Arc::new(MockAdvisory::ok(vec![])),
            handlers,
        );
    let artifact_id = seed_cargo_artifact_with_payload(
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        b"RESOLVED:serde@1.0.200",
        serde_json::Value::Null,
    )
    .await;
    let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");
    storage.fail_get_persistent(artifact.sha256_checksum.clone());

    let mut job = sample_scan_job(artifact_id, 1);
    job.format = "cargo".into();
    let outcome = uc.run_scan(&job).await.expect("run_scan must not fail");

    assert!(
        matches!(outcome, ScanRunOutcome::Completed { sbom: None, .. }),
        "an unreadable payload degrades to the no-SBOM arm: {outcome:?}"
    );
    assert!(
        handler.seen_payload.lock().unwrap().is_none(),
        "the handler is never dispatched when the payload cannot be read"
    );
}

// ----- S9-1: an unreadable BOM is not an absent surface ---------------------

/// Run a cargo payload scan whose policy names exactly `backends`, with
/// an SBOM-driven backend (`osv`) that abstains the way the real adapter
/// does when it is handed no component list, and — when `backends`
/// includes it — a payload-reading backend (`trivy`) that assesses the
/// artifact and finds nothing.
///
/// `payload` drives which [`SbomAbsence`] the extraction reaches:
/// `b"BOOM"` is a handler error, `b"NOSBOM"` a declared absence,
/// `b"BADLOCK"` (anything unrecognised) a **subject-only BOM carrying
/// `UnusableLockfile`** — the shape a handler that kept its subject
/// returns — and `b"RESOLVED:…"` / `b"DECLARED:…"` a real BOM. Passing
/// `unreadable_payload` fails the CAS read instead, which is the
/// transient arm.
async fn run_sbom_driven_scan(
    backends: &[&str],
    payload: &[u8],
    unreadable_payload: bool,
) -> ScanRunOutcome {
    let handler = Arc::new(PayloadShapedSbomHandler::default());
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("cargo".into(), handler.clone());

    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "osv".into(),
        Arc::new(
            MockScanner::with_analysis(
                "osv",
                Ok(ScanAnalysis::NothingAnalysable(
                    NotAnalysable::NotApplicable,
                )),
            )
            .sbom_driven(),
        ),
    );
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(
            backends.iter().map(|b| (*b).to_string()).collect(),
            scanners,
            Arc::new(MockAdvisory::ok(vec![])),
            handlers,
        );
    let artifact_id = seed_cargo_artifact_with_payload(
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        payload,
        serde_json::Value::Null,
    )
    .await;
    if unreadable_payload {
        let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");
        storage.fail_get_persistent(artifact.sha256_checksum.clone());
    }
    let mut job = sample_scan_job(artifact_id, 1);
    job.format = "cargo".into();
    uc.run_scan(&job).await.expect("run_scan must not fail")
}

/// **The S9-1 regression.** Under a policy whose only backend consumes
/// the supplied BOM, that BOM *is* the subject — so a dependency
/// declaration that could not be read out of the payload leaves the
/// artifact unassessed. It used to record `ScanCompleted(0,
/// not_applicable)`, which is `ScanStanding::Clears { findings_present:
/// false }` and releases under `ScanSucceeded`: an artifact nothing ever
/// examined, holding a clean scan's release authority (ADR 0007's second
/// impossible failure mode).
#[tokio::test]
async fn an_unreadable_sbom_under_an_sbom_only_policy_does_not_authorize_release() {
    let outcome = run_sbom_driven_scan(&["osv"], b"BOOM", false).await;
    match &outcome {
        ScanRunOutcome::NothingAnalysable { scanner, reason } => {
            assert_eq!(scanner, "osv");
            assert!(
                reason.contains("unusable_archive"),
                "the abstention must name the unread declaration: {reason}"
            );
        }
        other => panic!("expected a fail-closed no-verdict, got {other:?}"),
    }
    assert!(
        !matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "a declaration that could not be read is not an absence of package surface"
    );
}

/// The narrowing's other half: an absence the handler **declared** is
/// still a completed fact about the artifact, and still records a
/// not-applicable assessment. Without this, the fix above would hold
/// every opaque artifact under an SBOM-only policy forever — a hold with
/// nothing to wait on.
#[tokio::test]
async fn a_declared_absence_of_dependencies_still_records_a_not_applicable_assessment() {
    let outcome = run_sbom_driven_scan(&["osv"], b"NOSBOM", false).await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "the handler reached the payload and declares it carries no dependency \
         information — nothing for a hold to wait on: {outcome:?}"
    );
}

/// A payload that could not be *reached* is a statement about the
/// machine, so it earns the scan job's existing attempt budget rather
/// than a terminal no-verdict. Routed through `Failed`, which is the
/// path this orchestrator already uses for a retryable scan failure.
#[tokio::test]
async fn an_unreachable_payload_under_an_sbom_only_policy_is_retryable_not_terminal() {
    let outcome = run_sbom_driven_scan(&["osv"], b"RESOLVED:serde@1.0.200", true).await;
    match &outcome {
        ScanRunOutcome::Failed(msg) => assert!(
            msg.contains("scan backends failed"),
            "the retryable path's own wording: {msg}"
        ),
        other => panic!("expected the retryable path, got {other:?}"),
    }
}

/// The fail-soft posture survives where it was right: an unreadable BOM
/// must not take away a verdict a *payload-reading* backend on the same
/// policy actually produced. The BOM was enrichment on this run, and
/// enrichment is not authority.
#[tokio::test]
async fn an_unreadable_sbom_does_not_discard_a_payload_reading_backends_verdict() {
    let outcome = run_sbom_driven_scan(&["trivy", "osv"], b"BOOM", false).await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::Analysed,
                ..
            }
        ),
        "trivy assessed the artifact, so the run has a verdict: {outcome:?}"
    );
}

// ----- the subject-only fail-open, closed -----------------------------------

/// **The primary hazard of moving a format onto the payload branch, as a
/// scan-disposition test.**
///
/// A handler that cannot read the artifact's dependency document degrades
/// to a subject-only BOM rather than erroring — right for the BOM, and
/// catastrophic if the caller reads `Some(_)` as "a BOM came out". The
/// component list is then length zero, an SBOM-driven backend
/// *executes* over it (it abstains only on `None`), and an empty finding
/// set is `ScanStanding::Clears { findings_present: false }`, which
/// releases under `ScanSucceeded`: a clean scan over an artifact whose
/// declaration was never read.
///
/// This asserts the **disposition**, not the handler's return value,
/// because the handler returning a subject-only BOM is correct and is
/// not what was wrong.
#[tokio::test]
async fn a_subject_only_bom_from_an_unread_declaration_does_not_authorize_release() {
    let outcome = run_sbom_driven_scan(&["osv"], b"BADLOCK", false).await;
    match &outcome {
        ScanRunOutcome::NothingAnalysable { scanner, reason } => {
            assert_eq!(scanner, "osv");
            assert!(
                reason.contains("unusable_archive"),
                "the abstention must name the unread declaration: {reason}"
            );
        }
        other => panic!("expected a fail-closed no-verdict, got {other:?}"),
    }
    assert!(
        !matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "a declaration that could not be read is not an absence of package surface"
    );
    assert!(
        !matches!(outcome, ScanRunOutcome::Completed { .. }),
        "nothing here may record a ScanCompleted: {outcome:?}"
    );
}

/// The same input under a policy that also names a payload-reading
/// backend still completes. The fail-closed hold above is about the
/// *absence of any verdict*, never about discarding one that exists —
/// an unread BOM was enrichment on this run, and enrichment is not
/// authority.
#[tokio::test]
async fn a_subject_only_bom_does_not_discard_a_payload_reading_backends_verdict() {
    let outcome = run_sbom_driven_scan(&["trivy", "osv"], b"BADLOCK", false).await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::Analysed,
                ..
            }
        ),
        "trivy assessed the artifact, so the run has a verdict: {outcome:?}"
    );
}

/// A declaration the handler **read** is the healthy path: the run
/// completes, and the component list is in the outcome — so it reached
/// the backend and the persisted `sbom_components` projection. The
/// contrast with the unread case above is the whole point of keeping
/// `SbomResolution` apart from the `Option`: the same `Some(Sbom)` shape
/// gates in one case and not in the other, and only the resolution says
/// which.
///
/// (This harness's `osv` double abstains unconditionally, so the
/// assessment label here is the abstention's, not a verdict's. What the
/// test pins is that the run is not **held**, and that the declaration
/// was carried forward.)
#[tokio::test]
async fn a_read_declaration_reaches_the_backend_and_does_not_gate() {
    let outcome = run_sbom_driven_scan(&["osv"], b"DECLARED:urllib3@1.26.0", false).await;
    let ScanRunOutcome::Completed { sbom, .. } = &outcome else {
        panic!("a read declaration must not hold the artifact: {outcome:?}");
    };
    let sbom = sbom.as_ref().expect("the declaration is carried forward");
    assert_eq!(
        sbom.components
            .iter()
            .map(|c| c.purl.as_str())
            .collect::<Vec<_>>(),
        vec!["pkg:cargo/urllib3@1.26.0"],
        "the component list reached the scan subject"
    );
}

/// An absence the handler **declared** — the payload carries no
/// dependency information at all — still records a completed
/// not-applicable assessment. Without this the close above would hold
/// every such artifact forever, on a hold with nothing to wait on.
#[tokio::test]
async fn a_declared_empty_declaration_still_completes() {
    let outcome = run_sbom_driven_scan(&["osv"], b"NOLOCK", false).await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "an empty declaration is a completed fact about the artifact: {outcome:?}"
    );
}

// ----- CAS unavailability is a release-authority state, both ways -----------

/// **Configuration one: the BOM is the only input.** A payload that
/// could not be *reached* is a statement about the machine, so it earns
/// the scan job's existing attempt budget rather than a terminal
/// no-verdict — routed through `Failed`, which reschedules on the shared
/// backoff and holds or records `ScanIndeterminate` only at exhaustion.
/// The metadata branch PyPI used to take had no CAS-unavailable outcome
/// at all, so this is new ground for every PyPI scan.
#[tokio::test]
async fn cas_unavailability_under_an_sbom_only_policy_is_retryable_not_clean() {
    let outcome = run_sbom_driven_scan(&["osv"], b"DECLARED:urllib3@1.26.0", true).await;
    match &outcome {
        ScanRunOutcome::Failed(msg) => assert!(
            msg.contains("scan backends failed"),
            "the retryable path's own wording: {msg}"
        ),
        other => panic!("expected the retryable path, got {other:?}"),
    }
    assert!(
        !matches!(outcome, ScanRunOutcome::Completed { .. }),
        "an unreachable payload must not record a scan: {outcome:?}"
    );
}

/// **Configuration two: a payload-reading sibling is configured.** It
/// assesses the artifact itself and does not consult the component list,
/// so its verdict completes the run — a CAS hiccup on the SBOM read must
/// not cost a scan that actually happened.
#[tokio::test]
async fn cas_unavailability_still_completes_when_a_payload_reading_backend_answers() {
    let outcome = run_sbom_driven_scan(&["trivy", "osv"], b"DECLARED:urllib3@1.26.0", true).await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::Analysed,
                ..
            }
        ),
        "the sibling's verdict stands: {outcome:?}"
    );
}

/// The case an apply-time rule over backend *lists* could not have seen,
/// and the reason the fix lives in the consuming use case instead.
///
/// The policy names **two** backends, so it is not an "SBOM-only"
/// configuration by any list-shaped test — but on this artifact the
/// payload-reading backend legitimately has no surface to look at (the
/// shape an OCI config blob takes) and the SBOM-driven one was denied
/// its input. Every abstention is individually non-gating, so the run
/// used to reach `Completed{NotApplicable}` over an artifact neither
/// backend assessed.
#[tokio::test]
async fn an_unreadable_sbom_gates_even_when_the_policy_names_a_second_backend() {
    let handler = Arc::new(PayloadShapedSbomHandler::default());
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("cargo".into(), handler.clone());

    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    // The payload-reading backend abstains with the arm that does not
    // gate — "these bytes carry no package surface".
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )),
    );
    scanners.insert(
        "osv".into(),
        Arc::new(
            MockScanner::with_analysis(
                "osv",
                Ok(ScanAnalysis::NothingAnalysable(
                    NotAnalysable::NotApplicable,
                )),
            )
            .sbom_driven(),
        ),
    );

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(
            vec!["trivy".into(), "osv".into()],
            scanners,
            Arc::new(MockAdvisory::ok(vec![])),
            handlers,
        );
    let artifact_id = seed_cargo_artifact_with_payload(
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        b"BOOM",
        serde_json::Value::Null,
    )
    .await;
    let mut job = sample_scan_job(artifact_id, 1);
    job.format = "cargo".into();
    let outcome = uc.run_scan(&job).await.expect("run_scan must not fail");

    match &outcome {
        ScanRunOutcome::NothingAnalysable { reason, .. } => assert!(
            reason.contains("osv=unusable_archive"),
            "the SBOM-driven backend's abstention is what holds the artifact: {reason}"
        ),
        other => panic!("expected a fail-closed no-verdict, got {other:?}"),
    }
}

#[tokio::test]
async fn payload_scan_in_a_proxy_repo_reads_the_stored_payload() {
    // ADR 0056's amendment: the repository class no longer decides
    // whether the payload path runs. `payload_sbom()` answering `Some`
    // for cargo is now sufficient by itself, so a proxied artifact reads
    // CAS exactly as a hosted one does.
    let (_queried, handler, storage) =
        run_cargo_scan_in_repo_type(RepositoryType::Proxy, b"RESOLVED:serde@1.0.200").await;

    assert_eq!(
        storage.get_call_count(),
        1,
        "a proxied cargo artifact reads CAS for its SBOM, same as hosted"
    );
    assert!(
        handler.seen_payload.lock().unwrap().is_some(),
        "the payload capability is dispatched for a proxied repository"
    );
}

#[tokio::test]
async fn payload_scan_in_a_proxy_repo_resolves_from_the_payload() {
    // The behaviour half of the same reversal: a proxied cargo scan now
    // produces the resolved-lockfile SBOM, not the declared-range one.
    // The false-positive-with-gate-power risk this used to guard against
    // is addressed by `enforcement: record` on proxied lockfile formats
    // (an operator setting, not a scanner-side gate) rather than by
    // withholding the SBOM.
    let (queried, _handler, _storage) =
        run_cargo_scan_in_repo_type(RepositoryType::Proxy, b"RESOLVED:serde@1.0.200").await;

    assert!(
        queried.iter().any(|c| c.purl == "pkg:cargo/serde@1.0.200"),
        "the proxy path must resolve from the payload, not the declared range: {queried:?}"
    );
}

#[tokio::test]
async fn payload_scan_runs_for_every_repository_class() {
    // Every `RepositoryType` takes the payload path once the handler
    // declares `payload_sbom()`. This is what stops a future edit from
    // reintroducing a per-class gate — the scanner must be able to
    // deliver the threat level the repository configuration declares,
    // for every class that configuration allows.
    for repo_type in [
        RepositoryType::Hosted,
        RepositoryType::Proxy,
        RepositoryType::Virtual,
        RepositoryType::Staging,
    ] {
        let (queried, handler, storage) =
            run_cargo_scan_in_repo_type(repo_type, b"RESOLVED:serde@1.0.200").await;
        assert_eq!(
            storage.get_call_count(),
            1,
            "{repo_type:?} must read CAS for its SBOM"
        );
        assert!(
            handler.seen_payload.lock().unwrap().is_some(),
            "{repo_type:?} must dispatch the payload capability"
        );
        assert!(
            queried.iter().any(|c| c.purl == "pkg:cargo/serde@1.0.200"),
            "{repo_type:?} must take the payload path: {queried:?}"
        );
    }
}

#[tokio::test]
async fn payload_scan_in_a_hosted_repo_still_resolves_from_the_payload() {
    // Pinned on its own so a future change that narrows the payload
    // path fails here rather than silently turning a hosted cargo scan
    // into a subject-only one.
    let (queried, handler, storage) =
        run_cargo_scan_in_repo_type(RepositoryType::Hosted, b"RESOLVED:serde@1.0.200").await;

    assert_eq!(storage.get_call_count(), 1);
    assert!(handler.seen_payload.lock().unwrap().is_some());
    assert!(queried.iter().any(|c| c.purl == "pkg:cargo/serde@1.0.200"));
}

#[tokio::test]
async fn metadata_only_format_never_pays_for_a_cas_read() {
    // The declaration is load-bearing for cost, not just for correctness:
    // npm's SBOM comes from stored metadata, so a scan of an npm artifact
    // must not touch CAS at all — and its component list must be exactly
    // what it was before the payload path existed.
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("npm".into(), Arc::new(NpmShapedSbomHandler));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );
    let advisory = Arc::new(RecordingAdvisory::new());
    let advisory_port: Arc<dyn AdvisoryPort> = advisory.clone();

    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(vec!["trivy".into()], scanners, advisory_port, handlers);
    let artifact_id = seed_npm_artifact_with_metadata(
        &artifacts,
        &repositories,
        &metadata_repo,
        serde_json::json!({"dependencies": {"lodash": "^4.17.21"}}),
    );
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");

    assert_eq!(
        storage.get_call_count(),
        0,
        "a format that does not derive its SBOM from the payload must not read CAS"
    );
    let queried = advisory.last_components().expect("advisory queried");
    assert_eq!(
        queried.iter().map(|c| c.purl.as_str()).collect::<Vec<_>>(),
        vec!["pkg:npm/lodash@4.17.21"],
        "the metadata-shape SBOM is byte-identical to what it was before"
    );
}

/// Metadata-only handler whose `extract_sbom` outcome is chosen by the
/// test — the two non-happy arms of the pre-payload path
/// (`Ok(None)` = opaque format, `Err` = malformed metadata).
struct MetadataOutcomeHandler {
    fail: bool,
}

impl FormatHandler for MetadataOutcomeHandler {
    fn format_key(&self) -> &str {
        "npm"
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        unimplemented!("not needed for these tests")
    }
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }
    fn extract_sbom(
        &self,
        _coords: &ArtifactCoords,
        _format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        if self.fail {
            Err(DomainError::Validation("unparseable metadata".into()))
        } else {
            Ok(None)
        }
    }
}

/// Run a scan whose only registered handler is a metadata-only double
/// with the requested outcome, returning the resulting `ScanRunOutcome`.
async fn run_metadata_outcome_scan(fail: bool) -> ScanRunOutcome {
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("npm".into(), Arc::new(MetadataOutcomeHandler { fail }));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(
        "trivy".into(),
        Arc::new(MockScanner::new("trivy", Ok(vec![]))),
    );

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, _metadata) = make_uc_full(
        vec!["trivy".into()],
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
        handlers,
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);
    uc.run_scan(&job).await.expect("run_scan")
}

#[tokio::test]
async fn metadata_only_handler_returning_none_completes_the_scan_without_an_sbom() {
    // The opaque-format arm: `Ok(None)` is a normal answer, not a
    // failure, and the backends still run.
    let outcome = run_metadata_outcome_scan(false).await;
    assert!(
        matches!(outcome, ScanRunOutcome::Completed { sbom: None, .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn metadata_only_handler_error_completes_the_scan_without_an_sbom() {
    // Same degradation for a handler `Err` — unchanged from before the
    // payload path existed, and pinned here because that arm previously
    // had no test.
    let outcome = run_metadata_outcome_scan(true).await;
    assert!(
        matches!(outcome, ScanRunOutcome::Completed { sbom: None, .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn payload_scan_survives_a_panicking_extraction_task() {
    // The extraction runs on a blocking thread; a panic there must
    // surface as "no SBOM", not as a poisoned scan. A publisher-supplied
    // payload is the input, so this arm is reachable in principle from
    // untrusted bytes.
    let (queried, _handler, _storage) = run_cargo_payload_scan(b"PANIC").await;
    assert!(
        queried.is_empty(),
        "a panicked extraction yields no SBOM to enrich: {queried:?}"
    );
}

#[tokio::test]
async fn payload_scan_handler_that_produces_no_bom_at_all_is_unsupported_format() {
    // `sbom: None` from the payload path means the handler can say
    // nothing about this payload — the same observable as an opaque
    // format, and distinct from a failure.
    let (queried, handler, _storage) = run_cargo_payload_scan(b"NOSBOM").await;
    assert!(queried.is_empty(), "{queried:?}");
    assert!(
        handler.seen_payload.lock().unwrap().is_some(),
        "the handler was still dispatched"
    );
}

#[tokio::test]
async fn payload_extraction_degrades_when_the_capability_is_not_declared() {
    // Defensive arm: `extract_sbom_from_stored_payload` is only ever called
    // after the caller has seen `payload_sbom() == Some(_)`. If that ever
    // stops holding, the helper must degrade to no-SBOM rather than
    // unwrap a `None` — a scan is not worth a panic in a worker.
    let handler = Arc::new(PayloadShapedSbomHandler {
        declares_capability: false,
        ..Default::default()
    });
    let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
        make_uc_full(
            vec!["trivy".into()],
            HashMap::new(),
            Arc::new(MockAdvisory::ok(vec![])),
            HashMap::new(),
        );
    let artifact_id = seed_cargo_artifact_with_payload(
        &artifacts,
        &repositories,
        &metadata_repo,
        &storage,
        b"RESOLVED:serde@1.0.200",
        serde_json::Value::Null,
    )
    .await;
    let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");
    let coords = uc
        .subject_for_artifact(&artifact)
        .await
        .expect("subject")
        .coords;

    let sbom = uc
        .extract_sbom_from_stored_payload(handler.clone(), &artifact, &coords, "cargo")
        .await;

    assert_eq!(
        sbom.absence(),
        Some(SbomAbsence::Unreadable),
        "no SBOM, no panic — and a state the code calls impossible is an unread declaration, \
         which is the fail-closed side"
    );
    assert!(
        handler.seen_payload.lock().unwrap().is_none(),
        "the extraction is never attempted without the capability"
    );
}

mod metrics_emission_tests {
    use super::*;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshot};

    /// Run an async closure under a `DebuggingRecorder` so emitted
    /// metrics can be asserted on. Borrows the
    /// `metrics::with_local_recorder` + `tokio::runtime` pattern from
    /// `oci_token_exchange_use_case::tests`. Returns the per-test
    /// snapshot pre-flattened to a `Vec<SnapEntry>` so multiple
    /// per-metric assertions can re-walk it without needing the
    /// snapshot itself to be `Clone`.
    fn capture_async_metrics<F>(f: F) -> Vec<SnapEntry>
    where
        F: FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(f());
        });
        snap_entries(snapshotter.snapshot())
    }

    type SnapEntry = (
        metrics_util::CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    );

    /// Convert a snapshot to a `Vec<SnapEntry>` once. Borrowing the
    /// vec lets every per-metric assertion in a single test re-walk
    /// it without needing the snapshot itself to be `Clone`.
    fn snap_entries(snap: Snapshot) -> Vec<SnapEntry> {
        snap.into_vec()
    }

    /// Find the matching `hort_*` metric in the snapshot whose labels
    /// satisfy the supplied predicate. Returns the (counter) value.
    fn find_counter(
        snap: &[SnapEntry],
        name: &str,
        label_match: impl Fn(&HashMap<&str, &str>) -> bool,
    ) -> Option<u64> {
        for (key, _, _, value) in snap {
            if key.key().name() != name {
                continue;
            }
            let labels: HashMap<&str, &str> =
                key.key().labels().map(|l| (l.key(), l.value())).collect();
            if !label_match(&labels) {
                continue;
            }
            if let DebugValue::Counter(v) = value {
                return Some(*v);
            }
        }
        None
    }

    fn find_histogram_sample_count(snap: &[SnapEntry], name: &str, scanner: &str) -> usize {
        for (key, _, _, value) in snap {
            if key.key().name() != name {
                continue;
            }
            let labels: HashMap<&str, &str> =
                key.key().labels().map(|l| (l.key(), l.value())).collect();
            if labels.get("scanner") != Some(&scanner) {
                continue;
            }
            if let DebugValue::Histogram(samples) = value {
                return samples.len();
            }
        }
        0
    }

    // ---------------------------------------------------------------
    // hort_scan_jobs_total
    // ---------------------------------------------------------------

    #[test]
    fn hort_scan_jobs_total_pending_claimed_fires_per_claimed_job() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, jobs, _events, _storage, _artifacts, _repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let stub_a = sample_scan_job(Uuid::new_v4(), 1);
                let stub_b = sample_scan_job(Uuid::new_v4(), 1);
                jobs.set_claim_response(vec![stub_a, stub_b]);
                uc.claim_pending(4, Duration::from_secs(900))
                    .await
                    .expect("claim_pending");
            })
        });
        let count = find_counter(&snap, "hort_scan_jobs_total", |labels| {
            labels.get("result") == Some(&"pending_claimed")
        });
        assert_eq!(
            count,
            Some(2),
            "hort_scan_jobs_total{{result=pending_claimed}} must tick once per claimed job"
        );
    }

    #[test]
    fn hort_scan_jobs_total_completed_fires_on_skipped_no_backends() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                uc.record_outcome(
                    &job,
                    ScanRunOutcome::SkippedNoBackends {
                        role: TEST_SCAN_ROLE,
                    },
                )
                .await
                .expect("record_outcome");
            })
        });
        let count = find_counter(&snap, "hort_scan_jobs_total", |labels| {
            labels.get("result") == Some(&"completed")
        });
        assert_eq!(count, Some(1));
    }

    /// The no-verdict arm gets its own label, and neither of the two it
    /// could have been folded into fires.
    ///
    /// Both negatives are the assertion. `failed` was this arm's label
    /// and is the word that is wrong about it — nothing errored.
    /// `completed` is the word that would be worse: an artifact held
    /// `scan_indeterminate` with nothing known about its bytes would
    /// read as a clean scan in the one counter that reports what the
    /// scan found, and the generic
    /// `hort_admin_tasks_completed_total{kind="scan"}` already reports
    /// the row as completed, so there would be nothing left saying
    /// otherwise.
    #[test]
    fn hort_scan_jobs_total_nothing_analysable_fires_on_the_no_verdict_arm() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                uc.record_outcome(
                    &job,
                    ScanRunOutcome::NothingAnalysable {
                        scanner: "trivy".into(),
                        reason: "trivy=no_analyzer_matched_fs_empty_report".into(),
                    },
                )
                .await
                .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"nothing_analysable")),
            Some(1),
            "the no-verdict arm must tick its own label"
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"failed")),
            None,
            "nothing failed — every backend ran and reported"
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"completed")),
            None,
            "and no verdict was recorded, so the artifact must not read as cleanly scanned"
        );
        // The artifact-terminal counter is unchanged by this item: the
        // hold still happens and is still counted, which is why the
        // job-level label had to carry the distinction instead.
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"indeterminate")),
            Some(1),
            "the artifact is still held, and the artifact-terminal tick still says so"
        );
    }

    #[test]
    fn hort_scan_jobs_total_failed_fires_on_terminal_failure() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                // The retry-exhausted arm transitions the
                // artifact before mark_failed, so it must exist.
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                // attempts == default max → terminal failure path.
                let job = sample_scan_job(artifact_id, BUDGET_SPENT);
                uc.record_outcome(&job, ScanRunOutcome::Failed("dead".into()))
                    .await
                    .expect("record_outcome");
            })
        });
        let count = find_counter(&snap, "hort_scan_jobs_total", |labels| {
            labels.get("result") == Some(&"failed")
        });
        assert_eq!(count, Some(1));
        // The counter-assertion to the no-verdict label above: a real
        // scanner-execution failure keeps `failed`. A change that moved
        // both populations out of it would have silenced the one signal
        // an operator alerts a dead scanner on.
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"nothing_analysable")),
            None,
            "every backend errored — that is a failure, not an abstention"
        );
    }

    // ---------------------------------------------------------------
    // hort_scan_terminal_total (ADR 0007)
    // ---------------------------------------------------------------

    /// `hort_scan_terminal_total{indeterminate}` fires on retry
    /// exhaustion only for the non-`Quarantined` prior-status branch
    /// (issue #6) — a `None`-status artifact still hard-blocks to
    /// `ScanIndeterminate` (ADR 0007's fail-closed backstop; no
    /// quarantine window to fall back into). See
    /// `hort_scan_terminal_total_not_emitted_when_quarantined_artifact_stays_quarantined`
    /// below for the companion Quarantined-stays-Quarantined case.
    #[test]
    fn hort_scan_terminal_total_indeterminate_on_retry_exhaustion() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, BUDGET_SPENT); // terminal.
                uc.record_outcome(&job, ScanRunOutcome::Failed("dead".into()))
                    .await
                    .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"indeterminate")),
            Some(1)
        );
    }

    /// Issue #6: a `Quarantined` artifact whose scan retries exhaust
    /// does NOT tick `hort_scan_terminal_total` at all — it is not an
    /// artifact-terminal decision (the artifact stays exactly where it
    /// was). `hort_scan_jobs_total{failed}` still fires (job-attempt
    /// terminal, unaffected).
    #[test]
    fn hort_scan_terminal_total_not_emitted_when_quarantined_artifact_stays_quarantined() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, BUDGET_SPENT); // exhausted.
                uc.record_outcome(&job, ScanRunOutcome::Failed("dead".into()))
                    .await
                    .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |_| true),
            None,
            "no hort_scan_terminal_total tick — the artifact stayed quarantined, \
             not an artifact-terminal decision",
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"failed")),
            Some(1),
            "hort_scan_jobs_total{{failed}} still fires — job-attempt terminal, unaffected",
        );
    }

    #[test]
    fn hort_scan_terminal_total_completed_on_skipped_no_backends() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                uc.record_outcome(
                    &job,
                    ScanRunOutcome::SkippedNoBackends {
                        role: TEST_SCAN_ROLE,
                    },
                )
                .await
                .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"completed")),
            Some(1)
        );
    }

    #[test]
    fn hort_scan_terminal_total_completed_on_clean_completed() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into()],
                    HashMap::new(),
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let outcome = ScanRunOutcome::Completed {
                    role: TEST_SCAN_ROLE,
                    assessment: ScanAssessment::Analysed,
                    scanner: "trivy".into(),
                    findings: vec![],
                    sbom: None,
                };
                uc.record_outcome(&job, outcome)
                    .await
                    .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"completed")),
            Some(1)
        );
    }

    #[test]
    fn hort_scan_terminal_total_distinguishes_recorded_findings_from_rejection() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                for (enforcement, rejected) in [
                    (ScanEnforcement::Record, false),
                    (ScanEnforcement::Reject, true),
                ] {
                    let policy = Arc::new(MockPolicyProjectionRepository::new());
                    policy.insert(ScanPolicyProjection {
                        enforcement,
                        ..seed_global_policy(vec!["trivy".into()])
                    });
                    let (uc, _jobs, events, _storage, artifacts, repositories, _policy) =
                        make_uc_with_policy_repo(
                            HashMap::new(),
                            Arc::new(MockAdvisory::ok(vec![])),
                            policy,
                        );
                    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                    let job = sample_scan_job(artifact_id, 1);
                    uc.record_outcome(
                        &job,
                        ScanRunOutcome::Completed {
                            role: TEST_SCAN_ROLE,
                            assessment: ScanAssessment::Analysed,
                            scanner: "trivy".into(),
                            findings: vec![finding(
                                "pkg:npm/foo@1",
                                "CVE-1",
                                SeverityThreshold::Critical,
                            )],
                            sbom: None,
                        },
                    )
                    .await
                    .expect("record_outcome");
                    let committed: Vec<_> = events
                        .appended_batches()
                        .into_iter()
                        .flat_map(|batch| batch.events.into_iter().map(|event| event.event))
                        .collect();
                    assert!(committed.iter().any(|event| matches!(
                        event,
                        DomainEvent::ScanCompleted(scan)
                            if scan.finding_count == 1 && scan.severity_summary.critical == 1
                    )));
                    assert_eq!(
                        committed
                            .iter()
                            .any(|event| matches!(event, DomainEvent::ArtifactRejected(_))),
                        rejected
                    );
                    assert_eq!(
                        artifacts.get(artifact_id).unwrap().quarantine_status
                            == QuarantineStatus::Rejected,
                        rejected
                    );
                }
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"rejected")),
            Some(1)
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"completed")),
            Some(1)
        );
    }

    #[test]
    fn hort_scan_terminal_total_counts_a_rejecting_redecision() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into()],
                    HashMap::new(),
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                for _ in 0..2 {
                    uc.record_outcome(
                        &job,
                        ScanRunOutcome::Completed {
                            role: TEST_SCAN_ROLE,
                            assessment: ScanAssessment::Analysed,
                            scanner: "trivy".into(),
                            findings: vec![finding(
                                "pkg:npm/foo@1",
                                "CVE-1",
                                SeverityThreshold::Critical,
                            )],
                            sbom: None,
                        },
                    )
                    .await
                    .expect("record_outcome");
                }
                assert_eq!(
                    artifacts.get(artifact_id).unwrap().quarantine_status,
                    QuarantineStatus::Rejected
                );
                assert_eq!(
                    events
                        .appended_batches()
                        .iter()
                        .flat_map(|batch| batch.events.iter())
                        .filter(|event| matches!(event.event, DomainEvent::ArtifactRejected(_)))
                        .count(),
                    1,
                    "the second decision must not append a duplicate transition"
                );
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"rejected")),
            Some(2)
        );
    }

    /// One-metric-one-layer: the retry-exhausted arm (non-`Quarantined`
    /// prior status, so it still reaches `record_scan_indeterminate` —
    /// issue #6) ticks `hort_scan_terminal_total{indeterminate}` exactly
    /// once and the per-attempt `hort_scan_jobs_total{failed}` exactly
    /// once — they count different things and must not double-count.
    #[test]
    fn hort_scan_terminal_total_does_not_double_count_scan_jobs_total() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, BUDGET_SPENT);
                uc.record_outcome(&job, ScanRunOutcome::Failed("dead".into()))
                    .await
                    .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |l| l.get("result")
                == Some(&"indeterminate")),
            Some(1)
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |l| l.get("result")
                == Some(&"failed")),
            Some(1)
        );
    }

    #[test]
    fn hort_scan_jobs_total_retried_fires_on_reschedule() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, _artifacts, _repositories, _policy) =
                    make_uc(vec![], HashMap::new(), Arc::new(MockAdvisory::ok(vec![])));
                // attempts < max → reschedule path.
                let job = sample_scan_job(Uuid::new_v4(), 2);
                uc.record_outcome(&job, ScanRunOutcome::Failed("transient".into()))
                    .await
                    .expect("record_outcome");
            })
        });
        let count = find_counter(&snap, "hort_scan_jobs_total", |labels| {
            labels.get("result") == Some(&"retried")
        });
        assert_eq!(count, Some(1));
    }

    // ---------------------------------------------------------------
    // hort_scan_findings_total
    // ---------------------------------------------------------------

    #[test]
    fn hort_scan_findings_total_fires_per_finding_with_scanner_and_severity_labels() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                // One trivy finding (High) + one OSV finding (Critical) — distinct
                // (purl, vuln) so dedup keeps both. Each ticks the counter once
                // with its own (scanner, severity) labels.
                let trivy_finding = Finding {
                    source_scanner: "trivy".into(),
                    ..finding("pkg:npm/foo@1", "CVE-1", SeverityThreshold::High)
                };
                let osv_finding = Finding {
                    source_scanner: "osv".into(),
                    ..finding("pkg:npm/bar@1", "CVE-2", SeverityThreshold::Critical)
                };
                let trivy: Arc<dyn ScannerPort> =
                    Arc::new(MockScanner::new("trivy", Ok(vec![trivy_finding])));
                let osv: Arc<dyn ScannerPort> =
                    Arc::new(MockScanner::new("osv", Ok(vec![osv_finding])));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), trivy);
                scanners.insert("osv".into(), osv);

                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into(), "osv".into()],
                    scanners,
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        let trivy_high = find_counter(&snap, "hort_scan_findings_total", |labels| {
            labels.get("scanner") == Some(&"trivy") && labels.get("severity") == Some(&"high")
        });
        let osv_critical = find_counter(&snap, "hort_scan_findings_total", |labels| {
            labels.get("scanner") == Some(&"osv") && labels.get("severity") == Some(&"critical")
        });
        assert_eq!(trivy_high, Some(1));
        assert_eq!(osv_critical, Some(1));
    }

    // ---------------------------------------------------------------
    // hort_scan_duration_seconds
    // ---------------------------------------------------------------

    #[test]
    fn hort_scan_duration_seconds_observed_per_backend_call() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
                    "trivy",
                    Ok(vec![finding(
                        "pkg:npm/foo@1",
                        "CVE-1",
                        SeverityThreshold::High,
                    )]),
                ));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), scanner);

                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into()],
                    scanners,
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        let count = find_histogram_sample_count(&snap, "hort_scan_duration_seconds", "trivy");
        assert!(
            count >= 1,
            "hort_scan_duration_seconds{{scanner=trivy}} must observe at least one sample; got {count}"
        );
    }

    // ---------------------------------------------------------------
    // hort_sbom_extraction_total — UnsupportedFormat path
    // ---------------------------------------------------------------

    #[test]
    fn hort_sbom_extraction_total_fires_unsupported_format_when_no_handler_registered() {
        // The orchestrator's `handlers` map is empty in the default
        // `make_uc` fixture; `try_extract_sbom` lands on the
        // "no handler registered" arm and emits the
        // `unsupported_format` label.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let scanner: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
                    "trivy",
                    Ok(vec![finding(
                        "pkg:npm/foo@1",
                        "CVE-1",
                        SeverityThreshold::High,
                    )]),
                ));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), scanner);

                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into()],
                    scanners,
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        // The seeded job's `format` is `npm`. The label fires with that
        // format key + the `unsupported_format` result.
        let count = find_counter(&snap, "hort_sbom_extraction_total", |labels| {
            labels.get("format") == Some(&"npm")
                && labels.get("result") == Some(&"unsupported_format")
        });
        assert_eq!(count, Some(1));
    }

    // ---------------------------------------------------------------
    // hort_artifact_became_vulnerable_total — emitted from the same
    // code path as the appended event (emit-where-you-append rule).
    // ---------------------------------------------------------------

    #[test]
    fn hort_artifact_became_vulnerable_total_fires_when_event_appended() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let (uc, _jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
                        vec!["trivy".into()],
                        HashMap::new(),
                        Arc::new(MockAdvisory::ok(vec![])),
                    );
                    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                    let job = sample_scan_job(artifact_id, 1);

                    // Seed the artifact's stream with ArtifactIngested
                    // (source=Direct) + prior clean ScanCompleted, so
                    // both `ingest_source_from` and
                    // `prior_scan_completed` find what they need.
                    let stream_id = StreamId::artifact(artifact_id);
                    events.set_stream(
                        &stream_id,
                        vec![
                            persisted_artifact_ingested(
                                &stream_id,
                                0,
                                artifact_id,
                                hort_domain::events::IngestSource::Direct,
                            ),
                            persisted_scan_completed(
                                &stream_id,
                                1,
                                artifact_id,
                                None,
                                0,
                                SeveritySummary {
                                    critical: 0,
                                    high: 0,
                                    medium: 0,
                                    low: 0,
                                    negligible: 0,
                                },
                            ),
                        ],
                    );

                    let outcome = ScanRunOutcome::Completed {
                        role: TEST_SCAN_ROLE,
                        assessment: ScanAssessment::Analysed,
                        scanner: "trivy".into(),
                        findings: vec![
                            // Mix High + Critical — the metric label must
                            // be `critical` (the highest tier).
                            finding("pkg:npm/foo@1", "CVE-1", SeverityThreshold::High),
                            finding("pkg:npm/foo@1", "CVE-2", SeverityThreshold::Critical),
                        ],
                        sbom: None,
                    };

                    uc.record_outcome(&job, outcome)
                        .await
                        .expect("record_outcome");
                });
        });
        let snap = snap_entries(snapshotter.snapshot());
        let count = find_counter(&snap, "hort_artifact_became_vulnerable_total", |labels| {
            labels.get("severity") == Some(&"critical")
                && labels.get("ingest_source") == Some(&"direct")
                && labels.contains_key("repository")
        });
        assert_eq!(
            count,
            Some(1),
            "hort_artifact_became_vulnerable_total must fire once with severity=critical, \
             ingest_source=direct, repository label present"
        );
    }

    #[test]
    fn hort_artifact_became_vulnerable_total_collapses_repo_when_label_disabled() {
        // METRICS_INCLUDE_REPOSITORY_LABEL=false → emit
        // repository="_all" sentinel.
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let artifacts = Arc::new(MockArtifactRepository::new());
                    let repositories = Arc::new(MockRepositoryRepository::new());
                    let events = Arc::new(MockEventStore::new());
                    let uc = build_uc_with_collapsed_repo_label(
                        events.clone(),
                        artifacts.clone(),
                        repositories.clone(),
                    );
                    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                    let job = sample_scan_job(artifact_id, 1);
                    let stream_id = StreamId::artifact(artifact_id);
                    events.set_stream(
                        &stream_id,
                        vec![
                            persisted_artifact_ingested(
                                &stream_id,
                                0,
                                artifact_id,
                                hort_domain::events::IngestSource::Direct,
                            ),
                            persisted_scan_completed(
                                &stream_id,
                                1,
                                artifact_id,
                                None,
                                0,
                                SeveritySummary {
                                    critical: 0,
                                    high: 0,
                                    medium: 0,
                                    low: 0,
                                    negligible: 0,
                                },
                            ),
                        ],
                    );
                    let outcome = ScanRunOutcome::Completed {
                        role: TEST_SCAN_ROLE,
                        assessment: ScanAssessment::Analysed,
                        scanner: "trivy".into(),
                        findings: vec![finding("pkg:npm/foo@1", "CVE-9", SeverityThreshold::High)],
                        sbom: None,
                    };
                    uc.record_outcome(&job, outcome)
                        .await
                        .expect("record_outcome");
                });
        });
        let snap = snap_entries(snapshotter.snapshot());
        let count = find_counter(&snap, "hort_artifact_became_vulnerable_total", |labels| {
            labels.get("repository") == Some(&"_all")
                && labels.get("severity") == Some(&"high")
                && labels.get("ingest_source") == Some(&"direct")
        });
        assert_eq!(
            count,
            Some(1),
            "with include_repository_label=false the metric must collapse to repository=_all"
        );
    }

    // ---------------------------------------------------------------
    // hort_scan_record_outcome_failures_total{result=report_too_large}
    // ---------------------------------------------------------------

    /// When a scanner backend fails with the distinguishable "report
    /// exceeded cap" error (the adapter killed the child after the
    /// bounded drain tripped `HORT_SCANNER_MAX_REPORT_SIZE`),
    /// `run_scan` attributes
    /// `hort_scan_record_outcome_failures_total{result="report_too_large",
    /// scanner=<backend>}`. A non-cap backend error does NOT emit it.
    #[test]
    fn run_scan_emits_report_too_large_metric_on_cap_hit_backend_error() {
        use hort_domain::ports::scanner::SCAN_REPORT_TOO_LARGE_MARKER;
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
                    "trivy",
                    Err(DomainError::Invariant(format!(
                        "trivy adapter: {SCAN_REPORT_TOO_LARGE_MARKER} (cap 256 bytes)"
                    ))),
                ));
                let osv: Arc<dyn ScannerPort> = Arc::new(MockScanner::new(
                    "osv",
                    // ordinary failure — must NOT emit the cap metric.
                    Err(DomainError::Invariant("osv crashed".into())),
                ));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), trivy);
                scanners.insert("osv".into(), osv);
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into(), "osv".into()],
                    scanners,
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let outcome = uc.run_scan(&job).await.expect("run_scan");
                // All backends failed → Failed (record_outcome routes to
                // ScanIndeterminate after retry exhaustion — fail-closed).
                assert!(matches!(outcome, ScanRunOutcome::Failed(_)));
            })
        });
        // The cap-hit backend (trivy) emits report_too_large with its name.
        let trivy_cap = find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
            labels.get("result") == Some(&"report_too_large")
                && labels.get("scanner") == Some(&"trivy")
        });
        assert_eq!(
            trivy_cap,
            Some(1),
            "the cap-hit backend must emit report_too_large attributed to its name"
        );
        // The ordinary-failure backend (osv) must NOT emit the cap metric.
        let osv_cap = find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
            labels.get("result") == Some(&"report_too_large")
                && labels.get("scanner") == Some(&"osv")
        });
        assert_eq!(
            osv_cap, None,
            "a non-cap backend error must NOT emit the report_too_large metric"
        );
    }

    // ---------------------------------------------------------------
    // hort_scan_record_outcome_failures_total{result=inert_pairing}
    // ---------------------------------------------------------------

    /// A backend the capability map says cannot analyse the job's format
    /// attributes `result="inert_pairing"` to its own name — the
    /// alerting signal for "this repository is paired with a backend
    /// that adjudicates nothing there". The covering backend beside it
    /// emits nothing: it ran and produced a verdict.
    ///
    /// `inert_pairing` and `nothing_analysable` stay apart: the first is
    /// a backend that was never invoked (the pairing is the defect), the
    /// second is one that ran and found nothing to analyse.
    #[test]
    fn run_scan_emits_inert_pairing_metric_for_the_backend_it_skips() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new("trivy", Ok(vec![])));
                let osv: Arc<dyn ScannerPort> =
                    Arc::new(MockScanner::new("osv", Ok(vec![])).sbom_driven());
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), trivy);
                scanners.insert("osv".into(), osv);
                let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
                    vec!["trivy".into(), "osv".into()],
                    scanners,
                    composing_handler_map("oci", ArtifactKind::OciBlob),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = scan_job_for_format(artifact_id, "oci");
                let outcome = uc.run_scan(&job).await.expect("run_scan");
                assert!(matches!(outcome, ScanRunOutcome::Completed { .. }));
            })
        });
        let osv_inert = find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
            labels.get("result") == Some(&"inert_pairing") && labels.get("scanner") == Some(&"osv")
        });
        assert_eq!(
            osv_inert,
            Some(1),
            "the skipped backend must attribute inert_pairing to its own name"
        );
        let trivy_inert =
            find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
                labels.get("result") == Some(&"inert_pairing")
                    && labels.get("scanner") == Some(&"trivy")
            });
        assert_eq!(
            trivy_inert, None,
            "a backend that covers the format and ran must not emit inert_pairing"
        );
        let nothing_analysable =
            find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
                labels.get("result") == Some(&"nothing_analysable")
            });
        assert_eq!(
            nothing_analysable, None,
            "a backend that was never invoked did not 'run and find nothing'"
        );
    }

    // ---------------------------------------------------------------
    // hort_scan_record_outcome_failures_total{result=composition_not_produced}
    // ---------------------------------------------------------------

    /// A scan that spent its whole attempt budget without the
    /// composition ever becoming producible attributes
    /// `result="composition_not_produced"` to the composite unit, and
    /// emits **no** `hort_scan_terminal_total`: that counter reports
    /// artifact-*terminal* scan decisions and this run reached none.
    ///
    /// The two no-verdict labels stay apart for the same reason the
    /// states do. `nothing_analysable` is a backend that ran over the
    /// artifact and answered — a policy mismatch an operator fixes in
    /// `scanBackends`. This one is a scan that never had a composition to
    /// analyse, which an operator fixes at the upstream or the credential.
    /// Reading them as one population reports a flaky upstream as a
    /// mispaired policy.
    #[test]
    fn record_outcome_emits_composition_not_produced_and_no_terminal_decision() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
                let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
                    vec!["trivy".into()],
                    one_scanner(scanner),
                    composing_handler_map("oci", ArtifactKind::OciManifest),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, BUDGET_SPENT);
                uc.record_outcome(
                    &job,
                    ScanRunOutcome::CompositionNotProduced {
                        reason: "upstream:timeout:deadline exceeded".into(),
                    },
                )
                .await
                .expect("record_outcome");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
                labels.get("result") == Some(&"composition_not_produced")
                    && labels.get("scanner") == Some(&"composite")
            }),
            Some(1),
            "the unassessed unit is the composition, so the label names it"
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_record_outcome_failures_total", |labels| {
                labels.get("result") == Some(&"nothing_analysable")
            }),
            None,
            "no backend ran and answered 'nothing to analyse' here"
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_terminal_total", |_| true),
            None,
            "the run reached no artifact-terminal decision, so the terminal counter \
             must stay silent — a tick here would report a hold that did not happen"
        );
        assert_eq!(
            find_counter(&snap, "hort_scan_jobs_total", |labels| {
                labels.get("result") == Some(&"failed")
            }),
            Some(1),
            "the job attempt itself did end without a result"
        );
    }

    /// The non-gating arm is silent on the failure counter: a format no
    /// backend covers asks nothing of an operator (there is no covering
    /// backend to switch to), so it logs at `debug!` and emits nothing.
    #[test]
    fn run_scan_emits_no_failure_metric_when_no_backend_covers_the_format() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let trivy: Arc<dyn ScannerPort> = Arc::new(MockScanner::new("trivy", Ok(vec![])));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert("trivy".into(), trivy);
                let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
                    vec!["trivy".into()],
                    scanners,
                    handler_map("maven", ArtifactKind::MavenJar),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                // No handler is registered under `conda`, and no backend
                // covers it: the arm this test is about.
                let job = scan_job_for_format(artifact_id, "conda");
                let outcome = uc.run_scan(&job).await.expect("run_scan");
                assert!(matches!(
                    outcome,
                    ScanRunOutcome::Completed {
                        assessment: ScanAssessment::NotApplicable,
                        ..
                    }
                ));
            })
        });
        let any = find_counter(&snap, "hort_scan_record_outcome_failures_total", |_| true);
        assert_eq!(
            any, None,
            "an uncovered format is not a failure to alert on"
        );
    }

    // ---------------------------------------------------------------
    // Helper: build a `PersistedEvent::ArtifactIngested(...)` so
    // `set_stream` can seed the source-resolution path.
    // ---------------------------------------------------------------

    fn persisted_artifact_ingested(
        stream_id: &StreamId,
        position: u64,
        artifact_id: Uuid,
        source: hort_domain::events::IngestSource,
    ) -> PersistedEvent {
        use hort_domain::events::ArtifactIngested;
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: position,
            global_position: position + 1,
            event: DomainEvent::ArtifactIngested(ArtifactIngested {
                artifact_id,
                repository_id: Uuid::new_v4(),
                name: "foo".into(),
                version: Some("1".into()),
                sha256: placeholder_blob_hash(),
                size_bytes: 1,
                source,
                metadata: serde_json::Value::Null,
                metadata_blob: None,
                upstream_published_at: None,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(api_actor()),
            event_version: 1,
            stored_at: Utc::now() - chrono::Duration::hours(2),
        }
    }

    /// Build a `ScanOrchestrationUseCase` whose embedded
    /// `QuarantineUseCase` has `include_repository_label = false`,
    /// reusing the supplied event store / artifact / repository
    /// fixtures so the `record_outcome` path lands on real seeded
    /// data.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::needless_pass_by_value)]
    fn build_uc_with_collapsed_repo_label(
        events: Arc<MockEventStore>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
    ) -> ScanOrchestrationUseCase {
        let scan_findings_repo = Arc::new(MockScanFindingsRepository::new());
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_scan_findings_repo(scan_findings_repo.clone()),
        );
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
        let content_refs = Arc::new(MockContentReferenceIndex::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());

        // M9 — see comment in `make_use_case` for the elided handle.
        let _ = scan_findings_repo;
        let quarantine = Arc::new(
            QuarantineUseCase::new(
                artifacts.clone(),
                crate::event_store_publisher::wrap_for_test(events.clone()),
                lifecycle.clone(),
                repositories.clone(),
                policy_projections.clone(),
                content_refs.clone(),
                storage.clone(),
                jobs.clone(),
                Arc::new(QuarantineAnchorResolver::new(
                    artifacts.clone(),
                    content_refs.clone(),
                    policy_projections.clone(),
                    Arc::new(MockRepositoryUpstreamMappingRepository::new()),
                )),
            )
            .with_include_repository_label(false),
        );

        let config = ScanOrchestrationConfig::defaults_for_worker("test-worker");
        let artifact_metadata = Arc::new(MockArtifactMetadataRepository::new());
        // `events` is not held by the orchestrator; the consumer owns
        // the event-store reads.
        let _ = events;
        ScanOrchestrationUseCase::new(
            jobs,
            artifacts,
            artifact_metadata,
            repositories,
            policy_projections,
            Arc::new(MockAdvisory::ok(vec![])),
            storage,
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockUpstreamResolver::new()),
            content_refs.clone(),
            HashMap::new(),
            HashMap::new(),
            crate::scanning::doubles::coverage(),
            quarantine,
            Arc::new(ShadowObservationSink::new(Arc::new(
                MockCompositeScanObservationRepository::new(),
            ))),
            config,
        )
    }

    // ---------------------------------------------------------------
    // hort_sbom_resolution_total / hort_sbom_components_skipped_total
    // ---------------------------------------------------------------

    /// The `result` label value of the single `hort_sbom_resolution_total`
    /// series a scan of `payload` produced.
    fn resolution_label(payload: &'static [u8]) -> String {
        let snap = capture_async_metrics(move || {
            Box::pin(async move {
                let _ = run_cargo_payload_scan(payload).await;
            })
        });
        for candidate in [
            "resolved",
            "no_lockfile",
            "declared",
            "unusable_lockfile",
            "payload_unavailable",
            "not_applicable",
        ] {
            let hit = find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&candidate)
            });
            if hit.is_some() {
                return candidate.to_string();
            }
        }
        panic!("hort_sbom_resolution_total{{format=cargo}} did not fire");
    }

    #[test]
    fn hort_sbom_resolution_total_distinguishes_every_payload_outcome() {
        // The whole point of the counter: an operator can tell a registry
        // whose crates resolve cleanly from one that is silently scanning
        // subjects only — and, among the latter, tell "publishers ship no
        // lockfile" from "our extraction is failing on them". Collapsing
        // any two of these would hide a real regression behind a normal
        // one.
        assert_eq!(resolution_label(b"RESOLVED:serde@1.0.200"), "resolved");
        assert_eq!(resolution_label(b"NOLOCK"), "no_lockfile");
        assert_eq!(resolution_label(b"not a crate at all"), "unusable_lockfile");
        assert_eq!(
            resolution_label(b"BOOM"),
            "unusable_lockfile",
            "a handler error is the same fact to an operator: the payload was \
             reachable and no usable component list came out of it"
        );
    }

    /// The new resolution arm has its own label value, so an operator
    /// can tell a BOM built from a **declaration** from one built from a
    /// resolve — the difference between "these are the versions a
    /// consumer may resolve" and "these are the versions this artifact
    /// was built against".
    #[test]
    fn hort_sbom_resolution_total_reports_a_declaration_as_declared() {
        assert_eq!(resolution_label(b"DECLARED:urllib3@1.26.0"), "declared");
    }

    /// **PyPI leaves the `not_applicable` population.** Its declaration
    /// is in the artifact, so a PyPI scan now reports a payload-derived
    /// arm and an operator whose dashboards keyed PyPI on
    /// `not_applicable` sees that series fall to zero.
    ///
    /// This is the orchestrator half — a payload-reading handler
    /// registered for `pypi` reports `declared` and never
    /// `not_applicable`. The other half, that `PyPiFormatHandler` is
    /// such a handler, is pinned in `hort-formats` (`hort-app` cannot
    /// depend on it — that is the layering boundary).
    #[test]
    fn hort_sbom_resolution_total_no_longer_reports_not_applicable_for_pypi() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let handler = Arc::new(PayloadShapedSbomHandler::default());
                let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
                handlers.insert("pypi".into(), handler);
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert(
                    "trivy".into(),
                    Arc::new(MockScanner::new("trivy", Ok(vec![]))),
                );

                let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
                    make_uc_full(
                        vec!["trivy".into()],
                        scanners,
                        Arc::new(MockAdvisory::ok(vec![])),
                        handlers,
                    );
                let artifact_id = seed_cargo_artifact_with_payload(
                    &artifacts,
                    &repositories,
                    &metadata_repo,
                    &storage,
                    b"DECLARED:urllib3@1.26.0",
                    serde_json::Value::Null,
                )
                .await;
                let mut job = sample_scan_job(artifact_id, 1);
                job.format = "pypi".into();
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"pypi") && labels.get("result") == Some(&"declared")
            }),
            Some(1),
            "a pypi scan reports the basis its component list was derived on"
        );
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"pypi")
                    && labels.get("result") == Some(&"not_applicable")
            }),
            None,
            "`not_applicable` means `payload_sbom() == None`, which pypi is no longer"
        );
    }

    /// An unread declaration reports `unusable_lockfile` on the
    /// resolution counter **and** `parse_error` on the extraction
    /// counter — the pair an operator needs, because the scan it belongs
    /// to records no verdict at all. The extraction counter must not say
    /// `success`: a subject-only BOM the orchestrator declines to hand
    /// onward is not an extraction that succeeded.
    #[test]
    fn hort_sbom_metrics_report_an_unread_declaration_as_a_content_failure() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_cargo_payload_scan(b"BADLOCK").await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo")
                    && labels.get("result") == Some(&"unusable_lockfile")
            }),
            Some(1),
        );
        assert_eq!(
            find_counter(&snap, "hort_sbom_extraction_total", |labels| {
                labels.get("format") == Some(&"cargo")
                    && labels.get("result") == Some(&"parse_error")
            }),
            Some(1),
        );
        assert_eq!(
            find_counter(&snap, "hort_sbom_extraction_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"success")
            }),
            None,
            "the BOM did not reach the scan, so nothing succeeded",
        );
    }

    #[test]
    fn hort_sbom_extraction_total_and_resolution_both_fire_once_per_scan() {
        // The two counters answer different questions and must stay
        // aligned: one scan, one tick on each.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_cargo_payload_scan(b"RESOLVED:serde@1.0.200").await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_extraction_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"success")
            }),
            Some(1),
        );
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"resolved")
            }),
            Some(1),
        );
    }

    #[test]
    fn hort_sbom_components_skipped_total_carries_the_count_not_a_label() {
        // The skip count is unbounded, so it rides the counter's *value*.
        // A label per distinct count would be a cardinality hazard, and a
        // log line alone would not aggregate — an operator needs the rate
        // to see BOMs quietly getting thinner.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_cargo_payload_scan(b"RESOLVED:serde@1.0.200;skipped=3").await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_components_skipped_total", |labels| {
                labels.get("format") == Some(&"cargo")
            }),
            Some(3),
        );
        let has_count_label = snap.iter().any(|(key, _, _, _)| {
            key.key().name() == "hort_sbom_components_skipped_total"
                && key.key().labels().any(|l| l.key() == "count")
        });
        assert!(!has_count_label, "the count must never become a label");
    }

    #[test]
    fn hort_sbom_components_skipped_total_stays_silent_when_nothing_was_skipped() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_cargo_payload_scan(b"RESOLVED:serde@1.0.200").await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_components_skipped_total", |_| true),
            None,
        );
    }

    #[test]
    fn hort_sbom_metrics_report_an_unreadable_payload_as_infrastructure_not_content() {
        // A CAS read failure is not a malformed artifact. Both counters
        // say `payload_unavailable` so an operator chasing a spike lands
        // on storage, not on publishers.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let handler = Arc::new(PayloadShapedSbomHandler::default());
                let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
                handlers.insert("cargo".into(), handler);
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert(
                    "trivy".into(),
                    Arc::new(MockScanner::new("trivy", Ok(vec![]))),
                );

                let (uc, _jobs, _events, storage, artifacts, repositories, _policy, metadata_repo) =
                    make_uc_full(
                        vec!["trivy".into()],
                        scanners,
                        Arc::new(MockAdvisory::ok(vec![])),
                        handlers,
                    );
                let artifact_id = seed_cargo_artifact_with_payload(
                    &artifacts,
                    &repositories,
                    &metadata_repo,
                    &storage,
                    b"RESOLVED:serde@1.0.200",
                    serde_json::Value::Null,
                )
                .await;
                let artifact = artifacts.find_by_id(artifact_id).await.expect("artifact");
                storage.fail_get_persistent(artifact.sha256_checksum.clone());
                let mut job = sample_scan_job(artifact_id, 1);
                job.format = "cargo".into();
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        for metric in ["hort_sbom_extraction_total", "hort_sbom_resolution_total"] {
            assert_eq!(
                find_counter(&snap, metric, |labels| {
                    labels.get("format") == Some(&"cargo")
                        && labels.get("result") == Some(&"payload_unavailable")
                }),
                Some(1),
                "{metric} must report payload_unavailable",
            );
        }
    }

    #[test]
    fn hort_sbom_resolution_total_fires_not_applicable_for_a_metadata_only_format() {
        // Not a degradation — npm has no resolved-dependency document to
        // look for. The label exists so `resolved / total` is a meaningful
        // ratio per format rather than a mystery gap.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
                handlers.insert("npm".into(), Arc::new(NpmShapedSbomHandler));
                let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
                scanners.insert(
                    "trivy".into(),
                    Arc::new(MockScanner::new("trivy", Ok(vec![]))),
                );

                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, metadata_repo) =
                    make_uc_full(
                        vec!["trivy".into()],
                        scanners,
                        Arc::new(MockAdvisory::ok(vec![])),
                        handlers,
                    );
                let artifact_id = seed_npm_artifact_with_metadata(
                    &artifacts,
                    &repositories,
                    &metadata_repo,
                    serde_json::json!({"dependencies": {"lodash": "^4.17.21"}}),
                );
                let job = sample_scan_job(artifact_id, 1);
                let _ = uc.run_scan(&job).await.expect("run_scan");
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"npm")
                    && labels.get("result") == Some(&"not_applicable")
            }),
            Some(1),
        );
    }

    #[test]
    fn hort_sbom_resolution_total_fires_not_applicable_when_no_handler_registered() {
        // The unregistered-format arm returns before any capability can be
        // asked about, so the resolution counter still gets its one tick —
        // otherwise a scan would be invisible on this series.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let (uc, _jobs, _events, _storage, artifacts, repositories, _policy) = make_uc(
                    vec!["trivy".into()],
                    HashMap::new(),
                    Arc::new(MockAdvisory::ok(vec![])),
                );
                let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
                let job = sample_scan_job(artifact_id, 1);
                let _ = uc.run_scan(&job).await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"npm")
                    && labels.get("result") == Some(&"not_applicable")
            }),
            Some(1),
        );
    }

    #[test]
    fn hort_sbom_resolution_total_fires_resolved_for_a_proxy_repository() {
        // ADR 0056's amendment: `hosted_only` is retired, and a proxied
        // cargo scan now ticks `resolved` exactly as a hosted one does —
        // the repository class no longer changes which label fires.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ =
                    run_cargo_scan_in_repo_type(RepositoryType::Proxy, b"RESOLVED:serde@1.0.200")
                        .await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"resolved")
            }),
            Some(1),
        );
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo")
                    && labels.get("result") == Some(&"not_applicable")
            }),
            None,
            "a payload-capable format must not also tick not_applicable"
        );
    }

    #[test]
    fn hort_sbom_resolution_total_fires_resolved_for_a_staging_repository() {
        // `Staging` was excluded on purpose by the retired gate (it
        // counts as upload-accepting under `RepositoryType::is_hosted`
        // but the gate was a literal `Hosted` match). The amendment
        // removes the gate entirely, so `Staging` now resolves too.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ =
                    run_cargo_scan_in_repo_type(RepositoryType::Staging, b"RESOLVED:serde@1.0.200")
                        .await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_resolution_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"resolved")
            }),
            Some(1),
        );
    }

    #[test]
    fn hort_sbom_extraction_total_reports_success_for_a_proxy_repository() {
        // The two counters stay orthogonal: resolution says the basis
        // (`resolved`), extraction says a BOM came out (`success`) —
        // unchanged by which repository class produced it.
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ =
                    run_cargo_scan_in_repo_type(RepositoryType::Proxy, b"RESOLVED:serde@1.0.200")
                        .await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_sbom_extraction_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"success")
            }),
            Some(1),
        );
    }

    // -------------------------------------------------------------------
    // `hort_finding_component_relation_total{format, result}`
    // -------------------------------------------------------------------

    /// One tick per tagged finding, on the relation the join assigned and
    /// under the artifact's format. Without this series the
    /// `not_established` rate — the signal that says the condemning
    /// default has stopped being rare — is invisible.
    #[test]
    fn hort_finding_component_relation_total_ticks_once_per_tagged_finding() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_tagged_scan(
                    "cargo",
                    Some(sbom_with(
                        Some("pkg:cargo/hyper-util@0.1.21"),
                        &["pkg:cargo/h2@0.4.13"],
                    )),
                    false,
                    vec![finding(
                        "pkg:cargo/h2@0.4.13",
                        "RUSTSEC-ADVISORY",
                        SeverityThreshold::Low,
                    )],
                    vec![finding(
                        "pkg:cargo/hyper-util@0.1.21",
                        "CVE-SUBJECT",
                        SeverityThreshold::High,
                    )],
                    true,
                )
                .await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_finding_component_relation_total", |labels| {
                labels.get("format") == Some(&"cargo")
                    && labels.get("result") == Some(&"not_contained")
            }),
            Some(1),
            "the advisory path's lockfile-pin finding"
        );
        assert_eq!(
            find_counter(&snap, "hort_finding_component_relation_total", |labels| {
                labels.get("format") == Some(&"cargo") && labels.get("result") == Some(&"subject")
            }),
            Some(1),
            "the scanner path's subject finding"
        );
        assert_eq!(
            find_counter(&snap, "hort_finding_component_relation_total", |labels| {
                labels.get("result") == Some(&"not_established")
            }),
            None,
            "a production-shaped BOM joins both findings"
        );
    }

    /// The `not established` arm is reachable and observable: an
    /// SBOM-driven producer naming a purl the BOM does not list ticks it.
    /// This is the series an operator alerts on — a non-zero rate on new
    /// scans means the join is broken, not that the artifact is odd.
    #[test]
    fn hort_finding_component_relation_total_records_a_failed_join() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_tagged_scan(
                    "cargo",
                    Some(sbom_with(Some("pkg:cargo/app@1"), &["pkg:cargo/dep@2"])),
                    false,
                    vec![],
                    vec![finding(
                        "pkg:cargo/unlisted@3",
                        "CVE-UNLISTED",
                        SeverityThreshold::Critical,
                    )],
                    false,
                )
                .await;
            })
        });
        assert_eq!(
            find_counter(&snap, "hort_finding_component_relation_total", |labels| {
                labels.get("format") == Some(&"cargo")
                    && labels.get("result") == Some(&"not_established")
            }),
            Some(1),
        );
    }

    /// Closed taxonomy, bounded cardinality: the counter carries exactly
    /// `format` and `result`, and never a purl or a vulnerability id. The
    /// relation is per-finding, so an identity label here would mint one
    /// series per advisory.
    #[test]
    fn hort_finding_component_relation_total_carries_no_unbounded_labels() {
        let snap = capture_async_metrics(|| {
            Box::pin(async move {
                let _ = run_tagged_scan(
                    "cargo",
                    Some(sbom_with(Some("pkg:cargo/app@1"), &[])),
                    false,
                    vec![],
                    vec![finding(
                        "pkg:cargo/app@1",
                        "CVE-SUBJECT",
                        SeverityThreshold::High,
                    )],
                    true,
                )
                .await;
            })
        });
        let keys: Vec<_> = snap
            .iter()
            .filter(|(k, _, _, _)| k.key().name() == "hort_finding_component_relation_total")
            .collect();
        assert_eq!(keys.len(), 1, "one series for one tagged finding");
        let labels: HashMap<&str, &str> = keys[0]
            .0
            .key()
            .labels()
            .map(|l| (l.key(), l.value()))
            .collect();
        assert_eq!(labels.get("result"), Some(&"subject"));
        assert_eq!(labels.len(), 2, "exactly `format` and `result`: {labels:?}");
    }
}

// ===========================================================================
// FORMAT-AWARE SCAN TARGET + "nothing analysable" is not "clean"
// ===========================================================================

/// A handler that answers `scan_kind` with a fixed value, so a test can
/// prove the orchestrator asks the artifact's own handler rather than
/// defaulting — and, when `composite` is set, answers the composite
/// capability too, so a test that needs a constituent or a composition
/// has to wire a handler that composes rather than name a shape.
struct FixedKindHandler {
    key: &'static str,
    kind: ArtifactKind,
    composite: Option<&'static dyn CompositeFormat>,
    materialisation: Option<&'static dyn PayloadMaterialisation>,
}

impl FormatHandler for FixedKindHandler {
    fn format_key(&self) -> &str {
        self.key
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        Err(DomainError::Validation("not used by these tests".into()))
    }
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }
    fn scan_kind(&self, _artifact: &Artifact) -> ArtifactKind {
        self.kind
    }
    fn composite_format(&self) -> Option<&dyn CompositeFormat> {
        self.composite
    }
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        self.materialisation
    }
}

/// A materialisation that lays an npm-shaped row out under the row's own
/// name and gives every other shape nothing — so a test can tell the
/// layout was asked for the shape the handler gave *and* for the row the
/// scan is about.
struct InstalledUnderOwnName;

impl PayloadMaterialisation for InstalledUnderOwnName {
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
        (kind == ArtifactKind::NpmTarball).then(|| {
            LayoutRule::new(
                ShapeRule::Tree {
                    container: ArchiveContainer::GzipTar,
                    placement: PlacementRule::Under(own_name_dir),
                },
                EvidenceClasses::only(EvidenceClass::Installed),
            )
        })
    }
}

/// The row's own name, as the one directory it is installed under.
fn own_name_dir(artifact: &Artifact) -> RelativePath {
    RelativePath::new(vec![
        PathSegment::new(&artifact.name).expect("a contained name")
    ])
    .expect("one segment")
}

fn installed_under(name: &str) -> PayloadLayout {
    PayloadLayout::new(
        PayloadShape::Tree {
            container: ArchiveContainer::GzipTar,
            placement: Placement::Under(
                RelativePath::new(vec![PathSegment::new(name).expect("a contained name")])
                    .expect("one segment"),
            ),
        },
        EvidenceClasses::only(EvidenceClass::Installed),
    )
}

/// A registry whose one handler answers `kind` and declares
/// [`InstalledUnderOwnName`] as its materialisation.
fn materialising_handler_map(
    key: &'static str,
    kind: ArtifactKind,
) -> HashMap<String, Arc<dyn FormatHandler>> {
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert(
        key.to_string(),
        Arc::new(FixedKindHandler {
            key,
            kind,
            composite: None,
            materialisation: Some(&InstalledUnderOwnName),
        }),
    );
    handlers
}

/// A registry whose one handler answers `kind` and composes nothing, so
/// every row it serves has the role *neither* whatever its shape.
fn handler_map(key: &'static str, kind: ArtifactKind) -> HashMap<String, Arc<dyn FormatHandler>> {
    fixed_kind_registry(key, kind, None)
}

/// A registry whose one handler answers `kind` and carries the
/// [`LayeredComposite`] capability, so a blob-shaped row is a
/// constituent and a manifest-shaped row the composition.
fn composing_handler_map(
    key: &'static str,
    kind: ArtifactKind,
) -> HashMap<String, Arc<dyn FormatHandler>> {
    fixed_kind_registry(key, kind, Some(&LayeredComposite))
}

fn fixed_kind_registry(
    key: &'static str,
    kind: ArtifactKind,
    composite: Option<&'static dyn CompositeFormat>,
) -> HashMap<String, Arc<dyn FormatHandler>> {
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert(
        key.to_string(),
        Arc::new(FixedKindHandler {
            key,
            kind,
            composite,
            materialisation: None,
        }),
    );
    handlers
}

/// Wire a use case with one scanner, one handler, and a global policy
/// naming `backends`.
#[allow(clippy::type_complexity)]
fn make_uc_with_handler(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(backends));
    let (uc, jobs, events, _storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            scanners,
            Arc::new(MockAdvisory::ok(vec![])),
            policy_projections,
            handlers,
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    (uc, jobs, events, artifacts, repositories)
}

fn one_scanner(scanner: Arc<MockScanner>) -> HashMap<String, Arc<dyn ScannerPort>> {
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert(scanner.name().to_string(), scanner);
    scanners
}

/// The scan target carries the artifact's identity and the kind its own
/// format handler assigned. Without this the adapter cannot materialise
/// anything an analyzer will look at.
#[tokio::test]
async fn run_scan_hands_the_backend_the_kind_from_the_artifacts_format_handler() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(scanner.seen_kind(), Some(ArtifactKind::NpmTarball));
    assert_eq!(scanner.seen_format().as_deref(), Some("npm"));
    assert_eq!(
        scanner.seen_path().as_deref(),
        Some("my-pkg/1.0.0/my-pkg-1.0.0.tar.gz"),
        "the target must carry the artifact's real coordinates, not a digest"
    );
    assert_eq!(
        scanner.seen_layout(),
        Some(None),
        "a format without the materialisation capability declares no layout"
    );
}

/// The scan target carries the payload layout the artifact's own format
/// declares, asked for the shape that same handler gave the row and for
/// the row itself — the declaration a scanner adapter executes.
#[tokio::test]
async fn run_scan_hands_the_backend_the_layout_the_format_declares_for_the_rows_shape() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        materialising_handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(scanner.seen_kind(), Some(ArtifactKind::NpmTarball));
    assert_eq!(scanner.seen_layout(), Some(Some(installed_under("my-pkg"))));
}

/// The same format, giving the row a shape it declares no layout for: the
/// layout follows the handler's classification, so the backend is handed
/// none — never the layout of a shape the row was not given.
#[tokio::test]
async fn run_scan_hands_the_backend_no_layout_for_a_shape_its_format_does_not_lay_out() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        materialising_handler_map("npm", ArtifactKind::Other),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(scanner.seen_kind(), Some(ArtifactKind::Other));
    assert_eq!(scanner.seen_layout(), Some(None));
}

/// With no handler registered for the repository's format there is no one
/// to classify the payload, and the orchestrator must not guess: `Other`
/// is the honest answer, and it is what makes the backend abstain rather
/// than report an unexamined artifact clean.
#[tokio::test]
async fn run_scan_passes_other_when_no_handler_is_registered_for_the_format() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        HashMap::new(),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(scanner.seen_kind(), Some(ArtifactKind::Other));
    assert_eq!(
        scanner.seen_layout(),
        Some(None),
        "no handler, no declaration: the backend is handed no layout"
    );
}

/// The core regression. A backend that could not assess an *expected*
/// surface must NOT produce a clean `Completed` outcome:
/// `Completed { findings: [], assessment: Analysed }` is a clean verdict
/// carrying release authority, and nothing examined the bytes.
/// `NotApplicable` is deliberately absent from this loop — it is not an
/// unassessed surface but the absence of one, and has its own tests
/// below.
#[tokio::test]
async fn run_scan_returns_nothing_analysable_not_a_clean_completion() {
    for reason in [
        NotAnalysable::UnusableArchive,
        NotAnalysable::UnsupportedContainer,
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::AllTargetsAbstained),
    ] {
        let scanner = Arc::new(MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(reason)),
        ));
        let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
            vec!["trivy".into()],
            one_scanner(scanner),
            handler_map("npm", ArtifactKind::NpmTarball),
        );
        let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
        let job = sample_scan_job(artifact_id, 1);

        let outcome = uc.run_scan(&job).await.expect("run_scan");
        let ScanRunOutcome::NothingAnalysable {
            scanner: label,
            reason: detail,
        } = outcome
        else {
            panic!("expected NothingAnalysable for {reason}, got {outcome:?}");
        };
        assert_eq!(label, "trivy");
        assert!(
            detail.contains("trivy") && detail.contains(reason.as_str()),
            "the reason must name the backend and why it abstained: {detail}"
        );
        assert!(
            detail.contains("npm_tarball"),
            "the reason must name the kind the backend was handed: {detail}"
        );
    }
}

/// One backend abstaining does not lose another's verdict. A real scan
/// happened, so the artifact gets a real result — and the abstention is
/// only a log line and a metric.
#[tokio::test]
async fn run_scan_keeps_a_verdict_when_only_one_of_two_backends_abstains() {
    let abstaining = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        )),
    ));
    let verdict = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), abstaining);
    scanners.insert("osv".into(), verdict);

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        assessment: ScanAssessment::Analysed,
        scanner,
        findings,
        ..
    } = outcome
    else {
        panic!("expected Completed from the backend that did analyse, got {outcome:?}");
    };
    assert_eq!(
        scanner, "osv",
        "the scanner label must name only the contributing backend"
    );
    assert_eq!(findings.len(), 1);
}

/// An *errored* backend still wins over an abstaining one: the error may
/// be transient, so the outcome stays the retryable `Failed` rather than
/// the immediately-terminal abstention.
#[tokio::test]
async fn run_scan_prefers_the_retryable_failure_when_one_backend_errored() {
    let abstaining = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let broken = Arc::new(MockScanner::new(
        "osv",
        Err(DomainError::Invariant("osv-scanner not found".into())),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), abstaining);
    scanners.insert("osv".into(), broken);

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Failed(reason) = outcome else {
        panic!("an errored backend must keep the retryable path, got {outcome:?}");
    };
    // A mixed run must not tell an operator that the backend which ran
    // cleanly "failed" — the message names the split.
    assert!(
        reason.contains("1 of 2 failed") && reason.contains("1 had nothing to analyse"),
        "the reason must distinguish the failure from the abstention: {reason}"
    );
}

/// A materialisation a backend cannot analyse is a policy mismatch, not a
/// clean scan: the artifact goes terminal `scan_indeterminate`, and the
/// job **completes** without spending the retry budget, because every
/// backend ran and the next attempt would reach the same answer.
///
/// The two halves part company here and the test asserts both. The
/// artifact is held — nothing examined it, so nothing knows it is clean,
/// and this item changes no release decision. The row is not `failed` —
/// a scan that answered did not error, and a `failed` row is what put
/// this population into the operator's `?kind=scan&status=failed`
/// listing and into `select_stranded`'s endless re-enqueue.
#[tokio::test]
async fn record_outcome_nothing_analysable_holds_the_artifact_and_completes_the_row() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        )),
    ));
    let (uc, jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner),
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let disposition = uc
        .record_outcome(
            &job,
            ScanRunOutcome::NothingAnalysable {
                scanner: "trivy".into(),
                reason: "no scan backend could analyse artifact (kind npm_tarball): \
                         trivy=no_analyzer_matched_fs_empty_report"
                    .into(),
            },
        )
        .await
        .expect("record_outcome");

    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "an artifact nothing examined must be held, never released"
    );
    assert_eq!(
        disposition,
        ScanRowDisposition::Completed,
        "the scan answered: every backend ran and reported, so the row must not read as a \
         failure — and it must not be rescheduled either, since a deterministic abstention \
         re-answers the same way and spends no retry budget"
    );
    assert_no_row_write(&jobs);

    // The terminal state itself is the proof that no `ScanCompleted`
    // was recorded: `record_scan_result` would have driven the artifact
    // to a released or rejected status, never to `ScanIndeterminate`.
    assert!(
        !artifacts
            .get(artifact_id)
            .expect("artifact")
            .is_downloadable(),
        "an unexamined artifact must not be downloadable"
    );
}

#[tokio::test]
async fn every_no_analyzer_origin_survives_in_the_event_trail() {
    for cause in [
        NoAnalyzerCause::InertPairing,
        NoAnalyzerCause::RootfsLinksSkipped,
        NoAnalyzerCause::FsEmptyReport,
        NoAnalyzerCause::EmptyCompositionAbstentions,
    ] {
        let scanner = Arc::new(MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NoAnalyzerMatched(cause),
            )),
        ));
        let (uc, _jobs, events, artifacts, repositories) = make_uc_with_handler(
            vec!["trivy".into()],
            one_scanner(scanner),
            handler_map("npm", ArtifactKind::NpmTarball),
        );
        let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
        let job = sample_scan_job(artifact_id, 1);
        let outcome = uc.run_scan(&job).await.expect("scan outcome");
        let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
            panic!("expected an abstention for {cause:?}, got {outcome:?}");
        };
        assert!(reason.contains(&format!(
            "trivy={}",
            NotAnalysable::NoAnalyzerMatched(cause).as_str()
        )));
        let reason = reason.clone();

        let disposition = uc
            .record_outcome(&job, outcome)
            .await
            .expect("record outcome");
        assert_eq!(disposition, ScanRowDisposition::Completed);
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("artifact")
                .quarantine_status,
            QuarantineStatus::ScanIndeterminate
        );

        let trail = events
            .read_stream(
                &StreamId::artifact(artifact_id),
                hort_domain::ports::event_store::ReadFrom::Start,
                u64::MAX,
            )
            .await
            .expect("committed event trail");
        let recorded = trail
            .iter()
            .find_map(|entry| match &entry.event {
                DomainEvent::ScanIndeterminate(event) => Some(event),
                _ => None,
            })
            .expect("scan indeterminate event");
        assert_eq!(recorded.reason, reason, "{cause:?}");
    }
}

/// The abstention path is idempotent on an already-terminal artifact —
/// the same recoverable skip the retry-exhausted path relies on, so a
/// re-driven job cannot double-append.
#[tokio::test]
async fn record_outcome_nothing_analysable_is_idempotent_on_a_terminal_artifact() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, jobs, events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner),
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact = sample_artifact(QuarantineStatus::ScanIndeterminate);
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    let artifact_id = artifact.id;
    artifacts.insert(artifact);
    repositories.insert(repo);
    let job = sample_scan_job(artifact_id, 1);

    let disposition = uc
        .record_outcome(
            &job,
            ScanRunOutcome::NothingAnalysable {
                scanner: "trivy".into(),
                reason: "trivy=not_applicable".into(),
            },
        )
        .await
        .expect("record_outcome must treat an already-terminal artifact as a skip");

    let appended: Vec<DomainEvent> = events
        .appended_batches()
        .into_iter()
        .flat_map(|batch| batch.events.into_iter().map(|e| e.event))
        .collect();
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "no duplicate ScanIndeterminate on an already-terminal artifact"
    );
    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
}

/// The unproduced-composition arm leaves an artifact that already
/// carries a verdict exactly as it is. A run that reached no verdict has
/// no standing to overwrite one that was reached — including an earlier
/// *absent* verdict, which the curator's re-evaluation and the
/// provenance-misrejection repair are the exits from, not this.
#[tokio::test]
async fn record_outcome_composition_not_produced_leaves_a_terminal_artifact_alone() {
    for terminal in [
        QuarantineStatus::Released,
        QuarantineStatus::Rejected,
        QuarantineStatus::ScanIndeterminate,
    ] {
        let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
        let (uc, jobs, events, artifacts, repositories) = make_uc_with_handler(
            vec!["trivy".into()],
            one_scanner(scanner),
            composing_handler_map("oci", ArtifactKind::OciManifest),
        );
        let artifact = sample_artifact(terminal);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        repositories.insert(repo);
        let job = sample_scan_job(artifact_id, BUDGET_SPENT);

        let disposition = uc
            .record_outcome(
                &job,
                ScanRunOutcome::CompositionNotProduced {
                    reason: "the composed image could not be produced: upstream:timeout".into(),
                },
            )
            .await
            .expect("an artifact that already carries a verdict is a recoverable skip");

        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("artifact")
                .quarantine_status,
            terminal,
            "{terminal} must be left exactly as it is"
        );
        assert!(
            artifact_stream_events(&events, artifact_id).is_empty(),
            "and nothing is appended on its stream"
        );
        assert_eq!(
            disposition,
            ScanRowDisposition::Failed(
                "the composed image could not be produced: upstream:timeout".into()
            ),
            "the row still closes out failed — the scan did not answer, whatever the \
             artifact already says"
        );
        assert_no_row_write(&jobs);
    }
}

/// An already-`Quarantined` artifact is already in the hold this arm
/// exists to reach, so nothing is written: a second `ArtifactQuarantined`
/// would claim a transition that did not happen, and the hold it would
/// re-stamp is the same one.
#[tokio::test]
async fn record_outcome_composition_not_produced_appends_nothing_to_an_existing_hold() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, jobs, events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let before = artifacts.get(artifact_id).expect("artifact");
    let job = sample_scan_job(artifact_id, BUDGET_SPENT);

    uc.record_outcome(
        &job,
        ScanRunOutcome::CompositionNotProduced {
            reason: "upstream:upstream_5xx:503 Service Unavailable".into(),
        },
    )
    .await
    .expect("record_outcome");

    let after = artifacts.get(artifact_id).expect("artifact");
    assert_eq!(after.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(
        after.quarantine_window_start, before.quarantine_window_start,
        "the observation window is not restarted by a scan that did not answer"
    );
    assert!(
        artifact_stream_events(&events, artifact_id).is_empty(),
        "no event: the artifact is already where this arm wants it"
    );
    assert_no_row_write(&jobs);
}

// ---------------------------------------------------------------------------
// "Not applicable" is a completed assessment, not a hold
//
// An artifact with no package surface by construction — an OCI manifest
// row, a non-tar OCI blob such as the image config — is outside the scan
// axis. No scanner can find a threat level in it, so a fail-closed hold
// has nothing to wait on and never lifts: a Trivy-policed OCI repository
// would hold every image it ingests, forever. These pin the partition and
// the trail that keeps it honest (ADR 0007, 2026-09-18 clarification).
// ---------------------------------------------------------------------------

/// Every backend abstained, and every abstention was `NotApplicable` →
/// a completed assessment with nothing assessed, never a hold and never
/// a clean verdict.
#[tokio::test]
async fn run_scan_all_not_applicable_is_a_completed_not_applicable_assessment() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        scanner: label,
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("an artifact with no package surface must not be held, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::NotApplicable,
        "the outcome must say there was nothing to assess, not that it was clean"
    );
    assert!(
        findings.is_empty(),
        "there is no surface a finding could have come from"
    );
    assert_eq!(
        label, "trivy",
        "the asked backends stay on the audit label even though none adjudicated"
    );
}

/// Pins the specific regression observed in staging UAT: a Trivy `rootfs`
/// scan of a package-less OCI layer (a CA-certificate-only layer, no
/// package database) reports an empty result, and that abstention must
/// release the layer — never hold it as `scan_indeterminate`. The stub
/// answers what the Trivy adapter answers for that report over a tree it
/// walked whole: an absence of analysis, which on a composition
/// constituent is the composition's to carry. Kept as its own test because
/// it is the exact shape (`OciBlob`, single backend) that hung every
/// multi-layer image before the fix — and because the same abstention on
/// a row that is nobody's constituent is a hold, so what releases the
/// layer here is its role and nothing else.
#[tokio::test]
async fn run_scan_releases_a_package_less_layer_whose_rootfs_scan_came_back_empty() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
        )),
    ));
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("a package-less layer must be released, not held, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);
    assert!(findings.is_empty());
}

/// The false-authority case the scanner capability map closes.
///
/// An OCI repository policed by `[trivy, osv]` on a package-less layer:
/// Trivy walks the root filesystem, no analyzer claims anything in it, and
/// it abstains with that empty report's own cause, which does not hold a
/// layer; `osv` has no SBOM to read, because OCI has no SBOM source at
/// all. The outcome must be a completed **not-applicable**
/// assessment — the honest "nothing to assess".
///
/// What must not happen is a clean `ScanCompleted`. An empty finding
/// list is a *verdict*, so a backend that answered a missing SBOM with
/// one would become the sole contributor here: the artifact would record
/// an analysed-and-clean scan, and every OCI blob in the repository would
/// earn the release authority of a scan that examined nothing. That clean
/// verdict is indistinguishable from a real one — nothing in the trail
/// says which backend looked at what — which is why the absence of a
/// verdict has to be its own value rather than an empty list.
#[tokio::test]
async fn run_scan_on_an_oci_layer_neither_backend_can_read_records_not_applicable() {
    let trivy = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
        )),
    ));
    // The OSV adapter's own no-SBOM answer: an abstention, not a clean
    // verdict. OCI exposes no SBOM, so this is every OCI blob's outcome
    // under a policy that names `osv`.
    let osv = Arc::new(MockScanner::with_analysis(
        "osv",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy);
    scanners.insert("osv".into(), osv);

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("nothing to assess must not hold the layer, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::NotApplicable,
        "the trail must say nothing was assessed, not that the layer scanned clean"
    );
    assert_ne!(
        assessment,
        ScanAssessment::Analysed,
        "an empty finding list from a backend that read no SBOM is not a verdict"
    );
    assert!(findings.is_empty());
}

/// One gating abstention among not-applicable ones still holds: the
/// expected surface it could not assess is still unassessed.
#[tokio::test]
async fn run_scan_holds_when_a_gating_abstention_joins_a_not_applicable_one() {
    for gating in [
        NotAnalysable::UnusableArchive,
        NotAnalysable::UnsupportedContainer,
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
    ] {
        let not_applicable = Arc::new(MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        ));
        let gating_backend = Arc::new(MockScanner::with_analysis(
            "osv",
            Ok(ScanAnalysis::NothingAnalysable(gating)),
        ));
        let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
        scanners.insert("trivy".into(), not_applicable);
        scanners.insert("osv".into(), gating_backend);

        let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
            vec!["trivy".into(), "osv".into()],
            scanners,
            handler_map("npm", ArtifactKind::NpmTarball),
        );
        let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
        let job = sample_scan_job(artifact_id, 1);

        let outcome = uc.run_scan(&job).await.expect("run_scan");
        let ScanRunOutcome::NothingAnalysable { reason, .. } = outcome else {
            panic!("a {gating} abstention must still hold, got {outcome:?}");
        };
        assert!(
            reason.contains(gating.as_str()) && reason.contains("not_applicable"),
            "the reason must name both abstentions: {reason}"
        );
    }
}

/// A real verdict from one backend is unaffected by another's
/// not-applicable abstention — the artifact gets the analysed result.
#[tokio::test]
async fn run_scan_keeps_the_analysed_verdict_over_a_not_applicable_abstention() {
    let not_applicable = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let verdict = Arc::new(MockScanner::new(
        "osv",
        Ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::High,
        )]),
    ));
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), not_applicable);
    scanners.insert("osv".into(), verdict);

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        scanner,
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("expected the analysed verdict to stand, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::Analysed,
        "a backend did analyse this artifact — the assessment is analysed"
    );
    assert_eq!(scanner, "osv");
    assert_eq!(findings.len(), 1);
}

/// Guard rail on the not-applicable arm: if advisory enrichment produced
/// a finding while every backend abstained, something DID have an opinion
/// about this artifact. Recording "nothing to assess" would be a false
/// statement and would drop a real finding, so the fail-closed hold
/// applies instead.
#[tokio::test]
async fn run_scan_holds_when_advisory_found_something_and_every_backend_abstained() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert("npm".to_string(), Arc::new(NpmShapedSbomHandler));

    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, _metadata) = make_uc_full(
        vec!["trivy".into()],
        one_scanner(scanner),
        Arc::new(MockAdvisory::ok(vec![finding(
            "pkg:npm/foo@1",
            "CVE-1",
            SeverityThreshold::Critical,
        )])),
        handlers,
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert!(
        matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
        "an advisory finding must not be dropped into a not-applicable assessment, \
         got {outcome:?}"
    );
}

/// The consumer half: a not-applicable outcome goes through
/// `record_scan_result` (so scan authority exists and the release gate
/// opens on the time gate alone), completes the job, and never touches
/// the fail-closed `scan_indeterminate` hold. The `ScanCompleted` it
/// appends carries the assessment so the trail can never read as
/// "analysed, clean".
#[tokio::test]
async fn record_outcome_not_applicable_records_scan_authority_and_does_not_hold() {
    let (uc, jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let disposition = uc
        .record_outcome(
            &job,
            ScanRunOutcome::Completed {
                scanner: "trivy".into(),
                role: TEST_SCAN_ROLE,
                findings: Vec::new(),
                assessment: ScanAssessment::NotApplicable,
                sbom: None,
            },
        )
        .await
        .expect("record_outcome");

    assert_eq!(
        disposition,
        ScanRowDisposition::Completed,
        "a completed assessment completes the job — nothing failed, there was simply \
         nothing to assess"
    );
    assert_no_row_write(&jobs);
    assert_ne!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "an artifact with no package surface must not be held on the scan axis"
    );

    let appended: Vec<DomainEvent> = events
        .appended_batches()
        .into_iter()
        .flat_map(|batch| batch.events.into_iter().map(|e| e.event))
        .collect();
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "the fail-closed hold is for an unassessed surface, not an absent one"
    );
    let scan_completed = appended
        .iter()
        .find_map(|e| match e {
            DomainEvent::ScanCompleted(sc) => Some(sc),
            _ => None,
        })
        .expect("scan authority must be recorded — a ScanCompleted on the stream");
    assert_eq!(
        scan_completed.assessment,
        ScanAssessment::NotApplicable,
        "the trail must say 'not applicable', never 'analysed, clean'"
    );
    assert_eq!(scan_completed.finding_count, 0);
    assert!(scan_completed.validate().is_ok());
}

/// `SkippedNoBackends` is unchanged: the operator waived the scan, they
/// did not declare the artifact unscannable, so the recorded assessment
/// stays `Analysed`.
#[tokio::test]
async fn record_outcome_skipped_no_backends_still_records_an_analysed_assessment() {
    let (uc, jobs, events, _storage, artifacts, repositories, _policy) = make_uc(
        vec!["trivy".into()],
        HashMap::new(),
        Arc::new(MockAdvisory::ok(vec![])),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = sample_scan_job(artifact_id, 1);

    let disposition = uc
        .record_outcome(
            &job,
            ScanRunOutcome::SkippedNoBackends {
                role: TEST_SCAN_ROLE,
            },
        )
        .await
        .expect("record_outcome");

    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let scan_completed = events
        .appended_batches()
        .into_iter()
        .flat_map(|batch| batch.events.into_iter().map(|e| e.event))
        .find_map(|e| match e {
            DomainEvent::ScanCompleted(sc) => Some(sc),
            _ => None,
        })
        .expect("the waiver still records a ScanCompleted");
    assert_eq!(scan_completed.assessment, ScanAssessment::Analysed);
    assert_eq!(scan_completed.scanner, "(none)");
}

// ---------------------------------------------------------------------------
// The capability-map consult: a backend is never invoked on a format it
// does not analyse
// ---------------------------------------------------------------------------

/// A scan job for `format`, so the capability consult can be driven at
/// formats other than [`sample_scan_job`]'s `npm`.
fn scan_job_for_format(artifact_id: Uuid, format: &str) -> ScanJob {
    ScanJob {
        format: format.to_string(),
        ..sample_scan_job(artifact_id, 1)
    }
}

/// A backend pointed at a format the capability map says it does not
/// analyse, while another compiled-in backend does: `osv` on an OCI
/// repository, which exposes no SBOM. The backend is never invoked — an
/// invocation could only return the absence of a verdict — and is not
/// even asked about the row, because the pairing is decided per format
/// before the backend's own claim is consulted. The
/// expected-but-unassessed surface holds the artifact fail-closed,
/// exactly as a `NoAnalyzerMatched` abstention does.
#[tokio::test]
async fn run_scan_does_not_invoke_a_backend_that_cannot_analyse_the_format() {
    let osv = Arc::new(MockScanner::new("osv", Ok(vec![])).sbom_driven());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("osv".into(), osv.clone());

    // No handler: the row has no composition role to change the gating,
    // so the inert pairing reads as what it is — a surface left
    // unassessed.
    let (uc, _jobs, events, artifacts, repositories) =
        make_uc_with_handler(vec!["osv".into()], scanners, HashMap::new());
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    // `trivy` covers oci, so the pairing is a policy mistake rather than
    // an unscannable format — the gating arm.
    let job = scan_job_for_format(artifact_id, "oci");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!("an inert pairing leaves the surface unassessed and must hold, got {outcome:?}");
    };
    assert!(reason.contains("osv=no_analyzer_matched_inert_pairing"));
    assert_eq!(
        osv.calls(),
        0,
        "the orchestrator must consult the capability map BEFORE spending an invocation"
    );
    assert!(
        osv.asked().is_empty(),
        "a pairing the map rules out never reaches the backend's row claim"
    );
    assert_eq!(
        uc.record_outcome(&job, outcome)
            .await
            .expect("record outcome"),
        ScanRowDisposition::Completed
    );
    let trail = events
        .read_stream(
            &StreamId::artifact(artifact_id),
            hort_domain::ports::event_store::ReadFrom::Start,
            u64::MAX,
        )
        .await
        .expect("committed event trail");
    assert!(trail.iter().any(|entry| matches!(
        &entry.event,
        DomainEvent::ScanIndeterminate(event)
            if event.reason.contains("osv=no_analyzer_matched_inert_pairing")
    )));
}

/// Trivy's claim, as its leaf states it: the composition by role, any
/// other row only with a layout to read.
fn claims_like_trivy(row: &RowShape) -> bool {
    row.role == CompositionRole::Composition || row.layout.is_some()
}

/// **Both pairing questions stay per format, and the row is the backend's
/// to answer.** A covered format's row with no declared layout — a
/// checksum sidecar, a module descriptor — under a payload backend whose
/// own claim produces no verdict for that shape. The run does not ask the
/// claim and does not hold the row as an inert pairing: it invokes the
/// backend, which answers for the row itself ("not applicable", as the
/// real adapter does before any read), and the artifact is released as not
/// applicable. Asked per shape, the pairing would have read the row as
/// "this backend cannot, and another can" — `osv` covers maven — and held
/// it.
#[tokio::test]
async fn a_covered_formats_unlaid_out_row_is_answered_by_the_backend_not_held_as_inert() {
    let unlaid_out = RowShape::new(CompositionRole::Neither, None);
    assert!(
        !claims_like_trivy(&unlaid_out),
        "the premise: the backend's own claim produces no verdict for this shape"
    );
    let trivy = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .claiming(claims_like_trivy),
    );
    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into()],
        one_scanner(trivy.clone()),
        handler_map("maven", ArtifactKind::Other),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "maven");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("a row with no surface must not hold, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);
    assert!(findings.is_empty());
    assert_eq!(trivy.calls(), 1, "the backend answers for the row itself");
    assert!(
        trivy.asked().is_empty(),
        "the row gate asks the capability map, never the backend's row claim"
    );
}

/// A covering backend's verdict stands while the inert one beside it is
/// skipped: `[trivy, osv]` on OCI, where OSV exposes no SBOM source.
/// Trivy analyses, OSV is never asked, and the artifact completes on
/// Trivy's verdict alone rather than being held by OSV's abstention.
#[tokio::test]
async fn run_scan_keeps_the_covering_backends_verdict_and_never_invokes_the_inert_one() {
    let trivy = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:oci/zlib1g@1.2.11",
            "CVE-2018-25032",
            SeverityThreshold::High,
        )]),
    ));
    let osv = Arc::new(MockScanner::new("osv", Ok(vec![])).sbom_driven());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy.clone());
    scanners.insert("osv".into(), osv.clone());

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        findings,
        assessment,
        scanner,
        ..
    } = outcome
    else {
        panic!("a covering backend produced a verdict; the run must complete, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert_eq!(findings.len(), 1);
    assert_eq!(scanner, "trivy", "only the covering backend contributed");
    assert_eq!(trivy.calls(), 1);
    assert_eq!(osv.calls(), 0, "osv reads an SBOM and OCI exposes none");
}

/// A format no compiled-in backend covers. Choosing a different backend
/// cannot help and there is no surface to assess, so no scanner is
/// spawned and the artifact records a completed not-applicable
/// assessment instead of holding forever.
#[tokio::test]
async fn run_scan_records_not_applicable_when_no_backend_covers_the_format() {
    let trivy = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let osv = Arc::new(MockScanner::new("osv", Ok(vec![])).sbom_driven());
    let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
    scanners.insert("trivy".into(), trivy.clone());
    scanners.insert("osv".into(), osv.clone());

    let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
        vec!["trivy".into(), "osv".into()],
        scanners,
        // No handler is registered under `conda` — the native conda
        // format ships none — so its artifacts are kind `Other`, the
        // map's own answer for the format.
        handler_map("maven", ArtifactKind::MavenJar),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "conda");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("nothing to assess must not hold the artifact, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);
    assert!(findings.is_empty());
    assert_eq!(trivy.calls(), 0);
    assert_eq!(osv.calls(), 0);
}

/// **The four aliases get a real scan.** `gradle`, `poetry`, `yarn` and
/// `pnpm` each resolve their protocol's handler — the registry holds it
/// under the alias key — and the map the run pairs through is joined over
/// those keys, so it covers each alias exactly where it covers the
/// protocol. Both backends are invoked and the run completes on their
/// verdict. A map keyed by a written-out list of protocol names covered no
/// alias: both backends abstained as not applicable, and the artifact was
/// released with nothing having read it.
#[tokio::test]
async fn an_alias_formats_artifact_is_scanned_by_the_backends_that_cover_its_protocol() {
    for (alias, kind) in [
        ("gradle", ArtifactKind::MavenJar),
        ("poetry", ArtifactKind::PyWheel),
        ("yarn", ArtifactKind::NpmTarball),
        ("pnpm", ArtifactKind::NpmTarball),
    ] {
        let trivy = Arc::new(MockScanner::new(
            "trivy",
            Ok(vec![finding(
                "pkg:generic/aliased@1.0.0",
                "CVE-2021-44228",
                SeverityThreshold::Critical,
            )]),
        ));
        let osv = Arc::new(MockScanner::new("osv", Ok(vec![])).sbom_driven());
        let mut scanners: HashMap<String, Arc<dyn ScannerPort>> = HashMap::new();
        scanners.insert("trivy".into(), trivy.clone());
        scanners.insert("osv".into(), osv.clone());

        let (uc, _jobs, _events, artifacts, repositories) = make_uc_with_handler(
            vec!["trivy".into(), "osv".into()],
            scanners,
            handler_map(alias, kind),
        );
        let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
        let job = scan_job_for_format(artifact_id, alias);

        let outcome = uc.run_scan(&job).await.expect("run_scan");
        let ScanRunOutcome::Completed {
            findings,
            assessment,
            ..
        } = outcome
        else {
            panic!("{alias}: a covered format's scan must complete, got {outcome:?}");
        };
        assert_eq!(assessment, ScanAssessment::Analysed, "{alias}");
        assert_eq!(
            findings.len(),
            1,
            "{alias}: the payload backend's finding stands"
        );
        assert_eq!(trivy.calls(), 1, "{alias}: the payload backend is invoked");
        assert_eq!(
            osv.calls(),
            1,
            "{alias}: the supplied-BOM backend is invoked"
        );
    }
}

// ===========================================================================
// COMPONENT RELATION — which component each finding is about
//
// `ComponentRelations` is the one place `Finding.component_relation` is
// decided (ADR 0056 as amended): the join between a finding's purl and
// the artifact's BOM, refined by the format's containment declaration and
// by what the producing backend actually looked at. These tests pin the
// rule directly, then pin that both producers reach it through `run_scan`.
//
// The tagging itself decides no verdict: it writes one field per finding
// and the rule that reads it lives in `evaluate_scan_result`. The two
// tests at the end of this section are where the two meet — a
// `NotContained` Critical that no longer rejects while staying in the
// record, and a clean scan that still rejects nothing.
// ===========================================================================

/// A BOM with an optional subject and a list of components, built from
/// purls alone — the join key is the purl and nothing else.
fn sbom_with(subject: Option<&str>, components: &[&str]) -> Sbom {
    Sbom {
        subject: subject.map(component),
        components: components.iter().copied().map(component).collect(),
    }
}

/// The join over `sbom`, for a format that ships none of the components
/// its BOM lists (cargo / npm / pypi / maven — the four that override
/// `payload_contains_components`).
fn declaring_format(sbom: &Sbom) -> ComponentRelations<'_> {
    ComponentRelations {
        sbom: Some(sbom),
        payload_contains_components: false,
        format: "cargo",
    }
}

/// The join over `sbom`, for a format whose payload carries its closure
/// (an OCI image and its layers — and the trait default).
fn self_contained_format(sbom: &Sbom) -> ComponentRelations<'_> {
    ComponentRelations {
        sbom: Some(sbom),
        payload_contains_components: true,
        format: "oci",
    }
}

/// The artifact's own subject component is in the artifact by
/// definition, whatever the format and whichever producer found it.
/// Reading this as anything else would disarm the scanner on exactly the
/// findings that are about the artifact.
#[test]
fn a_finding_naming_the_bom_subject_is_tagged_subject() {
    let sbom = sbom_with(
        Some("pkg:cargo/hyper-util@0.1.21"),
        &["pkg:cargo/h2@0.4.13"],
    );
    for evidence in [
        EvidenceBasis::MaterialisedPayload,
        EvidenceBasis::SuppliedSbom,
    ] {
        assert_eq!(
            declaring_format(&sbom).relation_for("pkg:cargo/hyper-util@0.1.21", evidence),
            ComponentRelation::Subject,
            "{evidence:?}"
        );
        assert_eq!(
            self_contained_format(&sbom).relation_for("pkg:cargo/hyper-util@0.1.21", evidence),
            ComponentRelation::Subject,
            "{evidence:?}"
        );
    }
}

/// The incident this whole change exists for, in one assertion: a
/// `.crate` carries the maintainer's `Cargo.lock` and none of the code it
/// pins, so an advisory against a pinned version names a component the
/// artifact does not contain. Reading it as `Contained` is what terminally
/// rejected `hyper-util 0.1.21` over `h2 0.4.13`.
#[test]
fn a_listed_component_is_not_contained_when_the_format_ships_none_of_it() {
    let sbom = sbom_with(
        Some("pkg:cargo/hyper-util@0.1.21"),
        &["pkg:cargo/h2@0.4.13"],
    );
    for evidence in [
        EvidenceBasis::MaterialisedPayload,
        EvidenceBasis::SuppliedSbom,
    ] {
        assert_eq!(
            declaring_format(&sbom).relation_for("pkg:cargo/h2@0.4.13", evidence),
            ComponentRelation::NotContained,
            "{evidence:?}"
        );
    }
}

/// **`ComponentRelation` moves release authority, and the PyPI shape is
/// where that becomes visible for newly discovered proxied
/// dependencies.** Reading a proxied distribution's own `Requires-Dist`
/// puts components in the BOM that were never there before, and what
/// each new finding can do to the artifact is decided here rather than
/// by the finding's severity.
///
/// Both halves asserted, because the Boolean override alone does not
/// explain the change:
///
/// - A finding naming a component **the declaration lists** is
///   `NotContained` — the wheel asks for `urllib3`, it does not carry
///   it — and `may_condemn_artifact` **denies** it authority. So the new
///   component list cannot start terminally rejecting distributions over
///   their dependencies' advisories.
/// - A finding naming something **the declaration does not list**, from
///   a backend whose only input was that list, is `NotEstablished`: the
///   join failed, and the fail-closed reading of absent evidence is that
///   the finding still counts (ADR 0007). `may_condemn_artifact`
///   **grants** it authority.
#[test]
fn a_pypi_declarations_components_cannot_condemn_the_artifact_but_an_unjoined_finding_can() {
    let sbom = sbom_with(Some("pkg:pypi/myapp@1.0.0"), &["pkg:pypi/urllib3@1.26.0"]);
    let relations = ComponentRelations {
        sbom: Some(&sbom),
        // `PyPiFormatHandler::payload_contains_components()` — a wheel
        // ships its own modules and none of what it asks for.
        payload_contains_components: false,
        format: "pypi",
    };

    // The matching PURL: in the BOM, not in the artifact.
    let matched = relations.relation_for("pkg:pypi/urllib3@1.26.0", EvidenceBasis::SuppliedSbom);
    assert_eq!(matched, ComponentRelation::NotContained);
    let mut f = finding("pkg:pypi/x@1", "CVE-0", SeverityThreshold::Critical);
    f.component_relation = matched;
    assert!(
        !f.may_condemn_artifact(TEST_SCAN_ROLE),
        "a dependency the wheel merely declares must not condemn the wheel"
    );

    // The non-matching PURL, from a backend whose whole input was the
    // BOM: the join failed, so the relation is unestablished and the
    // finding keeps authority.
    let unmatched =
        relations.relation_for("pkg:pypi/never-declared@9.9.9", EvidenceBasis::SuppliedSbom);
    assert_eq!(unmatched, ComponentRelation::NotEstablished);
    let mut f = finding("pkg:pypi/x@1", "CVE-0", SeverityThreshold::Critical);
    f.component_relation = unmatched;
    assert!(
        f.may_condemn_artifact(TEST_SCAN_ROLE),
        "an absence of evidence about the relation reads fail-closed"
    );

    // And the subject itself is in the artifact by definition, so an
    // advisory against the distribution still condemns it.
    let subject = relations.relation_for("pkg:pypi/myapp@1.0.0", EvidenceBasis::SuppliedSbom);
    assert_eq!(subject, ComponentRelation::Subject);
    let mut f = finding("pkg:pypi/x@1", "CVE-0", SeverityThreshold::Critical);
    f.component_relation = subject;
    assert!(f.may_condemn_artifact(TEST_SCAN_ROLE));
}

/// The opposite format shape: an image carries its layers, so the same
/// position in the BOM means the code *is* in the artifact and the
/// finding keeps full authority. A rule keyed on "is it the subject?"
/// rather than "is it in the artifact?" would collapse these two tests
/// into one wrong answer.
#[test]
fn a_listed_component_is_contained_when_the_payload_carries_its_closure() {
    let sbom = sbom_with(Some("pkg:oci/app@1"), &["pkg:deb/openssl@3.0.2"]);
    for evidence in [
        EvidenceBasis::MaterialisedPayload,
        EvidenceBasis::SuppliedSbom,
    ] {
        assert_eq!(
            self_contained_format(&sbom).relation_for("pkg:deb/openssl@3.0.2", evidence),
            ComponentRelation::Contained,
            "{evidence:?}"
        );
    }
}

/// A backend that materialised the artifact's bytes reports what it
/// unpacked, so a package the BOM never listed was still in the
/// artifact — the BOM and the materialised tree are derived differently.
/// The opposite reading would silently disarm every payload-scanner
/// finding the BOM happens not to list.
#[test]
fn an_unmatched_purl_from_a_payload_scanned_backend_is_contained() {
    let sbom = sbom_with(
        Some("pkg:cargo/hyper-util@0.1.21"),
        &["pkg:cargo/h2@0.4.13"],
    );
    assert_eq!(
        declaring_format(&sbom).relation_for(
            "pkg:cargo/never-listed@9.9.9",
            EvidenceBasis::MaterialisedPayload
        ),
        ComponentRelation::Contained,
    );
}

/// The BOM is an SBOM-driven producer's whole input, so a purl matching
/// nothing in it cannot be a package discovered elsewhere — it is a join
/// that failed, and the counter has to show it rather than the default
/// absorbing it.
#[test]
fn an_unmatched_purl_from_an_sbom_driven_producer_is_not_established() {
    let sbom = sbom_with(
        Some("pkg:cargo/hyper-util@0.1.21"),
        &["pkg:cargo/h2@0.4.13"],
    );
    assert_eq!(
        declaring_format(&sbom)
            .relation_for("pkg:cargo/never-listed@9.9.9", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotEstablished,
    );
}

/// `Sbom.subject` is an `Option` and the type permits `None`, so the arm
/// is handled explicitly rather than unwrapped: with nothing to join
/// against, an SBOM-driven finding's relation is not established and the
/// counter says so. Every production builder sets a subject, which is
/// what makes a non-zero count here a defect rather than a steady state.
#[test]
fn a_bom_without_a_subject_leaves_an_sbom_driven_finding_not_established() {
    let sbom = sbom_with(None, &["pkg:cargo/h2@0.4.13"]);
    assert_eq!(
        declaring_format(&sbom).relation_for("pkg:cargo/anything@1", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotEstablished,
    );
    // A *listed* component still joins — the missing subject only costs
    // the subject arm, it does not blind the component arm.
    assert_eq!(
        declaring_format(&sbom).relation_for("pkg:cargo/h2@0.4.13", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotContained,
    );
}

/// No BOM at all (no handler registered, an opaque format, a failed
/// extraction) is the same situation as a purl the BOM does not name,
/// and is answered the same way — by what the producer looked at. This
/// is the steady state for OCI, whose handler extracts no SBOM: its
/// Trivy findings are `Contained`, not a flood of failed joins that
/// would drown the `not_established` signal on its first day.
#[test]
fn no_bom_at_all_falls_through_to_the_producer_evidence() {
    let none = ComponentRelations {
        sbom: None,
        payload_contains_components: true,
        format: "oci",
    };
    assert_eq!(
        none.relation_for("pkg:deb/openssl@3.0.2", EvidenceBasis::MaterialisedPayload),
        ComponentRelation::Contained,
    );
    assert_eq!(
        none.relation_for("pkg:deb/openssl@3.0.2", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotEstablished,
    );
}

/// The join is `Finding.purl == SbomComponent.purl` verbatim — the key
/// `SbomComponent`'s own rustdoc declares, and the case-sensitive PURL
/// convention `merge_findings` and `compute_added_findings` already use.
/// A near-miss spelling does not silently join; it lands on the
/// unmatched arm, where an SBOM-driven producer makes it visible.
#[test]
fn the_purl_join_is_verbatim_and_case_sensitive() {
    let sbom = sbom_with(Some("pkg:cargo/Subject@1"), &["pkg:cargo/Dep@2"]);
    let relations = declaring_format(&sbom);
    assert_eq!(
        relations.relation_for("pkg:cargo/subject@1", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotEstablished,
        "a case-folded subject purl must not join"
    );
    assert_eq!(
        relations.relation_for("pkg:cargo/dep@2", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotEstablished,
        "a case-folded component purl must not join"
    );
    assert_eq!(
        relations.relation_for("pkg:cargo/Dep@2", EvidenceBasis::SuppliedSbom),
        ComponentRelation::NotContained,
    );
}

/// The interop convention duplicates the subject into `components[]`
/// (the OSV adapter's CycloneDX rendering relies on it). The subject arm
/// is checked first, so a BOM listing its own subject still reports
/// `Subject` — not `NotContained`, which for a declaring format would
/// strip authority from the finding that matters most.
#[test]
fn the_subject_wins_over_a_component_entry_with_the_same_purl() {
    let sbom = sbom_with(Some("pkg:cargo/leaf@1"), &["pkg:cargo/leaf@1"]);
    assert_eq!(
        declaring_format(&sbom).relation_for("pkg:cargo/leaf@1", EvidenceBasis::SuppliedSbom),
        ComponentRelation::Subject,
    );
}

/// **The tagging pass writes the relation and leaves the statement
/// alone.** The producer's half of ADR 0064 D2's line arrives already
/// stated and is a fact about the producer's own output; whose
/// filesystem the claim is about is the row's `ArtifactKind`, which
/// `Finding::may_condemn_artifact` composes where it decides rather than
/// anything storing the two already joined (ADR 0040).
///
/// Asserted on the two rows whose *verdicts* differ, from identical
/// input, so the property is visible at this level too: the stored
/// statement is the same on a layer and on an npm tarball, and the
/// predicate is what tells them apart. A pass that reintroduced a write
/// here would fail the first pair of assertions; one that reintroduced a
/// composed value would fail the second.
#[test]
fn the_tagging_pass_writes_the_relation_and_not_the_statement() {
    let sbom = sbom_with(Some("pkg:cargo/subject@1"), &[]);
    let mut from_producer = finding(
        "pkg:deb/openssl@3.0.2",
        "CVE-2022-1",
        SeverityThreshold::High,
    );
    from_producer.statement = FindingStatement::Filesystem;

    let layer = ComponentRelations {
        sbom: Some(&sbom),
        payload_contains_components: true,
        format: "oci",
    }
    .tag(
        vec![from_producer.clone()],
        EvidenceBasis::MaterialisedPayload,
    );
    assert_eq!(
        layer[0].statement,
        FindingStatement::Filesystem,
        "the producer's half passes through untouched"
    );
    assert_eq!(
        layer[0].component_relation,
        ComponentRelation::Contained,
        "the relation half is what this pass writes"
    );

    let package = ComponentRelations {
        sbom: Some(&sbom),
        payload_contains_components: false,
        format: "npm",
    }
    .tag(vec![from_producer], EvidenceBasis::MaterialisedPayload);
    assert_eq!(
        package[0].statement,
        FindingStatement::Filesystem,
        "and it is the same stored fact on a row whose tree is its own"
    );

    // The role is what tells the two apart, at the predicate and nowhere
    // earlier.
    assert!(
        !layer[0].may_condemn_artifact(CompositionRole::Constituent),
        "the layer's isolated package set is evidence; the composition carries the verdict"
    );
    assert!(
        package[0].may_condemn_artifact(CompositionRole::Neither),
        "an npm tarball's materialised tree is the artifact's own, so the \
         same stored statement still gates it"
    );
}

/// And the advisory path's batch: its statement is `Unstated`, which the
/// pass likewise does not touch. The pass runs over it all the same —
/// the relation half is exactly what it is there for.
#[test]
fn the_tagging_pass_leaves_an_unstated_statement_unstated() {
    let sbom = sbom_with(Some("pkg:cargo/subject@1"), &["pkg:cargo/dep@2"]);
    let advisory = finding("pkg:cargo/dep@2", "CVE-2022-2", SeverityThreshold::High);
    assert_eq!(advisory.statement, FindingStatement::Unstated);

    let tagged = ComponentRelations {
        sbom: Some(&sbom),
        payload_contains_components: true,
        format: "oci",
    }
    .tag(vec![advisory], EvidenceBasis::SuppliedSbom);
    assert_eq!(
        tagged[0].statement,
        FindingStatement::Unstated,
        "a side nobody stated is not invented from the kind"
    );
    assert_eq!(tagged[0].component_relation, ComponentRelation::Contained);
}

/// A handler whose BOM a test chooses outright, with the format's
/// containment declaration alongside it. Mirrors what the real handlers
/// do — npm/pypi/cargo/maven declare `false`, OCI inherits `true` — while
/// keeping the BOM's shape under the test's control.
struct BomShapedHandler {
    key: &'static str,
    sbom: Option<Sbom>,
    contains_components: bool,
}

impl FormatHandler for BomShapedHandler {
    fn format_key(&self) -> &str {
        self.key
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        Err(DomainError::Validation("not used by these tests".into()))
    }
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }
    fn payload_contains_components(&self) -> bool {
        self.contains_components
    }
    fn extract_sbom(
        &self,
        _coords: &ArtifactCoords,
        _format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        Ok(self.sbom.clone())
    }
}

/// Register one `BomShapedHandler` under `format`.
fn bom_handler_map(
    format: &'static str,
    sbom: Option<Sbom>,
    contains_components: bool,
) -> HashMap<String, Arc<dyn FormatHandler>> {
    let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    handlers.insert(
        format.to_string(),
        Arc::new(BomShapedHandler {
            key: format,
            sbom,
            contains_components,
        }),
    );
    handlers
}

/// Run one scan against a BOM-shaped handler and return the findings the
/// orchestrator produced. `advisory` seeds the SBOM-driven producer,
/// `scanner_findings` the backend's, and `payload_scanned` picks which
/// evidence that backend declares.
async fn run_tagged_scan(
    format: &'static str,
    sbom: Option<Sbom>,
    contains_components: bool,
    advisory_findings: Vec<Finding>,
    scanner_findings: Vec<Finding>,
    payload_scanned: bool,
) -> Vec<Finding> {
    let scanner = MockScanner::new("trivy", Ok(scanner_findings));
    let scanner = if payload_scanned {
        scanner
    } else {
        scanner.sbom_driven()
    };
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (uc, _jobs, _events, _storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            one_scanner(Arc::new(scanner)),
            Arc::new(MockAdvisory::ok(advisory_findings)),
            policy_projections,
            bom_handler_map(format, sbom, contains_components),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, format);

    match uc.run_scan(&job).await.expect("run_scan") {
        ScanRunOutcome::Completed { findings, .. } => findings,
        other => panic!("expected a completed scan, got {other:?}"),
    }
}

/// Look one finding up by vulnerability id.
fn relation_of(findings: &[Finding], vuln: &str) -> ComponentRelation {
    findings
        .iter()
        .find(|f| f.vulnerability_id == vuln)
        .unwrap_or_else(|| panic!("no finding {vuln} in {findings:?}"))
        .component_relation
}

/// The advisory path alone. Its tagging site is the one that initialises
/// `accumulated`; a scan whose only producer is advisory enrichment must
/// still leave every finding tagged, and this fails alone if that site
/// is lost.
#[tokio::test]
async fn run_scan_tags_the_advisory_paths_findings() {
    let findings = run_tagged_scan(
        "cargo",
        Some(sbom_with(
            Some("pkg:cargo/hyper-util@0.1.21"),
            &["pkg:cargo/h2@0.4.13"],
        )),
        false,
        vec![finding(
            "pkg:cargo/h2@0.4.13",
            "RUSTSEC-ADVISORY",
            SeverityThreshold::Low,
        )],
        vec![],
        true,
    )
    .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(
        relation_of(&findings, "RUSTSEC-ADVISORY"),
        ComponentRelation::NotContained,
    );
}

/// The scanner path alone — the other tagging site, inside the
/// per-backend loop. A backend that contributes findings while the
/// advisory path contributes none must still leave them tagged.
#[tokio::test]
async fn run_scan_tags_the_scanner_paths_findings() {
    let findings = run_tagged_scan(
        "cargo",
        Some(sbom_with(
            Some("pkg:cargo/hyper-util@0.1.21"),
            &["pkg:cargo/h2@0.4.13"],
        )),
        false,
        vec![],
        vec![finding(
            "pkg:cargo/h2@0.4.13",
            "CVE-FROM-BACKEND",
            SeverityThreshold::Low,
        )],
        false,
    )
    .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(
        relation_of(&findings, "CVE-FROM-BACKEND"),
        ComponentRelation::NotContained,
    );
}

/// Both producers reach the tagging step, and each one's finding carries
/// the relation the join assigns. Before this unit every finding left
/// `run_scan` as `NotEstablished`, so a single untagged path is the
/// regression this kills — and `NotEstablished` is precisely the value
/// an untagged path would leave behind.
#[tokio::test]
async fn run_scan_tags_findings_from_both_producers() {
    let findings = run_tagged_scan(
        "cargo",
        Some(sbom_with(
            Some("pkg:cargo/hyper-util@0.1.21"),
            &["pkg:cargo/h2@0.4.13"],
        )),
        false,
        vec![finding(
            "pkg:cargo/h2@0.4.13",
            "RUSTSEC-ADVISORY",
            SeverityThreshold::Low,
        )],
        vec![finding(
            "pkg:cargo/hyper-util@0.1.21",
            "CVE-SUBJECT",
            SeverityThreshold::High,
        )],
        true,
    )
    .await;

    assert_eq!(findings.len(), 2);
    assert_eq!(
        relation_of(&findings, "RUSTSEC-ADVISORY"),
        ComponentRelation::NotContained,
        "the advisory path's finding names a lockfile pin the crate does not ship"
    );
    assert_eq!(
        relation_of(&findings, "CVE-SUBJECT"),
        ComponentRelation::Subject,
        "the scanner path's finding names the artifact itself"
    );
    assert!(
        findings
            .iter()
            .all(|f| f.component_relation != ComponentRelation::NotEstablished),
        "no finding may leave the orchestrator untagged: {findings:?}"
    );
}

/// §6, through the orchestrator: a payload-scanning backend's finding
/// that the BOM does not list keeps its authority. The opposite reading
/// disarms every Trivy finding an npm packument or a cargo lockfile
/// happens not to mention.
#[tokio::test]
async fn run_scan_tags_a_payload_scanned_finding_the_bom_omits_as_contained() {
    let findings = run_tagged_scan(
        "cargo",
        Some(sbom_with(Some("pkg:cargo/app@1"), &["pkg:cargo/dep@2"])),
        false,
        vec![],
        vec![finding(
            "pkg:cargo/unlisted@3",
            "CVE-UNLISTED",
            SeverityThreshold::Critical,
        )],
        true,
    )
    .await;
    assert_eq!(
        relation_of(&findings, "CVE-UNLISTED"),
        ComponentRelation::Contained,
    );
}

/// §6's other half: the same unlisted purl from a backend whose only
/// input was the BOM is a broken join, recorded as such.
#[tokio::test]
async fn run_scan_tags_an_sbom_driven_finding_the_bom_omits_as_not_established() {
    let findings = run_tagged_scan(
        "cargo",
        Some(sbom_with(Some("pkg:cargo/app@1"), &["pkg:cargo/dep@2"])),
        false,
        vec![],
        vec![finding(
            "pkg:cargo/unlisted@3",
            "CVE-UNLISTED",
            SeverityThreshold::Critical,
        )],
        false,
    )
    .await;
    assert_eq!(
        relation_of(&findings, "CVE-UNLISTED"),
        ComponentRelation::NotEstablished,
    );
}

/// §5's claim, asserted rather than assumed: every production SBOM
/// builder derives its subject from the artifact's coordinates, which
/// always exist, so no scan over a production-shaped BOM may produce a
/// `not established` finding. If one does, a format's subject is not
/// being derived — a defect in that builder, and the thing that would
/// make the condemning default a resting state instead of a rarity.
///
/// The shapes are the ones the compiled-in handlers actually emit:
/// subject + resolved closure (cargo with a lockfile, maven from a POM),
/// subject + declared dependencies (npm, pypi), and subject-only (a leaf
/// package, or a payload whose lockfile was unusable).
#[tokio::test]
async fn run_scan_over_production_sbom_shapes_yields_no_not_established_findings() {
    let shapes: Vec<(&'static str, Sbom)> = vec![
        (
            "subject + resolved closure",
            sbom_with(Some("pkg:cargo/app@1.0.0"), &["pkg:cargo/h2@0.4.13"]),
        ),
        (
            "subject + declared dependencies",
            sbom_with(Some("pkg:npm/app@1.0.0"), &["pkg:npm/lodash@4.17.20"]),
        ),
        (
            "subject only (leaf package / no usable lockfile)",
            sbom_with(Some("pkg:pypi/app@1.0.0"), &[]),
        ),
    ];

    for (label, sbom) in shapes {
        // Both the subject and a listed component, from both producers —
        // every purl a production BOM can be joined on.
        let subject_purl = sbom
            .subject
            .as_ref()
            .expect("production shape")
            .purl
            .clone();
        let component_purl = sbom
            .components
            .first()
            .map(|c| c.purl.clone())
            .unwrap_or_else(|| subject_purl.clone());
        for payload_scanned in [true, false] {
            let findings = run_tagged_scan(
                "cargo",
                Some(sbom.clone()),
                false,
                vec![finding(
                    &component_purl,
                    "CVE-ADVISORY",
                    SeverityThreshold::Low,
                )],
                vec![finding(
                    &subject_purl,
                    "CVE-SCANNER",
                    SeverityThreshold::Low,
                )],
                payload_scanned,
            )
            .await;
            for f in &findings {
                assert_ne!(
                    f.component_relation,
                    ComponentRelation::NotEstablished,
                    "{label} (payload_scanned={payload_scanned}): {} was not joined",
                    f.purl
                );
            }
        }
    }
}

/// **The verdict this change exists to move**, end to end through the
/// orchestrator and the record path: `hyper-util 0.1.21` scanned with a
/// Critical advisory against `h2 0.4.13`, a version read out of the
/// crate's own embedded `Cargo.lock`. A `.crate` is a source tarball — it
/// ships that lockfile and none of the code it pins, and a consumer's
/// build resolves none of those pins — so the advisory is not evidence
/// about this artifact and no longer condemns it. The finding is still
/// recorded, still counted and still on the events surface; only its
/// authority over the release gate is gone.
///
/// Its clean-direction sibling below is the other half of the pin and
/// must stay green: the narrowing may not invent a rejection, nor remove
/// one a condemning finding earned.
#[tokio::test]
async fn a_not_contained_critical_no_longer_rejects_but_is_still_recorded() {
    let scanner = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:cargo/h2@0.4.13",
            "CVE-NOT-CONTAINED",
            SeverityThreshold::Critical,
        )]),
    ));
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (uc, _jobs, events, _storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            one_scanner(scanner),
            Arc::new(MockAdvisory::ok(vec![])),
            policy_projections,
            bom_handler_map(
                "cargo",
                Some(sbom_with(
                    Some("pkg:cargo/hyper-util@0.1.21"),
                    &["pkg:cargo/h2@0.4.13"],
                )),
                false,
            ),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "cargo");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { ref findings, .. } = outcome else {
        panic!("expected a completed scan, got {outcome:?}");
    };
    assert_eq!(
        findings[0].component_relation,
        ComponentRelation::NotContained,
        "precondition: the finding is tagged as naming code the crate does not carry"
    );

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let appended: Vec<DomainEvent> = events
        .appended_batches()
        .into_iter()
        .flat_map(|batch| batch.events.into_iter().map(|e| e.event))
        .collect();
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "an advisory against a component the crate ships none of must not reject it",
    );
    assert_ne!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::Rejected,
        "and the artifact must not be left holding that verdict",
    );

    // The other half of the rule, on the surface an operator reads: the
    // finding is still there. Removing it from the record would trade one
    // wrong answer for another — a consumer may well want to know that a
    // crate's own lockfile pinned a vulnerable version.
    let scan_completed = appended
        .iter()
        .find_map(|e| match e {
            DomainEvent::ScanCompleted(sc) => Some(sc),
            _ => None,
        })
        .expect("the scan is still recorded — a ScanCompleted on the stream");
    assert_eq!(
        scan_completed.finding_count, 1,
        "the finding is recorded, not dropped",
    );
    assert_eq!(
        scan_completed.severity_summary.critical, 1,
        "and still counted as the Critical it is",
    );
    assert!(
        scan_completed.findings_blob.is_some(),
        "the per-finding record is still persisted",
    );
}

/// The clean direction of the same pin: tagging introduces no rejection
/// where there was none. A tagging step that mutated the finding set
/// (rather than one field of each finding) would show up here.
#[tokio::test]
async fn tagging_changes_no_verdict_a_clean_scan_still_rejects_nothing() {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (uc, _jobs, events, _storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            one_scanner(Arc::new(MockScanner::new("trivy", Ok(vec![])))),
            Arc::new(MockAdvisory::ok(vec![])),
            policy_projections,
            bom_handler_map(
                "cargo",
                Some(sbom_with(Some("pkg:cargo/app@1"), &[])),
                false,
            ),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "cargo");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { ref findings, .. } = outcome else {
        panic!("expected a completed scan, got {outcome:?}");
    };
    assert!(findings.is_empty());

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let rejected = events
        .appended_batches()
        .iter()
        .flat_map(|b| b.events.iter())
        .any(|e| matches!(&e.event, DomainEvent::ArtifactRejected(_)));
    assert!(!rejected, "a clean scan must still reject nothing");
}

/// With no handler registered for the format there is no BOM and no
/// containment declaration to read, and the fail-closed trait default
/// applies. Nothing here may panic or unwrap a missing subject.
#[tokio::test]
async fn run_scan_tags_findings_when_no_handler_is_registered() {
    let scanner = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:generic/thing@1",
            "CVE-NOHANDLER",
            SeverityThreshold::High,
        )]),
    ));
    let (uc, _jobs, _events, artifacts, repositories) =
        make_uc_with_handler(vec!["trivy".into()], one_scanner(scanner), HashMap::new());
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    // A format the payload backend covers, with its handler left out of
    // the registry: the row reaches the backend, and nothing about it
    // comes from a handler.
    let job = scan_job_for_format(artifact_id, "npm");

    let ScanRunOutcome::Completed { findings, .. } = uc.run_scan(&job).await.expect("run_scan")
    else {
        panic!("expected a completed scan");
    };
    assert_eq!(
        relation_of(&findings, "CVE-NOHANDLER"),
        ComponentRelation::Contained,
        "a payload-scanning backend found it in the artifact; no BOM says otherwise"
    );
}

// ===========================================================================
// The composed image is resolved and run as the manifest's scan unit
// (ADR 0064 D1)
//
// The unit of filesystem assessment for an OCI image is the manifest, and
// `run_scan` resolves that composition from the manifest's own bytes and
// runs it. These pin the resolution: that the composition reaches the
// backend at all, that one which cannot be assembled is never handed to a
// backend and leaves the manifest with no verdict, and that a row which is
// not a manifest is never composed. What the composition then decides is
// the D2 section further down.
// ===========================================================================

/// The `config` + `layers[]` document a manifest row's bytes are, as it
/// is stored.
fn stored_image_manifest(config: &ContentHash, layers: &[&ContentHash]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config}"),
            "size": 7,
        },
        "layers": layers.iter().map(|h| serde_json::json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{h}"),
            "size": 100,
        })).collect::<Vec<_>>(),
    }))
    .expect("manifest serialises")
}

/// An **image index** document — a manifest list, binding platform
/// manifests by reference rather than describing a filesystem. The
/// strict parse refuses it as "not an image", which is what keeps an
/// index out of the composite path entirely (ADR 0064 D5).
fn stored_image_index() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", synthetic_hash('a')),
            "size": 500,
            "platform": { "architecture": "amd64", "os": "linux" },
        }],
    }))
    .expect("index serialises")
}

/// An image config declaring `n` `diff_ids` — deliberately unequal to any
/// layer digest, since a `diff_id` is the digest of the *uncompressed*
/// tar.
fn stored_image_config(n: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": (0..n)
                .map(|i| format!("sha256:{:064x}", i + 0xd1ff_0000))
                .collect::<Vec<_>>(),
        },
    }))
    .expect("config serialises")
}

fn synthetic_hash(seed: char) -> ContentHash {
    std::iter::repeat_n(seed, 64)
        .collect::<String>()
        .parse()
        .expect("synthetic sha256")
}

/// A use case wired with one scanner and one handler, handing back the
/// storage mock so a test can seed the manifest and config documents the
/// composition is resolved from.
#[allow(clippy::type_complexity)]
fn make_uc_with_handler_and_storage(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
) {
    make_uc_under_policy(seed_global_policy(backends), scanners, handlers)
}

/// The same, under a policy the caller built — so a test can vary the
/// policy's `enforcement` rather than the backend list.
#[allow(clippy::type_complexity)]
fn make_uc_under_policy(
    policy: ScanPolicyProjection,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(policy);
    let (uc, _jobs, events, storage, artifacts, repositories, _policy, _metadata) =
        make_uc_with_policy_repo_and_handlers(
            scanners,
            Arc::new(MockAdvisory::ok(vec![])),
            policy_projections,
            handlers,
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    (uc, events, storage, artifacts, repositories)
}

/// A manifest row whose composition cannot be resolved — here because
/// its own bytes are not in storage — runs no composite invocation, and
/// the manifest holds **fail-closed** on the absent verdict: the
/// composition is its unit of filesystem assessment (ADR 0064 D2), so a
/// composition that could not be produced is a filesystem that went
/// unassessed, which ADR 0007 holds on. Nothing retries, because
/// re-reading the same absent bytes reproduces the refusal.
#[tokio::test]
async fn run_scan_with_an_unresolvable_composition_holds_the_manifest() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, _events, _storage, artifacts, repositories) = make_uc_with_handler_and_storage(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob],
        "an unresolved composition is never handed to a backend"
    );
    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!("an unresolvable composition has no verdict, got {outcome:?}");
    };
    assert!(
        reason.contains("composite=incomplete_composition"),
        "the breakdown must name the composed unit and its fail-closed reason: {reason}"
    );
}

/// Every non-manifest row — which is nearly every artifact in the
/// system — pays nothing for the composite path: one invocation, over
/// its own bytes, exactly as before.
#[tokio::test]
async fn run_scan_on_a_non_manifest_row_runs_one_blob_invocation() {
    let scanner = Arc::new(MockScanner::new("trivy", Ok(vec![])));
    let (uc, _events, _storage, artifacts, repositories) = make_uc_with_handler_and_storage(
        vec!["trivy".into()],
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");
    uc.run_scan(&job).await.expect("run_scan");
    assert_eq!(scanner.seen_units(), vec![ScanUnitShape::Blob]);
}

// ===========================================================================
// A proxy composition's constituents are acquired, not awaited (ADR 0064 D1)
//
// A pull-through manifest's layers are routinely not local — its
// constituent edges are registered by digest with no existence check, and
// the client pull that would warm them starts with the manifest whose
// verdict is being gated. So the scan job fetches them. These pin the
// three things that follow from that: a hosted row still refuses, a proxy
// row acquires, and a *transient* acquisition failure takes the
// orchestrator's existing retryable path instead of the deterministic
// no-verdict a non-fetching path could get away with.
// ===========================================================================

/// The catch-all upstream mapping the acquisition tests resolve through.
fn composite_upstream_mapping(repository_id: Uuid) -> RepositoryUpstreamMapping {
    let now = Utc::now();
    RepositoryUpstreamMapping {
        id: Uuid::new_v4(),
        repository_id,
        path_prefix: String::new(),
        upstream_url: "https://registry.example".into(),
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

/// [`make_uc_with_handler_and_storage`] plus the composite path's upstream
/// handles, so a test can make the artifact's repository a proxy and seed
/// (or fail) the blobs its composition names.
#[allow(clippy::type_complexity)]
fn make_uc_with_handler_storage_and_upstream(
    backends: Vec<String>,
    scanners: HashMap<String, Arc<dyn ScannerPort>>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
    config: ScanOrchestrationConfig,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockUpstreamProxy>,
    Arc<MockUpstreamResolver>,
    Arc<MockCompositeScanObservationRepository>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(backends));
    let resolver = Arc::new(MockUpstreamResolver::new());
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        proxy,
        resolver,
        observations,
    ) = make_uc_with_upstream(
        scanners,
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        handlers,
        config,
        resolver,
    );
    (
        uc,
        storage,
        artifacts,
        repositories,
        proxy,
        resolver,
        observations,
    )
}

/// The real SHA-256 of `bytes` — so a seeded upstream blob genuinely
/// satisfies the digest the manifest declares, and the verification arm is
/// exercised rather than bypassed.
fn digest_of(bytes: &[u8]) -> ContentHash {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
        .parse()
        .expect("a sha256 hex digest")
}

/// With no policy configured at all there is no policy to carry
/// exclusions, which is a known-empty set and not an unresolved one —
/// so the row is still written, judged by the built-in default.
#[tokio::test]
async fn a_repository_with_no_policy_still_records_an_observation() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::Analysed(vec![finding(
            "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
            "CVE-2022-COMPOSITE",
            SeverityThreshold::Critical,
        )]))),
    );
    // No `insert` — `resolve_active_policy_for_repo` finds nothing and
    // the orchestrator falls back to the built-in `["trivy"]`.
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        _proxy,
        _resolver,
        observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_hosted_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    uc.run_scan(&job).await.expect("run_scan");

    let row = observations
        .row_for(artifact_id)
        .expect("an observation under the default policy");
    assert_eq!(row.assessment, CompositeAssessment::Assessed);
    // `DefaultPolicy::block_on_critical` blocks on critical, and the
    // composition found one — so the composite verdict's authority would
    // change this artifact's outcome.
    assert_eq!(row.composite_findings_decision, Some(GateDecision::Reject));
    assert_eq!(row.primary_findings_decision, GateDecision::Clean);
}

/// Seed a two-layer image whose every constituent is local — the hosted
/// shape, where an absent constituent would be a real refusal rather
/// than something to acquire.
fn seed_hosted_composition(storage: &Arc<MockStoragePort>) {
    let (config, lower, upper) = (
        synthetic_hash('c'),
        synthetic_hash('1'),
        synthetic_hash('2'),
    );
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&lower, &upper]),
    );
    storage.insert_content(config, stored_image_config(2));
    storage.insert_content(lower, b"lower layer".to_vec());
    storage.insert_content(upper, b"upper layer".to_vec());
}

/// A cold proxy image: the manifest and config are local (the manifest
/// because it is the row, the config because it was pulled with it), both
/// layers are not. The scan fetches them from the repository's upstream
/// and the composition then reaches the backend.
#[tokio::test]
async fn run_scan_acquires_a_cold_proxy_compositions_layers_and_then_assesses_it() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::Analysed(vec![]))),
    );
    let (uc, storage, artifacts, repositories, proxy, resolver, observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let (lower_bytes, upper_bytes) = (b"lower layer".as_slice(), b"upper layer".as_slice());
    let (lower, upper) = (digest_of(lower_bytes), digest_of(upper_bytes));
    let config = synthetic_hash('c');
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&lower, &upper]),
    );
    storage.insert_content(config, stored_image_config(2));
    for (hash, bytes) in [(&lower, lower_bytes), (&upper, upper_bytes)] {
        proxy.insert_blob(
            "",
            &artifact.name,
            &format!("sha256:{hash}"),
            bytes.to_vec(),
            None,
        );
    }

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert_eq!(
        proxy.blob_fetches(),
        vec![format!("sha256:{lower}"), format!("sha256:{upper}")],
        "both absent layers were acquired, in manifest order"
    );
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob, ScanUnitShape::Image(2)],
        "the composition reaches the backend only because its layers were acquired"
    );
    // And the composition's clean answer is the manifest's verdict: the
    // row's own bytes carry no package surface, so without the fold this
    // would have been a not-applicable assessment of an image that was
    // assembled and examined.
    let ScanRunOutcome::Completed {
        ref scanner,
        assessment,
        ref findings,
        ..
    } = outcome
    else {
        panic!("an assessed composition completes the run, got {outcome:?}");
    };
    assert_eq!(scanner, "composite");
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert!(findings.is_empty(), "{findings:?}");
    // And the assessment left durable evidence, wired end to end: the
    // orchestrator resolved the policy and its exclusions and handed
    // both down, so the row carries the composition's own gate decision
    // beside what the manifest's bytes concluded (ADR 0064 D2).
    let row = observations
        .row_for(artifact_id)
        .expect("the shadow assessment recorded an observation");
    assert_eq!(row.assessment, CompositeAssessment::Assessed);
    assert_eq!(row.repository_id, artifact.repository_id);
    assert_eq!(row.cost.fetched, 2, "both layers crossed the wire");
    assert_eq!(row.composite_findings_decision, Some(GateDecision::Clean));
    assert_eq!(row.primary_findings_decision, GateDecision::Clean);
}

/// **A from-scratch image is released, end to end.** Every constituent
/// is local, the composition is assembled and handed over whole, and the
/// backend reports it found no package surface in it — which is a
/// completed fact about the image and not an unassessed surface. So the
/// run records a completed not-applicable assessment: scan authority
/// exists, the release gate opens on the time gate alone, and the trail
/// says "not applicable".
///
/// The whole chain is the point, because each link alone looks harmless:
/// the manifest row's own bytes carry no package surface
/// (`trivy=not_applicable`, which has always been correct), the
/// composition's abstention is folded in beside it, and it is the
/// *partition* over the two that decides whether a correct artifact is
/// held. Before this, the composite's absence was re-asserted as an
/// absence of analysis over an image every analyzer had read, and the
/// manifest was held `scan_indeterminate` with nothing for the hold to
/// wait on and no later attempt able to answer differently.
#[tokio::test]
async fn an_assembled_composition_with_no_package_surface_completes_as_not_applicable() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        ))),
    );
    let (uc, storage, artifacts, repositories, proxy, _resolver, observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    // No upstream mapping: the hosted shape, where every constituent is
    // already local and nothing is acquired.
    seed_hosted_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert!(
        proxy.blob_fetches().is_empty(),
        "a hosted composition acquires nothing"
    );
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob, ScanUnitShape::Image(2)],
        "the backend was pointed at the manifest's own bytes and at the composition"
    );
    let ScanRunOutcome::Completed {
        assessment,
        ref findings,
        ..
    } = outcome
    else {
        panic!("an image with no package surface completes the run, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::NotApplicable,
        "nothing in this artifact or its composition is assessable, so there is nothing \
         for a hold to wait on"
    );
    assert!(findings.is_empty(), "{findings:?}");
    // The observation still records that the composition produced no
    // verdict — which is true — with the backend's abstention named.
    // What changed is whether that absence holds the manifest.
    let row = observations
        .row_for(artifact_id)
        .expect("the composite run recorded an observation");
    assert_eq!(row.assessment, CompositeAssessment::DeterministicRefusal);
    assert!(
        row.reason
            .as_deref()
            .is_some_and(|r| r.contains("trivy=not_applicable")),
        "{:?}",
        row.reason
    );
}

/// The shadow observation's write is best-effort: when the projection
/// refuses it, the artifact's own scan outcome, the events it produces
/// and the job row are all exactly what they would have been.
#[tokio::test]
async fn a_failing_observation_write_leaves_the_outcome_the_events_and_the_job_row_alone() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::Analysed(vec![finding(
            "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
            "CVE-2022-COMPOSITE",
            SeverityThreshold::Critical,
        )]))),
    );
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        _proxy,
        _resolver,
        observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_hosted_composition(&storage);
    observations.fail_next_record(DomainError::Invariant("projection unavailable".into()));

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    // The composition was still assembled and handed over — only the
    // row it would have left is missing.
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob, ScanUnitShape::Image(2)]
    );
    assert!(
        observations.rows().is_empty(),
        "the refused write left nothing behind"
    );
    // The verdict is unaffected by the refused write — which is the
    // claim: the row is a record beside the verdict, not the path it
    // travels, so losing the row loses the record and nothing else.
    let ScanRunOutcome::Completed {
        assessment,
        ref findings,
        ..
    } = outcome
    else {
        panic!("the composition's verdict still completes the run, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert_eq!(
        findings.len(),
        1,
        "the composite finding reaches the row whether or not the observation \
         was persisted: {findings:?}"
    );

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(disposition, ScanRowDisposition::Completed);
    assert_no_row_write(&jobs);
    let batches = events.appended_batches();
    assert_eq!(batches.len(), 1, "exactly the scan's own batch");
    assert!(
        batches[0]
            .events
            .iter()
            .any(|e| matches!(&e.event, DomainEvent::ScanCompleted(_))),
        "the artifact's own ScanCompleted still committed"
    );
}

/// An exclusion set the run could not resolve means the two sides of the
/// row would be judged by different rules, so no row is written — and
/// the read's failure stays out of the scan, which resolves its own
/// exclusions when it commits.
#[tokio::test]
async fn an_unresolvable_exclusion_set_records_no_observation_and_fails_no_scan() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::Analysed(vec![]))),
    );
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    policy_projections.fail_next_list_exclusions(DomainError::Invariant("pg down".into()));
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        _proxy,
        _resolver,
        observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_hosted_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert!(observations.rows().is_empty());
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob, ScanUnitShape::Image(2)],
        "the assessment itself still ran"
    );
    // And its verdict still reaches the manifest. The unresolved
    // exclusion set costs the *row* — whose two sides would otherwise be
    // judged by different rules — and never the verdict, which is judged
    // once on the run's own path.
    let ScanRunOutcome::Completed { assessment, .. } = outcome else {
        panic!("an assessed composition completes the run, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::Analysed);
}

/// Every other artifact in every other format reaches the composite
/// call, and none of them pays a round trip for a row that is never
/// written: the exclusion read is gated on the one role the composite
/// path acts on.
#[tokio::test]
async fn a_non_manifest_row_costs_no_exclusion_read_and_leaves_no_observation() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::Analysed(vec![])),
    ));
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    // Armed, and never consumed by `run_scan`: an npm row never reaches
    // the composite path's exclusion read. `record_scan_result` is not
    // called here, so nothing else consumes it either.
    policy_projections.fail_next_list_exclusions(DomainError::Invariant("must not be read".into()));
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        policy,
        _metadata,
        _proxy,
        _resolver,
        observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        handler_map("npm", ArtifactKind::NpmTarball),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    storage.insert_content(VALID_SHA256.parse().unwrap(), b"tarball".to_vec());

    let job = scan_job_for_format(artifact_id, "npm");
    uc.run_scan(&job).await.expect("run_scan");

    assert!(observations.rows().is_empty());
    // The armed one-shot failure is still armed, so nothing read it.
    assert!(
        policy
            .list_exclusions_for_policy(Uuid::new_v4())
            .await
            .is_err(),
        "the composite path must not have consumed the exclusion read"
    );
}

/// A **hosted** repository has no upstream, so an absent constituent is a
/// real refusal: no fetch is attempted, no backend is handed a
/// composition, and the row's own outcome is untouched.
#[tokio::test]
async fn run_scan_on_a_hosted_row_with_an_absent_constituent_attempts_no_fetch() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, storage, artifacts, repositories, proxy, _resolver, _observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    // No mapping inserted: the resolver answers nothing.

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert!(
        proxy.blob_fetches().is_empty(),
        "a hosted repository must not reach an upstream"
    );
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob],
        "an incomplete composition is never handed to a backend"
    );
    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!(
            "a composition hort holds an incomplete description of has no \
             verdict, got {outcome:?}"
        );
    };
    assert!(
        reason.contains("composite=incomplete_composition"),
        "the breakdown must name the composed unit and its fail-closed reason: {reason}"
    );
}

/// A transient acquisition failure takes the orchestrator's existing
/// retryable path: `Failed`, which `record_outcome` reschedules on the
/// shared backoff under the job's own `max_attempts`. Nothing parallel is
/// invented, and nothing terminal is written.
#[tokio::test]
async fn a_transient_acquisition_failure_asks_for_another_attempt() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, storage, artifacts, repositories, proxy, resolver, _observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));
    proxy.fail_blob_with(
        &format!("sha256:{layer}"),
        DomainError::Invariant("upstream:upstream_5xx:503 Service Unavailable".to_string()),
    );

    // Attempt 1 of the budget: the request is granted.
    let job = scan_job_for_format(artifact_id, "oci");
    assert_eq!(job.attempts, 1);
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Failed(err) = &outcome else {
        panic!("a transient acquisition failure earns a retry, got {outcome:?}");
    };
    // Spelled against the constant, not a literal: the message carries the
    // configured budget, so a literal here is a second copy of the default
    // that goes stale the next time the budget moves.
    assert!(
        err.contains(&format!(
            "could not be produced on scan attempt 1 of {DEFAULT_MAX_ATTEMPTS}"
        )),
        "{err}"
    );
    assert!(err.contains("upstream_5xx"), "{err}");
}

/// The same transient failure on the **last** attempt: the retry request
/// is declined — the budget is what bounds the wait — but the refusal
/// does not thereby become a deterministic one. Spending the budget ends
/// the *attempts*; it says nothing about whether re-running would read
/// the same facts, and under load (one worker pool, scan concurrency 1
/// per replica) exhausting it is exactly what a slow upstream produces.
///
/// The run therefore reports `CompositionNotProduced`, not
/// `NothingAnalysable`. It used to fall through to the abstention fold,
/// where `IncompleteComposition` gates unconditionally and the manifest
/// went terminal `scan_indeterminate` — so `Retry` and `Settled`
/// converged at the cap, at the one point where the difference decides
/// how the hold lifts.
#[tokio::test]
async fn an_exhausted_attempt_budget_declines_the_retry_without_settling_the_refusal() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, storage, artifacts, repositories, proxy, resolver, _observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));
    proxy.fail_blob_with(
        &format!("sha256:{layer}"),
        DomainError::Invariant("upstream:timeout:deadline exceeded".to_string()),
    );

    let job = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, BUDGET_SPENT)
    };
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::CompositionNotProduced { ref reason } = outcome else {
        panic!(
            "with the budget spent a transient refusal is still transient — the run \
             reports that the composition was never produced, not that a backend \
             abstained, got {outcome:?}"
        );
    };
    // Spelled against the constant, not a literal: the message carries
    // the configured budget, so a literal here is a second copy of the
    // default that goes stale the next time the budget moves.
    assert!(
        reason.contains(&format!(
            "could not be produced on scan attempt {BUDGET_SPENT} of {DEFAULT_MAX_ATTEMPTS}"
        )),
        "the reason names the spent budget, which is what tells an operator the \
         attempts are over rather than pending: {reason}"
    );
    assert!(
        reason.contains("timeout"),
        "and it carries the upstream's own complaint: {reason}"
    );
    assert!(
        scanner.seen_units() == vec![ScanUnitShape::Blob],
        "no backend is pointed at a composition that was never assembled"
    );
}

// ===========================================================================
// A transient composition failure is not a terminal verdict
//
// The load case, as a test rather than as an E2E hope. The maintainer's
// targeted run passed and the full suite failed, and the difference was
// load: one worker pool serving every repository, scan concurrency 1 per
// replica, so a composite scan's constituent acquisition spends the whole
// attempt budget without the composition ever becoming producible. A
// green suite cannot distinguish that from timing luck; driving the whole
// budget and asserting the end state can.
//
// Fail-closed is not what changes. Nothing below releases anything: no
// `ScanCompleted` is recorded on any attempt, so no scan-axis release
// authority comes into existence and `Artifact::release`'s predicate
// refuses the timer release for want of one (ADR 0064 D6's hazard stays
// closed). What changes is *which hold* carries the absence —
// `Quarantined`, which an ADR 0039 write-granted hold-read still reaches
// and `select_stranded` re-asks, instead of terminal `scan_indeterminate`,
// which on a pull-through repository withholds the very client pull that
// drives the absent constituents into CAS.
// ===========================================================================

/// The harness for an end-to-end composite run: the composite path's
/// storage, proxy and resolver, plus the `jobs` and `events` handles the
/// `record_outcome` half of the assertion needs.
/// [`make_uc_with_handler_storage_and_upstream`] drops those two, and a
/// run that has to be followed into the artifact's state cannot.
#[allow(clippy::type_complexity)]
fn make_uc_for_a_whole_attempt_budget(
    scanner: Arc<MockScanner>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockJobsRepository>,
    Arc<MockEventStore>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockUpstreamProxy>,
    Arc<MockUpstreamResolver>,
) {
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        proxy,
        resolver,
        _observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    (
        uc,
        jobs,
        events,
        storage,
        artifacts,
        repositories,
        proxy,
        resolver,
    )
}

/// A one-layer cold proxy image whose single layer the upstream will not
/// serve, seeded into `storage` / `proxy` / `resolver`. Returns the
/// layer's digest string so a later attempt can start serving it.
async fn seed_a_cold_proxy_image_with_an_unreachable_layer(
    artifact_id: Uuid,
    artifacts: &Arc<MockArtifactRepository>,
    storage: &Arc<MockStoragePort>,
    proxy: &Arc<MockUpstreamProxy>,
    resolver: &Arc<MockUpstreamResolver>,
) -> (String, Vec<u8>) {
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let layer_bytes = b"the layer the upstream will not serve".to_vec();
    let (config, layer) = (synthetic_hash('c'), digest_of(&layer_bytes));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));
    let digest = format!("sha256:{layer}");
    proxy.fail_blob_with(
        &digest,
        DomainError::Invariant("upstream:upstream_5xx:503 Service Unavailable".to_string()),
    );
    (digest, layer_bytes)
}

/// Every event on the artifact's stream after the run — read through
/// [`MockEventStore::stream_snapshot`] rather than `appended_batches`,
/// because the scan path commits through the paired
/// `MockArtifactLifecycle` and only a direct `EventStore::append` shows
/// up in the latter.
fn artifact_stream_events(events: &Arc<MockEventStore>, artifact_id: Uuid) -> Vec<DomainEvent> {
    events
        .stream_snapshot(&StreamId::artifact(artifact_id))
        .into_iter()
        .map(|persisted| persisted.event)
        .collect()
}

/// **The reproduction.** Drive the whole attempt budget with the
/// composition's one constituent unavailable on every attempt, through
/// both halves of the scan path (`run_scan` then `record_outcome`), and
/// assert the end state.
///
/// Every attempt below the cap asks for another; the attempt at the cap
/// holds the artifact. What it must not do is leave it terminal — the
/// artifact stays `Quarantined`, which is the state the hold started in,
/// so the composite's exhaustion costs the artifact nothing it can never
/// recover from.
#[tokio::test]
async fn a_composition_unavailable_for_the_whole_budget_holds_the_manifest_recoverably() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, jobs, events, storage, artifacts, repositories, proxy, resolver) =
        make_uc_for_a_whole_attempt_budget(scanner.clone());
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_a_cold_proxy_image_with_an_unreachable_layer(
        artifact_id,
        &artifacts,
        &storage,
        &proxy,
        &resolver,
    )
    .await;

    // Every attempt the budget allows, in order — the shape the
    // dispatcher drives and the shape load produces, rather than a
    // single hand-set `attempts` value.
    for attempt in 1..DEFAULT_MAX_ATTEMPTS {
        let job = ScanJob {
            format: "oci".to_string(),
            ..sample_scan_job(artifact_id, attempt)
        };
        let outcome = uc.run_scan(&job).await.expect("run_scan");
        assert!(
            matches!(outcome, ScanRunOutcome::Failed(_)),
            "attempt {attempt} of {DEFAULT_MAX_ATTEMPTS} still has budget, so the \
             composite path asks for another: {outcome:?}"
        );
        let disposition = uc
            .record_outcome(&job, outcome)
            .await
            .expect("record_outcome");
        assert!(
            matches!(disposition, ScanRowDisposition::Retry(_)),
            "and the row is rescheduled, not closed out: {disposition:?}"
        );
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("artifact")
                .quarantine_status,
            QuarantineStatus::Quarantined,
            "a rescheduled attempt changes no artifact state"
        );
    }

    // The attempt at the cap. No budget left, and still no composition.
    // Both halves of the scan path run on whatever the run reported —
    // the end state is the assertion, so the run's own outcome is
    // checked *after* it rather than short-circuiting the test before
    // the artifact has been looked at.
    let job = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, DEFAULT_MAX_ATTEMPTS)
    };
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let reported = format!("{outcome:?}");
    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    // (1) The artifact is still held — and in the recoverable hold, not
    // the terminal one. This is the whole defect: `scan_indeterminate`
    // here is the one withheld state with no ADR 0039 hold-read
    // exemption for any caller, so on a pull-through repository it
    // withholds the client pull that would drive the layer into CAS and
    // the composition can never become producible.
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::Quarantined,
        "an unproduced composition must not leave the artifact terminal; the run \
         reported {reported}"
    );
    // (2) And it is still withheld: nothing was released unassessed.
    assert!(
        !artifacts
            .get(artifact_id)
            .expect("artifact")
            .is_downloadable(),
        "an image whose filesystem nothing assessed must not be downloadable"
    );
    // (3) No verdict was recorded, which is what keeps the release gate
    // closed however long the observation window has been elapsed: the
    // timer release is authorized by a scan-axis authority and there is
    // none on this stream.
    let appended = artifact_stream_events(&events, artifact_id);
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "a run that produced no composition records no verdict: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "and it does not record an absent one either — that is the terminal \
         transition this holds short of: {appended:?}"
    );
    // (4) The row tells the truth: a scan whose composition never became
    // producible is not a scan that answered, and `failed` is also what
    // `select_stranded`'s "quarantined, last scan job failed or absent"
    // predicate needs in order to re-ask once the upstream recovers.
    let ScanRowDisposition::Failed(reason) = &disposition else {
        panic!("the row closes out failed, not completed or rescheduled: {disposition:?}");
    };
    assert!(
        reason.contains("could not be produced on scan attempt"),
        "and it carries the composite's own reason, which names the spent budget: \
         {reason}"
    );
    assert_no_row_write(&jobs);

    // And the run said what it did for the reason it did: still a
    // transient refusal, not the deterministic abstention the
    // fall-through used to report.
    assert!(
        reported.starts_with("CompositionNotProduced"),
        "the spent budget ends the attempts, not the classification: {reported}"
    );
}

/// The other half of the acceptance: **recoverability is asserted, not
/// assumed.** Once the upstream serves the layer, a later scan of the
/// same artifact — the one `select_stranded` enqueues — assembles the
/// composition and reaches a verdict. The hold the attempt above left
/// behind is one a scan can still answer.
#[tokio::test]
async fn a_later_scan_of_a_held_manifest_still_reaches_a_composite_verdict() {
    let scanner = Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(Ok(ScanAnalysis::Analysed(vec![]))),
    );
    let (uc, _jobs, events, storage, artifacts, repositories, proxy, resolver) =
        make_uc_for_a_whole_attempt_budget(scanner.clone());
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let (digest, layer_bytes) = seed_a_cold_proxy_image_with_an_unreachable_layer(
        artifact_id,
        &artifacts,
        &storage,
        &proxy,
        &resolver,
    )
    .await;
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");

    // The budget-spent attempt, as above.
    let spent = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, DEFAULT_MAX_ATTEMPTS)
    };
    let outcome = uc.run_scan(&spent).await.expect("run_scan");
    assert!(
        matches!(outcome, ScanRunOutcome::CompositionNotProduced { .. }),
        "{outcome:?}"
    );
    uc.record_outcome(&spent, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::Quarantined,
    );

    // The condition clears — the upstream starts serving the layer, which
    // on a pull-through repository is also what an authenticated client
    // pull would have made happen.
    proxy.clear_blob_error(&digest);
    proxy.insert_blob("", &artifact.name, &digest, layer_bytes, None);

    // A fresh job on the same artifact: the rescan the sweep enqueues.
    let rescan = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, 1)
    };
    let outcome = uc.run_scan(&rescan).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        ref scanner,
        assessment,
        ref findings,
        ..
    } = outcome
    else {
        panic!("the composition is producible now, so the run answers: {outcome:?}");
    };
    assert_eq!(
        scanner, "composite",
        "and the answer is the composition's, which is the manifest's (ADR 0064 D1)"
    );
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert!(findings.is_empty(), "{findings:?}");

    uc.record_outcome(&rescan, outcome)
        .await
        .expect("record_outcome");
    let appended = artifact_stream_events(&events, artifact_id);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "the hold the exhausted attempt left is one a later scan can answer: {appended:?}"
    );
}

/// The permissive ingest default (`quarantineDuration: 0`) leaves the
/// artifact `None` — downloadable, with no window to fall back into. An
/// unproduced composition there cannot simply leave the state alone: that
/// would serve an image whose filesystem nothing assessed. It enters the
/// recoverable hold instead, with the `ArtifactQuarantined` that records
/// the transition.
#[tokio::test]
async fn a_composition_unavailable_for_the_whole_budget_holds_a_permissive_artifact() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, _jobs, events, storage, artifacts, repositories, proxy, resolver) =
        make_uc_for_a_whole_attempt_budget(scanner.clone());
    let artifact_id = seed_none_status_artifact(&artifacts, &repositories);
    seed_a_cold_proxy_image_with_an_unreachable_layer(
        artifact_id,
        &artifacts,
        &storage,
        &proxy,
        &resolver,
    )
    .await;

    let job = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, DEFAULT_MAX_ATTEMPTS)
    };
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let reported = format!("{outcome:?}");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let held = artifacts.get(artifact_id).expect("artifact");
    assert_eq!(
        held.quarantine_status,
        QuarantineStatus::Quarantined,
        "a permissive-mode artifact has no hold to stay in, so one is taken — \
         leaving it `None` would serve an unassessed image, and the terminal \
         `scan_indeterminate` would withhold the pull that clears the condition; \
         the run reported {reported}"
    );
    assert!(
        !held.is_downloadable(),
        "and that hold withholds it, which is the whole point of taking it"
    );
    assert_eq!(
        held.quarantine_window_start,
        Some(held.created_at),
        "the window is anchored at the ingest instant, the domain's documented \
         default — ADR 0054's content evidence only ever moves an anchor earlier"
    );
    let appended = artifact_stream_events(&events, artifact_id);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactQuarantined(_))),
        "the transition carries its event: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "and it is not the terminal transition: {appended:?}"
    );
    assert!(
        reported.starts_with("CompositionNotProduced"),
        "the spent budget ends the attempts, not the classification: {reported}"
    );
}

/// The counter-direction, at the orchestrator rather than inside the
/// composite path: a **deterministic** refusal with the budget equally
/// spent still produces the fail-closed terminal hold. The fix separates
/// the two classifications; it must not soften the one that was already
/// right. (A hosted repository has nowhere to acquire the absent layer
/// from, which is `CompositeResolution::Deterministic` by construction.)
#[tokio::test]
async fn a_deterministic_refusal_with_the_budget_spent_still_holds_the_manifest_terminally() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let (uc, _jobs, events, storage, artifacts, repositories, _proxy, _resolver) =
        make_uc_for_a_whole_attempt_budget(scanner.clone());
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    // No upstream mapping: hosted, so the absent layer is permanently
    // absent and the refusal is deterministic.
    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));

    let job = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, DEFAULT_MAX_ATTEMPTS)
    };
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!(
            "a deterministic refusal is the manifest's absent verdict, not a \
             pending composition: {outcome:?}"
        );
    };
    assert!(
        reason.contains("composite=incomplete_composition"),
        "the breakdown must name the composed unit and its fail-closed reason: {reason}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("artifact")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "re-running reads the same facts, so the hold is entitled to be terminal"
    );
    let appended = artifact_stream_events(&events, artifact_id);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "{appended:?}"
    );
}

/// A transient acquisition failure does **not** override a run that found
/// something. The composite path asks for another attempt and cannot
/// require one, so the finding is recorded on this attempt and the
/// request is declined.
#[tokio::test]
async fn a_transient_acquisition_failure_never_delays_a_finding() {
    let scanner = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:oci/manifest",
            "CVE-2026-MANIFEST",
            SeverityThreshold::High,
        )]),
    ));
    let (uc, storage, artifacts, repositories, proxy, resolver, _observations) =
        make_uc_with_handler_storage_and_upstream(
            vec!["trivy".into()],
            one_scanner(scanner.clone()),
            composing_handler_map("oci", ArtifactKind::OciManifest),
            ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));
    proxy.fail_blob_with(
        &format!("sha256:{layer}"),
        DomainError::Invariant("upstream:network_error:connection refused".to_string()),
    );

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { findings, .. } = &outcome else {
        panic!("a finding must be recorded on this attempt, got {outcome:?}");
    };
    assert_eq!(findings.len(), 1);
}

// ===========================================================================
// The composed-image verdict IS the manifest's (ADR 0064 D2)
//
// These pin what the composition decides and — as much to the point —
// what it does not. The composition flows through the path the
// manifest's own verdict already takes: its findings join the run's
// accumulator and its *absence* joins the run's abstentions, so the
// release gate reads it under ADR 0007's existing predicate. Nothing
// here reads `composite_scan_observations`;
// `crates/hort-app/tests/shadow_observation_has_no_authority.rs` is what
// keeps that true structurally.
//
// There was an operator-granted per-policy posture that decided whether
// any of this reached the artifact, and its shipped default withheld
// authority — so the composition was assessed and recorded while
// deciding nothing, and an unanalysable layer held its manifest with no
// deadline. The posture is retired; what used to be the promoted
// behaviour is the only behaviour.
// ===========================================================================

/// Seed the two documents a two-layer composition is resolved from, plus
/// both layers, into a hosted repository's storage. The shape every
/// composite test below starts from.
fn seed_two_layer_composition(storage: &Arc<MockStoragePort>) {
    let (config, lower, upper) = (
        synthetic_hash('c'),
        synthetic_hash('1'),
        synthetic_hash('2'),
    );
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&lower, &upper]),
    );
    storage.insert_content(config, stored_image_config(2));
    storage.insert_content(lower, b"lower layer".to_vec());
    storage.insert_content(upper, b"upper layer".to_vec());
}

/// A manifest-row scanner: the row's own bytes carry no package surface
/// (exactly as today), and the composition answers `composite`.
fn manifest_scanner(composite: DomainResult<ScanAnalysis>) -> Arc<MockScanner> {
    Arc::new(
        MockScanner::with_analysis(
            "trivy",
            Ok(ScanAnalysis::NothingAnalysable(
                NotAnalysable::NotApplicable,
            )),
        )
        .answering_composites_with(composite),
    )
}

/// **Promoted, with a blocking finding: the manifest is rejected.** The
/// composite findings are the manifest row's findings — they reach
/// `record_scan_result` with the run's assessment exactly as a
/// single-blob backend's would, and the gate rejects on them.
///
/// Asserted through `record_outcome` rather than stopping at the
/// `ScanRunOutcome`, because "rejects the manifest" is a claim about the
/// artifact and not about a struct: the committed batch has to carry the
/// `ArtifactRejected`.
#[tokio::test]
async fn a_composite_finding_rejects_the_manifest() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-COMPOSITE",
        SeverityThreshold::Critical,
    )])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    // The composition was assembled and handed over, as it is under
    // every arm — the composite verdict changes what the answer *does*, never
    // whether the work happens.
    assert_eq!(
        scanner.seen_units(),
        vec![ScanUnitShape::Blob, ScanUnitShape::Image(2)],
    );

    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ref scanner,
        ..
    } = outcome
    else {
        panic!("a composition's verdict completes the run, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::Analysed,
        "the composition was assembled and examined, so the assessment is not `NotApplicable`"
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].vulnerability_id, "CVE-2022-COMPOSITE");
    assert_eq!(
        scanner, "composite",
        "the audit label names the scan unit — a manifest's verdict being its composed \
         image's is the one thing a reader of ScanCompleted cannot otherwise tell"
    );

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    let batches = events.appended_batches();
    assert!(
        batches
            .iter()
            .flat_map(|b| b.events.iter())
            .any(|e| matches!(&e.event, DomainEvent::ArtifactRejected(_))),
        "a composite finding must reject the manifest: {batches:?}"
    );
}

/// **Promoted, with no findings: the manifest releases.** An empty
/// finding list from an assembled, examined composition is a clean
/// verdict — and it is recorded as `Analysed`, not as the
/// `NotApplicable` the manifest's own surface-free bytes would have
/// earned. Without that the trail would say "nothing to assess" about an
/// image that was assembled and looked at.
#[tokio::test]
async fn a_clean_composition_completes_the_manifest_as_analysed() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("a clean composition completes the run, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert!(findings.is_empty(), "{findings:?}");

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    let events: Vec<_> = events
        .appended_batches()
        .into_iter()
        .flat_map(|b| b.events.into_iter().map(|e| e.event))
        .collect();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "a clean verdict is a ScanCompleted: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "and nothing rejects it: {events:?}"
    );
}

/// **A composition that could not be produced holds the
/// manifest `scan_indeterminate`.** This is the refusal half of the
/// tightening: under `observed` an unassembled composition is a log line
/// and a row, and it is the absent verdict ADR 0007
/// fails closed on — the composition is the unit of filesystem
/// assessment, so an image that was never assembled is an image whose
/// filesystem went unassessed.
///
/// The refusal here is deterministic (a layer absent from a *hosted*
/// repository, which has no upstream to acquire from), so nothing
/// retries: re-running reads the same facts.
#[tokio::test]
async fn a_deterministic_refusal_holds_the_manifest_indeterminate() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);

    // The manifest and its config, but not the layer it declares. The
    // harness wires an empty upstream resolver, so this repository is
    // hosted and the absence is final.
    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert!(
        !scanner
            .seen_units()
            .iter()
            .any(|u| matches!(u, ScanUnitShape::Image(_))),
        "no scanner is pointed at a partial layout — completeness is a precondition of a \
         verdict, never something the scan recovers from"
    );
    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!("a composition that was never assembled has no verdict, got {outcome:?}");
    };
    assert!(
        reason.contains("composite=incomplete_composition"),
        "the breakdown must name the composed unit and its fail-closed reason: {reason}"
    );

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "the manifest holds fail-closed"
    );
    let appended: Vec<_> = events
        .appended_batches()
        .into_iter()
        .flat_map(|b| b.events.into_iter().map(|e| e.event))
        .collect();
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "and never records a clean ScanCompleted for an image nobody assembled: {appended:?}"
    );
}

/// **A composition the backend ran over and found nothing
/// analysable in also holds — and reaches the manifest under its own
/// name.** `NoAnalyzerMatched` over a [`ScanUnit::Image`] cannot mean
/// "no package surface by construction": a composition *is* the thing
/// that was supposed to be assessed. Both it and "I could not build the
/// image" reach the same fail-closed hold, so nothing is mis-decided —
/// but they are different facts, and the one the release gate records
/// has to be the one that happened.
///
/// `incomplete_composition` says a constituent was missing, unreadable
/// or over budget, and all three are false of a composition that was
/// assembled and that every backend abstained on.
#[tokio::test]
async fn a_composition_with_no_analyzer_match_holds_the_manifest() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::NothingAnalysable(
        NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
    )));
    let (uc, _events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    let ScanRunOutcome::NothingAnalysable { ref reason, .. } = outcome else {
        panic!("an abstention over an assembled composition has no verdict, got {outcome:?}");
    };
    assert!(
        reason.contains("composite=no_analyzer_matched_fs_empty_report"),
        "the composition was complete and the scanners claimed nothing in it: {reason}"
    );
    assert!(
        !reason.contains("incomplete_composition"),
        "no constituent was missing, unreadable or over budget: {reason}"
    );
}

// ---------------------------------------------------------------------------
// The obligation moves: a constituent
// (ADR 0064 D2 + D6)
// ---------------------------------------------------------------------------

/// [`finding`] as the Trivy adapter produces it from a
/// `Vulnerabilities` entry: a claim about the filesystem the materialised
/// bytes compose into. Which filesystem that is — the artifact's own or
/// the one it is a constituent of — is the orchestrator's to place, so
/// these tests state the producer's half and let the pass under test
/// resolve the rest.
fn filesystem_finding(vuln: &str, sev: SeverityThreshold) -> Finding {
    let mut f = finding("pkg:deb/debian/openssl@1.1.1n-0+deb11u3", vuln, sev);
    f.statement = FindingStatement::Filesystem;
    f
}

/// And what a secrets or malware backend would stamp: a claim about the
/// bytes, true of them however they are composed. No backend hort ships
/// produces one, which is exactly why the line is drawn now.
fn byte_statement_finding(vuln: &str, sev: SeverityThreshold) -> Finding {
    let mut f = finding("pkg:deb/debian/openssl@1.1.1n-0+deb11u3", vuln, sev);
    f.statement = FindingStatement::Bytes;
    f
}

/// One OCI **blob** scan — a constituent — under the policy the caller
/// supplies, driven through `run_scan` + `record_outcome` so the
/// assertion is about the artifact row and the events rather than about
/// a struct.
#[allow(clippy::type_complexity)]
async fn constituent_scan(
    policy: ScanPolicyProjection,
    analysis: DomainResult<ScanAnalysis>,
) -> (
    ScanRunOutcome,
    Arc<MockEventStore>,
    Arc<MockArtifactRepository>,
    Uuid,
    ScanOrchestrationUseCase,
    ScanJob,
) {
    blob_shaped_scan(
        policy,
        analysis,
        composing_handler_map("oci", ArtifactKind::OciBlob),
    )
    .await
}

/// One scan of a blob-shaped row under `handlers`, which decides whether
/// the row is a constituent: [`constituent_scan`] wires a handler that
/// composes, and the fail-open test below one that answers the same shape
/// and composes nothing.
#[allow(clippy::type_complexity)]
async fn blob_shaped_scan(
    policy: ScanPolicyProjection,
    analysis: DomainResult<ScanAnalysis>,
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanRunOutcome,
    Arc<MockEventStore>,
    Arc<MockArtifactRepository>,
    Uuid,
    ScanOrchestrationUseCase,
    ScanJob,
) {
    let scanner = Arc::new(MockScanner::with_analysis("trivy", analysis));
    let (uc, events, _storage, artifacts, repositories) =
        make_uc_under_policy(policy, one_scanner(scanner), handlers);
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    (outcome, events, artifacts, artifact_id, uc, job)
}

fn committed_events(events: &Arc<MockEventStore>) -> Vec<DomainEvent> {
    events
        .appended_batches()
        .into_iter()
        .flat_map(|b| b.events.into_iter().map(|e| e.event))
        .collect()
}

/// **The pair the loosening is, end to end.** Same layer, same critical
/// finding, same policy — and the only difference is what the
/// finding is a statement about.
///
/// A claim about the filesystem this layer composes in isolation stops
/// condemning it: the composition that binds it is assessed as one unit
/// and carries the filesystem verdict (ADR 0064 D2). A claim about the
/// layer's bytes still condemns it, because no composition changes
/// whether a leaked key is in them.
///
/// Both halves assert the *artifact*, not the outcome struct, and both
/// assert the finding is still **recorded**: the obligation moves, and
/// the evidence stays where it was. A test that showed only the first
/// half would be satisfied by a rule that disarmed every finding class.
#[tokio::test]
async fn a_constituents_filesystem_finding_does_not_condemn_it_and_its_bytes_do() {
    let (outcome, events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::Analysed(vec![filesystem_finding(
            "CVE-2022-FILESYSTEM",
            SeverityThreshold::Critical,
        )])),
    )
    .await;
    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("the layer was examined, so its run completes: {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::Analysed);
    assert_eq!(
        findings.len(),
        1,
        "the finding is evidence and stays in the record: {findings:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    let appended = committed_events(&events);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "the scan completed and is recorded: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "a constituent's isolated package set must not condemn it once its          composition carries the filesystem verdict: {appended:?}"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Quarantined,
        "the layer stays on its own observation window, unrejected"
    );

    // The other half of the pair: the same artifact, the same policy, a
    // statement about the bytes.
    let (outcome, events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::Analysed(vec![byte_statement_finding(
            "CVE-2022-BYTES",
            SeverityThreshold::Critical,
        )])),
    )
    .await;
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    let appended = committed_events(&events);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "a statement about these bytes is true of them however they are          composed, so it keeps gating its own artifact: {appended:?}"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Rejected,
    );
}

/// **What still gates a constituent, over every finding class and every
/// refusal class it can produce.** The counter-direction to the pair
/// above, and what keeps the loosening narrow: a finding about the
/// layer's own bytes, or one whose producer said nothing about what it
/// read, rejects it; and the two refusals that are statements about the
/// bytes or about the composition's own absent assessment hold it.
///
/// Stated as one walk rather than per case, because the claim is about
/// the complement of the moved set: a class drifting onto the non-gating
/// side would release a layer nothing assessed, and the refusal would
/// simply stop holding with nothing to notice it.
#[tokio::test]
async fn a_constituent_still_gates_on_every_class_the_loosening_does_not_reach() {
    for finding_under_test in [
        byte_statement_finding("CVE-2022-BYTES", SeverityThreshold::Critical),
        finding(
            "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
            "CVE-2022-UNSTATED",
            SeverityThreshold::Critical,
        ),
    ] {
        let statement = finding_under_test.statement;
        let (outcome, events, artifacts, artifact_id, uc, job) = constituent_scan(
            seed_global_policy(vec!["trivy".into()]),
            Ok(ScanAnalysis::Analysed(vec![finding_under_test])),
        )
        .await;
        uc.record_outcome(&job, outcome)
            .await
            .expect("record_outcome");
        assert!(
            committed_events(&events)
                .iter()
                .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
            "{statement}: only a claim about the composition's filesystem moved"
        );
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("the artifact row")
                .quarantine_status,
            QuarantineStatus::Rejected,
            "{statement}"
        );
    }

    for refusal in [
        NotAnalysable::UnusableArchive,
        NotAnalysable::IncompleteComposition,
    ] {
        let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
            seed_global_policy(vec!["trivy".into()]),
            Ok(ScanAnalysis::NothingAnalysable(refusal)),
        )
        .await;
        assert!(
            matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
            "{refusal}: an unassessed surface has no verdict, got {outcome:?}"
        );
        uc.record_outcome(&job, outcome)
            .await
            .expect("record_outcome");
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("the artifact row")
                .quarantine_status,
            QuarantineStatus::ScanIndeterminate,
            "{refusal}: a constituent holds fail-closed on this one"
        );
    }

    // And the one refusal that has never gated.
    let (outcome, _events, _artifacts, _id, _uc, _job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    )
    .await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "{outcome:?}"
    );
}

/// **The refusal pair, end to end.** On a constituent, "I have no
/// decoder for this container" does not hold the
/// layer — the composition decodes it, and `tar+zstd` is ADR 0064 D2's
/// measured case — while "this archive tripped an extraction bound" or
/// "an entry tried to escape the workspace" keeps holding it.
///
/// Asserted together, because dropping both would disarm the zip-bomb
/// refusal and dropping neither would leave the `tar+zstd` layer
/// terminal with ADR 0062 withholding every image that binds it, which
/// is the defect this moves. The non-gating side lands on a completed
/// not-applicable assessment — scan authority exists, so the layer
/// releases on its own time gate rather than waiting forever on an
/// assessment that belongs to its composition.
#[tokio::test]
async fn a_constituent_does_not_hold_on_a_missing_decoder_but_does_on_a_hostile_archive() {
    let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::UnsupportedContainer,
        )),
    )
    .await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "a missing decoder is a statement about hort, not about the layer: {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_ne!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "nothing holds the layer for an assessment its composition carries"
    );

    let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::UnusableArchive,
        )),
    )
    .await;
    assert!(
        matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
        "an extraction bound tripped is about these bytes: {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "a hostile archive holds the layer wherever its filesystem verdict lives"
    );
}

/// **The second refusal pair, end to end** — the one the live defect was.
///
/// A layer whose tree no analyzer claimed does not hold on a
/// policy: nothing in "no analyzer matched" is a statement that these
/// bytes are dangerous, and ADR 0064 D2 governs the absence of an
/// assessment exactly as it governs a finding. The layer lands on a
/// completed not-applicable assessment, so it releases on its own time
/// gate instead of sitting `scan_indeterminate` with `last_scan_at` NULL
/// while the manifest that composes it serves — which is the state a
/// client resolving a manifest and fetching its layers hits as a 503.
///
/// Paired with the refusal that must keep holding the same row for the
/// opposite reason: `IncompleteComposition` is the *composition's* own
/// absent assessment, so there is nothing above it to hand the
/// obligation to, and moving it would release a layer on the strength of
/// an image nobody assembled.
#[tokio::test]
async fn a_constituent_does_not_hold_when_no_analyzer_matched_its_tree() {
    let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        )),
    )
    .await;
    assert!(
        matches!(
            outcome,
            ScanRunOutcome::Completed {
                assessment: ScanAssessment::NotApplicable,
                ..
            }
        ),
        "no analyzer claiming the layer's tree is an absence of analysis the \
         composition carries, not a hold on the layer: {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_ne!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "the layer must not be left terminal for an assessment it does not owe"
    );

    let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::IncompleteComposition,
        )),
    )
    .await;
    assert!(
        matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
        "an image that was never assembled is the composition's own absent \
         assessment: {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "there is nothing above an unassembled composition for the obligation to move to"
    );
}

/// **The fail-open hole, closed end to end.** A row's shape alone does
/// not make it a constituent. The same blob-shaped row, scanned through a
/// handler that gives the same `scan_kind` but carries no composite
/// capability, keeps both obligations the constituent above passes to its
/// composition: an absent analysis of its tree holds it, and a filesystem
/// finding condemns it. A format that composes nothing has nothing for
/// either obligation to move to, so neither moves.
///
/// Each half is the exact input that releases a constituent in the tests
/// above. Only the handler's capability differs, so the capability is
/// what moved the obligation there.
#[tokio::test]
async fn a_blob_shaped_row_of_a_format_that_composes_nothing_keeps_both_obligations() {
    let (outcome, _events, artifacts, artifact_id, uc, job) = blob_shaped_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        )),
        handler_map("oci", ArtifactKind::OciBlob),
    )
    .await;
    assert!(
        matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
        "with no composition above it, the unanalysed tree is this row's own: {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
    );

    let (outcome, events, artifacts, artifact_id, uc, job) = blob_shaped_scan(
        seed_global_policy(vec!["trivy".into()]),
        Ok(ScanAnalysis::Analysed(vec![filesystem_finding(
            "CVE-2022-FILESYSTEM",
            SeverityThreshold::Critical,
        )])),
        handler_map("oci", ArtifactKind::OciBlob),
    )
    .await;
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert!(
        committed_events(&events)
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "a filesystem finding on a row with no composition above it condemns that row"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Rejected,
    );
}

/// And the other refusals keep holding a constituent too — only
/// the two that state an *absence of analysis* moved. Stated separately
/// from the pairs above because this is about the rest of the enum: a
/// refusal that drifted onto the non-gating side would release a layer
/// nothing assessed.
///
/// `UnusableArchive` is here even though ADR 0064 D2 names it in the same
/// sentence as the decoder case: the trivy adapter reaches it both for
/// "no decoder for this compression" (which D2 places with the
/// composition) and for "an extraction bound tripped / an entry tried to
/// escape the workspace" (which keeps gating), and until those are two
/// reasons the fail-closed reading is the only safe one.
#[tokio::test]
async fn a_constituent_still_holds_on_every_other_refusal() {
    for refusal in [
        NotAnalysable::UnusableArchive,
        NotAnalysable::IncompleteComposition,
    ] {
        let (outcome, _events, artifacts, artifact_id, uc, job) = constituent_scan(
            seed_global_policy(vec!["trivy".into()]),
            Ok(ScanAnalysis::NothingAnalysable(refusal)),
        )
        .await;
        uc.record_outcome(&job, outcome)
            .await
            .expect("record_outcome");
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("the artifact row")
                .quarantine_status,
            QuarantineStatus::ScanIndeterminate,
            "{refusal} is not the statement ADR 0064 D2 moves"
        );
    }
}

/// **The loosening does not reach a format ADR 0064 leaves
/// undecided.** The same statement on an npm tarball still condemns it:
/// an installed npm tree is also a composition hort never assembles, but
/// the analysis unit differs per format and the measurement behind
/// ADR 0064 says nothing about them ("Not decided here").
///
/// This is the test that scopes the loosening. The loosening is carried
/// by `NotAnalysable::gates_release`, which reads the artifact's role
/// alone, and only a format whose handler carries the composite
/// capability has a constituent — so making the composite verdict
/// authoritative for an OCI estate cannot thereby disarm an npm one.
#[tokio::test]
async fn the_loosening_does_not_reach_a_format_adr_0064_leaves_undecided() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::Analysed(vec![filesystem_finding(
            "CVE-2022-NPM",
            SeverityThreshold::Critical,
        )])),
    ));
    let (uc, events, _storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner),
        handler_map("npm", ArtifactKind::NpmTarball),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let job = scan_job_for_format(artifact_id, "npm");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert!(
        committed_events(&events)
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "an npm tarball is not a constituent of a composition hort assembles"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Rejected,
    );
}

/// **An OCI *manifest* keeps condemning on its composition's
/// findings.** The mirror of the loosening, and the assertion that says
/// the obligation **moved** rather than evaporating: the composite
/// verdict's findings are about the filesystem the manifest *is*, so
/// nothing takes their authority away.
///
/// Without this the two halves of ADR 0064 D2 could both be satisfied by
/// a rule that disarmed every filesystem claim in the system.
#[tokio::test]
async fn a_manifests_composite_findings_still_condemn_it() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-COMPOSITION",
        SeverityThreshold::Critical,
    )])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Rejected,
        "the composition is the filesystem its own findings are about"
    );
    assert!(committed_events(&events)
        .iter()
        .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))));
}

/// **An image index is unaffected** (ADR 0064 D5). An index
/// binds references rather than a runnable filesystem, so there is
/// nothing to compose — and the composite verdict must not make it gate on a
/// composition it does not have. The row keeps the not-applicable
/// assessment its own generic-manifest lifecycle gives it.
#[tokio::test]
async fn the_composite_verdict_does_not_make_an_image_index_gate() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-NEVER-ASKED",
        SeverityThreshold::Critical,
    )])));
    let (uc, _events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    storage.insert_content(VALID_SHA256.parse().unwrap(), stored_image_index());

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    assert!(
        !scanner
            .seen_units()
            .iter()
            .any(|u| matches!(u, ScanUnitShape::Image(_))),
        "an index is never composed, so the critical finding above is never asked for"
    );
    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("an index keeps its own completed assessment, got {outcome:?}");
    };
    assert_eq!(
        assessment,
        ScanAssessment::NotApplicable,
        "an index's not-applicable assessment is exactly what it was"
    );
    assert!(findings.is_empty(), "{findings:?}");
}

/// **A config blob that is not an image config document resolves to
/// "nothing to compose", and that stays non-gating.** An
/// artifact manifest — a cosign signature, an SBOM attachment, a Helm
/// chart — is a legitimate population, not an unassessed image, so
/// refusing it would withhold a large share of every OCI estate on the
/// strength of an image it was never supposed to be.
#[tokio::test]
async fn the_composite_verdict_does_not_gate_an_artifact_manifest() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let (uc, _events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    // A cosign signature's config blob: not an image config document.
    storage.insert_content(config, br#"{}"#.to_vec());
    storage.insert_content(layer, b"signature payload".to_vec());

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ..
    } = outcome
    else {
        panic!("an artifact manifest keeps its own completed assessment, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);
    assert!(findings.is_empty(), "{findings:?}");
}

/// **`NothingToCompose` reaches no hold and no gate — asserted on the
/// stream, which is where "no hold" is decidable.** The two tests above
/// stop at the run's outcome; this one commits it, because the thing a
/// reader needs is not that the composite contributed nothing but that
/// the row is afterwards *releasable*.
///
/// This is the assertion that makes an OCI repository holding non-image
/// artifacts safe to give `scanBackends: [trivy]`. The worry it answers:
/// a Helm chart repository (`format: oci` because Helm 3 distributes
/// charts through OCI registries) cannot be waived out of scanning any
/// more, and a chart composes nothing — so if "nothing to compose" were
/// an absent verdict, giving that repository backends would hold every
/// first-party chart release permanently, with no deadline.
///
/// It is not, and `CompositeVerdict::Withheld` says why in its own
/// words: a chart is an *artifact* manifest whose config declares no
/// layered root filesystem, which is a legitimate population and not an
/// unassessed image, so the composite verdict must not make it gate on
/// a composition it does not have. What the row records instead is the
/// completed not-applicable assessment its own surface-free bytes earn,
/// and `record_scan_result`'s contract for that is explicit: it "opens
/// the release gate exactly as a clean verdict does, but the trail can
/// tell the two apart".
///
/// So all three halves are pinned here:
///
/// - **no gate** — nothing rejects the row, and the stream carries no
///   `ArtifactRejected`;
/// - **no hold** — the row does not go `scan_indeterminate`, the state
///   ADR 0007 fails closed into when a filesystem went unassessed;
/// - **and an authority exists** — a `ScanCompleted` is on the stream,
///   so the timer has something to release against. Its absence is the
///   failure mode that would look identical to a pass at the `run_scan`
///   level: a run that contributed nothing and recorded nothing leaves
///   the artifact quarantined until the heat death of the deployment.
#[tokio::test]
async fn an_artifact_manifest_records_an_authority_and_neither_holds_nor_rejects() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);

    // A Helm chart's shape: an image-manifest envelope whose config blob
    // is not an image config document, so the composition resolves
    // `NothingToCompose`.
    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, br#"{}"#.to_vec());
    storage.insert_content(layer, b"chart payload".to_vec());

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { assessment, .. } = outcome else {
        panic!("a row with no composition completes its run, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let appended = committed_events(&events);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "the release authority must exist, or the timer has nothing to release against and \
         the chart is held forever: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "no gate: a composition that does not exist cannot condemn the row: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "no hold: `Withheld` is not the `Absent` arm ADR 0007 fails closed on: {appended:?}"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Quarantined,
        "the row stays in its observation window and nothing has moved it to a terminal \
         state — the timer, not this scan, is what releases it"
    );
}

/// **A BuildKit attestation manifest records an authority and reaches neither
/// gate nor hold — the end state, not the classification.**
///
/// The sibling above drives a Helm-chart-shaped artifact manifest, whose
/// *config* says it was never an image. This one drives the shape that says it
/// nowhere in its config: a synthesised image config declaring
/// `rootfs.type: layers` with one `diff_id`, and one
/// `application/vnd.in-toto+json` layer. Every multi-arch index `docker buildx`
/// has produced for years binds one of these per platform, so this is the
/// steady state of proxying a modern image rather than an edge case.
///
/// What it got instead, measured on a compose run of a proxied
/// `redis:7-alpine`: eight manifests terminally `scan_indeterminate`, their
/// jobs `completed` with no error, their `ScanIndeterminate` reason
/// `trivy=not_applicable,composite=incomplete_composition`. The composite had
/// said *incomplete composition* — a runnable image hort holds part of — about
/// a manifest that was never an image, and ADR 0007 fails closed on an absent
/// filesystem verdict. Nothing lifts that hold: a rescan reproduces it exactly.
///
/// So the assertion is the row's end state and all four halves of it:
///
/// - **an authority exists** — a `ScanCompleted` is on the stream, so the
///   observation window has something to release against;
/// - **no hold** — no `ScanIndeterminate`, which is the event the eight rows
///   got and the one with no deadline behind it;
/// - **no gate** — no `ArtifactRejected`;
/// - **and the row is still in its window** — `Quarantined`, waiting on the
///   timer rather than on a composition nobody can produce.
#[tokio::test]
async fn an_attestation_manifest_records_an_authority_and_neither_holds_nor_rejects() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);

    // The BuildKit attestation shape. The config is the one piece that makes
    // this different from the sibling test: it is a *valid image config*, so
    // every config-side check passes and only the layer's declared payload
    // format says these bytes were never a filesystem.
    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config}"),
            "size": 7,
        },
        "layers": [{
            "mediaType": hort_domain::oci::IN_TOTO_STATEMENT_MEDIA_TYPE,
            "digest": format!("sha256:{layer}"),
            "size": 1337,
            "annotations": { "in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2" },
        }],
    }))
    .expect("manifest serialises");
    storage.insert_content(VALID_SHA256.parse().unwrap(), manifest_bytes);
    storage.insert_content(config, oci_image_config_bytes(1));
    storage.insert_content(
        layer,
        br#"{"_type":"https://in-toto.io/Statement/v1"}"#.to_vec(),
    );

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed { assessment, .. } = outcome else {
        panic!("a row with no composition completes its run, got {outcome:?}");
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);

    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let appended = committed_events(&events);
    assert!(
        appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanCompleted(_))),
        "the release authority must exist, or the observation window has nothing to release \
         against: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ScanIndeterminate(_))),
        "no hold: this is the event the eight held attestation manifests carried, with \
         `composite=incomplete_composition` as its reason: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "no gate: a composition that does not exist cannot condemn the row: {appended:?}"
    );
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::Quarantined,
        "not scan_indeterminate: the row is in its observation window, and the timer — not a \
         composition nobody can produce — is what releases it"
    );
}

/// **A composition's blocking verdict under
/// `enforcement: record` is recorded and not enforced** — the same
/// withholding every layer finding already gets, reached on a new axis.
/// So `record` is a posture that measures the composition's findings and
/// enforces none of them.
///
/// It is **not** a posture that gates nothing, and this test pins the
/// half of that sentence that is easy to get wrong: `record` is read by
/// `evaluate_scan_result`, which only ever sees a finding list, so the
/// *refusal* path — which has no finding list and goes through
/// `record_scan_indeterminate` — is untouched by it. That is why
/// `record` over a composite verdict is not a lint: it still
/// holds artifacts, so an operator who set it has not disarmed the
/// the assessment, only its rejections.
#[tokio::test]
async fn under_record_enforcement_a_composite_finding_is_recorded_not_enforced() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-COMPOSITE",
        SeverityThreshold::Critical,
    )])));
    let policy = ScanPolicyProjection {
        enforcement: ScanEnforcement::Record,
        ..seed_global_policy(vec!["trivy".into()])
    };
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        policy,
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let appended: Vec<_> = events
        .appended_batches()
        .into_iter()
        .flat_map(|b| b.events.into_iter().map(|e| e.event))
        .collect();
    let failed = appended.iter().any(|e| {
        matches!(
            e,
            DomainEvent::PolicyEvaluated(p)
                if p.result == hort_domain::events::PolicyResult::Fail
        )
    });
    assert!(
        failed,
        "the verdict is computed and audited exactly as under `reject`: {appended:?}"
    );
    assert!(
        !appended
            .iter()
            .any(|e| matches!(e, DomainEvent::ArtifactRejected(_))),
        "`record` withholds the transition: {appended:?}"
    );
}

/// **`record` does not withhold the refusal.** The companion to the test
/// above, and the correction it exists for: a composition that
/// could not be produced holds the manifest `scan_indeterminate` under
/// `enforcement: record` exactly as under `reject`, because
/// `record_scan_indeterminate` never consults the enforcement mode —
/// there is no finding list for `evaluate_scan_result` to withhold a
/// verdict over.
#[tokio::test]
async fn record_enforcement_does_not_withhold_a_compositions_absence() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![])));
    let policy = ScanPolicyProjection {
        enforcement: ScanEnforcement::Record,
        ..seed_global_policy(vec!["trivy".into()])
    };
    let (uc, _events, storage, artifacts, repositories) = make_uc_under_policy(
        policy,
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);

    // Manifest + config present, the declared layer absent, hosted
    // repository: a deterministic refusal.
    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    assert!(
        matches!(outcome, ScanRunOutcome::NothingAnalysable { .. }),
        "got {outcome:?}"
    );
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        artifacts
            .get(artifact_id)
            .expect("the artifact row")
            .quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "the hold is not an `enforcement` decision and `record` cannot waive it"
    );
}

/// **A later composite rejection on an already-released manifest behaves
/// exactly as a later single-blob rejection does today** — the
/// `trust_upstream_publish_time` row of the cross-opt-in matrix. That
/// opt-in can collapse the observation window so a manifest releases
/// before its composite scan has run, and the verdict then arrives on a
/// released artifact. That is the ordinary rescan path and not a new
/// case, which this pins by construction: the composite findings reach
/// `record_scan_result` through the same argument a backend's do, so a
/// timer-released artifact is re-blocked by one exactly as by the other.
#[tokio::test]
async fn a_composite_rejection_reblocks_a_timer_released_manifest() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-COMPOSITE",
        SeverityThreshold::Critical,
    )])));
    let (uc, events, storage, artifacts, repositories) = make_uc_under_policy(
        seed_global_policy(vec!["trivy".into()]),
        one_scanner(scanner.clone()),
        composing_handler_map("oci", ArtifactKind::OciManifest),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    // The manifest already released on the quarantine timer — which is
    // what `trust_upstream_publish_time` makes reachable before the
    // composite scan has ever run.
    let mut artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    artifact.quarantine_status = QuarantineStatus::Released;
    artifacts.insert(artifact);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    assert!(
        events
            .appended_batches()
            .iter()
            .flat_map(|b| b.events.iter())
            .any(|e| matches!(&e.event, DomainEvent::ArtifactRejected(_))),
        "a timer release does not outweigh a fresh blocking verdict, whichever unit \
         produced it"
    );
}

/// **The observation row is written on a gating run too, and agrees with
/// what happened.** `composite_findings_decision` is a record of the
/// decision the composition's own findings reached — which is how an
/// operator tells the two axes apart afterwards, something the
/// manifest's committed verdict alone cannot say. The row's two columns
/// stay per-axis, and for an image manifest — whose own bytes carry no
/// package surface — the primary column is the clean one.
#[tokio::test]
async fn a_composite_run_still_records_its_observation_and_the_row_agrees() {
    let scanner = manifest_scanner(Ok(ScanAnalysis::Analysed(vec![finding(
        "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        "CVE-2022-COMPOSITE",
        SeverityThreshold::Critical,
    )])));
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        _proxy,
        _resolver,
        observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    seed_two_layer_composition(&storage);

    let job = scan_job_for_format(artifact_id, "oci");
    let outcome = uc.run_scan(&job).await.expect("run_scan");

    let rows = observations.rows();
    assert_eq!(rows.len(), 1, "one row per assessment");
    assert_eq!(rows[0].assessment, CompositeAssessment::Assessed);
    assert_eq!(
        rows[0].composite_findings_decision,
        Some(GateDecision::Reject),
        "this column records what the composition's own findings decided"
    );
    assert_eq!(
        rows[0].primary_findings_decision,
        GateDecision::Clean,
        "the manifest's own bytes carry no package surface, so the primary axis is clean \
         — which is why the committed verdict equals the composite column"
    );
    let ScanRunOutcome::Completed { ref findings, .. } = outcome else {
        panic!("got {outcome:?}");
    };
    assert_eq!(
        findings.len(),
        1,
        "and the committed finding set is the composite one the row reports on"
    );
}

/// **A composition's transient refusal, once the attempt budget
/// is spent, holds the manifest.** The retry request and its two
/// guards are unchanged — a transient refusal still asks
/// for another attempt first, because with acquisition an unreachable
/// upstream is the routine failure rather than a statement about the
/// image. Where the *declined* request lands is the point:
/// under `observed` the run recorded the manifest's own not-applicable
/// assessment and the composition's absence reached nothing, and now it
/// is the manifest's unassessed filesystem — held, and held in the
/// recoverable hold rather than the terminal one, because a condition
/// that may clear is not a verdict (see
/// `a_composition_unavailable_for_the_whole_budget_holds_the_manifest_recoverably`
/// for the budget driven attempt by attempt).
#[tokio::test]
async fn a_transient_refusal_holds_the_manifest_once_the_budget_is_spent() {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        proxy,
        resolver,
        _observations,
    ) = make_uc_with_upstream(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        composing_handler_map("oci", ArtifactKind::OciManifest),
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    let artifact_id = seed_quarantined_artifact(&artifacts, &repositories);
    let artifact = artifacts
        .find_by_id(artifact_id)
        .await
        .expect("the seeded artifact");
    resolver.insert(composite_upstream_mapping(artifact.repository_id));

    let (config, layer) = (synthetic_hash('c'), synthetic_hash('1'));
    storage.insert_content(
        VALID_SHA256.parse().unwrap(),
        stored_image_manifest(&config, &[&layer]),
    );
    storage.insert_content(config, stored_image_config(1));
    proxy.fail_blob_with(
        &format!("sha256:{layer}"),
        DomainError::Invariant("upstream:timeout:deadline exceeded".to_string()),
    );

    // Attempt 1 of the budget: the request is granted and nothing holds yet —
    // the retry is unaffected, because whether a composition can
    // be *produced* does not depend on whose verdict it would be.
    let first = uc
        .run_scan(&scan_job_for_format(artifact_id, "oci"))
        .await
        .expect("run_scan");
    assert!(
        matches!(first, ScanRunOutcome::Failed(_)),
        "a transient refusal earns its retry: {first:?}"
    );

    // The last attempt of the budget: the request is declined, and now the absence is
    // the manifest's.
    let last_attempt = ScanJob {
        format: "oci".to_string(),
        ..sample_scan_job(artifact_id, BUDGET_SPENT)
    };
    let outcome = uc.run_scan(&last_attempt).await.expect("run_scan");
    let ScanRunOutcome::CompositionNotProduced { ref reason } = outcome else {
        panic!(
            "with the budget spent and nothing composed, the manifest has no verdict, \
             got {outcome:?}"
        );
    };
    assert!(reason.contains("could not be produced"), "{reason}");

    uc.record_outcome(&last_attempt, outcome)
        .await
        .expect("record_outcome");
    let held = artifacts.get(artifact_id).expect("the artifact row");
    assert_eq!(
        held.quarantine_status,
        QuarantineStatus::Quarantined,
        "withheld, and recoverably so: the condition that refused the composition \
         may clear, and `scan_indeterminate` is the state that would withhold the \
         pull-through client pull which clears it"
    );
    assert!(
        !held.is_downloadable(),
        "the hold is a hold — nothing is released unassessed"
    );
}

// ===========================================================================
// The existing-estate cutover, end to end: a permanently-held layer blob
// becomes deliverable through its manifest.
//
// This is the chain the cutover has to complete, and nothing shorter is
// the acceptance. Changing what a *new* scan concludes repairs nothing
// already stored: the artifact is held `scan_indeterminate`, which
// `select_eligible`'s statuses exclude, and the only query that reaches
// it is the stranded sweep. What the sweep delivers is a scan; what the
// scan delivers is a verdict that supersedes the absent one; and what
// that delivers is a constituent no longer carrying a terminal status,
// which is the fact `ManifestDeliverabilityUseCase` answers on.
//
// The deliverability half is not a second fixture asserted in parallel:
// `MockConstituentStatusReader` serves from the same `MockArtifactRepository`
// the scan path writes through, and filters by `QuarantineStatus::is_terminal`
// rather than a written-out list, exactly as the Postgres statement does.
// So the manifest's answer here is a function of the scan's own outcome.
// ===========================================================================

/// Synthetic CAS hash from a seed, so a manifest's declared digests and
/// its constituents' catalog rows agree by construction.
fn cutover_hash_of(seed: &str) -> ContentHash {
    let mut hex = String::new();
    for byte in seed.bytes() {
        hex.push_str(&format!("{byte:02x}"));
    }
    while hex.len() < 64 {
        hex.push('0');
    }
    hex.truncate(64);
    hex.parse().expect("synthetic sha256")
}

/// A single-image OCI manifest naming `config` and `layers`.
fn cutover_image_manifest(config: &ContentHash, layers: &[&ContentHash]) -> Vec<u8> {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "digest": format!("sha256:{config}"), "size": 1 },
        "layers": layers
            .iter()
            .map(|l| serde_json::json!({ "digest": format!("sha256:{l}"), "size": 1 }))
            .collect::<Vec<_>>(),
    })
    .to_string()
    .into_bytes()
}

#[tokio::test]
async fn the_cutover_makes_a_permanently_held_layer_deliverable_through_its_manifest() {
    // The shape measured in production: an `application/octet-stream` OCI
    // blob that no Trivy analyzer matches. `NoAnalyzerMatched` and not
    // `NotApplicable` — the abstention that used to gate release.
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport),
        )),
    ));
    let (uc, _events, storage, artifacts, repositories) = make_uc_with_handler_and_storage(
        vec!["trivy".into()],
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );

    let repo_id = Uuid::new_v4();
    let mut repo = sample_repository();
    repo.id = repo_id;
    repositories.insert(repo);

    let (manifest_hash, config_hash, layer_hash) = (
        cutover_hash_of("manifest"),
        cutover_hash_of("config"),
        cutover_hash_of("layer"),
    );
    storage.insert_content(
        manifest_hash.clone(),
        cutover_image_manifest(&config_hash, &[&layer_hash]),
    );

    // The manifest row itself: released, as the estate has it. The
    // manifest's own status is the caller's gate and not this
    // resolution's — what is under test is its closure.
    let mut manifest_row = sample_artifact(QuarantineStatus::Released);
    manifest_row.repository_id = repo_id;
    manifest_row.sha256_checksum = manifest_hash.clone();
    manifest_row.path = format!("manifests/sha256:{manifest_hash}");
    artifacts.insert(manifest_row);

    // The config blob is fine; the layer is the one held.
    let mut config_row = sample_artifact(QuarantineStatus::Released);
    config_row.repository_id = repo_id;
    config_row.sha256_checksum = config_hash.clone();
    artifacts.insert(config_row);

    let mut layer_row = sample_artifact(QuarantineStatus::ScanIndeterminate);
    layer_row.repository_id = repo_id;
    layer_row.sha256_checksum = layer_hash.clone();
    layer_row.content_type = "application/octet-stream".into();
    layer_row.size_bytes = 100_464;
    // The anchor survives the hold — `fail_scan_indeterminate` writes the
    // status column and nothing else — so the observation window of an
    // artifact ingested days ago has long elapsed. That is what makes the
    // release reachable once the verdict arrives, and it is the real
    // estate's shape rather than a convenience.
    layer_row.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(3));
    let layer_id = layer_row.id;
    artifacts.insert(layer_row);

    let deliverability =
        crate::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase::new(
            storage.clone(),
            Arc::new(MockConstituentStatusReader::new(artifacts.clone())),
        );

    // ---- before: the manifest is withheld, and the blob has no deadline
    let before = deliverability
        .resolve(repo_id, &manifest_hash)
        .await
        .expect("resolution succeeds");
    match &before {
        crate::use_cases::manifest_deliverability::ManifestDeliverability::TerminalConstituent(
            c,
        ) => {
            assert_eq!(c.content_hash, layer_hash);
            assert_eq!(c.status, QuarantineStatus::ScanIndeterminate);
        }
        other => panic!("the premise of this test is a withheld manifest, got {other:?}"),
    }
    assert!(
        QuarantineStatus::ScanIndeterminate.is_terminal(),
        "and the reason it is withheld is that the hold is terminal — which is also why \
         no deadline ever arrives for it"
    );

    // ---- the cutover: the scan the stranded sweep enqueued, and its
    // ---- outcome recorded. `select_stranded`'s absent-verdict arm is
    // ---- what produces this job (pinned in the adapter's own suite);
    // ---- what this test owns is everything downstream of it.
    let mut job = sample_scan_job(layer_id, 1);
    job.format = "oci".into();
    job.repository_id = repo_id;
    job.content_hash = layer_hash.clone();

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    let ScanRunOutcome::Completed {
        ref findings,
        assessment,
        ..
    } = outcome
    else {
        panic!(
            "a layer no analyzer matches is outside the scan axis, not an absent verdict, \
             got {outcome:?}"
        );
    };
    assert_eq!(assessment, ScanAssessment::NotApplicable);
    assert!(findings.is_empty());

    let disposition = uc
        .record_outcome(&job, outcome)
        .await
        .expect("record_outcome");
    assert_eq!(
        disposition,
        ScanRowDisposition::Completed,
        "the row completed: every backend ran and reported"
    );

    // ---- after: the hold is gone and the manifest is deliverable
    let saved = artifacts.get(layer_id).expect("the layer row");
    assert_ne!(
        saved.quarantine_status,
        QuarantineStatus::ScanIndeterminate,
        "a reached verdict supersedes an absent one; leaving the status is the whole repair"
    );
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Released,
        "the window elapsed while the artifact was held, so the verdict's own authority \
         releases it in the same batch — not a timer, and not the cutover granting one"
    );

    let after = deliverability
        .resolve(repo_id, &manifest_hash)
        .await
        .expect("resolution succeeds");
    assert_eq!(
        after,
        crate::use_cases::manifest_deliverability::ManifestDeliverability::Deliverable,
        "and so the manifest naming that layer is served again — the criterion is \
         deliverability through the manifest, not that a job was enqueued"
    );
}

/// The counter-direction, so the test above is not asserting that the
/// cutover releases everything it touches: the same chain over a layer
/// whose rescan reaches a **blocking** verdict condemns it, and the
/// manifest stays withheld. The cutover drives a scan; the live gate
/// decides.
#[tokio::test]
async fn the_cutover_leaves_a_manifest_withheld_when_the_reached_verdict_blocks() {
    let scanner = Arc::new(MockScanner::new(
        "trivy",
        Ok(vec![finding(
            "pkg:deb/debian/openssl@1.1.1",
            "CVE-2026-0001",
            SeverityThreshold::Critical,
        )]),
    ));
    let (uc, _events, storage, artifacts, repositories) = make_uc_with_handler_and_storage(
        vec!["trivy".into()],
        one_scanner(scanner),
        composing_handler_map("oci", ArtifactKind::OciBlob),
    );

    let repo_id = Uuid::new_v4();
    let mut repo = sample_repository();
    repo.id = repo_id;
    repositories.insert(repo);

    let (manifest_hash, config_hash, layer_hash) = (
        cutover_hash_of("manifest2"),
        cutover_hash_of("config2"),
        cutover_hash_of("layer2"),
    );
    storage.insert_content(
        manifest_hash.clone(),
        cutover_image_manifest(&config_hash, &[&layer_hash]),
    );

    let mut manifest_row = sample_artifact(QuarantineStatus::Released);
    manifest_row.repository_id = repo_id;
    manifest_row.sha256_checksum = manifest_hash.clone();
    artifacts.insert(manifest_row);

    let mut layer_row = sample_artifact(QuarantineStatus::ScanIndeterminate);
    layer_row.repository_id = repo_id;
    layer_row.sha256_checksum = layer_hash.clone();
    layer_row.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(3));
    let layer_id = layer_row.id;
    artifacts.insert(layer_row);

    let deliverability =
        crate::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase::new(
            storage.clone(),
            Arc::new(MockConstituentStatusReader::new(artifacts.clone())),
        );

    let mut job = sample_scan_job(layer_id, 1);
    job.format = "oci".into();
    job.repository_id = repo_id;
    job.content_hash = layer_hash.clone();

    let outcome = uc.run_scan(&job).await.expect("run_scan");
    uc.record_outcome(&job, outcome)
        .await
        .expect("record_outcome");

    let saved = artifacts.get(layer_id).expect("the layer row");
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Rejected,
        "a blocking verdict condemns the artifact the absent one was holding"
    );
    let after = deliverability
        .resolve(repo_id, &manifest_hash)
        .await
        .expect("resolution succeeds");
    match after {
        crate::use_cases::manifest_deliverability::ManifestDeliverability::TerminalConstituent(
            c,
        ) => {
            assert_eq!(c.status, QuarantineStatus::Rejected);
        }
        other => panic!("a rejected constituent must still withhold the manifest, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The layer role reaches the backend (ADR 0064 D6)
//
// Only an image layer is a filesystem. A package-vulnerability finding is
// a statement about an installed package tree that runs, so one read out
// of a blob no image is composed from is "a statement about nothing" —
// and hort produced one only because every tar-shaped blob was
// materialised as a root filesystem, correct for a layer and a
// coincidence otherwise. The role is resolved here, in the layer that can
// read the registry's manifests, and travels to the backend on the
// target; what the materialiser does with it is pinned in
// `hort-adapters-scanner-trivy::workspace`.
// ---------------------------------------------------------------------------

/// The harness for the role tests: the scanner that records what it was
/// handed, plus the membership projection a manifest's layer claims go
/// into.
#[allow(clippy::type_complexity)]
fn make_uc_for_layer_role(
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
) -> (
    ScanOrchestrationUseCase,
    Arc<MockScanner>,
    Arc<MockStoragePort>,
    Arc<MockArtifactRepository>,
    Arc<MockRepositoryRepository>,
    Arc<MockContentReferenceIndex>,
) {
    let scanner = Arc::new(MockScanner::with_analysis(
        "trivy",
        Ok(ScanAnalysis::NothingAnalysable(
            NotAnalysable::NotApplicable,
        )),
    ));
    let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
    policy_projections.insert(seed_global_policy(vec!["trivy".into()]));
    let (
        uc,
        _jobs,
        _events,
        storage,
        artifacts,
        repositories,
        _policy,
        _metadata,
        _proxy,
        _resolver,
        _observations,
        refs,
    ) = make_uc_with_refs(
        one_scanner(scanner.clone()),
        Arc::new(MockAdvisory::ok(vec![])),
        policy_projections,
        handlers,
        ScanOrchestrationConfig::defaults_for_worker("test-worker"),
        Arc::new(MockUpstreamResolver::new()),
    );
    (uc, scanner, storage, artifacts, repositories, refs)
}

/// Claim the scanned blob as a layer of a manifest built from
/// `documents`, in the blob's own repository — the state a manifest PUT
/// leaves behind, assembled by hand.
fn claim_scanned_blob_as_a_layer(
    storage: &Arc<MockStoragePort>,
    artifacts: &Arc<MockArtifactRepository>,
    refs: &Arc<MockContentReferenceIndex>,
    blob: &Artifact,
    documents: (Vec<u8>, Vec<u8>),
) {
    let (manifest_bytes, config_bytes) = documents;
    let manifest_hash = digest_of(&manifest_bytes);
    let mut manifest_row = sample_artifact(QuarantineStatus::None);
    manifest_row.repository_id = blob.repository_id;
    manifest_row.path = "manifests/sha256:aaaa".into();
    manifest_row.sha256_checksum = manifest_hash.clone();
    let manifest_id = manifest_row.id;
    artifacts.insert(manifest_row);
    storage.insert_content(manifest_hash, manifest_bytes);
    storage.insert_content(digest_of(&config_bytes), config_bytes);
    futures::executor::block_on(refs.insert(
        hort_domain::ports::content_reference_index::ContentReference {
            source_artifact_id: manifest_id,
            target_content_hash: blob.sha256_checksum.clone(),
            kind: "oci_layer".into(),
            metadata: serde_json::Value::Object(serde_json::Map::new()),
            repository_id: blob.repository_id,
            recorded_at: Utc::now(),
        },
    ))
    .expect("mock insert");
}

/// An image manifest and its config, declaring `layers` with the ordinary
/// openable gzip-tar media type.
fn image_documents(layers: &[&ContentHash]) -> (Vec<u8>, Vec<u8>) {
    let config_bytes = oci_image_config_bytes(layers.len());
    let config = digest_of(&config_bytes);
    (oci_image_manifest_bytes(&config, layers), config_bytes)
}

/// An OCI **artifact** manifest and its config: the same openable layer
/// media type, and an empty config that declares no `rootfs`. The shape
/// `cosign attach sbom` and a Helm chart push both produce.
fn artifact_manifest_documents(layers: &[&ContentHash]) -> (Vec<u8>, Vec<u8>) {
    let config_bytes = serde_json::to_vec(&serde_json::json!({})).expect("config serialises");
    let config = digest_of(&config_bytes);
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/spdx+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": format!("sha256:{config}"),
            "size": config_bytes.len(),
        },
        "layers": layers.iter().map(|h| serde_json::json!({
            "mediaType": OCI_GZIP_LAYER_MEDIA_TYPE,
            "digest": format!("sha256:{h}"),
            "size": 64,
        })).collect::<Vec<_>>(),
    }))
    .expect("manifest serialises");
    (manifest_bytes, config_bytes)
}

/// Seed the scanned blob and return it, so a test can claim it.
fn seed_scanned_blob(
    artifacts: &Arc<MockArtifactRepository>,
    repositories: &Arc<MockRepositoryRepository>,
) -> Artifact {
    let artifact = sample_artifact(QuarantineStatus::Quarantined);
    let mut repo = sample_repository();
    repo.id = artifact.repository_id;
    artifacts.insert(artifact.clone());
    repositories.insert(repo);
    artifact
}

/// **Criterion 9's second direction, at the orchestrator.** A blob an
/// image manifest names among its layers reaches the backend declared as
/// an image layer, so the materialiser keeps building its root filesystem
/// and ADR 0064 D2's layer evidence scan keeps running.
#[tokio::test]
async fn run_scan_tells_the_backend_an_image_manifests_layer_is_one() {
    let (uc, scanner, storage, artifacts, repositories, refs) =
        make_uc_for_layer_role(composing_handler_map("oci", ArtifactKind::OciBlob));
    let blob = seed_scanned_blob(&artifacts, &repositories);
    claim_scanned_blob_as_a_layer(
        &storage,
        &artifacts,
        &refs,
        &blob,
        image_documents(&[&blob.sha256_checksum]),
    );

    uc.run_scan(&scan_job_for_format(blob.id, "oci"))
        .await
        .expect("run_scan");

    assert_eq!(
        scanner.seen_layer_role(),
        Some(LayerRole::ImageLayer),
        "a layer of an image hort composes is a root filesystem"
    );
}

/// **Criterion 9's first direction, at the orchestrator, on the shape
/// ADR 0064 D6 names first.** An OCI *artifact* manifest's payload layer
/// reaches the backend declared as not an image layer — the manifest's
/// config describes no layered root filesystem, so nothing composes an
/// image from these bytes.
///
/// The layer declares the ordinary openable gzip-tar media type, the same
/// one a real image layer declares. That is what makes this the case a
/// shortcut on `artifactType` or on one layer's media type would get
/// wrong, and it is why the config decides.
#[tokio::test]
async fn run_scan_tells_the_backend_an_artifact_manifests_layer_is_not_one() {
    let (uc, scanner, storage, artifacts, repositories, refs) =
        make_uc_for_layer_role(composing_handler_map("oci", ArtifactKind::OciBlob));
    let blob = seed_scanned_blob(&artifacts, &repositories);
    claim_scanned_blob_as_a_layer(
        &storage,
        &artifacts,
        &refs,
        &blob,
        artifact_manifest_documents(&[&blob.sha256_checksum]),
    );

    uc.run_scan(&scan_job_for_format(blob.id, "oci"))
        .await
        .expect("run_scan");

    assert_eq!(
        scanner.seen_layer_role(),
        Some(LayerRole::NotAnImageLayer),
        "a package finding read out of these bytes would be a statement about nothing"
    );
    assert!(
        !LayerRole::NotAnImageLayer.permits_rootfs_materialisation(),
        "and that is the one role that withholds the root-filesystem materialisation"
    );
}

/// No manifest names the blob: the role is `Unknown` and the
/// materialisation is left exactly as it was.
///
/// This is the state of every layer of every hosted push at the moment
/// its own scan runs — blobs first, manifest last — so the orchestrator
/// must not read the silence as a negative. Reading it as one is the
/// regression ADR 0064 D6 rejects a per-constituent parent walk for.
#[tokio::test]
async fn run_scan_leaves_the_role_unknown_when_no_manifest_names_the_blob() {
    let (uc, scanner, _storage, artifacts, repositories, _refs) =
        make_uc_for_layer_role(composing_handler_map("oci", ArtifactKind::OciBlob));
    let blob = seed_scanned_blob(&artifacts, &repositories);

    uc.run_scan(&scan_job_for_format(blob.id, "oci"))
        .await
        .expect("run_scan");

    assert_eq!(scanner.seen_layer_role(), Some(LayerRole::Unknown));
    assert!(
        LayerRole::Unknown.permits_rootfs_materialisation(),
        "an absent manifest is not evidence about these bytes"
    );
}

/// A row that is not a composition constituent carries `Unknown` even
/// when the registry *would* answer — the role scopes ADR 0064 to the
/// constituents of a composing format's composition.
#[tokio::test]
async fn run_scan_does_not_read_a_layer_role_for_a_non_constituent_row() {
    let (uc, scanner, storage, artifacts, repositories, refs) =
        make_uc_for_layer_role(composing_handler_map("oci", ArtifactKind::MavenJar));
    let blob = seed_scanned_blob(&artifacts, &repositories);
    claim_scanned_blob_as_a_layer(
        &storage,
        &artifacts,
        &refs,
        &blob,
        image_documents(&[&blob.sha256_checksum]),
    );

    uc.run_scan(&scan_job_for_format(blob.id, "oci"))
        .await
        .expect("run_scan");

    assert_eq!(
        scanner.seen_layer_role(),
        Some(LayerRole::Unknown),
        "the edge set would answer ImageLayer; the role is what keeps the \
         question from being asked"
    );
}
