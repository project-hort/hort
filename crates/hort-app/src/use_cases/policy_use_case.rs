//! `PolicyUseCase` — create / update / archive scan policies.
//!
//! Emits `PolicyCreated` / `PolicyUpdated` / `PolicyArchived` events on a
//! per-policy stream (`StreamCategory::Policy`) and synchronously upserts
//! the materialised projection in `policy_projections` so subsequent
//! `find_by_id` / `find_by_name` reads are O(1).
//!
//! This use case has no inbound HTTP caller; its production driver is
//! the gitops apply path
//! (`ApplyConfigUseCase::apply_scan_policies`). Authorization is enforced
//! at the gitops apply boundary, not here.
//!
//! # Append-then-upsert, and the repair that makes it survivable
//!
//! The mutation path is `events.append` first, then `projections.upsert`
//! only on `Ok(_)`. The two writes are NOT transactionally bound across
//! ports and cannot be: `PolicyProjectionRepository` is backend-agnostic
//! (ADR 0004), takes no transaction handle, and its Postgres
//! implementation holds its own pool. The reverse ordering would be
//! worse: a successful projection write followed by a failing append
//! would let a row claim a `stream_version` that was never persisted.
//!
//! So "append committed, upsert failed" is reachable, and the row is then
//! one version behind its stream. That used to be **terminal**, not
//! merely stale: the projection carries the `stream_version` every later
//! mutation passes as [`ExpectedVersion::Exact`], so every later mutation
//! asked with the stale version, got `Conflict`, and returned before
//! reaching the `upsert` that would have repaired the row. For the gitops
//! apply — the only production writer — a `Conflict` is a strict-atomic
//! abort, so one failed upsert stopped every subsequent apply of the
//! whole bundle: no repository change, no new policy, no grant.
//!
//! Every expected-version mutation here now follows ADR 0060's
//! read-decide-append contract through
//! [`mutate_policy_stream`](PolicyUseCase::mutate_policy_stream): on
//! `Conflict` it re-reads the stream, re-derives the projection from it
//! with [`fold_scan_policy`], re-decides the mutation against that state,
//! and appends once more. A projection that contradicts its stream is
//! simply wrong, so the re-base never tries to work out *why* they
//! disagreed. It is fail-closed: a stream that cannot be read, or cannot
//! produce a projection, rewrites nothing and the call is refused.
//!
//! `create_policy` is deliberately not part of that: it appends with
//! [`ExpectedVersion::NoStream`] onto a freshly minted `policy_id`, so a
//! `Conflict` there is a stream-identity collision and there is no
//! projection version to re-base onto. See its own doc comment.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use hort_domain::entities::artifact::{
    Artifact, CurationClearance, ProvenanceClearance, QuarantineStatus,
};
use hort_domain::entities::condemnations::CondemnationsInForce;
use hort_domain::entities::scan_policy::{
    ExclusionProjection, NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection,
    SeverityThreshold, SignerIdentityPattern,
};
use hort_domain::entities::scan_policy_fold::{
    apply_policy_batch, diff_policy_fields, exclusion_projection, fold_scan_policy,
    policy_config_snapshot, ScanPolicyReplay,
};
use hort_domain::error::DomainError;
use hort_domain::events::{
    Actor, ArtifactReEvaluated, ArtifactRejected, DomainEvent, ExclusionAdded, ExclusionRemoved,
    PolicyArchived, PolicyCreated, PolicyReactivated, PolicyScope, ReEvaluationTrigger, StreamId,
};
use hort_domain::policy::{evaluate_scan_result, evaluate_scan_summary, ReEvaluationOutcome};
use hort_domain::ports::artifact_lifecycle::ArtifactLifecyclePort;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::curation_rule_repository::CurationRuleRepository;
use hort_domain::ports::event_store::{
    AppendEvents, EventStore, EventToAppend, ExpectedVersion, ReadFrom,
};
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::jobs_repository::{JobsRepository, TriggerSource};
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::storage::StoragePort;
use hort_domain::types::task_tier::queue_priority;
use hort_domain::types::{ArtifactCoords, IdKeysetRequest};

use crate::append_conflict::{append_with_conflict_retry, ConflictCycleOutcome};
use crate::error::{AppError, AppResult};
use crate::event_store_publisher::EventStorePublisher;
use crate::metrics::{
    emit_curation_decision, emit_policy_evaluation, emit_policy_reevaluation_result, emit_release,
    increment_policy_reevaluation_enqueue_failed, policy_decision_point,
    set_policy_reevaluation_population, values, CurationDecisionLabel, CurationDecisionResult,
    PolicyEvaluationResult, PolicyReEvaluationResult,
};
use crate::projectors::repo_security_score::RepoSecurityScoreProjector;
use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::release_clearance;
use crate::use_cases::repository_access::RepositoryAccessUseCase;
use crate::use_cases::scan_kind_resolution::composition_role_of;
use crate::use_cases::{
    refuse_append_past_cap, rejected_reevaluation, scan_history, ArtifactAtVersion, OverCapStream,
    RowExpectation,
};

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Inputs for [`PolicyUseCase::create_policy`].
///
/// `quarantine_duration_secs` is the duration in seconds; the gitops
/// YAML surface parses ISO-8601 durations into seconds
/// before invoking the use case.
#[derive(Debug, Clone)]
pub struct CreatePolicyCommand {
    pub name: String,
    pub scope: PolicyScope,
    pub severity_threshold: SeverityThreshold,
    pub quarantine_duration_secs: i64,
    pub require_approval: bool,
    /// Provenance enforcement mode (supersedes the
    /// inert `requireSignature` bool — ADR 0027).
    pub provenance_mode: ProvenanceMode,
    /// Provenance verifier backends to run. Empty is
    /// permitted only when `provenance_mode == Off`; the gitops apply
    /// pipeline enforces the combination rule via the domain
    /// `validate_provenance_config` hook.
    pub provenance_backends: Vec<String>,
    /// Allowed-signer `{issuer, san}` patterns (ADR 0027).
    pub provenance_identities: Vec<SignerIdentityPattern>,
    pub max_artifact_age_secs: Option<i64>,
    pub license_policy: serde_json::Value,
    /// Names of the scanner backends this policy
    /// invokes per scan. An empty `Vec` means "no scanning"; the
    /// gitops apply pipeline is expected to validate every entry
    /// against the compiled-in `hort_app::scanning::KNOWN_SCAN_BACKENDS`
    /// set (via `hort_config::desired::validate_scan_policy_backends`)
    /// before reaching this use case.
    pub scan_backends: Vec<String>,
    /// Interval in hours between bulk re-scans of
    /// artifacts governed by this policy. The value `0` is the
    /// operator opt-out; negative values are rejected upstream by
    /// `hort_config::scan_policy::validate_scan_policy`.
    pub rescan_interval_hours: i32,
    /// How negligible / informational findings steer the release
    /// decision. Default [`NegligibleAction::Ignore`]; enforced by
    /// `evaluate_scan_result`. The gitops apply pipeline validates the
    /// wire value via `hort_config::scan_policy::validate_scan_policy`.
    pub negligible_action: NegligibleAction,
    /// What a blocking scan verdict does to the artifact. Default
    /// [`ScanEnforcement::Reject`]; enforced by `evaluate_scan_result`
    /// and by the re-evaluation decision point. The gitops apply
    /// pipeline validates the wire value via
    /// `hort_config::scan_policy::validate_scan_policy`.
    pub enforcement: ScanEnforcement,
}

/// A field-level update directive for [`PolicyUseCase::update_policy`].
///
/// `Unchanged` skips the field; `Set` replaces it with the carried
/// value. `Set(None)` on `MaxArtifactAge` clears the field — the
/// `Option<Option<T>>` shape used elsewhere in the codebase would also
/// work, but a typed enum makes the "no change vs. set to None"
/// distinction load-bearing for readers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FieldChange<T> {
    #[default]
    Unchanged,
    Set(T),
}

/// Inputs for [`PolicyUseCase::update_policy`].
///
/// Every field is `FieldChange<_>` so callers can express partial
/// updates without ambiguity. `MaxArtifactAge` carries a nested
/// `Option` because the underlying field itself is optional —
/// `Set(None)` clears it, `Set(Some(v))` replaces it, `Unchanged`
/// leaves it.
#[derive(Debug, Clone)]
pub struct UpdatePolicyCommand {
    pub policy_id: Uuid,
    pub name: FieldChange<String>,
    pub scope: FieldChange<PolicyScope>,
    pub severity_threshold: FieldChange<SeverityThreshold>,
    pub quarantine_duration_secs: FieldChange<i64>,
    pub require_approval: FieldChange<bool>,
    /// Provenance mode update (supersedes
    /// `requireSignature` — ADR 0027).
    pub provenance_mode: FieldChange<ProvenanceMode>,
    /// Provenance backend list update.
    /// `FieldChange::Set(Vec::new())` is meaningful (only valid under
    /// `Off`).
    pub provenance_backends: FieldChange<Vec<String>>,
    /// Allowed-signer pattern list update.
    pub provenance_identities: FieldChange<Vec<SignerIdentityPattern>>,
    pub max_artifact_age_secs: FieldChange<Option<i64>>,
    pub license_policy: FieldChange<serde_json::Value>,
    /// Operator-driven update of the scanner backend
    /// list. `FieldChange::Set(Vec::new())` is a meaningful value (it
    /// disables scanning) and is distinct from `FieldChange::Unchanged`.
    pub scan_backends: FieldChange<Vec<String>>,
    /// Operator-driven update of the rescan
    /// interval. `FieldChange::Set(0)` is meaningful (it disables
    /// rescanning) and distinct from `FieldChange::Unchanged`.
    pub rescan_interval_hours: FieldChange<i32>,
    /// Operator-driven update of the negligible-action knob. Every
    /// variant (Ignore / Warn / Block) is a meaningful value distinct
    /// from `FieldChange::Unchanged`.
    pub negligible_action: FieldChange<NegligibleAction>,
    /// Operator-driven update of the enforcement mode. Both variants
    /// (Reject / Record) are meaningful values distinct from
    /// `FieldChange::Unchanged`, and a change in EITHER direction is
    /// gate-affecting (it enqueues an ADR 0041 re-evaluation pass).
    pub enforcement: FieldChange<ScanEnforcement>,
}

impl UpdatePolicyCommand {
    /// Convenience constructor that initialises every field to
    /// [`FieldChange::Unchanged`]. Tests and callers chain `.name(...)`
    /// style mutations on the returned struct.
    pub fn new(policy_id: Uuid) -> Self {
        Self {
            policy_id,
            name: FieldChange::Unchanged,
            scope: FieldChange::Unchanged,
            severity_threshold: FieldChange::Unchanged,
            quarantine_duration_secs: FieldChange::Unchanged,
            require_approval: FieldChange::Unchanged,
            provenance_mode: FieldChange::Unchanged,
            provenance_backends: FieldChange::Unchanged,
            provenance_identities: FieldChange::Unchanged,
            max_artifact_age_secs: FieldChange::Unchanged,
            license_policy: FieldChange::Unchanged,
            scan_backends: FieldChange::Unchanged,
            rescan_interval_hours: FieldChange::Unchanged,
            negligible_action: FieldChange::Unchanged,
            enforcement: FieldChange::Unchanged,
        }
    }
}

/// Inputs for [`PolicyUseCase::add_exclusion`].
///
/// Exclusions are sub-state of their parent policy and live on the same
/// event stream (`StreamId::policy(policy_id)`). The use case mints the
/// `exclusion_id` server-side — callers do not supply it — so the
/// generated id flows back through the return value.
#[derive(Debug, Clone)]
pub struct AddExclusionCommand {
    pub policy_id: Uuid,
    pub cve_id: String,
    pub package_pattern: Option<String>,
    pub scope: PolicyScope,
    pub reason: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Inputs for [`PolicyUseCase::remove_exclusion`].
///
/// `policy_id` is required — both as the stream identifier the
/// `ExclusionRemoved` event is appended to and as the target of a
/// defensive parent-linkage check (the projection-port contract
/// already filters by policy, but the use case re-validates so a
/// faulty adapter cannot silently rewrite a peer policy's stream).
#[derive(Debug, Clone)]
pub struct RemoveExclusionCommand {
    pub policy_id: Uuid,
    pub exclusion_id: Uuid,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Self-healing policy-stream mutations (ADR 0060)
// ---------------------------------------------------------------------------

/// How many read-decide-append attempts one policy mutation gets.
///
/// Two: the first stands on the projection the caller read, the second on
/// the projection re-derived from the stream. A third would add nothing —
/// the second attempt's expected version came from the stream itself, so
/// losing it again is a genuine concurrent writer and not something a
/// further re-base can resolve. ADR 0060 requires the bound to be small
/// and explicit rather than a loop.
const POLICY_APPEND_ATTEMPTS: u8 = 2;

/// `jobs.kind` of the async scan-policy re-evaluation pass (ADR 0041).
const POLICY_REEVALUATION_KIND: &str = "policy-reevaluation";

/// `jobs.trigger_source` the re-evaluation enqueue carries. The mutation
/// that triggers it is operator- or gitops-driven, and
/// [`TriggerSource`] has no dedicated literal for the gitops path — that
/// surface is out of scope here.
const REEVALUATION_TRIGGER_SOURCE: &str = TriggerSource::Manual.as_str();

/// What a policy mutation wants, re-decided against a given state
/// (ADR 0060 step (b)).
///
/// The decision is re-made per attempt because the expected version and
/// the batch have to come from the same observation of the stream: a batch
/// built against a version that was then refused describes a change from a
/// state that never existed.
enum PolicyIntent {
    /// The state already says what the caller wanted — nothing to append.
    /// The call succeeds and the projection is still written, which is
    /// what repairs a row that had fallen behind its stream.
    Satisfied,
    /// Append these events against this state's `stream_version`.
    Append(Vec<DomainEvent>),
}

/// A decided-but-not-yet-appended mutation: the state it was decided
/// against and the events it decided on, kept together so the append's
/// expected version and its batch cannot come from different observations.
struct PendingMutation {
    state: ScanPolicyReplay,
    events: Vec<DomainEvent>,
}

/// What a self-healing policy mutation left behind.
struct HealedMutation {
    /// The projection to write: the fold of the appended batch onto the
    /// state it was appended against, or — when the state already
    /// satisfied the intent — that state itself. Writing it is what
    /// repairs a row that had fallen behind.
    projection: ScanPolicyProjection,
    /// The batch that was actually appended — empty when nothing was.
    /// It is the **re-decided** batch, not the caller's first attempt, so
    /// a caller deciding something from what it emitted (the ADR 0041
    /// gate-affecting enqueue) must read it from here.
    events: Vec<DomainEvent>,
    /// `false` when nothing was appended because the state already stated
    /// the intent (ADR 0060's idempotent success).
    appended: bool,
    /// `true` when the caller's projection version was refused and the
    /// projection was re-derived from the stream. Distinguishes the
    /// stale-row repair from the ordinary first-attempt success in logs.
    healed: bool,
}
// ---------------------------------------------------------------------------
// PolicyUseCase
// ---------------------------------------------------------------------------

/// Application use case for the scan-policy lifecycle.
///
/// Composition: the gitops apply pipeline is the
/// only inbound caller — no HTTP route resolves to it.
///
/// `artifacts` and `artifact_lifecycle` are wired in for the
/// post-exclusion-add re-evaluation pass, which extends
/// `add_exclusion` with a best-effort sweep
/// over rejected artifacts whose active scan-policy resolves to the
/// just-modified policy. Apart from that pass, the use case never
/// reads or writes artifact-stream state — `add_exclusion` otherwise
/// only touches the policy stream.
pub struct PolicyUseCase {
    events: Arc<EventStorePublisher>,
    projections: Arc<dyn PolicyProjectionRepository>,
    artifacts: Arc<dyn ArtifactRepository>,
    artifact_lifecycle: Arc<dyn ArtifactLifecyclePort>,
    /// Used by the post-exclusion-add re-evaluation
    /// pass to hydrate the per-finding `findings_blob` from CAS so the
    /// pure-domain helper can do exact CVE-ID matching against the
    /// updated exclusion set. Read-only access — no writes.
    storage: Arc<dyn StoragePort>,
    /// Active curation rules for an artifact's repository, the input to
    /// the **active curation precondition** of the cross-axis release
    /// conjunction (ADR 0041, invariant #6 (c)). The post-exclusion
    /// re-evaluation pass calls `list_for_repo(repo_id)` →
    /// `evaluate_curation(coords, rules)` per candidate and refuses to
    /// release any artifact a currently-active curation rule blocks —
    /// the case the rejection-reason guard alone misses (a *scan*-rejected
    /// artifact is eligible, but a curation rule added *after* the scan
    /// rejection is not re-applied by the retroactive curation pass).
    /// Read-only access — no writes.
    curation_rules: Arc<dyn CurationRuleRepository>,
    /// Repository-key resolution for the
    /// `hort_curation_decisions_total{repository}` label emitted by
    /// `add_exclusion` / `remove_exclusion` on the curator path.
    /// Exclusions with `PolicyScope::Repository(id)` resolve to the
    /// repo key via [`RepositoryAccessUseCase::metric_label`];
    /// `PolicyScope::Global` exclusions (cross-repo finding-exclusion)
    /// emit the `_all` sentinel. The same helper
    /// honours `METRICS_INCLUDE_REPOSITORY_LABEL=false`.
    repository_access: Arc<RepositoryAccessUseCase>,
    /// Job-queue port used to enqueue the async `policy-reevaluation`
    /// worker task off the policy-mutation request path (ADR 0041 Item
    /// 3). Every gate-affecting mutation (`update_policy` gate fields,
    /// `add_exclusion`, `remove_exclusion`, `reactivate_policy`) enqueues
    /// **one** row carrying `{ policy_id, trigger }`; the worker claims it
    /// and runs `run_policy_re_evaluation_pass`. A multi-field
    /// `update_policy` coalesces to a single enqueue, not one per
    /// `PolicyUpdated` event. Best-effort: an enqueue failure is logged
    /// and the mutation still succeeds (fail-safe in the loosen direction;
    /// either direction is recovered by an operator-invoked pass, see
    /// [`Self::enqueue_re_evaluation`]).
    jobs: Arc<dyn JobsRepository>,
    /// Compiled-in format handlers, keyed by format string — the same
    /// registry the scan orchestrator holds, wired from the same
    /// composition-root map.
    ///
    /// Both directions of the re-evaluation pass need the artifact's
    /// [`CompositionRole`](hort_domain::types::CompositionRole), because
    /// it is the role half of ADR 0064 D2's line
    /// and therefore an input to the verdict they recompute
    /// ([`hort_domain::types::Finding::may_condemn_artifact`]). A
    /// *constructor* dependency and not an optional one: the role decides
    /// whether a stored filesystem finding gates the row it was found on,
    /// and only the row's own handler's composite capability can answer
    /// it. A registry a composition root could forget to supply would make
    /// "no handler, therefore *neither*" a release-authority answer this
    /// use case gave itself. The resolution goes through
    /// [`composition_role_of`] so this pass and the scan run cannot answer
    /// differently about one row.
    handlers: HashMap<String, Arc<dyn FormatHandler>>,
    /// The one place a re-entry's quarantine anchor is assembled. The
    /// re-evaluation pass's re-quarantine arm takes a hold, and the
    /// instant that hold begins at is the artifact's own age evidence
    /// (ADR 0054), not the instant this pass happened to run.
    anchor_resolver: Arc<QuarantineAnchorResolver>,
}

impl PolicyUseCase {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        events: Arc<EventStorePublisher>,
        projections: Arc<dyn PolicyProjectionRepository>,
        artifacts: Arc<dyn ArtifactRepository>,
        artifact_lifecycle: Arc<dyn ArtifactLifecyclePort>,
        storage: Arc<dyn StoragePort>,
        repository_access: Arc<RepositoryAccessUseCase>,
        curation_rules: Arc<dyn CurationRuleRepository>,
        jobs: Arc<dyn JobsRepository>,
        handlers: HashMap<String, Arc<dyn FormatHandler>>,
        anchor_resolver: Arc<QuarantineAnchorResolver>,
    ) -> Self {
        Self {
            events,
            projections,
            artifacts,
            artifact_lifecycle,
            storage,
            repository_access,
            curation_rules,
            jobs,
            handlers,
            anchor_resolver,
        }
    }

    /// Enqueue **one** async `policy-reevaluation` worker task for a
    /// gate-affecting policy mutation (ADR 0041 Item 3).
    ///
    /// The job row carries `{ policy_id, trigger }` in `params`; the
    /// worker claims it and runs [`Self::run_policy_re_evaluation_pass`]
    /// off the request path. **Enqueue-once contract:** the caller invokes
    /// this exactly once per mutation — a multi-field `update_policy`
    /// (which emits one `PolicyUpdated` event per changed field) calls it
    /// a single time with the policy-scoped
    /// [`ReEvaluationTrigger::PolicyUpdated`], so the population pass is
    /// not run N times for one logical change.
    ///
    /// **Best-effort.** An enqueue failure is logged and swallowed — the
    /// policy mutation itself already committed and must not be rolled
    /// back for a queue hiccup. Fail-safe in the loosen direction (a
    /// missed loosen leaves artifacts `Rejected` — stuck, not released)
    /// and fail-open in the tighten direction. Either is recovered without
    /// touching the policy by `POST /api/v1/admin/tasks/policy-reevaluation`
    /// with the `policy_id`, which enqueues the same pass under
    /// [`ReEvaluationTrigger::OperatorRequestedPass`]. Re-applying the
    /// policy is not a recovery: an unchanged policy enqueues nothing.
    /// `trigger_source = "manual"` — the mutation is
    /// operator/gitops-driven (no dedicated `jobs.trigger_source`
    /// literal is added; that surface is out of scope for Item 3). No
    /// idempotency key — `policy-reevaluation` is not in
    /// `DESTRUCTIVE_TASK_KINDS` (ADR 0028) and the pass is naturally
    /// verdict-idempotent, so a duplicate enqueue at worst re-runs an
    /// all-no-ops pass.
    async fn enqueue_re_evaluation(&self, policy_id: Uuid, trigger: ReEvaluationTrigger) {
        let params = serde_json::json!({
            "policy_id": policy_id,
            "trigger": trigger,
        });
        match self
            .jobs
            .enqueue_task(
                POLICY_REEVALUATION_KIND,
                &params,
                None, // system/gitops-driven; no operator actor on the row
                queue_priority(POLICY_REEVALUATION_KIND, REEVALUATION_TRIGGER_SOURCE),
                REEVALUATION_TRIGGER_SOURCE,
                None, // non-destructive kind → no DB-side idempotency key
            )
            .await
        {
            Ok(outcome) => {
                tracing::info!(
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    outcome = ?outcome,
                    "enqueued policy re-evaluation pass (ADR 0041)",
                );
            }
            Err(e) => {
                // Alertable signal: the pass never ran. The completion
                // metrics (`hort_policy_reevaluation_*`) only fire at pass
                // end, so a swallowed enqueue is otherwise invisible — for a
                // TIGHTEN this leaves the now-non-compliant population
                // downloadable with no other signal. Increment, then keep
                // swallowing (the mutation already committed).
                increment_policy_reevaluation_enqueue_failed();
                tracing::warn!(
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "policy re-evaluation enqueue failed after the policy mutation \
                     committed; the pass did not run (fail-safe for a loosen, fail-open for \
                     a tighten). Recover it with POST \
                     /api/v1/admin/tasks/policy-reevaluation and this policy_id; re-applying \
                     an unchanged policy enqueues nothing",
                );
            }
        }
    }

    /// Write the projection a mutation produced.
    ///
    /// A failure here is the defect this use case's repair exists for, and
    /// the log says so: the row is left behind its stream, and the next
    /// mutation re-derives it rather than refusing forever on the stale
    /// version. One helper rather than a copy per site so the five
    /// mutations cannot describe the same failure five ways.
    ///
    /// **No non-negativity check belongs here**, even though the row this
    /// funnel sends is exactly what the column's `CHECK` refuses. This
    /// runs after the append: a refusal here would *describe* a split
    /// brain — the stream states the mutation, the row does not — rather
    /// than prevent one, which is strictly less useful than the SQLSTATE
    /// 23514 it would replace. The obligation is therefore upstream of
    /// this function, in the entry point that appended: every one of them
    /// asks [`require_nonnegative_quarantine_duration`] before any
    /// append, and `tests/policy_writes_check_the_window.rs` holds that
    /// for the next writer rather than this doc comment.
    async fn write_projection(
        &self,
        policy_id: Uuid,
        projection: &ScanPolicyProjection,
    ) -> AppResult<()> {
        self.projections.upsert(projection).await.map_err(|e| {
            tracing::error!(
                policy_id = %policy_id,
                error = %e,
                "policy projection upsert failed after a successful event append \
                 — the projection is behind its stream; the next mutation \
                 re-derives it from the stream",
            );
            AppError::from(e)
        })
    }

    /// Re-derive a policy's projection from its own event stream.
    ///
    /// The repair half of the append-then-upsert trade-off: the stream is
    /// the source of truth (ADR 0002), so a projection that disagrees with
    /// it is simply wrong and the stream's own answer replaces it. No
    /// attempt is made to work out *why* they disagreed — a failed upsert
    /// and a concurrent writer leave the same evidence, and the correct
    /// response to both is the same.
    ///
    /// The read is unbounded (`u64::MAX`): a policy stream has no event
    /// cap, and a budget that truncated it would hand back a projection
    /// derived from the oldest N events while looking exactly like one
    /// derived from the whole stream.
    ///
    /// **Fail-closed.** A read failure or a stream the fold refuses
    /// propagates: the caller writes nothing rather than repairing a row
    /// to a state the stream does not support.
    async fn rebase_policy_from_stream(&self, policy_id: Uuid) -> AppResult<ScanPolicyReplay> {
        let stream_id = StreamId::policy(policy_id);
        let events = self
            .events
            .read_stream(&stream_id, ReadFrom::Start, u64::MAX)
            .await?;
        Ok(fold_scan_policy(&events)?)
    }

    /// Append one batch to a policy stream, repairing a stale projection
    /// version on the way (ADR 0060's read-decide-append contract).
    ///
    /// `decide` is the mutation's intent, expressed against whatever state
    /// the current attempt stands on. It runs on **every** attempt — on the
    /// first against `base` (what the caller read), on the second against
    /// the stream-derived replay — so the batch that is finally appended is
    /// always the one the decision function produced for the version it was
    /// appended at. The intent is a pure function of state here because the
    /// fold is pure: re-deciding costs one stream read, not a second pass
    /// over the ports.
    ///
    /// Returning [`PolicyIntent::Satisfied`] from a re-decide is ADR 0060
    /// step (b): the stream already states what the caller wanted, so
    /// nothing is appended and the call succeeds — writing the returned
    /// projection still repairs the row.
    ///
    /// A `Conflict` that survives the re-base is a genuine concurrent
    /// writer. It is logged as that and surfaces as
    /// [`DomainError::Contended`] — retryable-busy, which ADR 0060 (d)
    /// mandates and which the HTTP edge already answers with 503 +
    /// `Retry-After`. Only the attempt-limit is spent on conflicts; every
    /// other error propagates unretried.
    async fn mutate_policy_stream(
        &self,
        policy_id: Uuid,
        base: &ScanPolicyReplay,
        actor: &Actor,
        decide: impl Fn(&ScanPolicyReplay) -> AppResult<PolicyIntent>,
    ) -> AppResult<HealedMutation> {
        // Shared references, so the per-attempt future can capture them by
        // copy: `append_with_conflict_retry` takes an `FnMut` and calls it
        // once per attempt, so the future it returns must own what it
        // touches and a `&_` is the only thing it can own twice.
        let stream_id = &StreamId::policy(policy_id);
        let decide = &decide;
        append_with_conflict_retry(POLICY_APPEND_ATTEMPTS, |attempt| async move {
            // Attempt 1 stands on what the caller read. Every later
            // attempt re-derives the projection from the stream first —
            // that re-derivation IS the repair, and it is also the only
            // thing that can change the expected version the append is
            // refused on.
            let healed = attempt > 1;
            let state = if healed {
                let state = self.rebase_policy_from_stream(policy_id).await?;
                tracing::info!(
                    policy_id = %policy_id,
                    projection_version = base.policy.stream_version,
                    stream_version = state.policy.stream_version,
                    "policy projection re-derived from its event stream after an \
                     expected-version refusal; retrying the mutation against the \
                     stream's state",
                );
                state
            } else {
                base.clone()
            };

            let mut pending = match decide(&state)? {
                PolicyIntent::Satisfied => {
                    return Ok(ConflictCycleOutcome::Satisfied(HealedMutation {
                        projection: state.policy,
                        events: Vec::new(),
                        appended: false,
                        healed,
                    }));
                }
                PolicyIntent::Append(events) => PendingMutation { state, events },
            };

            let batch: Vec<EventToAppend> = pending
                .events
                .iter()
                .cloned()
                .map(EventToAppend::new)
                .collect();
            let result = match self
                .events
                .append(AppendEvents {
                    stream_id: stream_id.clone(),
                    expected_version: ExpectedVersion::Exact(pending.state.policy.stream_version),
                    events: batch,
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: actor.clone(),
                })
                .await
            {
                Ok(result) => result,
                Err(DomainError::Conflict(msg)) if healed => {
                    // The expected version came from the stream itself a
                    // moment ago, so this is not a stale row: somebody else
                    // appended in between. "Concurrent modification" names
                    // only this case.
                    tracing::warn!(
                        policy_id = %policy_id,
                        expected = pending.state.policy.stream_version,
                        conflict_message = %msg,
                        "concurrent policy modification rejected",
                    );
                    return Ok(ConflictCycleOutcome::Retry);
                }
                Err(DomainError::Conflict(msg)) => {
                    // The projection's version was refused. It is either
                    // behind its stream (a failed upsert) or someone else
                    // wrote; the next attempt re-derives from the stream
                    // and finds out by succeeding or not.
                    tracing::warn!(
                        policy_id = %policy_id,
                        expected = pending.state.policy.stream_version,
                        conflict_message = %msg,
                        "policy projection version refused by the event store — \
                         re-deriving the projection from its stream",
                    );
                    return Ok(ConflictCycleOutcome::Retry);
                }
                Err(other) => return Err(other.into()),
            };

            // The projection to write is the fold of the batch that just
            // landed — the same mapping that reads the stream back, so the
            // row cannot drift from the events that produced it.
            apply_policy_batch(
                &mut pending.state,
                &pending.events,
                actor,
                Utc::now(),
                result.stream_position,
            )?;
            Ok(ConflictCycleOutcome::Satisfied(HealedMutation {
                projection: pending.state.policy,
                events: pending.events,
                appended: true,
                healed,
            }))
        })
        .await
    }
    /// Create a new scan policy.
    ///
    /// Mints a fresh `policy_id`, emits one `PolicyCreated` event with
    /// `expected_version: NoStream`, and synchronously upserts the
    /// resulting projection.
    ///
    /// Fails with [`DomainError::Conflict`] if a non-archived policy
    /// already exists with the same name (the projection has a partial
    /// unique index on `name` for `archived = false` rows — migration
    /// 095). The check is performed before the append so a duplicate
    /// name cannot waste an event-stream position.
    ///
    /// Fails with [`DomainError::Validation`] if the command's
    /// quarantine window is negative
    /// ([`require_nonnegative_quarantine_duration`]) — also before the
    /// append, so a refused create leaves no stream behind.
    ///
    /// # Why this one does not self-heal
    ///
    /// Every other mutation here re-derives the projection from the
    /// stream when its expected version is refused. This one cannot, and
    /// does not need to: the append is `ExpectedVersion::NoStream` against
    /// a `policy_id` minted one statement earlier, so a `Conflict` means a
    /// stream already exists at a fresh v4 UUID — an identity collision,
    /// not a projection one version behind. There is no projection at all
    /// yet to re-base onto.
    ///
    /// The failure mode this path *does* have is the mirror image and is
    /// not a deadlock: if the append commits and the upsert then fails,
    /// there is no row, so the next apply's name lookup misses, takes this
    /// branch again, mints a *new* `policy_id` and succeeds — leaving the
    /// first stream orphaned. Reclaiming an orphan stream needs a
    /// name-to-stream index that does not exist; an operator rebuild
    /// command is the right home for it.
    #[tracing::instrument(skip(self, cmd))]
    pub async fn create_policy(&self, cmd: CreatePolicyCommand, actor: Actor) -> AppResult<Uuid> {
        // Pre-check duplicate name. The projection has a partial unique
        // index on (name) WHERE archived = false (`005_policy.sql`) so
        // racing creates would still be rejected by the DB — but doing
        // the read first means we don't burn a stream position on a
        // request that was always going to fail.
        if let Some(existing) = self.projections.find_by_name(&cmd.name).await? {
            tracing::info!(
                policy_id = %existing.policy_id,
                name = %cmd.name,
                "create_policy rejected: name already in use",
            );
            return Err(DomainError::Conflict(format!(
                "policy with name '{}' already exists",
                cmd.name
            ))
            .into());
        }

        let policy_id = Uuid::new_v4();
        let stream_id = StreamId::policy(policy_id);
        let correlation_id = Uuid::new_v4();
        let now = Utc::now();

        // The projection is built first and the event's `config_snapshot`
        // is derived from it, rather than the two being spelled out side
        // by side: `policy_config_snapshot` is the fold's own encoder, so
        // what the event records and what the row holds cannot disagree,
        // and a later fold of this stream reproduces this exact row.
        let mut projection = ScanPolicyProjection {
            policy_id,
            name: cmd.name,
            scope: cmd.scope,
            severity_threshold: cmd.severity_threshold,
            quarantine_duration_secs: cmd.quarantine_duration_secs,
            require_approval: cmd.require_approval,
            provenance_mode: cmd.provenance_mode,
            provenance_backends: cmd.provenance_backends,
            provenance_identities: cmd.provenance_identities,
            max_artifact_age_secs: cmd.max_artifact_age_secs,
            license_policy: cmd.license_policy,
            archived: false,
            scan_backends: cmd.scan_backends,
            rescan_interval_hours: cmd.rescan_interval_hours,
            negligible_action: cmd.negligible_action,
            enforcement: cmd.enforcement,
            stream_version: 0,
            created_at: now,
            updated_at: now,
        };

        require_nonnegative_quarantine_duration(&projection, NONNEGATIVE_WINDOW_WRITE_REMEDY)?;

        let event = PolicyCreated {
            policy_id,
            name: projection.name.clone(),
            scope: projection.scope.clone(),
            config_snapshot: policy_config_snapshot(&projection),
        };

        let result = self
            .events
            .append(AppendEvents {
                stream_id,
                expected_version: ExpectedVersion::NoStream,
                events: vec![EventToAppend::new(DomainEvent::PolicyCreated(event))],
                correlation_id,
                causation_id: None,
                actor,
            })
            .await?;

        projection.stream_version = result.stream_position;

        if let Err(e) = self.projections.upsert(&projection).await {
            tracing::error!(
                policy_id = %policy_id,
                error = %e,
                "policy projection upsert failed after successful event append \
                 — no projection row exists for this stream; the next apply of \
                 this name mints a fresh policy_id and orphans this stream",
            );
            return Err(e.into());
        }

        tracing::info!(
            policy_id = %policy_id,
            event_type = "PolicyCreated",
            "policy created",
        );

        Ok(policy_id)
    }

    /// Apply a partial update to an existing policy.
    ///
    /// Reads the projection, builds the state the command asks for,
    /// diffs it field-by-field against the current state, emits one
    /// `PolicyUpdated` event per actually-changed field in a single
    /// atomic append batch, then writes the projection **folded from
    /// those same events**.
    ///
    /// - Same-value updates yield zero events (idempotent — no append,
    ///   no upsert, returns `Ok(())`).
    /// - A refused `ExpectedVersion::Exact` re-derives the projection
    ///   from the stream, re-diffs against it and appends once more; a
    ///   second refusal is a concurrent writer and surfaces as
    ///   [`DomainError::Contended`].
    /// - A re-base that finds the stream already stating the update
    ///   appends nothing and repairs the row — and enqueues the ADR 0041
    ///   re-evaluation pass when the row it replaced was behind on a
    ///   gate-affecting field, because the append that landed may have
    ///   come from a call that failed its projection write and so never
    ///   reached its own enqueue.
    /// - Updating an archived policy is rejected as
    ///   [`DomainError::Validation`] — re-checked against the
    ///   stream-derived state too, so a policy archived concurrently is
    ///   not updated on the retry.
    /// - A negative quarantine window in the state the command asks for
    ///   is rejected as [`DomainError::Validation`]
    ///   ([`require_nonnegative_quarantine_duration`]), re-checked on the
    ///   re-base for the same reason, and ahead of the same-value
    ///   short-circuit: the column refuses that row whether or not this
    ///   command is what made it negative.
    #[tracing::instrument(skip(self, cmd))]
    pub async fn update_policy(&self, cmd: UpdatePolicyCommand, actor: Actor) -> AppResult<()> {
        let policy_id = cmd.policy_id;
        let projection = self
            .projections
            .find_by_id(policy_id)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                entity: "ScanPolicy",
                id: policy_id.to_string(),
            })?;

        if projection.archived {
            tracing::info!(
                policy_id = %policy_id,
                name = %projection.name,
                "update_policy rejected: policy is archived",
            );
            return Err(DomainError::Validation(format!(
                "policy '{}' is archived",
                projection.name
            ))
            .into());
        }

        let base = ScanPolicyReplay {
            policy: projection,
            // Exclusions are irrelevant to a field update and are not
            // read; the re-base reads the real set when it runs.
            exclusions: Vec::new(),
        };

        // The decision, as a pure function of state: build what the
        // command asks for, diff it against what is there. Re-run
        // verbatim against the stream-derived state on a refused version,
        // so the batch and the expected version always describe the same
        // observation.
        let decide = |state: &ScanPolicyReplay| -> AppResult<PolicyIntent> {
            if state.policy.archived {
                return Err(DomainError::Validation(format!(
                    "policy '{}' is archived",
                    state.policy.name
                ))
                .into());
            }
            let desired = desired_projection(&cmd, &state.policy);
            require_nonnegative_quarantine_duration(&desired, NONNEGATIVE_WINDOW_WRITE_REMEDY)?;
            let updates = diff_policy_fields(policy_id, &state.policy, &desired);
            if updates.is_empty() {
                return Ok(PolicyIntent::Satisfied);
            }
            Ok(PolicyIntent::Append(
                updates
                    .into_iter()
                    .map(DomainEvent::PolicyUpdated)
                    .collect(),
            ))
        };

        // Short-circuit the idempotent case before any append: a
        // same-value update writes nothing at all, as it always has.
        if matches!(decide(&base)?, PolicyIntent::Satisfied) {
            tracing::debug!(
                policy_id = %policy_id,
                "update_policy: no field changes — skipping append",
            );
            return Ok(());
        }

        let outcome = self
            .mutate_policy_stream(policy_id, &base, &actor, decide)
            .await?;

        // ADR 0041 Item 3: a gate-affecting field change (severity
        // threshold / license-policy classes / negligible_action /
        // enforcement) drives ONE async re-evaluation pass over the
        // policy's population, even when several gate fields changed in
        // this single `update_policy` — `update_policy` emits one
        // `PolicyUpdated` per changed field, so coalescing to a single
        // enqueue is the enqueue-once-per-mutation contract (not one pass
        // per field). Read off the batch that actually landed: a re-based
        // retry re-diffs against the stream and may emit a different set.
        let gate_field_changed = outcome.events.iter().any(|e| {
            matches!(
                e,
                DomainEvent::PolicyUpdated(u) if u.field.is_gate_affecting()
            )
        });
        let event_count = outcome.events.len();

        self.write_projection(policy_id, &outcome.projection)
            .await?;

        // Is a re-evaluation pass owed? The appended path and the repair
        // path are two readings of that one question, and exactly one of
        // them applies per call.
        let re_evaluation_owed = if outcome.appended {
            tracing::info!(
                policy_id = %policy_id,
                event_count,
                healed = outcome.healed,
                "policy updated",
            );
            // This call's own batch. A name/scope/timer-only update emits
            // events but owes nothing — those fields do not change a
            // stored-findings verdict (see
            // `PolicyField::is_gate_affecting`).
            gate_field_changed
        } else {
            // A re-base found the stream already states the update, so
            // the row was behind its stream and has just been repaired.
            // `outcome.events` is empty here, but the question is not
            // whether THIS call appended something gate-affecting — it is
            // whether the append that did happen ever had its pass
            // scheduled. It may well not have: the append and the enqueue
            // are not atomic and the projection write sits between them,
            // so an earlier call whose write failed returned at that
            // write, one statement short of its enqueue. Nothing else
            // recovers it — the repaired row no longer diffs, so no later
            // gitops apply re-appends, and there is no sweep over policy
            // streams. This is the only code positioned to notice.
            //
            // So ask the two rows instead: the stale projection the caller
            // read against the one re-derived from the stream, through the
            // same differ `decide` uses, so there is one rule for what
            // counts as gate-affecting. A difference on a gate field is
            // exactly "enforcement has been running on a stale gate", and
            // `!appended` guarantees at least one field differs — the one
            // the command asked for, which the stream already states and
            // the row did not.
            //
            // This can schedule a second pass for an append that already
            // had one (the repairing call cannot tell a failed write from
            // a concurrent writer, and must not try — see
            // `rebase_policy_from_stream`). That is safe: the pass is
            // verdict-idempotent, re-deriving each verdict from the same
            // stored findings and appending nothing where the verdict is
            // unchanged, which is also why `policy-reevaluation` is
            // requeued on lease expiry. A second walk costs one pass over
            // the population, off the request path.
            let behind_on_gate_field =
                diff_policy_fields(policy_id, &base.policy, &outcome.projection)
                    .iter()
                    .any(|u| u.field.is_gate_affecting());
            tracing::info!(
                policy_id = %policy_id,
                behind_on_gate_field,
                "update_policy: the stream already states this update; the stale \
                 projection has been re-derived from it",
            );
            behind_on_gate_field
        };

        if re_evaluation_owed {
            self.enqueue_re_evaluation(policy_id, ReEvaluationTrigger::PolicyUpdated { policy_id })
                .await;
        }

        Ok(())
    }

    /// Archive an existing policy.
    ///
    /// Emits one `PolicyArchived` event on the policy stream and marks
    /// the projection `archived = true`. Re-archival of an
    /// already-archived policy is rejected as
    /// [`DomainError::Validation`] — gitops apply absorbs the rejection
    /// at the diff layer (an archived policy is never re-emitted).
    ///
    /// A refused expected version re-derives the projection from the
    /// stream and retries once. If the stream turns out to already say
    /// archived, the intent is satisfied: the call succeeds and the stale
    /// row is repaired rather than being answered with a `Validation`
    /// error about a state the caller could not have seen.
    ///
    /// A projection carrying a negative quarantine window is refused as
    /// [`DomainError::Validation`]
    /// ([`require_nonnegative_quarantine_duration`]) before the append,
    /// naming the field, the value and the way out. Unlike the write
    /// path this call has no duration of its own to converge the row
    /// with, and the value is deliberately left alone rather than
    /// zeroed: see [`NONNEGATIVE_WINDOW_ARCHIVE_REMEDY`].
    #[tracing::instrument(skip(self))]
    pub async fn archive_policy(&self, policy_id: Uuid, actor: Actor) -> AppResult<()> {
        let projection = self
            .projections
            .find_by_id(policy_id)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                entity: "ScanPolicy",
                id: policy_id.to_string(),
            })?;

        if projection.archived {
            tracing::info!(
                policy_id = %policy_id,
                name = %projection.name,
                "archive_policy rejected: already archived",
            );
            return Err(DomainError::Validation(format!(
                "policy '{}' is already archived",
                projection.name
            ))
            .into());
        }

        // Ahead of `mutate_policy_stream`, so a refusal appends no
        // `PolicyArchived` and leaves the row exactly as it stands.
        //
        // This is the one asker with nothing to converge the value
        // with: the write path's refusal is paired with a command that
        // sets the field, while archival carries no duration at all and
        // writes the projection back as it was read. So a stored
        // negative window — only reachable in a row written before the
        // column's `NOT VALID` CHECK — would reach that CHECK on the
        // upsert and come back as SQLSTATE 23514 naming a constraint,
        // through the gitops apply that is this method's only caller,
        // failing a whole `ScanPolicy` apply pass. Asked here it names
        // the field, the value and the two applies that fix it.
        //
        // Deliberately *not* converged to zero here: that would change
        // what a seed import's backdated anchor, the boot posture
        // summary and every rendered deadline do with this policy, and
        // `PolicyArchived` is not authorship for a duration change.
        require_nonnegative_quarantine_duration(&projection, NONNEGATIVE_WINDOW_ARCHIVE_REMEDY)?;

        let base = ScanPolicyReplay {
            policy: projection,
            exclusions: Vec::new(),
        };

        let outcome = self
            .mutate_policy_stream(policy_id, &base, &actor, |state| {
                if state.policy.archived {
                    return Ok(PolicyIntent::Satisfied);
                }
                Ok(PolicyIntent::Append(vec![DomainEvent::PolicyArchived(
                    PolicyArchived { policy_id },
                )]))
            })
            .await?;

        self.write_projection(policy_id, &outcome.projection)
            .await?;

        tracing::info!(
            policy_id = %policy_id,
            event_type = "PolicyArchived",
            appended = outcome.appended,
            healed = outcome.healed,
            "policy archived",
        );

        Ok(())
    }

    /// Reactivate an archived policy.
    ///
    /// Emits one `PolicyReactivated` event on the policy stream and
    /// flips the projection's `archived` field back to `false`. The
    /// `policy_id` and event-stream history are preserved — gitops
    /// re-declaration of an archived YAML keeps audit continuity
    /// rather than minting a fresh stream.
    ///
    /// Validation:
    /// - Non-existent policy → [`DomainError::NotFound`].
    /// - Already-active policy → [`DomainError::Validation`] (the
    ///   gitops apply pipeline's caller picks the reactivation branch
    ///   only when `archived = true`, so calling this on an active row
    ///   indicates a bug in the pipeline; rejecting here surfaces it
    ///   loudly rather than silently no-op'ing). As with
    ///   [`Self::archive_policy`], a stream that *already* says active is
    ///   an idempotent success rather than that rejection — the caller
    ///   read an archived row and cannot be blamed for a state only the
    ///   stream knew.
    /// - A projection carrying a negative quarantine window →
    ///   [`DomainError::Validation`]
    ///   ([`require_nonnegative_quarantine_duration`]) before the append.
    ///   This is the one asker with no way out to offer, and the message
    ///   says that rather than naming a route:
    ///   [`NONNEGATIVE_WINDOW_REACTIVATE_REMEDY`].
    #[tracing::instrument(skip(self))]
    pub async fn reactivate_policy(&self, policy_id: Uuid, actor: Actor) -> AppResult<()> {
        let projection = self
            .projections
            .find_by_id(policy_id)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                entity: "ScanPolicy",
                id: policy_id.to_string(),
            })?;

        if !projection.archived {
            tracing::info!(
                policy_id = %policy_id,
                name = %projection.name,
                "reactivate_policy rejected: policy is already active",
            );
            return Err(DomainError::Validation(format!(
                "policy '{}' is already active",
                projection.name
            ))
            .into());
        }

        // Ahead of `mutate_policy_stream`, so a refusal appends no
        // `PolicyReactivated` and leaves the row exactly as it stands —
        // and here that is the difference between a recoverable refusal
        // and a state nothing converges. Past the append the stream says
        // active while the row still says archived, and every retry
        // re-reads that archived row, re-bases onto the stream, finds the
        // intent already satisfied and fails the identical upsert: the
        // only other write paths into this policy (`update_policy`,
        // `archive_policy`) refuse an archived row first, so nothing else
        // can move it either.
        //
        // The tail here is the one that names no route, because there is
        // none to name — `NONNEGATIVE_WINDOW_REACTIVATE_REMEDY` carries
        // the ordering trap instead.
        require_nonnegative_quarantine_duration(&projection, NONNEGATIVE_WINDOW_REACTIVATE_REMEDY)?;

        let base = ScanPolicyReplay {
            policy: projection,
            exclusions: Vec::new(),
        };

        let outcome = self
            .mutate_policy_stream(policy_id, &base, &actor, |state| {
                if !state.policy.archived {
                    return Ok(PolicyIntent::Satisfied);
                }
                Ok(PolicyIntent::Append(vec![DomainEvent::PolicyReactivated(
                    PolicyReactivated { policy_id },
                )]))
            })
            .await?;

        self.write_projection(policy_id, &outcome.projection)
            .await?;

        tracing::info!(
            policy_id = %policy_id,
            event_type = "PolicyReactivated",
            appended = outcome.appended,
            healed = outcome.healed,
            "policy reactivated",
        );

        // Reactivation re-arms a previously-archived policy's gate over
        // its in-scope population, so re-evaluate both directions (ADR
        // 0041 §Triggers-and-scope lists `reactivate_policy`). The
        // population may have shifted under whatever default policy
        // applied while this one was archived; the pass reconciles it.
        self.enqueue_re_evaluation(policy_id, ReEvaluationTrigger::PolicyUpdated { policy_id })
            .await;

        Ok(())
    }
    /// Attach a new exclusion to an existing policy.
    ///
    /// Mints a fresh `exclusion_id`, appends one
    /// [`ExclusionAdded`](hort_domain::events::ExclusionAdded) event to
    /// the parent policy stream with
    /// [`ExpectedVersion::Exact`]`(parent.stream_version)`, then
    /// upserts both the new exclusion projection AND the parent
    /// projection (whose `stream_version` advances because of the
    /// append).
    ///
    /// Validation:
    /// - A `PolicyScope::Repository` scope →
    ///   [`DomainError::Validation`], before the policy projection is
    ///   read (the curation-metric repo label is resolved first, so the
    ///   counter names the repository the refused request asked for).
    ///   The finding filter never reads the scope
    ///   ([`hort_domain::policy::SCOPE_NOT_ENFORCED`]), so accepting
    ///   one would store a waiver that looks narrowed and acts
    ///   widened. Refused here rather than only in the gitops linter
    ///   because the HTTP write surface reaches this method directly.
    /// - Non-existent parent → [`DomainError::Validation`] (NOT
    ///   `NotFound` — exclusion management is a sub-operation of the
    ///   parent policy, and the gitops-apply caller treats both
    ///   absence and archival as the same "policy is not editable"
    ///   class of failure).
    /// - Archived parent → [`DomainError::Validation`].
    /// - A parent carrying a negative quarantine window →
    ///   [`DomainError::Validation`]
    ///   ([`require_nonnegative_quarantine_duration`]) before the append.
    ///   Writing an exclusion re-writes the parent row, so the parent's
    ///   own stored value has to be writable for this call to complete;
    ///   the way out is one ordinary policy apply
    ///   ([`NONNEGATIVE_WINDOW_EXCLUSION_REMEDY`]).
    /// - Stale `ExpectedVersion::Exact` → [`DomainError::Conflict`].
    #[tracing::instrument(skip(self, cmd))]
    pub async fn add_exclusion(&self, cmd: AddExclusionCommand, actor: Actor) -> AppResult<Uuid> {
        let policy_id = cmd.policy_id;
        // Resolve the curation-metric repo label once
        // per call. `PolicyScope::Repository(id)` → repo key (via the
        // existing access port — honours the cardinality knob and the
        // `unknown` sentinel on lookup failure). `PolicyScope::Global`
        // (cross-repo finding-exclusion) → `_all`.
        let repo_label_owned = match &cmd.scope {
            PolicyScope::Repository(repo_id) => {
                Some(self.repository_access.metric_label(*repo_id).await)
            }
            PolicyScope::Global => None,
        };
        let repo_label_ref = repo_label_owned.as_deref();

        // A repository scope is refused here, at the application-layer
        // write seam every inbound writer passes through, and not only on
        // the declared path: the HTTP write surface reaches this method
        // directly, outside the desired-tree lint, so a gitops linter row
        // alone would close the declared path and leave the API path open.
        // See `hort_domain::policy::SCOPE_NOT_ENFORCED` for why the scope
        // cannot be honoured.
        //
        // The refusal is on the *add* only — no writer carries a
        // removal-side half, by design. The two directions are not
        // symmetric: storing such a scope records an assurance nothing
        // honours, removing the row withdraws it. A removal only ever
        // stops suppressing a finding, so there is no fail-closed
        // reading under which refusing it is the safe choice; refusing
        // it would instead make a row stored before this rule existed
        // unremovable, while it went on clearing its CVE everywhere.
        // `remove_exclusion` must also stay able to drain such a row
        // for the gitops applier, which emits `ExclusionRemoved` from a
        // write-capable stage: refusing there would turn dropping the
        // envelope into a post-write apply failure, the partial-apply
        // defect the pre-write validation pass exists to prevent.
        if let PolicyScope::Repository(repo_id) = &cmd.scope {
            tracing::info!(
                policy_id = %policy_id,
                repository_id = %repo_id,
                "add_exclusion rejected: repository-scoped exclusions are not enforced",
            );
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Invalid,
            );
            return Err(DomainError::Validation(format!(
                "{rationale}. Re-issue the exclusion with a global scope if clearing \
                 this CVE everywhere the policy governs is what was meant, or drop \
                 it until per-repository scoping is implemented. (policy: \
                 {policy_id}, requested repository scope: {repo_id})",
                rationale = hort_domain::policy::SCOPE_NOT_ENFORCED,
            ))
            .into());
        }

        let Some(parent) = self.projections.find_by_id(policy_id).await? else {
            tracing::info!(
                policy_id = %policy_id,
                "add_exclusion rejected: policy does not exist",
            );
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Invalid,
            );
            return Err(
                DomainError::Validation(format!("policy {policy_id} does not exist")).into(),
            );
        };

        if parent.archived {
            tracing::info!(
                policy_id = %policy_id,
                name = %parent.name,
                "add_exclusion rejected: policy is archived",
            );
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Invalid,
            );
            return Err(
                DomainError::Validation(format!("policy '{}' is archived", parent.name)).into(),
            );
        }

        // Ahead of `mutate_policy_stream`, so a refusal appends no
        // `ExclusionAdded`, writes no exclusion row and leaves the policy
        // row untouched. The refusal is about the PARENT's stored window
        // rather than anything the command carries: an upsert of the
        // parent projection sends every column, so a legacy negative
        // value this call never touches is still in the row that reaches
        // the column's `CHECK`.
        //
        // Past the append the exclusion already suppresses its CVE, only
        // the parent row's upsert fails, and the method returns before
        // the loosen re-evaluation at its tail — so the artifacts the new
        // exclusion should release stay held with no pass queued to
        // release them, and the caller is told a constraint name.
        if let Err(e) =
            require_nonnegative_quarantine_duration(&parent, NONNEGATIVE_WINDOW_EXCLUSION_REMEDY)
        {
            tracing::info!(
                policy_id = %policy_id,
                name = %parent.name,
                "add_exclusion rejected: the policy's stored quarantine window is negative",
            );
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Invalid,
            );
            return Err(e);
        }

        let exclusion_id = Uuid::new_v4();

        let event = ExclusionAdded {
            policy_id,
            exclusion_id,
            cve_id: cmd.cve_id.clone(),
            package_pattern: cmd.package_pattern.clone(),
            scope: cmd.scope.clone(),
            reason: cmd.reason.clone(),
            expires_at: cmd.expires_at,
        };

        // The row to insert comes from the fold's own
        // `ExclusionAdded -> ExclusionProjection` mapping, so what is
        // written here and what a later fold of this stream derives are
        // the same value. `added_by_actor_id` is envelope-sourced inside
        // it: the payload carries no actor field, and non-api envelopes
        // (system / timer / gitops) leave the column NULL.
        let new_exclusion = exclusion_projection(&event, &actor);

        // An exclusion event changes no policy *field*, but it takes a
        // stream position, so the parent projection's `stream_version`
        // moves with it — which makes this method both a producer and a
        // victim of a stale version, and is why it self-heals like the
        // field mutations do.
        let base = ScanPolicyReplay {
            policy: parent,
            // Not read on this path: a freshly minted `exclusion_id`
            // cannot already be on the stream, so the intent is never
            // already-satisfied and the set is not consulted.
            exclusions: Vec::new(),
        };

        let outcome = match self
            .mutate_policy_stream(policy_id, &base, &actor, |state| {
                if state.policy.archived {
                    return Err(DomainError::Validation(format!(
                        "policy '{}' is archived",
                        state.policy.name
                    ))
                    .into());
                }
                Ok(PolicyIntent::Append(vec![DomainEvent::ExclusionAdded(
                    event.clone(),
                )]))
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                emit_curation_decision(
                    CurationDecisionLabel::ExcludeFinding,
                    repo_label_ref,
                    curation_result_for(&e),
                );
                return Err(e);
            }
        };

        if let Err(e) = self.projections.upsert_exclusion(&new_exclusion).await {
            tracing::error!(
                policy_id = %policy_id,
                exclusion_id = %exclusion_id,
                error = %e,
                "exclusion projection upsert failed after successful event append \
                 — the exclusion row is missing; the stream still states it",
            );
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Error,
            );
            return Err(e.into());
        }

        if let Err(e) = self.write_projection(policy_id, &outcome.projection).await {
            emit_curation_decision(
                CurationDecisionLabel::ExcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Error,
            );
            return Err(e);
        }

        tracing::info!(
            policy_id = %policy_id,
            exclusion_id = %exclusion_id,
            event_type = "ExclusionAdded",
            healed = outcome.healed,
            "exclusion added",
        );
        emit_curation_decision(
            CurationDecisionLabel::ExcludeFinding,
            repo_label_ref,
            CurationDecisionResult::Ok,
        );

        // Re-evaluation is now async (ADR 0041 Item 3): adding an
        // exclusion is a loosen, so enqueue ONE `policy-reevaluation`
        // pass off the request path rather than running the bounded sweep
        // inline. The generalised pass (`run_policy_re_evaluation_pass`)
        // walks the full in-scope population with no 10k truncate — the
        // fail-open ceiling the inline post-exclusion sweep carried in the
        // tighten direction is gone. The trigger carries the just-added
        // `exclusion_id` so the audit names the driving change
        // (invariant #3); the worker re-reads the bumped projection +
        // exclusion set, so no policy snapshot is threaded into the task.
        self.enqueue_re_evaluation(
            policy_id,
            ReEvaluationTrigger::ExclusionAdded { exclusion_id },
        )
        .await;

        Ok(exclusion_id)
    }

    /// Generalised both-directions re-evaluation pass over the **whole**
    /// in-scope population of a policy (ADR 0041 §3). Run async off the
    /// policy-mutation request path: every gate-affecting mutation
    /// (`update_policy` gate fields, `add_exclusion`, `remove_exclusion`,
    /// `reactivate_policy`) enqueues ONE `policy-reevaluation` worker task
    /// (`Self::enqueue_re_evaluation`); the worker's
    /// [`PolicyReEvaluationHandler`](crate::task_handlers::PolicyReEvaluationHandler)
    /// claims the row and dispatches here.
    ///
    /// Runs both directions against the policy's currently-stored
    /// projection + exclusions:
    ///
    /// - **Loosen** — every `Rejected` artifact whose active scan-policy
    ///   resolves to `policy_id` ([`ArtifactRepository::list_rejected_for_policy`]):
    ///   re-derive the verdict over stored findings under the bumped policy,
    ///   and (subject to ADR 0041 invariant #6's cross-axis conjunction)
    ///   transition `Released` / re-`Quarantined` / hold
    ///   ([`Self::re_evaluate_one_rejected`]).
    /// - **Tighten** — every active (`Released` / `Quarantined`) scanned
    ///   artifact ([`ArtifactRepository::list_active_for_policy`]):
    ///   re-derive the verdict; a now-failing artifact is re-held via
    ///   [`Artifact::reject_from_scan_policy_retroactive`], a still-clean one
    ///   is a no-op.
    ///
    /// **Both directions walk their whole population by a keyset cursor,
    /// with no fixed cap.** A cap is fail-open in the tighten direction (a
    /// now-failing artifact past it keeps serving) and a false statement
    /// in either (the pass would report artifacts it never looked at as
    /// judged). The cursor is a keyset rather than an offset because ids
    /// are random: a row another writer removes behind an offset shifts
    /// every later row one rank down and the walk steps over one, while a
    /// keyset position names a row and moves for nobody. A row this walk
    /// moves out of its own population (a release, a re-hold) is likewise
    /// simply never seen again — the pass owes it nothing once judged.
    ///
    /// **A pass judges each artifact at most once for a transition it
    /// commits.** Both of the loosen walk's moving outcomes — a release
    /// and a re-quarantine — land in the active population the tighten
    /// walk pages next, so the tighten walk passes over every artifact
    /// the loosen walk committed a transition for: one pass never both
    /// releases an artifact and re-holds it. Why that skip loses nothing,
    /// and the premise it rests on, is stated where it is taken. A row the
    /// loosen walk did not move — held, refused, or `superseded` because
    /// another writer moved it mid-pass — is still judged by the tighten
    /// walk if it is in that population.
    ///
    /// **Every judged row is labelled exactly once** — released, re-held,
    /// unchanged, or one of the three [`NotJudged`] kinds — because the
    /// per-row bodies *return* their label rather than bump a counter, so
    /// an exit that labels nothing does not compile. A row the cursor
    /// **encounters** is judged unless it is one the tighten walk passes
    /// over, and only a judged row is counted in a direction's
    /// population. That is what makes
    /// `population == released + re_held + unchanged + not_judged` an
    /// identity rather than a hint, including for a pass that stopped a
    /// direction mid-walk.
    ///
    /// **A re-hold taken on recorded severity counts says so.** When the
    /// detailed findings cannot be used ([`SummaryFallbackCause`]), the
    /// tighten walk decides on the scan's recorded counts, to which no
    /// exclusion can apply. Such a re-hold is still a re-hold — counted in
    /// `re_held` — and is also counted in the named subset
    /// `summary_fallback_re_held`, with its cause and the first affected
    /// ids, on the `jobs` row's summary and the pass-end line.
    ///
    /// **`Ok(None)` from the domain transition is the no-op branch** — no
    /// `ArtifactReEvaluated` is appended for an unchanged verdict (both
    /// directions). The pass is verdict-idempotent for fixed inputs: a
    /// re-run over the same stored evidence + policy **at the same `now`**
    /// reaches the same verdict, so the second run appends nothing. `now`
    /// is read once per execution and feeds exclusion expiry and the
    /// observation-window decision, so a re-run later may legitimately
    /// transition what an earlier one left.
    ///
    /// **A lost version race is re-paired, not labelled.** Each commit
    /// carries the version its own pairing read, so an append that reached
    /// the stream after the pairing fails it. That conflict does not show
    /// what was appended, so the row is re-read once: `superseded` only when
    /// the fresh row has left this direction's population, otherwise judged
    /// again, and `skipped` if that commit loses too. The version check
    /// covers only appends **after** the pairing: a transition committed
    /// between the page read and the pairing is inside the version the
    /// pairing reads, so it does not make this append conflict — two
    /// concurrent passes over one population are not shown safe by it.
    ///
    /// **A row its paired stream contradicts is refused, not judged.** The
    /// pairing is told what the walk selected each row as
    /// ([`RowExpectation`]): uncondemned for the tighten walk, condemned for
    /// the loosen walk. A condemnation landing under a tighten row in that
    /// window — a curator's block, a corruption tombstone, another pass's
    /// re-hold — or a waive or re-judgement lifting everything under a
    /// loosen row, makes the stream disagree with the row, and the row is
    /// `skipped`: the job fails retryably and the next pass pages the row
    /// as it now is. A row that disagrees with its stream on every pass is
    /// refused on every pass and ends at the attempt budget as a terminal
    /// failure naming it. A transition that does not cross the
    /// condemnation line — a timer release of a row paged `Quarantined` —
    /// is not detected this way and is judged from the page's status.
    ///
    /// The returned [`ReEvaluationPass`] is what the handler turns into
    /// the `jobs` row's result: what was walked, what each row came to,
    /// and what could not be reached.
    #[tracing::instrument(skip(self))]
    pub async fn run_policy_re_evaluation_pass(
        &self,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        actor: Actor,
    ) -> ReEvaluationPass {
        self.run_policy_re_evaluation_pass_at(policy_id, trigger, Utc::now(), actor)
            .await
    }

    /// [`Self::run_policy_re_evaluation_pass`] at a caller-supplied `now` —
    /// the pass's one clock reading, which every per-row derivation shares.
    /// Exposed so a test can state idempotence as the fixed-clock claim it
    /// is.
    #[tracing::instrument(skip(self))]
    pub(crate) async fn run_policy_re_evaluation_pass_at(
        &self,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        now: DateTime<Utc>,
        actor: Actor,
    ) -> ReEvaluationPass {
        // Resolve the policy projection + its current exclusion set once;
        // both directions read the same bumped policy. An absent or
        // archived policy is a legitimate no-op (a concurrent archive
        // raced the enqueue); a failed read is not — nothing was walked,
        // and the population is still owed its pass.
        let preflight = match self.projections.find_by_id(policy_id).await {
            Ok(Some(p)) if !p.archived => {
                match self.projections.list_exclusions_for_policy(policy_id).await {
                    Ok(exclusions) => Ok((p, exclusions)),
                    Err(e) => Err((PreflightRead::Exclusions, e)),
                }
            }
            Ok(_) => {
                tracing::info!(
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    "policy re-evaluation pass: policy missing or archived; nothing to walk",
                );
                // The gauge reports this pass's walk, and this pass walked
                // nothing; leaving the previous pass's value would read as
                // a population this one covered.
                set_policy_reevaluation_population(0);
                return ReEvaluationPass::PolicyAbsent;
            }
            Err(e) => Err((PreflightRead::Policy, e)),
        };
        let (policy, exclusions) = match preflight {
            Ok(loaded) => loaded,
            Err((read, e)) => {
                tracing::error!(
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    read = read.as_str(),
                    error = %e,
                    "policy re-evaluation pass: pre-flight read failed; nothing walked",
                );
                // A stale gauge is a false completeness signal.
                set_policy_reevaluation_population(0);
                return ReEvaluationPass::PreflightAborted {
                    read,
                    error: e.to_string(),
                };
            }
        };

        let mut pass = WalkedPass::default();
        // Every artifact the loosen walk committed a transition for. The
        // tighten walk passes over these; see the skip there for why that
        // is sound.
        let mut moved_by_loosen = std::collections::HashSet::new();

        // ---- Loosen direction -------------------------------------------
        let mut cursor = KeysetWalk::default();
        pass.loosen_walk = loop {
            let request = cursor.request();
            let page = match self
                .artifacts
                .list_rejected_for_policy(policy_id, request)
                .await
            {
                Ok(page) => page,
                Err(e) => break cursor.failed("loosen", policy_id, &e),
            };
            let more = cursor.advance(request, &page);
            for artifact in page {
                let artifact_id = artifact.id;
                pass.loosen.population += 1;
                let row = self
                    .re_evaluate_one_rejected(
                        artifact,
                        policy_id,
                        trigger,
                        &policy,
                        &exclusions,
                        now,
                        &actor,
                    )
                    .await;
                pass.loosen.record(row);
                if row.committed_a_transition() {
                    moved_by_loosen.insert(artifact_id);
                }
                if let LoosenRow::NotJudged(kind) = row {
                    pass.note_not_judged(artifact_id, kind);
                }
            }
            if !more {
                break WalkEnd::Exhausted;
            }
        };

        // ---- Tighten direction ------------------------------------------
        let mut cursor = KeysetWalk::default();
        pass.tighten_walk = loop {
            let request = cursor.request();
            let page = match self
                .artifacts
                .list_active_for_policy(policy_id, request)
                .await
            {
                Ok(page) => page,
                Err(e) => break cursor.failed("tighten", policy_id, &e),
            };
            let more = cursor.advance(request, &page);
            for artifact in page {
                let artifact_id = artifact.id;
                // An artifact this pass's loosen walk committed a
                // transition for is not judged a second time. Both of the
                // loosen walk's moving outcomes, a release and a
                // re-quarantine, land in this population; judging them
                // again could re-hold what the same pass just released —
                // two opposing transitions over two readings of one
                // artifact's evidence.
                //
                // Skipping loses nothing ONLY because, over one reading of
                // the findings, this walk cannot re-hold what the loosen
                // walk released. Both directions drop the excluded
                // findings and narrow the survivors by
                // `Finding::may_condemn_artifact` before building the
                // summary they judge (`decide_rejected_transition` in
                // `hort-domain/src/policy/re_evaluation.rs`,
                // `evaluate_scan_result` in `hort-domain/src/policy/scan.rs`),
                // and both walk the same threshold, negligible lane and
                // enforcement mode. The one step only this walk runs, the
                // license step, is handed an empty license list and cannot
                // block: an object policy finds no violation in nothing,
                // and a malformed one yields a non-blocking `Warn`
                // (`evaluate_license_policy` in
                // `hort-domain/src/policy/license.rs`). So the only way
                // this walk re-holds what the loosen walk released is a
                // second reading that diverges from the first — a
                // findings blob the loosen walk read and this walk cannot
                // — or a repository format that changed between the two
                // walks. The skip holds the one judgement either way.
                //
                // That premise is not permanent. The day a license (SBOM)
                // input reaches the tighten derivation, the license step
                // can block on evidence the loosen walk never asks about,
                // and this skip would then drop a legitimate re-hold and
                // leave the artifact serving: fail-open. Whoever wires such
                // an input revisits this skip first.
                //
                // Placed after `cursor.advance`, so the keyset still moves
                // past every row the page returned, and before the
                // population increment: the artifact is already counted
                // once, in the loosen population and its outcome, and a
                // second count would break the identity the population
                // gauge and the result metric rest on. Only a COMMITTED
                // transition earns a place in the set; a row the loosen
                // walk left where it was, or did not judge — `superseded`
                // included, which is another writer's move — is judged
                // here as any other row in this population is.
                if moved_by_loosen.contains(&artifact_id) {
                    continue;
                }
                pass.tighten.population += 1;
                let row = self
                    .re_evaluate_one_active(
                        artifact,
                        policy_id,
                        trigger,
                        &policy,
                        &exclusions,
                        now,
                        &actor,
                    )
                    .await;
                pass.tighten.record(row);
                match row {
                    TightenRow::NotJudged(kind) => pass.note_not_judged(artifact_id, kind),
                    TightenRow::ReHeld(VerdictEvidence::RecordedCounts(cause)) => {
                        pass.note_summary_fallback(artifact_id, cause)
                    }
                    TightenRow::ReHeld(VerdictEvidence::Findings) | TightenRow::Unchanged => {}
                }
            }
            if !more {
                break WalkEnd::Exhausted;
            }
        };

        // ADR 0041 §5 outcome metric + completeness signal. The
        // `result`-labelled counter folds each tally bucket into the
        // closed four-value taxonomy (no high-cardinality labels), and the
        // four sum to the population gauge for this pass — one increment
        // per JUDGED row, so an artifact the tighten walk passed over adds
        // nothing here and nothing to the gauge:
        //   released   = loosen `reset_released`;
        //   re_held    = tighten `re_held` (the summary-fallback re-holds
        //                included: they are a named subset, not a fifth
        //                value);
        //   unchanged  = every download-status-unchanged outcome —
        //                loosen still-rejected + the re-quarantine arm
        //                (artifact stays held, download status unchanged)
        //                + loosen cross-axis holds + tighten still-clean;
        //   not_judged = skipped + superseded + undecidable, both
        //                directions.
        let not_judged = pass.not_judged();
        emit_policy_reevaluation_result(PolicyReEvaluationResult::Released, pass.released());
        emit_policy_reevaluation_result(PolicyReEvaluationResult::ReHeld, pass.re_held());
        emit_policy_reevaluation_result(PolicyReEvaluationResult::Unchanged, pass.unchanged());
        emit_policy_reevaluation_result(PolicyReEvaluationResult::NotJudged, not_judged.total());
        set_policy_reevaluation_population(pass.population());

        // One pass-end summary line (NOT per artifact), carrying the same
        // names and values as the `jobs` row's `result_summary`
        // (`WalkedPass::result_summary`). It says "finished", not
        // "complete": whether each walk reached its end is the two `*_walk`
        // fields, and `walks_complete` folds them.
        let walks_complete =
            pass.loosen_walk == WalkEnd::Exhausted && pass.tighten_walk == WalkEnd::Exhausted;
        tracing::info!(
            policy_id = %policy_id,
            trigger = ?trigger,
            population = pass.population(),
            released = pass.released(),
            re_held = pass.re_held(),
            unchanged = pass.unchanged(),
            not_judged = not_judged.total(),
            skipped = not_judged.skipped,
            superseded = not_judged.superseded,
            undecidable = not_judged.undecidable,
            loosen_population = pass.loosen.population,
            reset_released = pass.loosen.reset_released,
            reset_quarantined = pass.loosen.reset_quarantined,
            still_rejected = pass.loosen.still_rejected,
            held_cross_axis = pass.loosen.held_cross_axis,
            tighten_population = pass.tighten.population,
            tighten_unchanged = pass.tighten.unchanged,
            summary_fallback_re_held = pass.tighten.summary_fallback.total(),
            summary_fallback_unreadable = pass.tighten.summary_fallback.unreadable,
            summary_fallback_truncated = pass.tighten.summary_fallback.truncated,
            summary_fallback_artifacts = %pass.summary_fallback_artifacts(),
            summary_fallback_reasons = %pass.summary_fallback_reasons(),
            loosen_walk = pass.loosen_walk.as_str(),
            tighten_walk = pass.tighten_walk.as_str(),
            walks_complete,
            "policy re-evaluation pass finished",
        );
        ReEvaluationPass::Walked(pass)
    }

    /// Re-evaluate one active (`Released` / `Quarantined`) artifact in the
    /// **tighten** direction (ADR 0041). Re-derives the verdict over the
    /// artifact's stored findings under the bumped policy via
    /// [`evaluate_scan_result`]; a now-failing verdict re-holds the
    /// artifact through [`Artifact::reject_from_scan_policy_retroactive`]
    /// (which returns `Ok(None)` on a still-clean verdict — the no-op
    /// branch, no event appended). The timer window is **not** re-opened.
    ///
    /// A per-artifact infrastructure failure is logged and the row labelled
    /// [`NotJudged`]; every exit returns the row's one [`TightenRow`] label.
    /// "No stored findings" ⇒ [`ScanOutcome::Clean`] ⇒ no-op
    /// (invariant #4 — a tighten never re-rejects an artifact with no
    /// evidence it violates).
    ///
    /// **"No stored findings" means there are none, not that this process
    /// could not read them, and not that it read fewer than there are.**
    /// A `findings_blob` the CAS cannot hand back — or one holding only
    /// the most severe of a set too large to store whole — leaves the
    /// artifact's recorded severity counts as the only evidence about
    /// it, and those are evaluated ([`evaluate_scan_summary`]) rather
    /// than replaced with an empty list: an empty list is clean, clean is
    /// a no-op, and the artifact would stay released against a threshold
    /// its own scan breached.
    /// [`scan_history::FindingsEvidence`] is what keeps the three
    /// apart.
    #[allow(clippy::too_many_arguments)]
    async fn re_evaluate_one_active(
        &self,
        artifact: Artifact,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        policy: &ScanPolicyProjection,
        exclusions: &[ExclusionProjection],
        now: DateTime<Utc>,
        actor: &Actor,
    ) -> TightenRow {
        let artifact_id = artifact.id;

        // Pair the page's artifact row with the stream version and the
        // evidence BEFORE deriving anything from either. The tighten
        // direction is where getting this backwards costs the most: a
        // clean verdict committing while the stored findings are being
        // hydrated would be contained in a version read afterwards, so
        // the re-hold would not conflict and would overwrite a NEWER
        // clean verdict with an older failing one. A read failure skips
        // this artifact — best-effort, one bad row never aborts the pass.
        //
        // The row was paged as uncondemned, and the pairing refuses it if
        // its stream has anything in force. A condemnation that committed
        // between the page read and this pairing is inside the version
        // read here, so the re-hold would not conflict: the entity would
        // admit the retroactive rejection from the row's stale status and
        // append a second `ArtifactRejected` over one nothing lifted,
        // displacing it as the stream's latest reason. Skipped, the row is
        // owed and the job fails retryably; the next pass pages the row as
        // it now is. A row whose stream contradicts it on every pass ends
        // at the attempt budget as a terminal failure naming it.
        let paired = match ArtifactAtVersion::pair(
            &*self.events,
            artifact,
            OverCapStream::Tolerate,
            RowExpectation::Uncondemned,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (tighten): the artifact could not be paired with its \
                     stream version and evidence, or the paired stream contradicts the row the \
                     page read; skipping artifact",
                );
                return TightenRow::NotJudged(NotJudged::Skipped);
            }
        };

        let first = self
            .judge_active(paired, policy_id, trigger, policy, exclusions, now, actor)
            .await;
        if let Attempt::Labelled(row) = first {
            return row;
        }
        // The re-hold lost its version race: some append reached the
        // stream after the pairing. That is not evidence anyone judged the
        // row — a `PromotionRequested`, a `ProvenanceVerified`, a timer
        // release decided from the verdict recorded under the pre-change
        // policy all win it without asking this policy anything, and
        // labelling the row from the conflict alone left an artifact that
        // fails the tightened policy serving behind a completed job. So
        // look again, once: `superseded` only if the re-read row has left
        // the active population, otherwise judge it again.
        match self
            .re_pair_after_lost_race(artifact_id, Direction::Tighten, policy_id, trigger)
            .await
        {
            RePair::Left => TightenRow::NotJudged(NotJudged::Superseded),
            RePair::Unread => TightenRow::NotJudged(NotJudged::Skipped),
            RePair::Stays(paired) => self
                .judge_active(*paired, policy_id, trigger, policy, exclusions, now, actor)
                .await
                .label_after_re_pair(artifact_id, Direction::Tighten, policy_id),
        }
    }

    /// Judge one paired active artifact under the bumped policy: derive the
    /// verdict from the pairing's own evidence and, when it now fails,
    /// commit the re-hold behind the pairing's version. The whole tighten
    /// derivation lives here and nowhere else, so the attempt after a
    /// re-pair is the same derivation over fresher evidence, not a
    /// shortcut through it.
    #[allow(clippy::too_many_arguments)]
    async fn judge_active(
        &self,
        mut paired: ArtifactAtVersion,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        policy: &ScanPolicyProjection,
        exclusions: &[ExclusionProjection],
        now: DateTime<Utc>,
        actor: &Actor,
    ) -> Attempt<TightenRow> {
        let artifact_id = paired.artifact().id;

        // Re-derive the verdict from the paired evidence's stored
        // findings. An over-cap stream is the only error left here, and
        // it skips.
        let evidence = match paired.evidence() {
            Ok(stream) => scan_history::last_findings(stream, &self.storage, artifact_id).await,
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (tighten): paired stream cannot be read to its tail; \
                     skipping artifact",
                );
                return Attempt::Labelled(TightenRow::NotJudged(NotJudged::Skipped));
            }
        };

        // The curation format gate input needs the repository's format;
        // resolve it (an absent repo row defaults to `Generic`, matching
        // `resolve_curation_clearance`). A lookup failure skips the
        // artifact (best-effort).
        let format = match self
            .repository_access
            .repository_format(paired.artifact().repository_id)
            .await
        {
            Ok(f) => f.unwrap_or(hort_domain::entities::repository::RepositoryFormat::Generic),
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (tighten): failed to resolve repository format; \
                     skipping artifact",
                );
                return Attempt::Labelled(TightenRow::NotJudged(NotJudged::Skipped));
            }
        };
        let coords = ArtifactCoords {
            name: paired.artifact().name.clone(),
            name_as_published: paired.artifact().name_as_published.clone(),
            version: paired.artifact().version.clone(),
            path: paired.artifact().path.clone(),
            format: format.clone(),
            metadata: serde_json::Value::Null,
        };
        // The role half of ADR 0064 D2's line, off the format just
        // resolved and through the registry the scan run uses — never
        // re-derived from `artifact.path` or the format key, either of
        // which would be a second copy of the format's composite
        // capability deciding which rows are constituents.
        let role = composition_role_of(&self.handlers, &format.to_string(), paired.artifact());

        // Both directions read ONE verdict source: `evaluate_scan_result`
        // over the stored findings under the bumped policy (invariant #2).
        //
        // The two directions put the same inputs to the same question: the
        // exclusion filter, the role narrowing of ADR 0064 D2 (`role`,
        // resolved here exactly as the loosen direction resolves it), the
        // threshold walk, the negligible lane and the enforcement mode. No
        // per-policy posture is pinned on either side any more. The one
        // step only this side runs is the license step, and with no SBOM
        // input it cannot block — so when both directions read the same
        // findings, an artifact the loosen direction releases is one this
        // direction leaves alone, which
        // `run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk`
        // pins.
        //
        // They do not always read the same findings. Each direction
        // fetches the findings blob for itself, so a blob the loosen walk
        // could read and this walk cannot (a CAS read that fails between
        // the two) sends this side to the `Unreadable` arm below, which
        // evaluates the recorded severity counts — and a count names no
        // CVE, so no exclusion can apply to it. Within one pass that
        // cannot reverse the loosen walk: the tighten walk passes over
        // every artifact the loosen walk committed a transition for. An
        // artifact no loosen walk of this pass moved is still judged on
        // the counts when its findings cannot be used — fail-closed, the
        // artifact is held rather than served — and the re-hold carries
        // that basis (`basis` below) onto its row, so the pass reports it.
        let basis = match &evidence {
            scan_history::FindingsEvidence::Resolved(_)
            | scan_history::FindingsEvidence::Absent => VerdictEvidence::Findings,
            scan_history::FindingsEvidence::Unreadable { .. } => {
                VerdictEvidence::RecordedCounts(SummaryFallbackCause::Unreadable)
            }
            scan_history::FindingsEvidence::Truncated { .. } => {
                VerdictEvidence::RecordedCounts(SummaryFallbackCause::Truncated)
            }
        };
        let outcome = match evidence {
            scan_history::FindingsEvidence::Resolved(findings) => {
                evaluate_scan_result(&coords, role, &findings, Some(policy), exclusions, now)
            }
            // No findings exist. Over an empty list the evaluator answers
            // `Clean` under every policy shape, and that holds by
            // derivation: the threshold walk and the negligible lane are
            // both count-gated, so zero findings emit nothing on either,
            // and the license step has no license input on any path, so
            // the most it can add is a shape violation paired with `Warn`
            // (a non-object `license_policy` in a stored row) — and
            // `Warn` is `Clean`. A `Clean` verdict carries no violations:
            // `reject_from_scan_policy_retroactive` returns `Ok(None)`, no
            // event is appended, and that shape violation is visible from
            // nowhere on this path. This is invariant #4 — a tighten
            // never re-rejects an artifact with no evidence it violates.
            //
            // The arm still calls the evaluator rather than writing
            // `ScanOutcome::Clean` so that the tighten direction has ONE
            // definition of clean — the evaluator's (invariant #2) — and
            // not a second one here that would have to be kept in step
            // with it. The equivalence rests on
            // `ViolationsAccumulator::collect_with_policy_action` dropping
            // an empty batch without escalating, which is what keeps a
            // stored `action: block` license policy that matches no
            // licenses from blocking. If that rule changed, such a policy
            // would start rejecting fresh scans as well, and this arm
            // follows the evaluator instead of diverging from it.
            scan_history::FindingsEvidence::Absent => {
                evaluate_scan_result(&coords, role, &[], Some(policy), exclusions, now)
            }
            // Findings exist and this process could not read them. An
            // unreadable blob is NOT an empty finding set: substituting
            // one evaluates clean, which `reject_from_scan_policy_retroactive`
            // turns into a no-op, so an artifact whose recorded counts
            // breach the bumped threshold stays released on evidence
            // nobody could read. The recorded aggregate is what is left,
            // and a threshold walk is exactly what counts can feed —
            // through the same definition the loosen direction's
            // summary arm uses, so the two cannot answer differently
            // about one summary.
            //
            // The exclusion set does not reach this arm, and cannot: an
            // exclusion names a CVE and a severity count names none. See
            // `evaluate_scan_summary`.
            scan_history::FindingsEvidence::Unreadable { summary } => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    "re-evaluation (tighten): the stored findings could not be read; \
                     deriving the verdict from the recorded severity counts instead",
                );
                evaluate_scan_summary(&summary, Some(policy))
            }
            // Findings exist and the blob holds only the most severe of
            // them, because the complete set does not fit the 8 MiB blob
            // cap. Epistemically this is the arm above: the CVE-level
            // question cannot be answered, the recorded aggregate is of
            // the complete set and a threshold walk is exactly what
            // counts can feed, so the same definition decides — see
            // there for why substituting the subset is not an option. A
            // separate arm only because the cause an operator can act on
            // is a different one.
            scan_history::FindingsEvidence::Truncated { summary } => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    "re-evaluation (tighten): the stored findings_blob holds only the most \
                     severe of this artifact's findings; deriving the verdict from the \
                     recorded severity counts instead",
                );
                evaluate_scan_summary(&summary, Some(policy))
            }
        };
        let previous_status = paired.artifact().quarantine_status;

        match paired
            .artifact_mut()
            .reject_from_scan_policy_retroactive(&outcome, "scan-policy tighten".into())
        {
            // No-op: still-clean verdict (`ScanOutcome::Clean`) — no
            // transition, no `ArtifactReEvaluated` (the threaded
            // `Ok(None)` contract from Item 1).
            Ok(None) => {
                emit_policy_evaluation(
                    policy_decision_point::RE_EVALUATION,
                    PolicyEvaluationResult::NoChange,
                );
                Attempt::Labelled(TightenRow::Unchanged)
            }
            // Now-failing verdict — re-hold. Commit the audit event + the
            // `ArtifactRejected` companion atomically.
            Ok(Some(rejected)) => {
                let attempt = self
                    .commit_tighten(
                        paired,
                        policy_id,
                        trigger,
                        previous_status,
                        rejected,
                        basis,
                        actor,
                    )
                    .await;
                if let Attempt::Labelled(TightenRow::ReHeld(evidence)) = attempt {
                    tracing::info!(
                        artifact_id = %artifact_id,
                        policy_id = %policy_id,
                        previous_status = %previous_status,
                        outcome = "re_held",
                        evidence = ?evidence,
                        "artifact re-evaluated (tighten): re-held under the bumped policy",
                    );
                    emit_policy_evaluation(
                        policy_decision_point::RE_EVALUATION,
                        PolicyEvaluationResult::Reject,
                    );
                }
                attempt
            }
            // Terminal source state (`None` / `Rejected` / `ScanIndeterminate`)
            // — the entity refused the transition WITHOUT mutating, so
            // nothing is appended. Neither row this body is handed can be
            // in one: the page read admits only `Quarantined` / `Released`
            // and pairing does not refresh the row, and a re-paired row is
            // judged only after `Direction::admits` held for it. So this is
            // an impossible answer, and an impossible answer is not a judged
            // row: the pass still owes it. Never `Superseded` — that label
            // is a re-read's measurement, not an inference from a refusal.
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (tighten): entity refused the re-hold of a row the \
                     active population read admitted; skipping artifact",
                );
                Attempt::Labelled(TightenRow::NotJudged(NotJudged::Skipped))
            }
        }
    }

    /// Commit a tighten-direction re-hold atomically: the
    /// `ArtifactReEvaluated` audit event plus the `ArtifactRejected`
    /// companion (already produced by
    /// [`Artifact::reject_from_scan_policy_retroactive`]) in one
    /// `commit_transition` call. Mirrors [`Self::commit_re_evaluation`] but
    /// for the `active → Rejected` direction.
    ///
    /// `basis` is what the verdict being committed was derived from, and
    /// it rides the committed label: the pass counts a re-hold taken on
    /// recorded counts from what was committed, not from what was logged
    /// before the decision — the `Unreadable` / `Truncated` arms warn
    /// before the entity decides and before this commit, so their line is
    /// not evidence that a re-hold landed.
    ///
    /// Returns [`TightenRow::ReHeld`] on success; [`Attempt::LostRace`]
    /// when the append lost its version race — some append reached the
    /// stream after the pairing, which says nothing about what it was, so
    /// the caller re-pairs rather than labels; and [`NotJudged::Skipped`]
    /// for a stream at the cap or any other commit failure (the pass still
    /// owes the row).
    ///
    /// The `ExpectedVersion` comes from `paired` — fixed by the one read
    /// the verdict was derived from, not by a read taken here, which is
    /// the whole point: a clean verdict that committed in between loses
    /// this append instead of being overwritten by it.
    #[allow(clippy::too_many_arguments)]
    async fn commit_tighten(
        &self,
        paired: ArtifactAtVersion,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        previous_status: QuarantineStatus,
        rejected: ArtifactRejected,
        basis: VerdictEvidence,
        actor: &Actor,
    ) -> Attempt<TightenRow> {
        let stream_id = paired.stream_id().clone();
        let expected_version = paired.expected_version();
        // `ArtifactReEvaluated` plus the `ArtifactRejected` companion —
        // two events. Repeatable: a re-evaluation pass runs on every
        // policy and exclusion change, and the tighten/loosen pair can
        // alternate on one artifact indefinitely. A refusal is the same
        // best-effort skip every other failure on this path is, but it is
        // logged as what it is rather than as a concurrent modification,
        // which is what the `Conflict` arm below would have called it.
        if let Err(e) = refuse_append_past_cap(&stream_id, paired.stream_len(), 2) {
            tracing::warn!(
                artifact_id = %paired.artifact().id,
                policy_id = %policy_id,
                trigger = ?trigger,
                error = %e,
                "re-evaluation (tighten): the artifact's stream has no room for the \
                 re-evaluation pair this would append; skipping artifact",
            );
            return Attempt::Labelled(TightenRow::NotJudged(NotJudged::Skipped));
        }
        let artifact = paired.into_artifact();
        let artifact_id = artifact.id;

        let re_evaluated = ArtifactReEvaluated {
            artifact_id,
            policy_id,
            trigger,
            previous_status,
            new_status: QuarantineStatus::Rejected,
        };

        let score_delta = RepoSecurityScoreProjector::compute_re_evaluated_delta(
            previous_status,
            QuarantineStatus::Rejected,
        );
        let repository_id = artifact.repository_id;
        let actor = actor.clone();

        match self
            .artifact_lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![
                        EventToAppend::new(DomainEvent::ArtifactReEvaluated(re_evaluated)),
                        EventToAppend::new(DomainEvent::ArtifactRejected(rejected)),
                    ],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor,
                },
                None,
                Some((repository_id, score_delta)),
            )
            .await
        {
            Ok(_) => Attempt::Labelled(TightenRow::ReHeld(basis)),
            Err(DomainError::Conflict(msg)) => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    conflict = %msg,
                    "re-evaluation (tighten): the re-hold lost its version race",
                );
                Attempt::LostRace
            }
            Err(e) => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (tighten) commit_transition failed; skipping artifact",
                );
                Attempt::Labelled(TightenRow::NotJudged(NotJudged::Skipped))
            }
        }
    }

    /// After a commit lost its version race, take a **fresh** pairing — the
    /// row and the stream re-read, version first ([`ArtifactAtVersion::load`])
    /// — and say whether the row is still one `direction` owes a verdict.
    ///
    /// This is the only producer of [`NotJudged::Superseded`]: the label
    /// means the re-read row has measurably left the population (another
    /// status, soft-deleted, or gone), never that a conflict was inferred
    /// to be someone else's judgement. A re-read that fails says nothing
    /// either way, so the row stays owed.
    async fn re_pair_after_lost_race(
        &self,
        artifact_id: Uuid,
        direction: Direction,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
    ) -> RePair {
        match ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Tolerate,
        )
        .await
        {
            Ok(paired) if direction.admits(paired.artifact()) => RePair::Stays(Box::new(paired)),
            Ok(paired) => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    direction = direction.as_str(),
                    status = %paired.artifact().quarantine_status,
                    deleted = paired.artifact().deleted_at.is_some(),
                    outcome = "superseded",
                    "re-evaluation: after a lost version race the re-read row has left this \
                     direction's population; counted superseded",
                );
                RePair::Left
            }
            Err(AppError::Domain(DomainError::NotFound { .. })) => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    direction = direction.as_str(),
                    outcome = "superseded",
                    "re-evaluation: after a lost version race the artifact has no live row \
                     any more; counted superseded",
                );
                RePair::Left
            }
            Err(e) => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    direction = direction.as_str(),
                    error = %e,
                    "re-evaluation: after a lost version race the artifact could not be \
                     re-paired; skipping artifact",
                );
                RePair::Unread
            }
        }
    }

    /// Re-evaluate one `Rejected` artifact in the **loosen** direction of
    /// `run_policy_re_evaluation_pass`.
    ///
    /// Applies ADR 0041 invariant #6's cross-axis release conjunction:
    /// (a) only a `Scanner` rejection is scan-clearable; (b)/(c) the
    /// `Released` arm fires only when provenance ∧ curation currently
    /// clear. Each per-artifact infrastructure failure is logged and the
    /// row labelled [`NotJudged`] — one bad artifact never aborts the
    /// pass. Every exit returns the row's one [`LoosenRow`] label; the
    /// per-decision metric is emitted for the outcomes that are decisions.
    #[allow(clippy::too_many_arguments)]
    async fn re_evaluate_one_rejected(
        &self,
        artifact: Artifact,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        policy: &ScanPolicyProjection,
        updated_exclusions: &[ExclusionProjection],
        now: DateTime<Utc>,
        actor: &Actor,
    ) -> LoosenRow {
        let artifact_id = artifact.id;

        // Pair the page's artifact row with the stream version and the
        // evidence BEFORE deriving the verdict from either — a rejection
        // committed while the findings blob is being fetched would
        // otherwise be contained in a version read afterwards, so the
        // release would not conflict and would commit over it. A read
        // failure skips this artifact (best-effort pass).
        //
        // The row was paged as condemned, and the pairing refuses it if
        // its stream has nothing in force: a curator's waive (or another
        // re-judgement) that committed between the page read and this
        // pairing lifted what the row still claims, and the artifact may
        // already be `Released`. Judging the stale `Rejected` row would at
        // best count a row nobody judged as held, and at worst append a
        // re-evaluation of a status the artifact has left. Skipped, as in
        // the tighten direction; so is a `Rejected` row whose stream never
        // recorded a reason in force, which is incoherent on every pass.
        let paired = match ArtifactAtVersion::pair(
            &*self.events,
            artifact,
            OverCapStream::Tolerate,
            RowExpectation::Condemned,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (loosen): the artifact could not be paired with its \
                     stream version and evidence, or the paired stream contradicts the row the \
                     page read; skipping artifact",
                );
                return LoosenRow::NotJudged(NotJudged::Skipped);
            }
        };

        let first = self
            .judge_rejected(
                paired,
                policy_id,
                trigger,
                policy,
                updated_exclusions,
                now,
                actor,
            )
            .await;
        if let Attempt::Labelled(row) = first {
            return row;
        }
        // The commit lost its version race. Here a wrong label is
        // fail-safe rather than fail-open — the row stays `Rejected` — but
        // the conflict still shows only that something reached the stream
        // after the pairing, not that anyone judged the row under this
        // policy. A row the pass did not judge is a row it still owes, so
        // look again, once, exactly as the tighten direction does.
        match self
            .re_pair_after_lost_race(artifact_id, Direction::Loosen, policy_id, trigger)
            .await
        {
            RePair::Left => LoosenRow::NotJudged(NotJudged::Superseded),
            RePair::Unread => LoosenRow::NotJudged(NotJudged::Skipped),
            RePair::Stays(paired) => self
                .judge_rejected(
                    *paired,
                    policy_id,
                    trigger,
                    policy,
                    updated_exclusions,
                    now,
                    actor,
                )
                .await
                .label_after_re_pair(artifact_id, Direction::Loosen, policy_id),
        }
    }

    /// Judge one paired `Rejected` artifact under the bumped policy:
    /// re-derive the verdict from the pairing's own evidence, apply the
    /// cross-axis conjunction, and commit behind the pairing's version.
    /// The whole loosen derivation lives here and nowhere else, so the
    /// attempt after a re-pair is the same derivation over fresher
    /// evidence, not a shortcut through it.
    #[allow(clippy::too_many_arguments)]
    async fn judge_rejected(
        &self,
        mut paired: ArtifactAtVersion,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        policy: &ScanPolicyProjection,
        updated_exclusions: &[ExclusionProjection],
        now: DateTime<Utc>,
        actor: &Actor,
    ) -> Attempt<LoosenRow> {
        let artifact_id = paired.artifact().id;

        // The role half of ADR 0064 D2's line. The loosen pass has no
        // other reason to read the repository row, so this is a read the
        // role alone pays for — the alternative is handing the verdict
        // function a value nobody resolved, which the pinned posture below
        // would make *look* harmless right up until something unpinned it.
        let format = match self
            .repository_access
            .repository_format(paired.artifact().repository_id)
            .await
        {
            Ok(f) => f.unwrap_or(hort_domain::entities::repository::RepositoryFormat::Generic),
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (loosen): failed to resolve repository format; \
                     skipping artifact",
                );
                return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped));
            }
        };
        let role = composition_role_of(&self.handlers, &format.to_string(), paired.artifact());

        let derivation = match rejected_reevaluation::derive_rejected_outcome(
            &paired,
            &self.storage,
            Some(policy),
            updated_exclusions,
            role,
            now,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation (loosen): failed to derive the verdict from the \
                     paired evidence; skipping artifact",
                );
                return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped));
            }
        };

        let (outcome, quarantine_deadline, condemnations, derived_provenance) = match derivation {
            // (a) Eligibility guard: an artifact with a provenance- /
            // curation- / admin- / corruption-rejection in force — whatever
            // landed after it — is NOT a candidate for a scan re-judgement
            // (the pre-ADR-0041 pass released it irrespective of reason —
            // the live fail-open).
            rejected_reevaluation::RejectedDerivation::Ineligible { condemnations } => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    in_force = ?condemnations.in_force_kinds(),
                    outcome = "ineligible_non_scanner",
                    "artifact re-evaluation held: rejection reason is not scan-clearable \
                     (ADR 0041 invariant #6)",
                );
                emit_policy_evaluation(
                    policy_decision_point::RE_EVALUATION,
                    PolicyEvaluationResult::StillRejected,
                );
                return Attempt::Labelled(LoosenRow::HeldCrossAxis);
            }
            // Nothing to re-derive a verdict from — a terminal answer, not
            // a failure, and not one a re-run can change. Logged as the
            // anomaly it is (a `Rejected` row with no scan on its stream),
            // not as a skip: `skipped` is the one label that fails the job.
            rejected_reevaluation::RejectedDerivation::NoScanCompleted => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    outcome = "undecidable",
                    "re-evaluation (loosen): no ScanCompleted on the artifact stream, so \
                     there is no verdict to re-derive; counted undecidable",
                );
                return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Undecidable));
            }
            rejected_reevaluation::RejectedDerivation::Determined {
                outcome,
                quarantine_deadline,
                condemnations,
                provenance,
            } => (outcome, quarantine_deadline, condemnations, provenance),
        };
        // Hydrate the transient computed deadline onto the artifact so
        // `Artifact::re_evaluate` (invoked inside `commit_re_evaluation`)
        // branches on the same computed deadline the pure helper decided
        // against — the two MUST agree on boundary semantics.
        paired.artifact_mut().quarantine_deadline = quarantine_deadline;

        match outcome {
            ReEvaluationOutcome::StillRejected => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    outcome = "still_rejected",
                    "artifact re-evaluated (loosen)",
                );
                emit_policy_evaluation(
                    policy_decision_point::RE_EVALUATION,
                    PolicyEvaluationResult::StillRejected,
                );
                Attempt::Labelled(LoosenRow::StillRejected)
            }
            ReEvaluationOutcome::ResetToQuarantined => {
                // The re-quarantine arm keeps the artifact held, so the
                // PROVENANCE conjunct does not gate it — the timer release
                // it hands off to re-applies that gate itself, inside
                // `release()`. The CURATION conjunct has no such second
                // chance: `release()` takes no curation input and the
                // retroactive curation pass walks only the active
                // population, so a rule applied while this artifact was
                // `Rejected` never marked it. Deferring it here would drop
                // it, and the timer would release the artifact past a live
                // block (ADR 0041 invariant #6(c) — each conjunct
                // mechanized, none proxied). So resolve it now; the
                // artifact stays `Rejected` if it denies.
                let Some(curation) = self
                    .loosen_curation_clearance(paired.artifact(), policy_id)
                    .await
                else {
                    return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped));
                };
                if !matches!(curation, CurationClearance::Cleared) {
                    tracing::info!(
                        artifact_id = %artifact_id,
                        policy_id = %policy_id,
                        curation = ?curation,
                        outcome = "held_cross_axis",
                        "artifact re-evaluation held: scan passes and the window is \
                         still open, but an active curation rule blocks the artifact \
                         and the timer release cannot ask that question \
                         (ADR 0041 invariant #6)",
                    );
                    emit_policy_evaluation(
                        policy_decision_point::RE_EVALUATION,
                        PolicyEvaluationResult::StillRejected,
                    );
                    return Attempt::Labelled(LoosenRow::HeldCrossAxis);
                }
                // The DERIVED provenance clearance, not a value that is
                // only true of this arm. The window decision above was taken
                // against the pass's `now`; `re_evaluate` re-takes it against
                // its own, later clock, so an artifact whose deadline falls
                // between the two lands on the release arm inside the
                // entity. Handing it `NotRequired` there would release under
                // a `Required` provenance nothing verified. With the derived
                // value the release arm applies the real gate and refuses:
                // the artifact stays `Rejected` and is counted as held,
                // exactly as a pass started a moment later would have left
                // and counted it.
                self.commit_re_evaluation(
                    paired,
                    &condemnations,
                    policy_id,
                    trigger,
                    derived_provenance,
                    curation,
                    actor,
                )
                .await
                .into_attempt(artifact_id)
            }
            ReEvaluationOutcome::ResetToReleased => {
                // The scan now passes and the window has elapsed — but
                // release fires only on the full conjunction
                // `scan ∧ curation ∧ provenance` (ADR 0041 invariant
                // #6). Compute the two cross-axis clearances; if either
                // currently denies, hold the artifact `Rejected`
                // (fail-closed) and count it as held — NOT released.
                // The provenance leg came out of the derivation above, off
                // the SAME stream read the verdict and the append's
                // version came from. Resolving it here from a second read
                // would let a `ProvenanceVerified` that landed after the
                // pairing clear the gate while the append still carried
                // the pre-verification version.
                let provenance = derived_provenance;
                let Some(curation) = self
                    .loosen_curation_clearance(paired.artifact(), policy_id)
                    .await
                else {
                    return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped));
                };

                let provenance_clears = matches!(
                    provenance,
                    ProvenanceClearance::NotRequired | ProvenanceClearance::Cleared
                );
                let curation_clears = matches!(curation, CurationClearance::Cleared);
                if !provenance_clears || !curation_clears {
                    tracing::info!(
                        artifact_id = %artifact_id,
                        policy_id = %policy_id,
                        provenance = ?provenance,
                        curation = ?curation,
                        outcome = "held_cross_axis",
                        "artifact re-evaluation held: scan passes but the cross-axis \
                         release conjunction (curation ∧ provenance) does not currently \
                         clear (ADR 0041 invariant #6)",
                    );
                    emit_policy_evaluation(
                        policy_decision_point::RE_EVALUATION,
                        PolicyEvaluationResult::StillRejected,
                    );
                    return Attempt::Labelled(LoosenRow::HeldCrossAxis);
                }

                self.commit_re_evaluation(
                    paired,
                    &condemnations,
                    policy_id,
                    trigger,
                    provenance,
                    curation,
                    actor,
                )
                .await
                .into_attempt(artifact_id)
            }
        }
    }

    /// Resolve the active-curation conjunct (ADR 0041 invariant #6(c))
    /// for one loosen-direction candidate, or `None` when the read failed
    /// — logged, so the caller returns and the pass skips the artifact
    /// (best-effort; one bad row never aborts a pass).
    ///
    /// Both reset arms ask this, so it lives here rather than at each of
    /// them: the release arm because release is the conjunction, and the
    /// re-quarantine arm because the timer release it defers to cannot ask
    /// the question (`Artifact::release` takes no curation input, and the
    /// retroactive curation pass walks only the active population). The
    /// `StillRejected` arm deliberately does not reach it — that artifact
    /// is held by the scan verdict and the read would buy nothing, which
    /// is why this is not hoisted above the outcome match.
    async fn loosen_curation_clearance(
        &self,
        artifact: &Artifact,
        policy_id: Uuid,
    ) -> Option<CurationClearance> {
        match release_clearance::resolve_curation_clearance(
            &*self.curation_rules,
            &self.repository_access,
            artifact,
        )
        .await
        {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::error!(
                    artifact_id = %artifact.id,
                    policy_id = %policy_id,
                    error = %e,
                    "re-evaluation (loosen): failed to resolve curation clearance; \
                     skipping artifact",
                );
                None
            }
        }
    }

    /// Commit a re-evaluation outcome atomically: `ArtifactReEvaluated`
    /// audit event plus the companion transition event
    /// (`ArtifactQuarantined` or `ArtifactReleased`) appended in one
    /// `commit_transition` call.
    ///
    /// `provenance` / `curation` are the cross-axis release clearances the
    /// caller **derived** (ADR 0041 invariant #6); they are threaded into
    /// [`Artifact::re_evaluate`], which is the domain authority for the
    /// conjunction. Both must be the artifact's real clearances whichever
    /// arm the caller expects, because the caller does not choose the arm:
    /// `re_evaluate` re-decides the observation window against its own
    /// clock, later than the one the caller decided against, and a
    /// deadline between the two moves an expected re-quarantine onto the
    /// release arm. A clearance that is true only of the expected arm is a
    /// release precondition the entity is told is satisfied when it is not.
    /// The caller has already verified whichever conjuncts apply to the
    /// arm it expects, so a denial here is the release arm's provenance
    /// gate meeting a window that closed during the pass — a hold, not a
    /// malfunction, returned as [`LoosenCommit::HeldCrossAxis`].
    ///
    /// For the same reason the audit event's `new_status` and the score
    /// delta are read from the entity **after** the transition, not taken
    /// from the caller: they describe the transition that is appended.
    ///
    /// Returns the status the artifact reached on success,
    /// [`LoosenCommit::HeldCrossAxis`] when the entity's provenance gate
    /// refused a release the window closing mid-pass put it on,
    /// [`LoosenCommit::LostRace`] when the append lost its version race
    /// (some append reached the stream after the pairing — the caller
    /// re-pairs rather than labels), and [`LoosenCommit::Skipped`] when the
    /// pass still owes the row (a stream at the cap, an entity refusal the
    /// population read cannot produce, any other commit failure). The
    /// caller labels the row by the returned value, never by the arm it
    /// expected. The
    /// release arm additionally ticks
    /// `hort_quarantine_released_total{reason=policy_re_evaluation}`
    /// here rather than at the caller, because only this scope can see
    /// both which companion event `re_evaluate` produced and whether
    /// its append won.
    ///
    /// The `ExpectedVersion` comes from `paired` — fixed by the one read
    /// the verdict was derived from, not by a read taken here. A
    /// rejection or release that committed in between therefore fails
    /// this append instead of being overwritten by it.
    #[allow(clippy::too_many_arguments)]
    async fn commit_re_evaluation(
        &self,
        mut paired: ArtifactAtVersion,
        condemnations: &CondemnationsInForce,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        provenance: ProvenanceClearance,
        curation: CurationClearance,
        actor: &Actor,
    ) -> LoosenCommit {
        let artifact_id = paired.artifact().id;
        let stream_id = paired.stream_id().clone();
        let expected_version = paired.expected_version();
        // `ArtifactReEvaluated` plus the companion transition — two
        // events, and repeatable for the same reason the tighten
        // direction is. Same best-effort skip, named for itself.
        if let Err(e) = refuse_append_past_cap(&stream_id, paired.stream_len(), 2) {
            tracing::warn!(
                artifact_id = %artifact_id,
                policy_id = %policy_id,
                trigger = ?trigger,
                error = %e,
                "re-evaluation: the artifact's stream has no room for the re-evaluation \
                 pair this would append; skipping artifact",
            );
            return LoosenCommit::Skipped;
        }

        // The artifact entity's `re_evaluate(now)` mutates state and
        // returns the companion transition event (`ArtifactQuarantined`
        // or `ArtifactReleased { PolicyReEvaluation }`). The
        // boundary-time discriminator inside `re_evaluate` mirrors the
        // pure-domain helper's discriminator on boundary semantics, but
        // NOT on the instant: this `Utc::now()` is read here, after the
        // pass's own `now` and after every await in between, so the
        // entity may take the other arm than the one the caller derived.
        // That is safe only because `provenance` / `curation` are the
        // derived clearances rather than arm-specific stand-ins, and
        // because everything below reads the arm off the entity.
        let previous_status = paired.artifact().quarantine_status;
        // The anchor the re-quarantine arm would stamp — the artifact's
        // own age evidence, assembled in the one place every hold path
        // assembles it. Resolved before the call because the entity does
        // no I/O; which arm consumes it is `re_evaluate`'s decision.
        let derived = self
            .anchor_resolver
            .derive_for_re_entry(paired.artifact())
            .await;
        let entity_now = Utc::now();
        let companion_event = match paired.artifact_mut().re_evaluate(
            entity_now,
            provenance,
            curation,
            derived,
            condemnations,
        ) {
            Ok(e) => e,
            Err(e) => {
                // Was provenance the only conjunct that refused? Ask
                // the entity, not a re-statement of its guards: the
                // same transition, at the same clock, on a discarded
                // copy, with the provenance leg cleared. The in-window
                // arm never reads provenance, so a copy that succeeds
                // took the release arm, and the refusal was its
                // provenance gate meeting a window that closed during
                // the pass. That is the hold a pass started a moment
                // later derives before committing, so it is counted
                // as one rather than as a skip. Nothing the copy
                // decides is appended.
                let held_by_provenance = paired
                    .artifact()
                    .clone()
                    .re_evaluate(
                        entity_now,
                        ProvenanceClearance::NotRequired,
                        curation,
                        derived,
                        condemnations,
                    )
                    .is_ok();
                if held_by_provenance {
                    tracing::info!(
                        artifact_id = %artifact_id,
                        policy_id = %policy_id,
                        provenance = ?provenance,
                        outcome = "held_cross_axis",
                        "artifact re-evaluation held: the observation window closed \
                         during the pass and the release conjunction's provenance \
                         leg does not currently clear (ADR 0041 invariant #6)",
                    );
                    return LoosenCommit::HeldCrossAxis;
                }
                // Refused either way: the row is not in a status
                // `re_evaluate` accepts. Neither row this is handed can be:
                // the page read admits only `Rejected` rows and pairing does
                // not refresh the row, and a re-paired row is judged only
                // after `Direction::admits` held for it. An impossible
                // answer is not a judged row, so the pass still owes it.
                // Never `Superseded` — that label is a re-read's
                // measurement, not an inference from a refusal.
                tracing::error!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "artifact state machine refused re-evaluation of a row the rejected \
                     population read admitted; skipping artifact",
                );
                return LoosenCommit::Skipped;
            }
        };

        // Which arm was taken is decided by the entity, not by the
        // caller's derivation: it re-derives the observation-window
        // boundary against its own `Utc::now()`. The audit event, the
        // score delta, the release metric and the caller's tally all read
        // this one value, so none of them can describe a transition other
        // than the companion event appended beside it. Only the release
        // arm is a release, and it counts only once the append below wins.
        let new_status = paired.artifact().quarantine_status;
        let releases = matches!(companion_event, DomainEvent::ArtifactReleased(_));

        let re_evaluated = ArtifactReEvaluated {
            artifact_id,
            policy_id,
            // The driving trigger threads through from the caller (ADR 0041's
            // widened discriminator): `ExclusionAdded` from the legacy
            // post-exclusion path, or any policy-change discriminator from
            // the generalised `run_policy_re_evaluation_pass`.
            trigger,
            previous_status,
            new_status,
        };

        let actor = actor.clone();

        // Bump the repo_security_scores projection in the
        // same tx as the event append. The pure delta is `(prior, new)`
        // bucket-mapped; the projector's pure helper handles both
        // Rejected → Quarantined and Rejected → Released.
        let score_delta =
            RepoSecurityScoreProjector::compute_re_evaluated_delta(previous_status, new_status);
        let artifact = paired.into_artifact();
        let repository_id = artifact.repository_id;

        match self
            .artifact_lifecycle
            .commit_transition_with_score(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![
                        EventToAppend::new(DomainEvent::ArtifactReEvaluated(re_evaluated)),
                        EventToAppend::new(companion_event),
                    ],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor,
                },
                None,
                Some((repository_id, score_delta)),
            )
            .await
        {
            Ok(_) => {
                if releases {
                    // One tick per released artifact, exactly as the
                    // timer sweep ticks per artifact and not per pass:
                    // a bulk re-evaluation releasing seven artifacts
                    // ticks seven times. Placed inside the `Ok` arm
                    // because a lost append released nothing — the
                    // function returns `LostRace` on conflict, and a tick
                    // before the commit would count a release that did
                    // not happen. `re_evaluate`'s release arm is
                    // `ReleaseReason::PolicyReEvaluation` by
                    // construction, so the reason label and the
                    // appended event cannot disagree.
                    emit_release(values::REASON_POLICY_RE_EVALUATION);
                }
                LoosenCommit::Reached(new_status)
            }
            Err(DomainError::Conflict(msg)) => {
                tracing::info!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    conflict = %msg,
                    "re-evaluation (loosen): the commit lost its version race",
                );
                LoosenCommit::LostRace
            }
            Err(e) => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    trigger = ?trigger,
                    error = %e,
                    "re-evaluation commit_transition failed; skipping artifact",
                );
                LoosenCommit::Skipped
            }
        }
    }

    /// Detach an exclusion from a policy.
    ///
    /// Validates that the exclusion exists and is owned by the named
    /// policy, then appends one
    /// [`ExclusionRemoved`](hort_domain::events::ExclusionRemoved) event
    /// to the parent policy stream and drops the exclusion projection
    /// row. The parent policy projection is also re-upserted because
    /// its `stream_version` advances on the append.
    ///
    /// Validation:
    /// - Non-existent parent → [`DomainError::Validation`].
    /// - Archived parent → [`DomainError::Validation`].
    /// - A parent carrying a negative quarantine window →
    ///   [`DomainError::Validation`]
    ///   ([`require_nonnegative_quarantine_duration`]) before the append.
    ///   The stored-scope asymmetry below does **not** extend to this
    ///   one, and the reason is that it withdraws nothing: dropping the
    ///   exclusion re-writes the parent row, so the removal cannot
    ///   complete over an invalid one either way. Refusing it pre-write
    ///   names the field, the value and one apply that converges it
    ///   ([`NONNEGATIVE_WINDOW_EXCLUSION_REMEDY`]), after which the
    ///   removal runs AND enqueues its re-evaluation; letting it through
    ///   appends, drops the row, fails the parent upsert on SQLSTATE
    ///   23514 and skips that TIGHTEN pass — so the waiver's effect on
    ///   the already-released population survives, permanently, with
    ///   every retry failing the same way.
    /// - Unknown `exclusion_id` → [`DomainError::NotFound`].
    /// - Exclusion belongs to a different policy →
    ///   [`DomainError::Validation`] (defence-in-depth — the
    ///   `list_exclusions_for_policy(policy_id)` port contract
    ///   already filters, but the use case re-checks rather than
    ///   trusting the adapter).
    /// - Stale `ExpectedVersion::Exact` → [`DomainError::Conflict`].
    ///
    /// A stored `PolicyScope::Repository` is **not** among the
    /// validations, on this method or on any caller. [`Self::add_exclusion`]
    /// refuses *writing* one because it records an assurance the finding
    /// filter cannot honour
    /// ([`hort_domain::policy::SCOPE_NOT_ENFORCED`]); removing the row
    /// is what withdraws that assurance, and a removal only ever stops
    /// suppressing a finding. Gating it would leave such a row
    /// unremovable through the API while the gitops applier — which
    /// reaches this same method — kept draining it.
    #[tracing::instrument(skip(self, cmd))]
    pub async fn remove_exclusion(
        &self,
        cmd: RemoveExclusionCommand,
        actor: Actor,
    ) -> AppResult<()> {
        let policy_id = cmd.policy_id;
        let exclusion_id = cmd.exclusion_id;

        let Some(parent) = self.projections.find_by_id(policy_id).await? else {
            tracing::info!(
                policy_id = %policy_id,
                "remove_exclusion rejected: policy does not exist",
            );
            // Repo label unknown at this point (parent miss) — fall to
            // `_all`. Same shape as `add_exclusion`'s pre-resolution
            // rejections.
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                None,
                CurationDecisionResult::Invalid,
            );
            return Err(
                DomainError::Validation(format!("policy {policy_id} does not exist")).into(),
            );
        };

        if parent.archived {
            tracing::info!(
                policy_id = %policy_id,
                name = %parent.name,
                "remove_exclusion rejected: policy is archived",
            );
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                None,
                CurationDecisionResult::Invalid,
            );
            return Err(
                DomainError::Validation(format!("policy '{}' is archived", parent.name)).into(),
            );
        }

        // Ahead of `mutate_policy_stream`, so a refusal appends no
        // `ExclusionRemoved`, drops no row and leaves the policy row
        // untouched — see the window bullet on this method's doc comment
        // for why refusing a REMOVAL here withdraws nothing, unlike the
        // stored-scope case. The repo label is `None` for the same reason
        // as the two rejections above it: the exclusion whose scope
        // resolves the label has not been read yet, and the parent's own
        // row is what is being refused.
        if let Err(e) =
            require_nonnegative_quarantine_duration(&parent, NONNEGATIVE_WINDOW_EXCLUSION_REMEDY)
        {
            tracing::info!(
                policy_id = %policy_id,
                name = %parent.name,
                "remove_exclusion rejected: the policy's stored quarantine window is negative",
            );
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                None,
                CurationDecisionResult::Invalid,
            );
            return Err(e);
        }

        let exclusions = self
            .projections
            .list_exclusions_for_policy(policy_id)
            .await?;

        // Keep the list: it is the base state the removal's intent is
        // re-decided against if the first append's version is refused.
        let Some(found) = exclusions
            .iter()
            .find(|e| e.exclusion_id == exclusion_id)
            .cloned()
        else {
            tracing::info!(
                policy_id = %policy_id,
                exclusion_id = %exclusion_id,
                "remove_exclusion rejected: exclusion not found",
            );
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                None,
                CurationDecisionResult::Invalid,
            );
            return Err(DomainError::NotFound {
                entity: "Exclusion",
                id: exclusion_id.to_string(),
            }
            .into());
        };

        // Once the exclusion projection is loaded we
        // know its `PolicyScope` and can resolve the repo label exactly
        // like `add_exclusion` does at the call boundary. Repository-
        // scoped exclusions → key (via the cardinality-aware helper);
        // global exclusions → `_all`.
        let repo_label_owned = match &found.scope {
            PolicyScope::Repository(repo_id) => {
                Some(self.repository_access.metric_label(*repo_id).await)
            }
            PolicyScope::Global => None,
        };
        let repo_label_ref = repo_label_owned.as_deref();

        // Defence in depth — the port contract says
        // `list_exclusions_for_policy(policy_id)` only returns matches,
        // but a faulty adapter must not be allowed to silently rewrite
        // a peer policy's stream. The acceptance bullet calls this out
        // explicitly.
        if found.policy_id != policy_id {
            tracing::info!(
                policy_id = %policy_id,
                exclusion_id = %exclusion_id,
                actual_policy_id = %found.policy_id,
                "remove_exclusion rejected: exclusion belongs to a different policy",
            );
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Invalid,
            );
            return Err(DomainError::Validation(format!(
                "exclusion {exclusion_id} belongs to a different policy"
            ))
            .into());
        }

        let event = ExclusionRemoved {
            policy_id,
            exclusion_id,
            reason: cmd.reason,
        };

        let base = ScanPolicyReplay {
            policy: parent,
            exclusions,
        };

        let outcome = match self
            .mutate_policy_stream(policy_id, &base, &actor, |state| {
                if state.policy.archived {
                    return Err(DomainError::Validation(format!(
                        "policy '{}' is archived",
                        state.policy.name
                    ))
                    .into());
                }
                if !state
                    .exclusions
                    .iter()
                    .any(|e| e.exclusion_id == exclusion_id)
                {
                    // The stream says this exclusion is already gone. The
                    // caller's intent is achieved, so appending a second
                    // `ExclusionRemoved` would record a removal that did
                    // not happen (ADR 0060 step (b)). The `delete` below
                    // still runs and clears the row the stream contradicts.
                    return Ok(PolicyIntent::Satisfied);
                }
                Ok(PolicyIntent::Append(vec![DomainEvent::ExclusionRemoved(
                    event.clone(),
                )]))
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                emit_curation_decision(
                    CurationDecisionLabel::UnexcludeFinding,
                    repo_label_ref,
                    curation_result_for(&e),
                );
                return Err(e);
            }
        };

        // Unconditional, and idempotent by identity: on the appended path
        // it drops the row the event retired, and on the already-removed
        // path it drops a row the stream says should not exist.
        if let Err(e) = self.projections.delete_exclusion(exclusion_id).await {
            tracing::error!(
                policy_id = %policy_id,
                exclusion_id = %exclusion_id,
                error = %e,
                "exclusion projection delete failed after successful event append \
                 — the exclusion row outlives its removal; the stream no longer \
                 states it",
            );
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Error,
            );
            return Err(e.into());
        }

        if let Err(e) = self.write_projection(policy_id, &outcome.projection).await {
            emit_curation_decision(
                CurationDecisionLabel::UnexcludeFinding,
                repo_label_ref,
                CurationDecisionResult::Error,
            );
            return Err(e);
        }

        tracing::info!(
            policy_id = %policy_id,
            exclusion_id = %exclusion_id,
            event_type = "ExclusionRemoved",
            appended = outcome.appended,
            healed = outcome.healed,
            "exclusion removed",
        );
        emit_curation_decision(
            CurationDecisionLabel::UnexcludeFinding,
            repo_label_ref,
            CurationDecisionResult::Ok,
        );

        // Removing an exclusion is a TIGHTEN — an artifact previously
        // released because the now-removed exclusion waived its blocking
        // finding may now fail the gate. This is the fail-OPEN direction
        // the status quo missed (ADR 0041): enqueue ONE async pass to
        // re-derive the population's verdicts and re-hold the now-failing
        // set. The trigger carries the removed `exclusion_id` for audit
        // attribution (invariant #3).
        self.enqueue_re_evaluation(
            policy_id,
            ReEvaluationTrigger::ExclusionRemoved { exclusion_id },
        )
        .await;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Why a walked row reached no outcome bucket. The three are told apart by
/// **who is owed something**, not by which line returned, and only one of
/// them leaves the pass incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotJudged {
    /// The pass could not judge the row and still owes it a verdict: a
    /// transient read or commit failure (a re-run may judge it), a commit
    /// that lost its version race on the attempt after a re-pair too, a
    /// stream at the event cap or one too long to read to its tail (an
    /// operator must act first), or an answer the population read cannot
    /// produce — an entity refusal of a row the read admitted, a commit
    /// that reached a status neither re-evaluation target names. The only
    /// kind that fails the job.
    Skipped,
    /// The row left the population this direction owes verdicts to during
    /// the walk, **measured**: after the commit lost its version race the
    /// pass re-read the row and found another status, a soft delete, or no
    /// row. Another writer judged it, so nobody is owed anything. A
    /// conflict alone never produces this label — see [`Attempt`].
    Superseded,
    /// There is nothing to re-derive a verdict from: a `Rejected` row with
    /// no `ScanCompleted` on its stream. A terminal, non-error answer —
    /// failing the job on it would turn every future pass for the policy
    /// red over one artifact no pass can judge.
    Undecidable,
}

/// Per-kind counts of [`NotJudged`] rows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NotJudgedTallies {
    pub skipped: u64,
    pub superseded: u64,
    pub undecidable: u64,
}

impl NotJudgedTallies {
    fn record(&mut self, kind: NotJudged) {
        match kind {
            NotJudged::Skipped => self.skipped += 1,
            NotJudged::Superseded => self.superseded += 1,
            NotJudged::Undecidable => self.undecidable += 1,
        }
    }

    fn plus(self, other: Self) -> Self {
        Self {
            skipped: self.skipped + other.skipped,
            superseded: self.superseded + other.superseded,
            undecidable: self.undecidable + other.undecidable,
        }
    }

    /// Every not-judged row, whatever the kind — the
    /// `hort_policy_reevaluation_artifacts_total{result="not_judged"}`
    /// increment.
    pub fn total(&self) -> u64 {
        self.skipped + self.superseded + self.undecidable
    }
}

/// What one **loosen**-direction row came to — the value
/// [`PolicyUseCase::re_evaluate_one_rejected`] returns, so every exit from
/// it names exactly one label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoosenRow {
    /// Released (`hort_policy_reevaluation_artifacts_total{result="released"}`).
    Released,
    /// Re-quarantined: the scan clears and the window is still open.
    ReQuarantined,
    /// The scan still blocks under the bumped policy.
    StillRejected,
    /// Held by ADR 0041 invariant #6's cross-axis conjunction.
    HeldCrossAxis,
    NotJudged(NotJudged),
}

impl LoosenRow {
    /// Whether this label records a transition the loosen walk
    /// **committed** — the two that move the artifact into the active
    /// population the tighten walk pages next. Both reach here only
    /// through [`LoosenCommit::Reached`], on the first attempt or on the
    /// one after a re-pair; a lost race is never a label. A hold, a
    /// refusal, missing evidence, a failed commit and a row another
    /// writer moved (`superseded`) commit nothing. No wildcard, so a new
    /// label is a decision here rather than a silent `false`.
    fn committed_a_transition(self) -> bool {
        match self {
            LoosenRow::Released | LoosenRow::ReQuarantined => true,
            LoosenRow::StillRejected | LoosenRow::HeldCrossAxis | LoosenRow::NotJudged(_) => false,
        }
    }
}

/// What one **tighten**-direction row came to — the value
/// [`PolicyUseCase::re_evaluate_one_active`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TightenRow {
    /// Re-held to `Rejected` under the bumped policy, on the evidence
    /// named — carried from the derivation onto the committed label.
    ReHeld(VerdictEvidence),
    /// Still clean — no event appended.
    Unchanged,
    NotJudged(NotJudged),
}

/// What a tighten verdict was derived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerdictEvidence {
    /// The latest scan's complete finding set — or the absence of any —
    /// with the exclusion set applied to it.
    Findings,
    /// The latest scan's recorded severity counts, because its findings
    /// could not be used. No exclusion applies to a count.
    RecordedCounts(SummaryFallbackCause),
}

/// Why a tighten re-hold was decided on the scan's recorded severity
/// counts rather than on its findings — the two ways
/// `scan_history::FindingsEvidence` says the findings cannot be used.
///
/// Neither reason offers running the pass again as the repair. A pass
/// re-reads the evidence it was given: bytes that do not decode, a blob
/// that is gone and a blob holding a subset read the same way on the next
/// pass. Nor does fresh evidence move the artifact by itself — a clean
/// re-scan of a `Rejected` artifact records the scan and deliberately
/// transitions nothing. The repair is a sequence, valid evidence first and
/// then a re-evaluation pass, or a curator's waive; [`Self::reason`] says
/// which evidence each cause needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryFallbackCause {
    /// The findings blob could not be used: absent from CAS, unreadable,
    /// or read whole and not decodable as findings.
    Unreadable,
    /// The findings blob holds only the most severe of the scan's
    /// findings, because the complete set did not fit; a persisted
    /// property of the record that no pass recovers.
    Truncated,
}

impl SummaryFallbackCause {
    /// Summary / log token.
    pub fn as_str(self) -> &'static str {
        match self {
            SummaryFallbackCause::Unreadable => "unreadable",
            SummaryFallbackCause::Truncated => "truncated",
        }
    }

    /// The operator-facing reason: what the evidence is, and what it
    /// takes to move the artifact. It names no repair it cannot deliver —
    /// in particular not a re-run of the pass, which by itself changes
    /// nothing a corrupt, absent or truncated blob recorded.
    pub fn reason(self) -> &'static str {
        match self {
            SummaryFallbackCause::Unreadable => {
                "the stored findings could not be used (the findings blob is absent from CAS, \
                 could not be read, or did not decode), so the re-hold was decided on the \
                 scan's recorded severity counts, to which no exclusion can apply. To move the \
                 artifact, first make valid evidence available - restore the findings blob, or \
                 re-scan the artifact so a complete findings set is recorded - and then run a \
                 re-evaluation pass for the policy; neither step moves it alone. A curator \
                 waive is the other route, where no non-waivable rejection is in force."
            }
            SummaryFallbackCause::Truncated => {
                "the stored findings blob holds only the most severe of the scan's findings, \
                 so the re-hold was decided on the scan's recorded severity counts of the \
                 complete set, to which no exclusion can apply. No re-evaluation pass recovers \
                 this: re-scan the artifact so a complete findings set that fits is recorded, \
                 and then run a re-evaluation pass for the policy; neither step moves it \
                 alone. A curator waive is the other route, where no non-waivable rejection \
                 is in force."
            }
        }
    }
}

impl From<NotJudged> for LoosenRow {
    fn from(kind: NotJudged) -> Self {
        LoosenRow::NotJudged(kind)
    }
}

impl From<NotJudged> for TightenRow {
    fn from(kind: NotJudged) -> Self {
        TightenRow::NotJudged(kind)
    }
}

/// One attempt at judging a walked row: the label it came to, or a commit
/// that lost its version race.
///
/// A lost race is deliberately **not** a label. The conflict shows only
/// that some append reached the artifact's stream after the pairing, and
/// says nothing about what it was — a verdict under this policy, or a
/// promotion request, a provenance verification, a timer release decided
/// under the old one. The per-row body answers it by re-pairing once
/// ([`PolicyUseCase::re_pair_after_lost_race`]) and judging the fresh row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt<R> {
    Labelled(R),
    LostRace,
}

impl<R: From<NotJudged>> Attempt<R> {
    /// The label of the attempt made **after** a re-pair. A second lost race
    /// is `skipped`: the row is still owed, and the job fails retryably
    /// rather than re-pairing in a loop on a stream something keeps
    /// appending to.
    fn label_after_re_pair(self, artifact_id: Uuid, direction: Direction, policy_id: Uuid) -> R {
        match self {
            Attempt::Labelled(row) => row,
            Attempt::LostRace => {
                tracing::warn!(
                    artifact_id = %artifact_id,
                    policy_id = %policy_id,
                    direction = direction.as_str(),
                    "re-evaluation: the commit lost its version race again after a re-pair; \
                     skipping artifact",
                );
                R::from(NotJudged::Skipped)
            }
        }
    }
}

/// The two populations a pass walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// `Rejected` rows — [`ArtifactRepository::list_rejected_for_policy`].
    Loosen,
    /// `Released` / `Quarantined` rows —
    /// [`ArtifactRepository::list_active_for_policy`].
    Tighten,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Direction::Loosen => "loosen",
            Direction::Tighten => "tighten",
        }
    }

    /// Whether a re-read row is still in this direction's population: the
    /// status set and the liveness filter the direction's page read admits.
    /// The policy-scope resolution is not re-asked here; a row whose
    /// repository changed policy mid-walk is judged under the policy that
    /// paged it, as the first attempt was. No wildcard, so a new status is
    /// a compile error rather than a silent "left the population".
    fn admits(self, artifact: &Artifact) -> bool {
        let in_status = match artifact.quarantine_status {
            QuarantineStatus::Rejected => self == Direction::Loosen,
            QuarantineStatus::Released | QuarantineStatus::Quarantined => {
                self == Direction::Tighten
            }
            QuarantineStatus::None | QuarantineStatus::ScanIndeterminate => false,
        };
        in_status && artifact.deleted_at.is_none()
    }
}

/// What a re-pair after a lost race found.
#[derive(Debug)]
enum RePair {
    /// The re-read row is still in the population: judge it again from this
    /// pairing.
    Stays(Box<ArtifactAtVersion>),
    /// The re-read row has left the population — another status,
    /// soft-deleted, or gone. The only source of [`NotJudged::Superseded`].
    Left,
    /// The re-read failed; nothing is known, and the row is still owed.
    Unread,
}

/// Per-outcome counters for the **loosen** direction of a re-evaluation
/// pass. `population` is counted by the walk as rows arrive and every other
/// field by [`Self::record`] from the row's label, so the two agreeing is
/// a fact about the walk rather than a definition.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LoosenTallies {
    /// Rejected rows the walk reached.
    pub population: u64,
    /// Scan still blocks under the bumped policy — no transition.
    pub still_rejected: u64,
    /// Scan cleared but the window is still active — re-`Quarantined`.
    pub reset_quarantined: u64,
    /// Scan cleared and the window elapsed and the cross-axis conjunction
    /// holds — `Released`.
    pub reset_released: u64,
    /// Held by the cross-axis conjunction (ADR 0041 invariant #6): a
    /// non-scan-clearable rejection reason, or a scan-clear artifact whose
    /// provenance / curation gate currently denies the release.
    pub held_cross_axis: u64,
    /// Rows that reached no outcome, by kind.
    pub not_judged: NotJudgedTallies,
}

impl LoosenTallies {
    fn record(&mut self, row: LoosenRow) {
        match row {
            LoosenRow::Released => self.reset_released += 1,
            LoosenRow::ReQuarantined => self.reset_quarantined += 1,
            LoosenRow::StillRejected => self.still_rejected += 1,
            LoosenRow::HeldCrossAxis => self.held_cross_axis += 1,
            LoosenRow::NotJudged(kind) => self.not_judged.record(kind),
        }
    }
}

/// What one loosen-direction commit came to, as
/// [`PolicyUseCase::commit_re_evaluation`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoosenCommit {
    /// The transition committed and the artifact reached this status.
    Reached(QuarantineStatus),
    /// The entity refused the release arm on provenance after the window
    /// closed during the pass. The artifact stays `Rejected`: a hold, the
    /// same one a later pass derives before committing.
    HeldCrossAxis,
    /// Not committed, and the pass still owes the row: a stream at the
    /// cap, an entity refusal the population read cannot produce, or a
    /// commit that failed for a reason other than a lost race.
    Skipped,
    /// Not committed: the append lost its version race. Not a label — the
    /// conflict shows only that some append reached the stream after the
    /// pairing, not what it was — so the caller re-pairs and looks.
    LostRace,
}

impl LoosenCommit {
    /// The row label a commit **came to**, which is not always the arm the
    /// pass derived: the entity re-decides the observation window against
    /// a later clock (see [`PolicyUseCase::commit_re_evaluation`]).
    /// Labelling by the derived arm would report a release as "unchanged"
    /// in `hort_policy_reevaluation_artifacts_total` while
    /// `hort_quarantine_released_total` counted it as released. Emits the
    /// per-decision metric for the outcomes that are decisions. A lost race
    /// is handed back as [`Attempt::LostRace`], never labelled here.
    fn into_attempt(self, artifact_id: Uuid) -> Attempt<LoosenRow> {
        let (row, outcome, result) = match self {
            LoosenCommit::Reached(reached) => match reached {
                QuarantineStatus::Released => (
                    LoosenRow::Released,
                    "reset_to_released",
                    PolicyEvaluationResult::ResetToReleased,
                ),
                QuarantineStatus::Quarantined => (
                    LoosenRow::ReQuarantined,
                    "reset_to_quarantined",
                    PolicyEvaluationResult::ResetToQuarantined,
                ),
                // `re_evaluate` has two targets; a commit that reached any
                // other status is one no outcome bucket describes, and
                // folding it into either would report a transition that
                // did not happen. Not a judged row: the pass cannot say
                // what it came to.
                QuarantineStatus::None
                | QuarantineStatus::Rejected
                | QuarantineStatus::ScanIndeterminate => {
                    tracing::error!(
                        artifact_id = %artifact_id,
                        reached = %reached,
                        "re-evaluation committed a status that is neither re-evaluation \
                         target; counted as not judged",
                    );
                    return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped));
                }
            },
            LoosenCommit::HeldCrossAxis => {
                emit_policy_evaluation(
                    policy_decision_point::RE_EVALUATION,
                    PolicyEvaluationResult::StillRejected,
                );
                return Attempt::Labelled(LoosenRow::HeldCrossAxis);
            }
            LoosenCommit::Skipped => {
                return Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped))
            }
            LoosenCommit::LostRace => return Attempt::LostRace,
        };
        tracing::info!(
            artifact_id = %artifact_id,
            outcome,
            "artifact re-evaluated (loosen)",
        );
        emit_policy_evaluation(policy_decision_point::RE_EVALUATION, result);
        Attempt::Labelled(row)
    }
}

/// Per-outcome counters for the **tighten** direction of a re-evaluation
/// pass. `population` is counted by the walk, every other field by
/// [`Self::record`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TightenTallies {
    /// Active rows the walk judged: every row its pages handed out, less
    /// the artifacts this pass's loosen walk committed a transition for.
    pub population: u64,
    /// Now-failing under the bumped policy — re-held (`Rejected`).
    pub re_held: u64,
    /// The subset of `re_held` decided on recorded severity counts
    /// because the findings could not be used, by cause. Never more than
    /// `re_held`: it says how a re-hold was evidenced, not what the row
    /// came to.
    pub summary_fallback: SummaryFallbackTallies,
    /// Still-clean under the bumped policy — no-op (no event appended).
    pub unchanged: u64,
    /// Rows that reached no outcome, by kind. Never `undecidable`: an
    /// active row with no scan evaluates clean (ADR 0041 invariant #4).
    pub not_judged: NotJudgedTallies,
}

impl TightenTallies {
    fn record(&mut self, row: TightenRow) {
        match row {
            TightenRow::ReHeld(evidence) => {
                self.re_held += 1;
                if let VerdictEvidence::RecordedCounts(cause) = evidence {
                    self.summary_fallback.record(cause);
                }
            }
            TightenRow::Unchanged => self.unchanged += 1,
            TightenRow::NotJudged(kind) => self.not_judged.record(kind),
        }
    }
}

/// Tighten re-holds decided on recorded severity counts, by
/// [`SummaryFallbackCause`]. `summary_fallback_re_held` in the `jobs`
/// row's summary is [`Self::total`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SummaryFallbackTallies {
    pub unreadable: u64,
    pub truncated: u64,
}

impl SummaryFallbackTallies {
    fn record(&mut self, cause: SummaryFallbackCause) {
        match cause {
            SummaryFallbackCause::Unreadable => self.unreadable += 1,
            SummaryFallbackCause::Truncated => self.truncated += 1,
        }
    }

    /// Every summary-fallback re-hold, whatever the cause.
    pub fn total(&self) -> u64 {
        self.unreadable + self.truncated
    }
}

/// How one direction's keyset walk ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum WalkEnd {
    /// A page under-fetched: the population was walked to its end.
    #[default]
    Exhausted,
    /// A page read failed after the cursor had encountered `walked` rows
    /// of this direction. Every transition already committed stands; the
    /// rows after the failed page were never reached. `walked` counts the
    /// rows the pages handed out, not the rows judged: on the tighten side
    /// it includes the artifacts the loosen walk already judged, so it can
    /// exceed that direction's population.
    PageReadFailed { walked: u64, error: String },
}

impl WalkEnd {
    /// Log / summary token.
    pub fn as_str(&self) -> &'static str {
        match self {
            WalkEnd::Exhausted => "exhausted",
            WalkEnd::PageReadFailed { .. } => "page_read_failed",
        }
    }
}

/// The pre-flight read a pass could not make, so nothing was walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightRead {
    /// The policy projection.
    Policy,
    /// The policy's exclusion set.
    Exclusions,
}

impl PreflightRead {
    /// Log / reason token.
    pub fn as_str(self) -> &'static str {
        match self {
            PreflightRead::Policy => "policy projection",
            PreflightRead::Exclusions => "exclusion set",
        }
    }
}

/// What a [`PolicyUseCase::run_policy_re_evaluation_pass`] did — the three
/// ways a pass can end, each a distinct fact for the `jobs` row.
///
/// `Walked` is far larger than the other two, and is not boxed: exactly one
/// value exists per pass, built once and handed to the handler, so the size
/// difference is a few hundred bytes once per pass and boxing would buy an
/// allocation and nothing else.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReEvaluationPass {
    /// The policy is missing or archived: nothing to walk, nothing owed.
    PolicyAbsent,
    /// The policy or its exclusions could not be read: nothing was walked
    /// and the whole population is still owed its pass.
    PreflightAborted { read: PreflightRead, error: String },
    /// Both directions were walked — each to its end, or until a page read
    /// failed (see [`WalkedPass::loosen_walk`] / [`WalkedPass::tighten_walk`]).
    Walked(WalkedPass),
}

/// How many skipped artifact ids a pass keeps for the failure text. The
/// count is always exact; the list is for an operator to start from.
pub const SKIPPED_IDS_SHOWN: usize = 10;

/// How many summary-fallback re-holds a pass names by id, with their
/// cause. The count is always exact; the list is for an operator to start
/// from.
pub const SUMMARY_FALLBACK_IDS_SHOWN: usize = 10;

/// The counts of a pass that walked, and how each direction's walk ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalkedPass {
    pub loosen: LoosenTallies,
    pub tighten: TightenTallies,
    pub loosen_walk: WalkEnd,
    pub tighten_walk: WalkEnd,
    /// The first [`SKIPPED_IDS_SHOWN`] artifacts labelled
    /// [`NotJudged::Skipped`], in walk order.
    pub skipped_ids: Vec<Uuid>,
    /// The first [`SUMMARY_FALLBACK_IDS_SHOWN`] artifacts re-held on
    /// recorded severity counts, with the cause, in walk order.
    pub summary_fallback_ids: Vec<(Uuid, SummaryFallbackCause)>,
}

impl WalkedPass {
    fn note_not_judged(&mut self, artifact_id: Uuid, kind: NotJudged) {
        if kind == NotJudged::Skipped && self.skipped_ids.len() < SKIPPED_IDS_SHOWN {
            self.skipped_ids.push(artifact_id);
        }
    }

    fn note_summary_fallback(&mut self, artifact_id: Uuid, cause: SummaryFallbackCause) {
        if self.summary_fallback_ids.len() < SUMMARY_FALLBACK_IDS_SHOWN {
            self.summary_fallback_ids.push((artifact_id, cause));
        }
    }

    /// Rows judged, both directions. An artifact this pass's loosen walk
    /// committed a transition for is judged there and only there — the
    /// tighten walk passes over it — so it is counted once.
    pub fn population(&self) -> u64 {
        self.loosen.population + self.tighten.population
    }

    pub fn released(&self) -> u64 {
        self.loosen.reset_released
    }

    pub fn re_held(&self) -> u64 {
        self.tighten.re_held
    }

    /// Every row whose download status the pass left as it was: loosen
    /// still-rejected, the re-quarantine arm (still held), the cross-axis
    /// holds, and tighten still-clean.
    pub fn unchanged(&self) -> u64 {
        self.loosen.still_rejected
            + self.loosen.reset_quarantined
            + self.loosen.held_cross_axis
            + self.tighten.unchanged
    }

    /// Not-judged rows by kind, both directions.
    pub fn not_judged(&self) -> NotJudgedTallies {
        self.loosen.not_judged.plus(self.tighten.not_judged)
    }

    /// The run summary of a `policy-reevaluation` job — **the one shape**,
    /// written to `jobs.result_summary` by the handler, carried field for
    /// field by the pass-completion `info!` line, and documented on the
    /// kind's entry in `ADMIN_INVOKABLE_TASK_KINDS`. `policy_absent` marks
    /// the no-op over a missing or archived policy, whose counts are all
    /// zero.
    pub fn result_summary(
        &self,
        policy_id: Uuid,
        trigger: ReEvaluationTrigger,
        policy_absent: bool,
    ) -> serde_json::Value {
        let not_judged = self.not_judged();
        serde_json::json!({
            "policy_id": policy_id,
            "trigger": trigger,
            "policy_absent": policy_absent,
            "population": self.population(),
            "released": self.released(),
            "re_held": self.re_held(),
            "unchanged": self.unchanged(),
            "not_judged": not_judged.total(),
            "skipped": not_judged.skipped,
            "superseded": not_judged.superseded,
            "undecidable": not_judged.undecidable,
            "loosen_population": self.loosen.population,
            "reset_released": self.loosen.reset_released,
            "reset_quarantined": self.loosen.reset_quarantined,
            "still_rejected": self.loosen.still_rejected,
            "held_cross_axis": self.loosen.held_cross_axis,
            "tighten_population": self.tighten.population,
            "tighten_unchanged": self.tighten.unchanged,
            "summary_fallback_re_held": self.tighten.summary_fallback.total(),
            "summary_fallback_unreadable": self.tighten.summary_fallback.unreadable,
            "summary_fallback_truncated": self.tighten.summary_fallback.truncated,
            "summary_fallback_artifacts": self.summary_fallback_artifacts(),
            "summary_fallback_reasons": self.summary_fallback_reasons(),
        })
    }

    /// The first [`SUMMARY_FALLBACK_IDS_SHOWN`] summary-fallback re-holds,
    /// as `[{ artifact_id, cause }]`.
    pub fn summary_fallback_artifacts(&self) -> serde_json::Value {
        self.summary_fallback_ids
            .iter()
            .map(|(artifact_id, cause)| {
                serde_json::json!({ "artifact_id": artifact_id, "cause": cause.as_str() })
            })
            .collect()
    }

    /// `{ cause: reason }` for every cause this pass re-held on — empty
    /// when it re-held on none.
    pub fn summary_fallback_reasons(&self) -> serde_json::Value {
        let tallies = self.tighten.summary_fallback;
        let mut reasons = serde_json::Map::new();
        for (cause, count) in [
            (SummaryFallbackCause::Unreadable, tallies.unreadable),
            (SummaryFallbackCause::Truncated, tallies.truncated),
        ] {
            if count > 0 {
                reasons.insert(cause.as_str().to_string(), cause.reason().into());
            }
        }
        serde_json::Value::Object(reasons)
    }
}

/// One direction's keyset cursor: the last id seen and how many rows the
/// walk has been handed — **encountered**, which is not the same as
/// judged: the tighten walk passes over the artifacts the loosen walk
/// already judged, and the cursor still moves past them. Shared by both
/// walks so they cannot page differently.
///
/// There is no offset to correct for departures: a row the walk moves out
/// of its population, or one another writer removes, is behind the cursor
/// or ahead of it, and neither case moves the rows still to come.
#[derive(Debug, Default)]
struct KeysetWalk {
    after_id: Option<Uuid>,
    walked: u64,
}

impl KeysetWalk {
    /// One round-trip per 1 000 rows (`IdKeysetRequest::new` caps there).
    const PER_PAGE: u64 = 1_000;

    /// The next page: strictly after the last id seen, from the smallest
    /// id on the first call.
    fn request(&self) -> IdKeysetRequest {
        IdKeysetRequest::new(self.after_id, Self::PER_PAGE)
    }

    /// Record a page the walk has encountered; `true` while another page
    /// may follow. A page shorter than the (capped) limit it was asked for
    /// is the last one.
    fn advance(&mut self, request: IdKeysetRequest, page: &[Artifact]) -> bool {
        self.walked += page.len() as u64;
        match page.last() {
            Some(last) if page.len() as u64 >= request.limit => {
                self.after_id = Some(last.id);
                true
            }
            _ => false,
        }
    }

    /// End the walk on a failed page read. `walked` is the rows the cursor
    /// encountered before it; every transition already committed stands,
    /// and the rows after it were never reached.
    fn failed(&self, direction: &'static str, policy_id: Uuid, e: &DomainError) -> WalkEnd {
        tracing::error!(
            policy_id = %policy_id,
            direction,
            walked = self.walked,
            after_id = ?self.after_id,
            error = %e,
            "policy re-evaluation pass: population page read failed after the walk \
             encountered the rows counted in `walked`; it stops here and the transitions \
             already committed stand",
        );
        WalkEnd::PageReadFailed {
            walked: self.walked,
            error: e.to_string(),
        }
    }
}

/// The curation-decision metric label an error from a self-healing
/// policy-stream mutation earns.
///
/// A lost version race is a `Conflict` on the first attempt and
/// [`DomainError::Contended`] once the re-base has also lost it — both are
/// the same thing to a curator watching
/// `hort_curation_decisions_total{result="conflict"}`, and neither is the
/// `error` bucket an infrastructure failure belongs in.
fn curation_result_for(err: &AppError) -> CurationDecisionResult {
    match err {
        AppError::Domain(DomainError::Conflict(_) | DomainError::Contended(_)) => {
            CurationDecisionResult::Conflict
        }
        _ => CurationDecisionResult::Error,
    }
}

/// Refuse a projection whose quarantine observation window is negative
/// (ADR 0007).
///
/// **The one rule, over the projection about to be written**, rather than
/// over the one field a command happened to set — which is what makes it
/// reach the case no per-field check would: a legacy negative value a
/// command leaves alone is still in the projection the upsert carries,
/// and the column's own `CHECK` refuses that write whatever field the
/// command was about. Asked here, the refusal names the field and the
/// value; asked by the adapter, it names a constraint. Setting a
/// non-negative duration in the same update is the way out, and that
/// update passes.
///
/// A duration is not negative, and the consumers of
/// `quarantine_duration_secs` do not agree on what a negative one would
/// mean. The ingest gate reads `effective_duration_secs <= 0` and so
/// treats it as the explicit permissive zero; `SeedImportUseCase`'s
/// backdated anchor *subtracts* it, so a value past its margin stamps a
/// `quarantine_window_start` in the future where zero stamps one in the
/// past; the boot posture summary counts permissive policies with `== 0`
/// and does not see it; and the deadline the curation queue and a served
/// index report moves before the window anchor. The release sweep's
/// `.max(0)` is one reader's answer to that, and the right posture for a
/// reader that cannot trust a table it does not own — but one reader's
/// answer is not the invariant.
///
/// Every writer asks before any event is appended — `create_policy` of
/// the projection its `PolicyCreated` snapshot is encoded from,
/// `update_policy`'s `decide` closure of the state its diff is taken
/// against (on the first pass and on every re-base), and
/// `archive_policy`, `reactivate_policy`, `add_exclusion` and
/// `remove_exclusion` of the row they are about to write back — so a
/// refusal leaves the stream and the row untouched. Those six are the
/// whole census of projection writers, and
/// `tests/policy_writes_check_the_window.rs` is what holds it: while
/// this comment was the only statement of the rule the census was
/// counted short twice, and the two writers it missed
/// (`add_exclusion` / `remove_exclusion`) are the two reachable from a
/// live admin route.
///
/// `remedy` is the tail each caller appends, because the way out is not
/// the same at all six. At a write the command in hand carries a value,
/// so the way out is one field
/// ([`NONNEGATIVE_WINDOW_WRITE_REMEDY`]); at archival there is no value
/// to converge with ([`NONNEGATIVE_WINDOW_ARCHIVE_REMEDY`]); an
/// exclusion change is one ordinary policy apply away from a converged
/// row ([`NONNEGATIVE_WINDOW_EXCLUSION_REMEDY`]); and reactivation has
/// no route at all and says so
/// ([`NONNEGATIVE_WINDOW_REACTIVATE_REMEDY`]). The predicate, the field
/// name and the value stay here: one rule, six askers, four tails.
fn require_nonnegative_quarantine_duration(
    projection: &ScanPolicyProjection,
    remedy: &str,
) -> AppResult<()> {
    if projection.quarantine_duration_secs < 0 {
        return Err(DomainError::Validation(format!(
            "quarantine_duration_secs must not be negative; policy '{}' carries {} \
             (0 is the explicit permissive window); {remedy}",
            projection.name, projection.quarantine_duration_secs
        ))
        .into());
    }
    Ok(())
}

/// The way out of a negative quarantine window at a **write**: the
/// command in hand sets the field, so one non-negative value in the
/// same command converges the row.
const NONNEGATIVE_WINDOW_WRITE_REMEDY: &str = "set a non-negative duration in the same write";

/// The way out at **archival**, which is the one asker with no value to
/// converge with: `archive_policy` writes the projection back as it
/// stands, and `PolicyArchived` is not authorship for a duration change,
/// so the value has to be fixed through the policy write path first.
/// Every live caller of that path is gitops apply
/// (`apply_config_use_case::scan_policies`), so the message names the
/// two applies it takes rather than an API verb no installation has.
const NONNEGATIVE_WINDOW_ARCHIVE_REMEDY: &str =
    "the duration has to be set non-negative through the policy write path before the policy \
     can be retired, because archiving writes the projection back as it stands; for a gitops \
     installation: re-declare the policy with a non-negative quarantineDuration and apply, \
     then remove it and apply again";

/// The way out at **exclusion management**, the two askers reachable
/// from a live admin route (`POST /api/v1/admin/policies/{policy_id}/
/// exclusions` and `DELETE …/exclusions/{cve_id}`). Unlike archival this
/// is one step, and the reason is the state the policy has to be in to
/// get here: both methods refuse an archived parent, an active policy is
/// one the desired tree still declares, and a declared `quarantineDuration`
/// is parsed through `humantime` and so is never negative. So the next
/// apply's diff finds the declared value and the stored one different
/// and converges the row through `update_policy`, after which the
/// exclusion change goes through — and carries its re-evaluation pass
/// with it, which the post-append failure does not.
const NONNEGATIVE_WINDOW_EXCLUSION_REMEDY: &str =
    "the exclusion change cannot be written while the policy's own row carries that value, \
     because writing an exclusion re-writes the parent policy row; declare a non-negative \
     quarantineDuration for this policy and apply, which converges the row through the \
     policy write path, then re-issue this request";

/// The way out at **reactivation**, which is that there is not one — and
/// saying so is the point.
///
/// `reactivate_policy`'s only caller is gitops apply re-declaring an
/// archived policy, and that apply reactivates FIRST and applies the
/// declared spec afterwards (`apply_config_use_case::scan_policies`,
/// which propagates this refusal with `?`). So the re-declaration that
/// would converge the row is exactly what triggers the refusal, and it
/// never reaches the `update_policy` that carries the duration. An
/// archived policy has no other write path at all — `update_policy`
/// refuses an archived row.
///
/// Naming a route here would name one that does not exist, and an
/// operator who sees only a failing apply retries it forever.
/// Reordering the apply pipeline to manufacture a route would change the
/// event order of every reactivation to serve a defect no installation
/// is known to carry, so the honest message is the trap itself.
const NONNEGATIVE_WINDOW_REACTIVATE_REMEDY: &str =
    "there is no supported way out from here: an apply that re-declares an archived policy \
     reactivates it before it applies the declared quarantineDuration, so the \
     re-declaration that would converge this value is refused before it can apply, and an \
     archived policy has no other write path that carries a duration; stop re-applying and \
     escalate this row";

/// Apply an [`UpdatePolicyCommand`]'s `Set` values to a projection,
/// producing the state the caller is asking for.
///
/// One line per field, and **no comparison**: deciding what changed is
/// [`diff_policy_fields`]'s job, and it compares the two projections
/// through the same per-field encoding the `PolicyUpdated` events carry.
///
/// This is the half that used to be written twice — once to build the
/// event, once to mutate the projection to be written — with nothing but
/// adjacency holding the two spellings together. A field whose event said
/// one thing and whose projection edit said another would have been
/// invisible until a fold disagreed with the row, which is exactly the
/// drift the single mapping removes.
fn desired_projection(
    cmd: &UpdatePolicyCommand,
    current: &ScanPolicyProjection,
) -> ScanPolicyProjection {
    let mut desired = current.clone();
    if let FieldChange::Set(v) = &cmd.name {
        desired.name = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.scope {
        desired.scope = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.severity_threshold {
        desired.severity_threshold = *v;
    }
    if let FieldChange::Set(v) = &cmd.quarantine_duration_secs {
        desired.quarantine_duration_secs = *v;
    }
    if let FieldChange::Set(v) = &cmd.require_approval {
        desired.require_approval = *v;
    }
    if let FieldChange::Set(v) = &cmd.provenance_mode {
        desired.provenance_mode = *v;
    }
    if let FieldChange::Set(v) = &cmd.provenance_backends {
        desired.provenance_backends = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.provenance_identities {
        desired.provenance_identities = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.max_artifact_age_secs {
        desired.max_artifact_age_secs = *v;
    }
    if let FieldChange::Set(v) = &cmd.license_policy {
        desired.license_policy = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.scan_backends {
        desired.scan_backends = v.clone();
    }
    if let FieldChange::Set(v) = &cmd.rescan_interval_hours {
        desired.rescan_interval_hours = *v;
    }
    if let FieldChange::Set(v) = &cmd.negligible_action {
        desired.negligible_action = *v;
    }
    if let FieldChange::Set(v) = &cmd.enforcement {
        desired.enforcement = *v;
    }
    desired
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    // The field vocabulary is only asserted on, never written by the
    // production path here any more: the one place that maps a
    // `PolicyField` to a projection field is the domain fold.
    use hort_domain::events::PolicyField;

    use hort_domain::events::{ApiActor, PersistedEvent, RejectionReason};
    use hort_domain::ports::event_store::{AppendResult, ReadFrom, SubscribeFrom};
    use hort_domain::ports::BoxFuture;

    use crate::use_cases::test_support::{
        persisted_artifact_rejected, persisted_policy_evaluated, persisted_provenance_verified,
        persisted_scan_completed,
    };

    use super::*;

    // -- Test helpers --------------------------------------------------------

    fn api_actor() -> Actor {
        Actor::Api(ApiActor {
            user_id: Uuid::new_v4(),
        })
    }

    fn sample_create_command(name: &str) -> CreatePolicyCommand {
        CreatePolicyCommand {
            name: name.into(),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::High,
            quarantine_duration_secs: 24 * 3600,
            require_approval: true,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: Some(90 * 24 * 3600),
            license_policy: serde_json::json!({
                "allowed": ["Apache-2.0", "MIT"],
                "denied": ["GPL-3.0"],
            }),
            scan_backends: vec!["trivy".to_string()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
        }
    }

    fn sample_projection(policy_id: Uuid, stream_version: u64) -> ScanPolicyProjection {
        let now = Utc::now();
        ScanPolicyProjection {
            policy_id,
            name: "prod-default".into(),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::High,
            quarantine_duration_secs: 24 * 3600,
            require_approval: true,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: Some(90 * 24 * 3600),
            license_policy: serde_json::json!({
                "allowed": ["Apache-2.0", "MIT"],
            }),
            archived: false,
            scan_backends: vec!["trivy".to_string()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version,
            created_at: now,
            updated_at: now,
        }
    }

    // -- MockEventStore ------------------------------------------------------
    //
    // Local to this module so we can:
    //   - inject append errors per-call (the shared MockEventStore doesn't),
    //   - inspect `appended_batches` exactly (matches existing pattern),
    //   - control the `AppendResult.stream_position` returned per call so
    //     the use-case-side `projection.stream_version = result.stream_position`
    //     can be observed against a known value.

    struct MockEventStore {
        appended: Mutex<Vec<AppendEvents>>,
        next_results: Mutex<Vec<DomainResultAppend>>,
        /// Pre-seeded events keyed by `StreamId`. Returned by
        /// `read_stream` so re-eval-pass tests can stage a
        /// `ScanCompleted` on the artifact stream before the pass
        /// reads it. Default is empty (existing tests do not
        /// `read_stream`).
        seeded_streams: Mutex<HashMap<StreamId, Vec<PersistedEvent>>>,
        /// When `Some`, the NEXT `read_stream` call returns this error
        /// (consumed on fire). Used to exercise the re-evaluation pass's
        /// infrastructure-error skip branches (ADR 0041).
        next_read_error: Mutex<Option<DomainError>>,
        /// Running `read_stream` call count + an optional `(nth, err)` to
        /// fail a SPECIFIC read (1-based). A test arms a read index it
        /// expects NOT to exist to pin that a path observes a stream only
        /// once — see `re_eval_provenance_is_answered_from_the_paired_stream`.
        read_count: Mutex<usize>,
        fail_read_at: Mutex<Option<(usize, DomainError)>>,
        /// Per-stream one-shot replacement installed AFTER the next
        /// `read_stream` of that stream serves the current content —
        /// models a concurrent append landing immediately after the
        /// `ArtifactAtVersion` pairing read. Seeded via
        /// [`set_stream_after_next_read`](Self::set_stream_after_next_read).
        stream_after_next_read: Mutex<HashMap<StreamId, Vec<PersistedEvent>>>,
    }

    enum DomainResultAppend {
        Ok(AppendResult),
        Err(DomainError),
    }

    impl MockEventStore {
        fn new() -> Self {
            Self {
                appended: Mutex::new(Vec::new()),
                next_results: Mutex::new(Vec::new()),
                seeded_streams: Mutex::new(Default::default()),
                next_read_error: Mutex::new(None),
                read_count: Mutex::new(0),
                fail_read_at: Mutex::new(None),
                stream_after_next_read: Mutex::new(Default::default()),
            }
        }

        /// Total `read_stream` invocations so far (including failed ones).
        /// Lets a test pin "this path observed the artifact stream exactly
        /// once" — the property that makes one observation of evidence and
        /// append version the same observation.
        fn read_stream_call_count(&self) -> usize {
            *self.read_count.lock().unwrap()
        }

        /// Arm a one-shot stream replacement: the NEXT `read_stream` of
        /// `stream_id` serves the CURRENT content, then `events` replaces
        /// it so every subsequent read — and every version probe — sees
        /// the new state. This is how the interleaving tests land a
        /// concurrent verdict in the window between a pairing and the
        /// append it fixed the version for.
        fn set_stream_after_next_read(&self, stream_id: StreamId, events: Vec<PersistedEvent>) {
            self.stream_after_next_read
                .lock()
                .unwrap()
                .insert(stream_id, events);
        }

        /// Arm the NEXT `read_stream` to fail once with `err`. Consumed
        /// on fire — used to drive the pass's read-error skip branches.
        fn fail_next_read_stream(&self, err: DomainError) {
            *self.next_read_error.lock().unwrap() = Some(err);
        }

        /// Arm the `nth` (1-based) `read_stream` call to fail with `err`,
        /// every earlier read succeeding. Used to fail only the provenance
        /// read in the release arm (the 4th stream read).
        fn fail_read_stream_at(&self, nth: usize, err: DomainError) {
            *self.fail_read_at.lock().unwrap() = Some((nth, err));
        }

        /// Push the result the next `append` call should return. Calls
        /// pop in FIFO order; if the queue empties, `append` synthesises
        /// `Ok(AppendResult { stream_position: events.len() - 1, .. })`.
        fn push_append_result(&self, r: AppendResult) {
            self.next_results
                .lock()
                .unwrap()
                .push(DomainResultAppend::Ok(r));
        }

        fn push_append_error(&self, e: DomainError) {
            self.next_results
                .lock()
                .unwrap()
                .push(DomainResultAppend::Err(e));
        }

        fn appended_batches(&self) -> Vec<AppendEvents> {
            self.appended.lock().unwrap().clone()
        }

        /// Seed the stream with a list of persisted events.
        /// Re-eval-pass tests use this to plant a `ScanCompleted` on
        /// the artifact stream before invoking `add_exclusion`.
        fn seed_stream(&self, stream_id: StreamId, events: Vec<PersistedEvent>) {
            self.seeded_streams
                .lock()
                .unwrap()
                .insert(stream_id, events);
        }

        /// What a seeded stream currently holds — the read half of
        /// [`Self::seed_stream`], for a fixture that extends a stream a
        /// helper already planted.
        fn seeded_stream(&self, stream_id: &StreamId) -> Vec<PersistedEvent> {
            self.seeded_streams
                .lock()
                .unwrap()
                .get(stream_id)
                .cloned()
                .unwrap_or_default()
        }
    }

    impl crate::use_cases::test_support::PairedEventStore for MockEventStore {
        fn current_expected_version(&self, stream_id: &StreamId) -> ExpectedVersion {
            match self
                .seeded_streams
                .lock()
                .unwrap()
                .get(stream_id)
                .and_then(|events| events.last())
            {
                Some(last) => ExpectedVersion::Exact(last.stream_position),
                None => ExpectedVersion::NoStream,
            }
        }

        /// Fold the committed batch onto the end of the stream
        /// `read_stream` serves, so a transition the paired
        /// `MockArtifactLifecycle` committed is one the re-evaluation
        /// pass can read back — as it would from the adapter, which
        /// appends inside the same transaction as the artifact row.
        fn publish_committed(&self, batch: &AppendEvents) {
            let mut streams = self.seeded_streams.lock().unwrap();
            let stream = streams.entry(batch.stream_id.clone()).or_default();
            let first_position = stream.last().map_or(0, |last| last.stream_position + 1);
            for (offset, to_append) in batch.events.iter().enumerate() {
                let position = first_position + offset as u64;
                stream.push(PersistedEvent {
                    event_id: to_append.event_id,
                    stream_id: batch.stream_id.clone(),
                    stream_position: position,
                    // No cross-stream sequence in this mock; the
                    // per-stream position is the only ordering its
                    // readers consult.
                    global_position: position,
                    event: to_append.event.clone(),
                    correlation_id: batch.correlation_id,
                    causation_id: batch.causation_id,
                    actor: batch.actor.clone(),
                    event_version: 1,
                    stored_at: Utc::now(),
                });
            }
        }
    }

    impl EventStore for MockEventStore {
        fn append(
            &self,
            batch: AppendEvents,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<AppendResult>> {
            let count = batch.events.len() as u64;
            let next = self.next_results.lock().unwrap().pop();
            self.appended.lock().unwrap().push(batch);
            Box::pin(async move {
                match next {
                    Some(DomainResultAppend::Ok(r)) => Ok(r),
                    Some(DomainResultAppend::Err(e)) => Err(e),
                    None => Ok(AppendResult {
                        stream_position: count.saturating_sub(1),
                        global_positions: (0..count).collect(),
                    }),
                }
            })
        }

        fn read_stream(
            &self,
            stream_id: &StreamId,
            _from: ReadFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<PersistedEvent>>> {
            if let Some(err) = self.next_read_error.lock().unwrap().take() {
                return Box::pin(async move { Err(err) });
            }
            {
                let mut count = self.read_count.lock().unwrap();
                *count += 1;
                let mut at = self.fail_read_at.lock().unwrap();
                if let Some((nth, _)) = at.as_ref() {
                    if *nth == *count {
                        let err = at.take().unwrap().1;
                        return Box::pin(async move { Err(err) });
                    }
                }
            }
            let res = self
                .seeded_streams
                .lock()
                .unwrap()
                .get(stream_id)
                .cloned()
                .unwrap_or_default();
            // One-shot post-read swap (see `set_stream_after_next_read`):
            // this read serves the current content; everything afterwards
            // sees the armed replacement.
            if let Some(next) = self
                .stream_after_next_read
                .lock()
                .unwrap()
                .remove(stream_id)
            {
                self.seeded_streams
                    .lock()
                    .unwrap()
                    .insert(stream_id.clone(), next);
            }
            Box::pin(async move { Ok(res) })
        }

        fn read_category(
            &self,
            _category: hort_domain::events::StreamCategory,
            _from: SubscribeFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<PersistedEvent>>> {
            Box::pin(async move { Ok(Vec::new()) })
        }

        // Retention stubs: policy-local mock; retention paths are
        // unreachable from policy use case, panic on call.
        fn delete_stream(
            &self,
            _stream_id: StreamId,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::ports::event_store::SealOutcome>,
        > {
            Box::pin(async { unimplemented!("retention path unreachable from policy tests") })
        }

        fn archive_stream(
            &self,
            _stream_id: StreamId,
            _target: &str,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<
            '_,
            hort_domain::error::DomainResult<hort_domain::ports::event_store::SealOutcome>,
        > {
            Box::pin(async { unimplemented!("retention path unreachable from policy tests") })
        }
    }

    // -- MockPolicyProjectionRepository --------------------------------------

    struct MockPolicyProjections {
        by_id: Mutex<HashMap<Uuid, ScanPolicyProjection>>,
        by_name: Mutex<HashMap<String, ScanPolicyProjection>>,
        upserts: Mutex<Vec<ScanPolicyProjection>>,
        next_upsert_error: Mutex<Option<DomainError>>,
        // Exclusion-side state — inert by default so 14a-2 tests are
        // unaffected. Per-policy bucket lets one mock back tests for
        // multiple policies if needed.
        exclusions: Mutex<HashMap<Uuid, Vec<ExclusionProjection>>>,
        exclusion_upserts: Mutex<Vec<ExclusionProjection>>,
        exclusion_deletes: Mutex<Vec<Uuid>>,
        next_upsert_exclusion_error: Mutex<Option<DomainError>>,
        next_delete_exclusion_error: Mutex<Option<DomainError>>,
        next_find_by_id_error: Mutex<Option<DomainError>>,
        next_list_exclusions_error: Mutex<Option<DomainError>>,
    }

    impl MockPolicyProjections {
        fn new() -> Self {
            Self {
                by_id: Mutex::new(Default::default()),
                by_name: Mutex::new(Default::default()),
                upserts: Mutex::new(Vec::new()),
                next_upsert_error: Mutex::new(None),
                exclusions: Mutex::new(Default::default()),
                exclusion_upserts: Mutex::new(Vec::new()),
                exclusion_deletes: Mutex::new(Vec::new()),
                next_upsert_exclusion_error: Mutex::new(None),
                next_delete_exclusion_error: Mutex::new(None),
                next_find_by_id_error: Mutex::new(None),
                next_list_exclusions_error: Mutex::new(None),
            }
        }

        fn fail_next_find_by_id(&self, e: DomainError) {
            *self.next_find_by_id_error.lock().unwrap() = Some(e);
        }

        fn fail_next_list_exclusions(&self, e: DomainError) {
            *self.next_list_exclusions_error.lock().unwrap() = Some(e);
        }

        fn insert(&self, p: ScanPolicyProjection) {
            self.by_id.lock().unwrap().insert(p.policy_id, p.clone());
            self.by_name.lock().unwrap().insert(p.name.clone(), p);
        }

        fn fail_next_upsert(&self, e: DomainError) {
            *self.next_upsert_error.lock().unwrap() = Some(e);
        }

        fn upserts(&self) -> Vec<ScanPolicyProjection> {
            self.upserts.lock().unwrap().clone()
        }

        fn insert_exclusion(&self, e: ExclusionProjection) {
            self.exclusions
                .lock()
                .unwrap()
                .entry(e.policy_id)
                .or_default()
                .push(e);
        }

        /// Inject an arbitrary exclusion list against the lookup key
        /// `key_policy_id` regardless of what `policy_id` field the
        /// inner exclusions actually carry. Used by the
        /// "exclusion belongs to a different policy" defence-in-depth
        /// test to manufacture a faulty-adapter scenario.
        fn force_exclusion_list_for(&self, key_policy_id: Uuid, list: Vec<ExclusionProjection>) {
            self.exclusions.lock().unwrap().insert(key_policy_id, list);
        }

        fn fail_next_upsert_exclusion(&self, e: DomainError) {
            *self.next_upsert_exclusion_error.lock().unwrap() = Some(e);
        }

        fn fail_next_delete_exclusion(&self, e: DomainError) {
            *self.next_delete_exclusion_error.lock().unwrap() = Some(e);
        }

        fn exclusion_upserts(&self) -> Vec<ExclusionProjection> {
            self.exclusion_upserts.lock().unwrap().clone()
        }

        fn exclusion_deletes(&self) -> Vec<Uuid> {
            self.exclusion_deletes.lock().unwrap().clone()
        }
    }

    impl PolicyProjectionRepository for MockPolicyProjections {
        fn find_by_id(
            &self,
            id: Uuid,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>> {
            if let Some(e) = self.next_find_by_id_error.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            let res = self.by_id.lock().unwrap().get(&id).cloned();
            Box::pin(async move { Ok(res) })
        }

        fn find_by_name(
            &self,
            name: &str,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>> {
            let res = self
                .by_name
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .filter(|p| !p.archived);
            Box::pin(async move { Ok(res) })
        }

        fn find_by_name_including_archived(
            &self,
            name: &str,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>> {
            let res = self.by_name.lock().unwrap().get(name).cloned();
            Box::pin(async move { Ok(res) })
        }

        fn list_active(
            &self,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<ScanPolicyProjection>>> {
            let res: Vec<_> = self
                .by_id
                .lock()
                .unwrap()
                .values()
                .filter(|p| !p.archived)
                .cloned()
                .collect();
            Box::pin(async move { Ok(res) })
        }

        fn list_exclusions_for_policy(
            &self,
            policy_id: Uuid,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<ExclusionProjection>>> {
            if let Some(e) = self.next_list_exclusions_error.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            let res = self
                .exclusions
                .lock()
                .unwrap()
                .get(&policy_id)
                .cloned()
                .unwrap_or_default();
            Box::pin(async move { Ok(res) })
        }

        fn upsert(
            &self,
            projection: &ScanPolicyProjection,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            if let Some(e) = self.next_upsert_error.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            // Mirror the would-be DB insertion into both indexes.
            self.by_id
                .lock()
                .unwrap()
                .insert(projection.policy_id, projection.clone());
            self.by_name
                .lock()
                .unwrap()
                .insert(projection.name.clone(), projection.clone());
            self.upserts.lock().unwrap().push(projection.clone());
            Box::pin(async move { Ok(()) })
        }

        fn upsert_exclusion(
            &self,
            exclusion: &ExclusionProjection,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            if let Some(e) = self.next_upsert_exclusion_error.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            self.exclusions
                .lock()
                .unwrap()
                .entry(exclusion.policy_id)
                .or_default()
                .push(exclusion.clone());
            self.exclusion_upserts
                .lock()
                .unwrap()
                .push(exclusion.clone());
            Box::pin(async move { Ok(()) })
        }

        fn delete_exclusion(
            &self,
            exclusion_id: Uuid,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            if let Some(e) = self.next_delete_exclusion_error.lock().unwrap().take() {
                return Box::pin(async move { Err(e) });
            }
            // Drop matching rows across all policy buckets.
            for bucket in self.exclusions.lock().unwrap().values_mut() {
                bucket.retain(|e| e.exclusion_id != exclusion_id);
            }
            self.exclusion_deletes.lock().unwrap().push(exclusion_id);
            Box::pin(async move { Ok(()) })
        }
    }

    /// Default `RepositoryAccessUseCase` for policy tests: empty repo
    /// store + disabled RBAC + `include_repository_label = true`. The
    /// store is empty so `metric_label(repo_id)` returns the `unknown`
    /// sentinel for any id — fine for existing exclusion tests that
    /// don't assert the resolved-key shape (dedicated tests seed a real
    /// repository for that assertion).
    fn default_repository_access() -> Arc<RepositoryAccessUseCase> {
        use crate::use_cases::repository_access::RbacAccess;
        Arc::new(RepositoryAccessUseCase::new(
            Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
            RbacAccess::Disabled,
            true,
        ))
    }

    /// Build a `RepositoryAccessUseCase` seeded with a single
    /// repository so exclusion tests can assert the
    /// `repository="<key>"` label resolution on the curation metric.
    fn repository_access_with_key(
        repo_id: Uuid,
        repo_key: &str,
        include_label: bool,
    ) -> Arc<RepositoryAccessUseCase> {
        use crate::use_cases::repository_access::RbacAccess;
        let repos = Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new());
        let mut r = crate::use_cases::test_support::sample_repository();
        r.id = repo_id;
        r.key = repo_key.into();
        repos.insert(r);
        Arc::new(RepositoryAccessUseCase::new(
            repos,
            RbacAccess::Disabled,
            include_label,
        ))
    }

    /// Seed `events` with the policy stream a real producer would have
    /// written for `projection`, plus `extra` events after the opening
    /// `PolicyCreated`. Returns the tail `stream_position`.
    ///
    /// The `PolicyCreated` payload is encoded by the same
    /// `policy_config_snapshot` the create path uses, so the seeded corpus
    /// is something this system could actually have appended — a corpus
    /// the fold would refuse is a premise production cannot show. Every
    /// event is run through `DomainEvent::validate` for the same reason:
    /// the production event store validates on append, so an event this
    /// seeding accepted and the adapter would reject is an event no
    /// producer can write.
    fn seed_policy_stream(
        events: &MockEventStore,
        projection: &ScanPolicyProjection,
        extra: Vec<DomainEvent>,
    ) -> u64 {
        let created = DomainEvent::PolicyCreated(PolicyCreated {
            policy_id: projection.policy_id,
            name: projection.name.clone(),
            scope: projection.scope.clone(),
            config_snapshot: policy_config_snapshot(projection),
        });
        let stream_id = StreamId::policy(projection.policy_id);
        let persisted: Vec<PersistedEvent> = std::iter::once(created)
            .chain(extra)
            .enumerate()
            .map(|(i, event)| {
                event
                    .validate()
                    .expect("seeded events must be ones a producer could append");
                PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: stream_id.clone(),
                    stream_position: i as u64,
                    global_position: i as u64,
                    event,
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: api_actor(),
                    event_version: 1,
                    stored_at: DateTime::from_timestamp(1_000 + i as i64, 0).expect("in range"),
                }
            })
            .collect();
        let tail = persisted.len() as u64 - 1;
        events.seed_stream(stream_id, persisted);
        tail
    }

    fn make_use_case() -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
    ) {
        make_use_case_with_repo_access(default_repository_access())
    }

    /// Variant that lets the caller supply a pre-built
    /// `RepositoryAccessUseCase` — used by tests that pin the
    /// `hort_curation_decisions_total{repository=…}` label resolution.
    fn make_use_case_with_repo_access(
        repository_access: Arc<RepositoryAccessUseCase>,
    ) -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
    ) {
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        // Most tests don't exercise the re-evaluation
        // pass — `add_exclusion`'s post-projection-upsert pass is a
        // no-op when `list_rejected_for_policy` returns empty, which
        // is the empty-mock default. Re-eval-pass tests use
        // [`make_use_case_with_re_eval_harness`] to seed rejected
        // artifacts and exercise the pass directly.
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts,
            lifecycle,
            storage,
            repository_access,
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections)
    }

    /// Like [`make_use_case`] but also exposes the [`MockJobsRepository`]
    /// so the ADR 0041 Item 3 trigger tests can assert the async
    /// `policy-reevaluation` enqueue (kind / params / once-per-mutation).
    fn make_use_case_with_jobs() -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockJobsRepository>,
    ) {
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts,
            lifecycle,
            storage,
            default_repository_access(),
            curation_rules,
            jobs.clone(),
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, jobs)
    }

    /// Build a `PolicyUseCase` exposing the artifact + lifecycle mocks
    /// so re-evaluation-pass tests can seed rejected
    /// artifacts via `MockArtifactRepository::insert`, attach a
    /// per-policy filter via
    /// [`MockArtifactRepository::seed_rejected_for_policy`], and
    /// inspect `commit_transition` calls via
    /// [`MockArtifactLifecycle::committed_transitions`].
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_re_eval_harness() -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
    ) {
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        // The storage mock is returned so `seed_rejected_with_scan` can
        // put the artifact's findings blob in CAS. It has to: an
        // exclusion is matched against a finding's own identity, so an
        // artifact whose blob cannot be read is one no exclusion can
        // clear — a loosening asserted over an unreadable blob is
        // asserting something production does not do.
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        // No curation rules seeded → the curation precondition clears for
        // every artifact (empty `list_for_repo`); provenance clears via
        // `sample_projection`'s `VerifyIfPresent` mode. The cross-axis
        // conjunction tests use `make_cross_axis_harness` to seed rules /
        // provenance.
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            default_repository_access(),
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, artifacts, lifecycle, storage)
    }

    /// Cross-axis (ADR 0041 invariant #6) re-evaluation harness — exposes
    /// the curation-rule + repository mocks so a test can seed a curation
    /// `Block` rule (the active-curation precondition) and the repository
    /// format (the curation format gate), and the event store so it can
    /// seed a `ProvenanceVerified` (the active-provenance precondition).
    #[allow(clippy::type_complexity)]
    fn make_cross_axis_harness() -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockCurationRuleRepository>,
        Arc<crate::use_cases::test_support::MockRepositoryRepository>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
    ) {
        use crate::use_cases::repository_access::RbacAccess;
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let repos = Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new());
        let repository_access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone(),
            RbacAccess::Disabled,
            true,
        ));
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            repository_access,
            curation_rules.clone(),
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (
            uc,
            events,
            projections,
            artifacts,
            lifecycle,
            curation_rules,
            repos,
            storage,
        )
    }

    /// Harness for the generalised `run_policy_re_evaluation_pass` —
    /// exposes the storage mock too so tighten-direction tests can seed a
    /// per-finding `findings_blob` in CAS (the verdict source for
    /// `evaluate_scan_result`).
    #[allow(clippy::type_complexity)]
    /// The use case plus the doubles a full re-evaluation test seeds and
    /// inspects.
    type FullReEvalHarness = (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
    );

    fn make_full_re_eval_harness() -> FullReEvalHarness {
        make_full_re_eval_harness_reading(
            Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new()),
        )
    }

    /// [`make_full_re_eval_harness`] over a caller-held repository store
    /// and curation-rule store, so a test can fail the repository-format
    /// read or the curation read a per-row body makes.
    fn make_full_re_eval_harness_reading(
        repositories: Arc<crate::use_cases::test_support::MockRepositoryRepository>,
        curation_rules: Arc<crate::use_cases::test_support::MockCurationRuleRepository>,
    ) -> FullReEvalHarness {
        make_full_re_eval_harness_enqueuing_into(
            repositories,
            curation_rules,
            Arc::new(crate::use_cases::test_support::MockJobsRepository::default()),
        )
    }

    /// [`make_full_re_eval_harness_reading`] over a caller-held jobs
    /// store, so a test can take the row a policy mutation enqueues and
    /// hand it, unchanged, to the worker that runs it.
    fn make_full_re_eval_harness_enqueuing_into(
        repositories: Arc<crate::use_cases::test_support::MockRepositoryRepository>,
        curation_rules: Arc<crate::use_cases::test_support::MockCurationRuleRepository>,
        jobs: Arc<crate::use_cases::test_support::MockJobsRepository>,
    ) -> FullReEvalHarness {
        build_full_re_eval_harness(repositories, curation_rules, jobs, false)
    }

    /// [`make_full_re_eval_harness`] with a lifecycle double that honours
    /// every commit's `ExpectedVersion` against the paired store — so a
    /// test about an append the version check does **not** stop shows the
    /// check running and passing, rather than not running at all.
    fn make_versioned_re_eval_harness() -> FullReEvalHarness {
        build_full_re_eval_harness(
            Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new()),
            Arc::new(crate::use_cases::test_support::MockJobsRepository::default()),
            true,
        )
    }

    fn build_full_re_eval_harness(
        repositories: Arc<crate::use_cases::test_support::MockRepositoryRepository>,
        curation_rules: Arc<crate::use_cases::test_support::MockCurationRuleRepository>,
        jobs: Arc<crate::use_cases::test_support::MockJobsRepository>,
        optimistic_concurrency: bool,
    ) -> FullReEvalHarness {
        use crate::use_cases::repository_access::RbacAccess;
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        );
        let lifecycle = Arc::new(if optimistic_concurrency {
            lifecycle.with_optimistic_concurrency()
        } else {
            lifecycle
        });
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            Arc::new(RepositoryAccessUseCase::new(
                repositories,
                RbacAccess::Disabled,
                true,
            )),
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, artifacts, lifecycle, storage)
    }

    /// A [`FormatHandler`] that answers `scan_kind` with a fixed value and
    /// carries the [`LayeredComposite`](crate::use_cases::test_support::LayeredComposite)
    /// capability, so the re-evaluation pass can be shown resolving the
    /// row's role through the registry it was wired with rather than
    /// assuming one. Mirrors the composing `FixedKindHandler` in the
    /// orchestrator's tests.
    struct FixedKindHandler {
        key: &'static str,
        kind: hort_domain::types::ArtifactKind,
    }

    impl FormatHandler for FixedKindHandler {
        fn format_key(&self) -> &str {
            self.key
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> hort_domain::error::DomainResult<ArtifactCoords> {
            Err(DomainError::Validation("not used by these tests".into()))
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn scan_kind(
            &self,
            _artifact: &hort_domain::entities::artifact::Artifact,
        ) -> hort_domain::types::ArtifactKind {
            self.kind
        }
        fn composite_format(
            &self,
        ) -> Option<&dyn hort_domain::ports::format_handler::CompositeFormat> {
            Some(&crate::use_cases::test_support::LayeredComposite)
        }
    }

    /// [`make_full_re_eval_harness`] with `repo_id` seeded as an **OCI**
    /// repository and a registry whose `"oci"` handler reports
    /// `ArtifactKind::OciBlob` under a composite capability that makes
    /// that shape a constituent.
    ///
    /// This is the wiring the ADR 0064 D2 tests need end to end: the pass
    /// resolves the repository's format, looks the handler up under
    /// `RepositoryFormat::to_string()`, and asks it for the role. A
    /// harness that handed the role in directly would prove the domain
    /// rule and nothing about whether this use case can reach it.
    #[allow(clippy::type_complexity)]
    fn make_constituent_re_eval_harness(
        repo_id: Uuid,
    ) -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
    ) {
        use crate::use_cases::repository_access::RbacAccess;

        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());

        let repos = Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new());
        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repo.format = hort_domain::entities::repository::RepositoryFormat::Oci;
        repos.insert(repo);
        let repository_access = Arc::new(RepositoryAccessUseCase::new(
            repos,
            RbacAccess::Disabled,
            true,
        ));

        let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        handlers.insert(
            "oci".to_string(),
            Arc::new(FixedKindHandler {
                key: "oci",
                kind: hort_domain::types::ArtifactKind::OciBlob,
            }),
        );

        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            repository_access,
            curation_rules,
            jobs,
            handlers,
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, artifacts, lifecycle, storage)
    }

    /// A stored finding as the Trivy adapter produces it from a
    /// `Vulnerabilities` entry — a claim about the filesystem the
    /// materialised bytes compose into. It **persists**, so this is what
    /// the pass reads back out of the findings blob.
    fn sample_filesystem_finding(vuln: &str, sev: SeverityThreshold) -> Finding {
        let mut f = sample_finding(vuln, sev);
        f.statement = hort_domain::types::FindingStatement::Filesystem;
        f
    }

    /// A finding about the **payload's own bytes** — a leaked key, a
    /// malware signature. It condemns its artifact however those bytes
    /// are composed, including on a constituent, so it is what the
    /// counter-cases below use: a filesystem claim on a constituent no
    /// longer condemns at all, which would make a "the walk still
    /// re-holds" assertion vacuous.
    fn sample_bytes_finding(vuln: &str, sev: SeverityThreshold) -> Finding {
        let mut f = sample_finding(vuln, sev);
        f.statement = hort_domain::types::FindingStatement::Bytes;
        f
    }

    /// **The trapdoor, closed at the layer that fell through it.** A
    /// constituent is not re-rejected on its own isolated filesystem
    /// findings when an operator *lowers* the threshold and the tighten
    /// walk re-derives the verdict over its stored findings.
    ///
    /// Asserted through `run_policy_re_evaluation_pass` rather than over
    /// the pure evaluator, because the defect was never in the rule — it
    /// was that this pass could not see the statement. Everything the
    /// close depends on is exercised here: the finding round-trips through
    /// the blob `seed_active_with_findings` writes, and the pass resolves
    /// the repository's format and asks the registry for the row's kind.
    ///
    /// `ScanPolicyRetroactive → Rejected` is revisited by no rescan, so a
    /// re-hold here is terminal — which is why this is the test that has
    /// to be unmissable.
    #[tokio::test]
    async fn run_pass_tighten_does_not_re_reject_a_constituent_on_a_filesystem_claim() {
        let repo_id = Uuid::new_v4();
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_constituent_re_eval_harness(repo_id);
        let policy_id = Uuid::new_v4();

        // The operator lowers the threshold to High — the mutation that
        // used to spring the trap.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);

        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        let findings = vec![sample_filesystem_finding(
            "CVE-2024-LAYER",
            SeverityThreshold::Critical,
        )];
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a layer the promoted policy released must not be terminally \
             re-rejected by a threshold change over the same stored \
             findings: {:?}",
            lifecycle.committed_transitions(),
        );
    }

    /// Pad `artifact_id`'s stream to exactly `len` events, keeping
    /// whatever it already carries as the **tail** so every reverse scan
    /// over it still finds the same latest verdict. The filler is
    /// `ArtifactQuarantined`, which no verdict derivation reads.
    fn pad_stream_to(events: &Arc<MockEventStore>, artifact_id: Uuid, len: u64) {
        let stream_id = StreamId::artifact(artifact_id);
        let existing = events.seeded_stream(&stream_id);
        let filler = len - existing.len() as u64;
        let mut padded: Vec<PersistedEvent> = (0..filler)
            .map(|pos| {
                crate::use_cases::test_support::dummy_persisted_event(&stream_id, artifact_id, pos)
            })
            .collect();
        for (offset, mut event) in existing.into_iter().enumerate() {
            event.stream_position = filler + offset as u64;
            event.global_position = event.stream_position + 1;
            padded.push(event);
        }
        assert_eq!(
            padded.len() as u64,
            len,
            "the padding arithmetic is the fixture"
        );
        events.seed_stream(stream_id, padded);
    }

    /// The tighten direction refuses the pair that would cross the cap,
    /// and skips that artifact rather than aborting the pass.
    ///
    /// Same fixture as
    /// `run_pass_tighten_still_re_holds_a_constituent_on_a_claim_about_its_bytes`
    /// — which commits exactly one re-hold — with the artifact's stream
    /// padded to one event short of the cap. The pair needs two, so the
    /// re-hold is refused; without the refusal the re-hold lands and the
    /// artifact is frozen at `Rejected` with no rescan that revisits it.
    #[tokio::test]
    async fn run_pass_tighten_refuses_the_pair_that_would_cross_the_cap() {
        let repo_id = Uuid::new_v4();
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_constituent_re_eval_harness(repo_id);
        let policy_id = Uuid::new_v4();

        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);

        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        // A claim about the payload's own bytes, so the walk really does
        // reach a re-hold and the cap refusal is what stops it. A
        // filesystem claim on a constituent no longer condemns, which
        // would make this assertion vacuous.
        let findings = vec![sample_bytes_finding(
            "CVE-2024-LAYER",
            SeverityThreshold::Critical,
        )];
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        pad_stream_to(&events, artifact_id, crate::use_cases::STREAM_EVENT_CAP - 1);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "the re-hold pair does not fit, so the artifact is skipped and nothing \
             commits: {:?}",
            lifecycle.committed_transitions(),
        );
        assert_eq!(
            events.seeded_stream(&StreamId::artifact(artifact_id)).len() as u64,
            crate::use_cases::STREAM_EVENT_CAP - 1,
            "and its stream is left exactly where it was"
        );
    }

    /// The counter-case that says the test above is not vacuous: the
    /// identical pass, the identical lowered threshold — and a finding
    /// about the payload's **own bytes** re-holds the row. The tighten
    /// walk is doing real work; what changed is only that it can now read
    /// what the finding is about, and that a constituent's claim about a
    /// filesystem belonging to the composition above it is evidence
    /// rather than the verdict.
    #[tokio::test]
    async fn run_pass_tighten_still_re_holds_a_constituent_on_a_claim_about_its_bytes() {
        let repo_id = Uuid::new_v4();
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_constituent_re_eval_harness(repo_id);
        let policy_id = Uuid::new_v4();

        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);

        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        let findings = vec![sample_bytes_finding(
            "CVE-2024-LAYER",
            SeverityThreshold::Critical,
        )];
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "a claim about the payload's own bytes gates its artifact exactly \
             as it did before ADR 0064 D2, constituent or not"
        );
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Rejected
        );
    }

    /// Seed a `Rejected` artifact whose stored `ScanCompleted` references a
    /// real per-finding blob in CAS, followed by the
    /// `ArtifactRejected(Scanner)` the loosen direction's eligibility guard
    /// re-derives its axis from. The loosen counterpart of
    /// [`seed_active_with_findings`]; `seed_rejected_with_scan` seeds no
    /// blob and so exercises the aggregate-summary fallback instead, which
    /// cannot narrow anything.
    fn seed_rejected_with_findings(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        findings: &[Finding],
    ) -> Uuid {
        let artifact = rejected_artifact_for_repo(repo_id, "oci-layer");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);

        let bytes = serde_json::to_vec(findings).unwrap();
        let hash_hex = hex::encode(Sha256::digest(&bytes));
        let blob_hash: ContentHash = hash_hex.parse().unwrap();
        storage.insert_content(blob_hash.clone(), bytes);

        let scan = PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: StreamId::artifact(artifact_id),
            stream_position: 0,
            global_position: 0,
            event: DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count: findings.len() as u32,
                severity_summary: SeveritySummary {
                    critical: findings
                        .iter()
                        .filter(|f| f.severity == SeverityThreshold::Critical)
                        .count() as u32,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: Some(blob_hash),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: api_actor(),
            event_version: 1,
            stored_at: Utc::now(),
        };
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                scan,
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifact_id
    }

    /// **The two verdict functions agree at the layer that drives them.**
    /// A constituent terminally rejected on its own isolated filesystem
    /// findings *is* released by the loosening pass, because a fresh scan
    /// of the identical findings would come back clean — the composition
    /// is the unit of filesystem assessment and its verdict is the only
    /// verdict (ADR 0064 D2).
    ///
    /// This used to assert the opposite, and the inversion is the
    /// behavioural change this layer carries. The loosening pass pinned
    /// the posture that withheld the composite verdict's authority, so
    /// that an operator's promotion could not un-reject an existing
    /// estate as a side effect of an unrelated loosening. With the
    /// posture retired there is nothing to pin, and keeping the old
    /// answer would hold the row on a verdict no scan produces —
    /// clearable only by a rescan, which for a `Rejected` row never runs.
    ///
    /// Note what this does **not** amount to: the pass only ever reaches
    /// an artifact whose policy was just mutated, so it is not a sweep of
    /// the already-rejected estate. Reassessing that population is its
    /// own deliberate act.
    #[tokio::test]
    async fn run_pass_loosen_releases_a_constituent_rejected_on_a_filesystem_claim() {
        let repo_id = Uuid::new_v4();
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_constituent_re_eval_harness(repo_id);
        let policy_id = Uuid::new_v4();

        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let findings = vec![sample_filesystem_finding(
            "CVE-2024-LAYER",
            SeverityThreshold::Critical,
        )];
        seed_rejected_with_findings(&artifacts, &events, &storage, repo_id, &findings);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "the layer's isolated package set is evidence, not the verdict, so \
             the row no longer stands rejected on it: {transitions:?}",
        );
        assert_ne!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Rejected,
            "and the committed status is not the one it was held at"
        );
    }

    /// The counter-case, so the release above is the rule and not the
    /// pass losing its grip: the identical loosening over a finding about
    /// the payload's **own bytes** leaves the rejection standing.
    #[tokio::test]
    async fn run_pass_loosen_leaves_a_constituent_rejected_on_its_own_bytes() {
        let repo_id = Uuid::new_v4();
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_constituent_re_eval_harness(repo_id);
        let policy_id = Uuid::new_v4();

        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let findings = vec![sample_bytes_finding(
            "CVE-2024-LAYER",
            SeverityThreshold::Critical,
        )];
        seed_rejected_with_findings(&artifacts, &events, &storage, repo_id, &findings);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a leaked key is in those bytes however they are composed, so the \
             rejection stands: {:?}",
            lifecycle.committed_transitions(),
        );
    }

    /// ADR 0041 Item 3: `add_exclusion` no longer runs the re-evaluation
    /// pass synchronously in-request — it enqueues the async
    /// `policy-reevaluation` task and returns. These loosen-direction
    /// tests (which assert the per-artifact transitions the pass commits)
    /// therefore add the exclusion, then drive the pass explicitly with
    /// the `ExclusionAdded` trigger `add_exclusion` enqueued — the
    /// production worker dispatches the same call. Returns the minted
    /// `exclusion_id` so a test can assert the `ArtifactReEvaluated`
    /// trigger attribution.
    async fn add_exclusion_then_run_pass(uc: &PolicyUseCase, policy_id: Uuid) -> Uuid {
        let exclusion_id = uc
            .add_exclusion(re_eval_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();
        uc.run_policy_re_evaluation_pass(
            policy_id,
            ReEvaluationTrigger::ExclusionAdded { exclusion_id },
            hort_domain::events::system_actor(),
        )
        .await;
        exclusion_id
    }

    /// [`add_exclusion_then_run_pass`], returning the walked pass so a test
    /// can pin the label a row came to rather than only that nothing
    /// committed — two labels that both leave the row `Rejected` are
    /// indistinguishable on the status alone.
    async fn add_exclusion_then_walk(uc: &PolicyUseCase, policy_id: Uuid) -> WalkedPass {
        let exclusion_id = uc
            .add_exclusion(re_eval_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();
        match uc
            .run_policy_re_evaluation_pass(
                policy_id,
                ReEvaluationTrigger::ExclusionAdded { exclusion_id },
                hort_domain::events::system_actor(),
            )
            .await
        {
            ReEvaluationPass::Walked(w) => w,
            other => panic!("expected a walked pass, got {other:?}"),
        }
    }

    // -- create_policy: happy path ------------------------------------------

    #[tokio::test]
    async fn create_policy_emits_policy_created_event_with_snapshot() {
        let (uc, events, projections) = make_use_case();
        let cmd = sample_create_command("prod-default");

        let policy_id = uc.create_policy(cmd, api_actor()).await.unwrap();

        assert!(!policy_id.is_nil());

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].expected_version, ExpectedVersion::NoStream);
        assert_eq!(batches[0].events.len(), 1);
        let event = &batches[0].events[0].event;
        match event {
            DomainEvent::PolicyCreated(c) => {
                assert_eq!(c.policy_id, policy_id);
                assert_eq!(c.name, "prod-default");
                assert_eq!(c.scope, PolicyScope::Global);
                // The snapshot embeds every config field.
                assert_eq!(c.config_snapshot["name"], "prod-default");
                assert_eq!(c.config_snapshot["quarantine_duration_secs"], 86400);
                assert_eq!(c.config_snapshot["require_approval"], true);
            }
            other => panic!("expected PolicyCreated, got {other:?}"),
        }

        // Projection upserted with stream_version = result.stream_position.
        let upserts = projections.upserts();
        assert_eq!(upserts.len(), 1);
        assert_eq!(upserts[0].policy_id, policy_id);
        // MockEventStore default returns stream_position = events.len() - 1 = 0.
        assert_eq!(upserts[0].stream_version, 0);
        assert!(!upserts[0].archived);
    }

    #[tokio::test]
    async fn create_policy_uses_returned_stream_position_as_version() {
        let (uc, events, projections) = make_use_case();
        // Force the mock to return an unusual stream_position so the
        // assertion can't pass by coincidence.
        events.push_append_result(AppendResult {
            stream_position: 42,
            global_positions: vec![100],
        });

        let _id = uc
            .create_policy(sample_create_command("p"), api_actor())
            .await
            .unwrap();

        let upserts = projections.upserts();
        assert_eq!(upserts[0].stream_version, 42);
    }

    #[tokio::test]
    async fn create_policy_duplicate_name_returns_conflict_without_appending() {
        let (uc, events, projections) = make_use_case();
        // Pre-seed a projection with the conflicting name.
        let existing = sample_projection(Uuid::new_v4(), 0);
        let existing_name = existing.name.clone();
        projections.insert(existing);

        let mut cmd = sample_create_command("prod-default");
        cmd.name = existing_name;

        let err = uc.create_policy(cmd, api_actor()).await.unwrap_err();
        let s = err.to_string();
        assert!(s.contains("conflict"), "got: {s}");
        assert!(s.contains("already exists"), "got: {s}");

        // Critical: nothing appended on the duplicate-name path.
        assert!(events.appended_batches().is_empty());
    }

    #[tokio::test]
    async fn create_policy_event_store_failure_propagates_and_skips_upsert() {
        let (uc, events, projections) = make_use_case();
        events.push_append_error(DomainError::Invariant("event store down".into()));

        let err = uc
            .create_policy(sample_create_command("p"), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("event store down"));

        // No projection upsert should have been attempted.
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn create_policy_projection_upsert_failure_propagates_after_append() {
        let (uc, events, projections) = make_use_case();
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));

        let err = uc
            .create_policy(sample_create_command("p"), api_actor())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("projection write failed"),
            "got: {err}"
        );

        // The append did succeed — observe one batch even though the
        // overall use case errored out (this is the documented stale-
        // projection trade-off).
        assert_eq!(events.appended_batches().len(), 1);
    }

    #[tokio::test]
    async fn create_policy_with_record_enforcement_projects_record() {
        let (uc, _events, projections) = make_use_case();
        let mut cmd = sample_create_command("record-policy");
        cmd.enforcement = ScanEnforcement::Record;

        let policy_id = uc.create_policy(cmd, api_actor()).await.unwrap();

        let projection = projections.find_by_id(policy_id).await.unwrap().unwrap();
        assert_eq!(projection.enforcement, ScanEnforcement::Record);
    }

    #[tokio::test]
    async fn create_policy_with_reject_enforcement_projects_reject() {
        let (uc, _events, projections) = make_use_case();
        let mut cmd = sample_create_command("reject-policy");
        cmd.enforcement = ScanEnforcement::Reject;

        let policy_id = uc.create_policy(cmd, api_actor()).await.unwrap();

        let projection = projections.find_by_id(policy_id).await.unwrap().unwrap();
        assert_eq!(projection.enforcement, ScanEnforcement::Reject);
    }

    /// Parity: every field of `CreatePolicyCommand` reaches the
    /// projection `create_policy` writes, **and** the `PolicyCreated`
    /// event's `config_snapshot` is that projection's encoding.
    ///
    /// The two halves answer different questions, and this test used to
    /// answer only one of them. Comparing the snapshot to the projection
    /// is now tautological — the snapshot is *derived* from the
    /// projection through the fold's encoder, which is the point: event
    /// and row cannot disagree. What that derivation does NOT catch is a
    /// command field the projection literal forgot to copy, because the
    /// snapshot would faithfully record the default. So the command is
    /// what the projection is checked against here, field by field, with
    /// every value differing from its type's default so a dropped copy
    /// cannot pass by coincidence.
    #[tokio::test]
    async fn create_policy_projection_carries_every_command_field() {
        let (uc, events, projections) = make_use_case();
        let mut cmd = sample_create_command("parity-check");
        // Every field away from its default, so a forgotten copy shows
        // up as a mismatch rather than as an accidental agreement.
        cmd.scope = PolicyScope::Repository(Uuid::from_u128(0xFEED));
        cmd.severity_threshold = SeverityThreshold::Low;
        cmd.quarantine_duration_secs = 61;
        cmd.require_approval = false;
        cmd.provenance_mode = ProvenanceMode::Required;
        cmd.provenance_backends = vec!["cosign".into(), "cosign-key".into()];
        cmd.provenance_identities =
            vec![SignerIdentityPattern::new("iss", "san").expect("valid pattern")];
        cmd.max_artifact_age_secs = Some(999);
        cmd.license_policy = serde_json::json!({"denied": ["GPL-2.0"]});
        cmd.scan_backends = vec!["osv".into()];
        cmd.rescan_interval_hours = 7;
        cmd.negligible_action = NegligibleAction::Block;
        cmd.enforcement = ScanEnforcement::Record;
        let expected = cmd.clone();

        let policy_id = uc.create_policy(cmd, api_actor()).await.unwrap();
        let projection = projections.find_by_id(policy_id).await.unwrap().unwrap();

        assert_eq!(projection.name, expected.name);
        assert_eq!(projection.scope, expected.scope);
        assert_eq!(projection.severity_threshold, expected.severity_threshold);
        assert_eq!(
            projection.quarantine_duration_secs,
            expected.quarantine_duration_secs
        );
        assert_eq!(projection.require_approval, expected.require_approval);
        assert_eq!(projection.provenance_mode, expected.provenance_mode);
        assert_eq!(projection.provenance_backends, expected.provenance_backends);
        assert_eq!(
            projection.provenance_identities,
            expected.provenance_identities
        );
        assert_eq!(
            projection.max_artifact_age_secs,
            expected.max_artifact_age_secs
        );
        assert_eq!(projection.license_policy, expected.license_policy);
        assert_eq!(projection.scan_backends, expected.scan_backends);
        assert_eq!(
            projection.rescan_interval_hours,
            expected.rescan_interval_hours
        );
        assert_eq!(projection.negligible_action, expected.negligible_action);
        assert_eq!(projection.enforcement, expected.enforcement);
        assert!(!projection.archived);

        // The event records the row, encoded once.
        let batches = events.appended_batches();
        let DomainEvent::PolicyCreated(created) = &batches[0].events[0].event else {
            panic!("create_policy appends PolicyCreated");
        };
        assert_eq!(
            created.config_snapshot,
            policy_config_snapshot(&projection),
            "the event's snapshot must be the projection's own encoding"
        );
    }

    // -- the quarantine-window invariant, at both writers --------------------
    //
    // One rule (`require_nonnegative_quarantine_duration`) asked by
    // `create_policy` and by `update_policy`'s `decide`, so the two
    // writers cannot answer differently. The column carries the same
    // statement for a row written by raw SQL; these tests pin the
    // application half, which is the one that names the field and the
    // value instead of a constraint.

    #[tokio::test]
    async fn create_policy_refuses_a_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let mut cmd = sample_create_command("negative-window");
        cmd.quarantine_duration_secs = -1;

        let err = uc.create_policy(cmd, api_actor()).await.unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-1"), "got: {msg}");
        // Refused ahead of the append, so no stream and no row exist.
        assert!(events.appended_batches().is_empty());
        assert!(projections.upserts().is_empty());
    }

    /// Zero is the explicit permissive window (ADR 0007) and stays
    /// accepted — the boundary the refusal must not swallow.
    #[tokio::test]
    async fn create_policy_accepts_the_explicit_permissive_zero() {
        let (uc, events, projections) = make_use_case();
        let mut cmd = sample_create_command("permissive-window");
        cmd.quarantine_duration_secs = 0;

        let policy_id = uc.create_policy(cmd, api_actor()).await.unwrap();

        let projection = projections.find_by_id(policy_id).await.unwrap().unwrap();
        assert_eq!(projection.quarantine_duration_secs, 0);
        assert_eq!(events.appended_batches().len(), 1);
    }

    #[tokio::test]
    async fn update_policy_refuses_a_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 4));
        let baseline_upserts = projections.upserts().len();

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.quarantine_duration_secs = FieldChange::Set(-3600);

        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-3600"), "got: {msg}");
        assert!(events.appended_batches().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    /// The rule is over the projection about to be written, not over the
    /// field the command set — so a stored negative value the command
    /// leaves alone is still refused, by name. That is not pedantry: the
    /// upsert would carry that value and the column refuses it, so the
    /// alternative is the same failure wearing a constraint's name.
    ///
    /// **No live caller takes this branch today**, and the test is here
    /// for the decision rather than for a path: `update_policy`'s only
    /// production callers build their command through
    /// `apply_config_use_case::update_command_from_diff`, which sets
    /// `quarantine_duration_secs` unconditionally from validated YAML —
    /// so a real update always carries a non-negative value and
    /// converges the row instead of being refused. The asker with no
    /// such value is `archive_policy`.
    #[tokio::test]
    async fn update_policy_refuses_an_unrelated_change_over_a_stored_negative_window() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stored = sample_projection(id, 4);
        stored.quarantine_duration_secs = -5;
        projections.insert(stored);
        let baseline_upserts = projections.upserts().len();

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());

        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-5"), "got: {msg}");
        assert!(events.appended_batches().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    /// And the way out of that state: an update that sets a
    /// non-negative window succeeds, whatever else it carries.
    #[tokio::test]
    async fn update_policy_setting_a_stored_negative_window_to_zero_succeeds() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stored = sample_projection(id, 4);
        stored.quarantine_duration_secs = -5;
        projections.insert(stored);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        cmd.quarantine_duration_secs = FieldChange::Set(0);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let projection = projections.find_by_id(id).await.unwrap().unwrap();
        assert_eq!(projection.quarantine_duration_secs, 0);
        assert_eq!(projection.name, "renamed");
        assert_eq!(events.appended_batches().len(), 1);
    }

    // -- update_policy -------------------------------------------------------

    #[tokio::test]
    async fn update_policy_nonexistent_returns_not_found() {
        let (uc, _events, _projections) = make_use_case();
        let id = Uuid::new_v4();

        let err = uc
            .update_policy(UpdatePolicyCommand::new(id), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "got: {err}");
    }

    #[tokio::test]
    async fn update_policy_archived_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut p = sample_projection(id, 5);
        p.archived = true;
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("new-name".into());

        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("validation"), "got: {err}");
        assert!(err.to_string().contains("archived"), "got: {err}");

        // No append, no upsert on rejection.
        assert!(events.appended_batches().is_empty());
    }

    #[tokio::test]
    async fn update_policy_all_unchanged_yields_zero_events_and_no_writes() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 7));
        // The projection insert itself counts toward `upserts`, so
        // capture the baseline and check no NEW upsert happens.
        let baseline_upserts = projections.upserts().len();

        uc.update_policy(UpdatePolicyCommand::new(id), api_actor())
            .await
            .unwrap();

        assert!(events.appended_batches().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    #[tokio::test]
    async fn update_policy_set_to_same_value_yields_zero_events() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let p = sample_projection(id, 3);
        let same_name = p.name.clone();
        let same_threshold = p.severity_threshold;
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set(same_name);
        cmd.severity_threshold = FieldChange::Set(same_threshold);

        uc.update_policy(cmd, api_actor()).await.unwrap();
        assert!(events.appended_batches().is_empty());
    }

    #[tokio::test]
    async fn update_policy_changed_field_emits_one_event_per_change() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 3));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        // require_approval was true in the projection — set to true
        // again to assert the diff filters it out.
        cmd.require_approval = FieldChange::Set(true);

        // Force a known stream_position so the version assertion is precise.
        events.push_append_result(AppendResult {
            stream_position: 4,
            global_positions: vec![10, 11],
        });

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        // Exactly one append batch, atomic.
        assert_eq!(batches.len(), 1);
        // Two changed fields → two events.
        assert_eq!(batches[0].events.len(), 2);
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(3));

        let updated_fields: Vec<PolicyField> = batches[0]
            .events
            .iter()
            .map(|e| match &e.event {
                DomainEvent::PolicyUpdated(u) => u.field.clone(),
                other => panic!("expected PolicyUpdated, got {other:?}"),
            })
            .collect();
        assert!(updated_fields.contains(&PolicyField::Name));
        assert!(updated_fields.contains(&PolicyField::SeverityThreshold));
        assert!(!updated_fields.contains(&PolicyField::RequireApproval));

        // Projection upserted with the post-append stream_version.
        let upserts = projections.upserts();
        let last = upserts.last().unwrap();
        assert_eq!(last.stream_version, 4);
        assert_eq!(last.name, "renamed");
        assert_eq!(last.severity_threshold, SeverityThreshold::Critical);
    }

    #[tokio::test]
    async fn update_policy_emits_event_for_every_changed_scalar_field() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 0));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("x".into());
        cmd.scope = FieldChange::Set(PolicyScope::Repository(Uuid::new_v4()));
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Low);
        cmd.quarantine_duration_secs = FieldChange::Set(99);
        cmd.require_approval = FieldChange::Set(false);
        // The provenance trio replaces requireSignature (ADR 0027).
        cmd.provenance_mode = FieldChange::Set(ProvenanceMode::Required);
        cmd.provenance_backends = FieldChange::Set(vec!["cosign".into(), "notary".into()]);
        cmd.provenance_identities =
            FieldChange::Set(vec![
                SignerIdentityPattern::new("iss", "san").expect("valid pattern")
            ]);
        cmd.max_artifact_age_secs = FieldChange::Set(Some(7));
        cmd.license_policy = FieldChange::Set(serde_json::json!({"new": "policy"}));

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1, "single atomic batch for all changes");
        assert_eq!(batches[0].events.len(), 10, "one event per changed field");

        let fields: Vec<PolicyField> = batches[0]
            .events
            .iter()
            .map(|e| match &e.event {
                DomainEvent::PolicyUpdated(u) => u.field.clone(),
                other => panic!("expected PolicyUpdated, got {other:?}"),
            })
            .collect();
        // Every field present.
        for f in [
            PolicyField::Name,
            PolicyField::Scope,
            PolicyField::SeverityThreshold,
            PolicyField::QuarantineDuration,
            PolicyField::RequireApproval,
            PolicyField::ProvenanceMode,
            PolicyField::ProvenanceBackends,
            PolicyField::ProvenanceIdentities,
            PolicyField::MaxArtifactAge,
            PolicyField::LicensePolicy,
        ] {
            assert!(fields.contains(&f), "missing field: {f:?}");
        }
    }

    #[tokio::test]
    async fn update_policy_clear_max_artifact_age_emits_event_with_null_new_value() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // Projection has Some(value); clearing it must emit an event.
        let p = sample_projection(id, 0);
        assert!(p.max_artifact_age_secs.is_some());
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.max_artifact_age_secs = FieldChange::Set(None);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::PolicyUpdated(u) => {
                assert_eq!(u.field, PolicyField::MaxArtifactAge);
                assert!(u.new_value.is_null(), "new_value should be null");
                assert!(u.previous_value.is_number());
            }
            other => panic!("expected PolicyUpdated, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn update_policy_set_max_artifact_age_some_emits_event_with_number() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // Start from None so Set(Some(_)) is a real change.
        let mut p = sample_projection(id, 0);
        p.max_artifact_age_secs = None;
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.max_artifact_age_secs = FieldChange::Set(Some(60));

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::PolicyUpdated(u) => {
                assert_eq!(u.field, PolicyField::MaxArtifactAge);
                assert!(u.previous_value.is_null());
                assert_eq!(u.new_value, serde_json::Value::from(60));
            }
            other => panic!("expected PolicyUpdated, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn update_policy_set_negligible_action_emits_one_event_and_mutates_projection() {
        // The `FieldChange::Set(new_action)` branch must emit exactly one
        // `PolicyField::NegligibleAction` event (carrying the lowercase
        // wire strings) and mutate the upserted projection. Exercises the
        // `update_policy` code path directly — the gitops applier path is
        // a different call site and is not interchangeable.
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // sample_projection defaults negligible_action = Ignore.
        let p = sample_projection(id, 0);
        assert_eq!(p.negligible_action, NegligibleAction::Ignore);
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.negligible_action = FieldChange::Set(NegligibleAction::Block);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1, "single atomic batch");
        assert_eq!(batches[0].events.len(), 1, "exactly one event");
        match &batches[0].events[0].event {
            DomainEvent::PolicyUpdated(u) => {
                assert_eq!(u.field, PolicyField::NegligibleAction);
                assert_eq!(u.previous_value, serde_json::Value::String("ignore".into()));
                assert_eq!(u.new_value, serde_json::Value::String("block".into()));
            }
            other => panic!("expected PolicyUpdated, got {other:?}"),
        }

        let upserts = projections.upserts();
        assert_eq!(
            upserts.last().unwrap().negligible_action,
            NegligibleAction::Block,
            "projection reflects the new action"
        );
    }

    #[tokio::test]
    async fn update_policy_set_negligible_action_to_same_value_yields_zero_events() {
        // Same-value skip: `Set(Ignore)` over an `Ignore` projection is a
        // no-op — no event, no new upsert.
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let p = sample_projection(id, 0);
        assert_eq!(p.negligible_action, NegligibleAction::Ignore);
        projections.insert(p);
        let baseline_upserts = projections.upserts().len();

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.negligible_action = FieldChange::Set(NegligibleAction::Ignore);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        assert!(events.appended_batches().is_empty(), "no event on no-op");
        assert_eq!(
            projections.upserts().len(),
            baseline_upserts,
            "no new upsert on no-op"
        );
    }

    /// The stale-projection repair, at the `update_policy` site: the row
    /// is one version behind its stream (a failed upsert), the first
    /// append is refused, and the retry appends at the version the stream
    /// actually reports.
    #[tokio::test]
    async fn update_policy_heals_a_stale_projection_and_appends_at_the_stream_version() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // The stream is at 2; the row claims 0 — exactly what a committed
        // append followed by a failed upsert leaves behind.
        let mut stale = sample_projection(id, 0);
        stale.name = "prod-default".into();
        let tail = seed_policy_stream(
            &events,
            &stale,
            vec![
                DomainEvent::PolicyArchived(PolicyArchived { policy_id: id }),
                DomainEvent::PolicyReactivated(PolicyReactivated { policy_id: id }),
            ],
        );
        assert_eq!(tail, 2);
        projections.insert(stale);
        // LIFO: the result for the SECOND append is pushed first.
        events.push_append_result(AppendResult {
            stream_position: 3,
            global_positions: vec![3],
        });
        events.push_append_error(DomainError::Conflict("expected version 0, found 2".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        uc.update_policy(cmd, api_actor()).await.expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2, "one refused attempt, one that lands");
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(0));
        assert_eq!(
            batches[1].expected_version,
            ExpectedVersion::Exact(tail),
            "the retry must ask with the version the stream reports"
        );
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(last.name, "renamed");
        assert_eq!(last.stream_version, 3);
        assert!(
            !last.archived,
            "the re-based row must carry the stream's archived state, not the \
             stale row's"
        );
    }

    /// A conflict whose stream says the update already happened is an
    /// idempotent success (ADR 0060 step (b)) — and the stale row is
    /// repaired on the way out.
    #[tokio::test]
    async fn update_policy_whose_stream_already_states_it_succeeds_and_repairs_the_row() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        let mut renamed = stale.clone();
        renamed.name = "renamed".into();
        let rename = diff_policy_fields(id, &stale, &renamed)
            .pop()
            .expect("one changed field");
        let tail = seed_policy_stream(&events, &stale, vec![DomainEvent::PolicyUpdated(rename)]);
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        uc.update_policy(cmd, api_actor())
            .await
            .expect("idempotent");

        assert_eq!(
            events.appended_batches().len(),
            1,
            "the re-decide found the intent already satisfied — nothing more is \
             appended"
        );
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(last.name, "renamed");
        assert_eq!(
            last.stream_version, tail,
            "the repaired row carries the stream's version"
        );
    }

    /// A second refusal is a genuine concurrent writer, not a stale row —
    /// the second attempt's expected version came from the stream itself.
    /// It surfaces as retryable-busy (ADR 0060 (d)), which the HTTP edge
    /// already answers with 503 + `Retry-After`.
    #[tokio::test]
    async fn update_policy_reports_a_genuine_concurrent_writer_as_contention() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 4".into()));
        events.push_append_error(DomainError::Conflict("expected version 0, found 7".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        assert!(
            matches!(err, AppError::Domain(DomainError::Contended(_))),
            "a conflict surviving the re-base is contention, got {err:?}"
        );
        assert_eq!(
            events.appended_batches().len(),
            2,
            "bounded at two attempts"
        );
        assert!(
            projections.upserts().is_empty(),
            "nothing is written when the mutation never landed"
        );
    }

    /// A concurrent archival the caller could not have seen: the row says
    /// active, the stream says archived. The re-decide re-checks the
    /// precondition against the stream and refuses, rather than appending
    /// a `PolicyUpdated` to an archived policy.
    #[tokio::test]
    async fn update_policy_refuses_when_the_stream_says_the_policy_was_archived() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        seed_policy_stream(
            &events,
            &stale,
            vec![DomainEvent::PolicyArchived(PolicyArchived {
                policy_id: id,
            })],
        );
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        match err {
            AppError::Domain(DomainError::Validation(msg)) => {
                assert!(msg.contains("archived"), "got: {msg}");
            }
            other => panic!("expected Validation, got {other:?}"),
        }
        assert_eq!(
            events.appended_batches().len(),
            1,
            "the re-decide refused before appending"
        );
        assert!(projections.upserts().is_empty(), "nothing is rewritten");
    }

    /// Fail-closed: a stream that cannot be READ rewrites nothing. The
    /// refusal is the read's own error, not a `Conflict` the caller might
    /// retry into.
    #[tokio::test]
    async fn update_policy_refuses_and_rewrites_nothing_when_the_stream_cannot_be_read() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 2".into()));
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        assert!(err.to_string().contains("event store down"), "got: {err}");
        assert_eq!(
            events.appended_batches().len(),
            1,
            "the re-base failed before it could decide, so nothing is appended"
        );
        assert!(projections.upserts().is_empty(), "nothing is rewritten");
    }

    /// Fail-closed: a stream that cannot produce a projection rewrites
    /// nothing either. Here the stream is empty — the shape a conflict on
    /// a policy whose events are gone would take.
    #[tokio::test]
    async fn update_policy_refuses_and_rewrites_nothing_when_the_stream_cannot_be_folded() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 5));
        events.push_append_error(DomainError::Conflict("expected version 5, found 6".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("changed".into());
        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();

        assert!(
            matches!(err, AppError::Domain(DomainError::NotFound { .. })),
            "an unfoldable stream refuses, got {err:?}"
        );
        assert!(projections.upserts().is_empty(), "nothing is rewritten");
    }

    #[tokio::test]
    async fn update_policy_propagates_non_conflict_event_store_error() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 0));
        events.push_append_error(DomainError::Invariant("event store down".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("changed".into());

        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("event store down"));
    }

    #[tokio::test]
    async fn update_policy_projection_upsert_failure_propagates() {
        let (uc, _events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 0));
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("changed".into());

        let err = uc.update_policy(cmd, api_actor()).await.unwrap_err();
        assert!(
            err.to_string().contains("projection write failed"),
            "got: {err}"
        );
    }

    // -- archive_policy ------------------------------------------------------

    #[tokio::test]
    async fn archive_policy_nonexistent_returns_not_found() {
        let (uc, _events, _projections) = make_use_case();
        let err = uc
            .archive_policy(Uuid::new_v4(), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "got: {err}");
    }

    #[tokio::test]
    async fn archive_policy_already_archived_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut p = sample_projection(id, 2);
        p.archived = true;
        projections.insert(p);

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("already archived"), "got: {s}");
        assert!(events.appended_batches().is_empty());
    }

    /// Archival is the one asker of
    /// `require_nonnegative_quarantine_duration` with no value to
    /// converge the row with — it writes the projection back as it was
    /// read — so a stored negative window is refused here by name
    /// rather than reaching the column's `CHECK` and coming back as a
    /// constraint name through a failing gitops apply.
    ///
    /// The refusal sits ahead of `mutate_policy_stream`, so the
    /// assertions are what is *not* written: no `PolicyArchived`, and
    /// the row untouched. The value is not converged to zero, which is
    /// why the message has to carry the way out instead.
    #[tokio::test]
    async fn archive_policy_refuses_a_stored_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stored = sample_projection(id, 4);
        stored.quarantine_duration_secs = -5;
        projections.insert(stored);
        let baseline_upserts = projections.upserts().len();

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        // The field and the value.
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-5"), "got: {msg}");
        // And the way out, which is this message's whole point: the
        // policy write path, spelled as the YAML field an operator
        // edits and the second apply that then retires the policy.
        assert!(msg.contains("policy write path"), "got: {msg}");
        assert!(msg.contains("quarantineDuration"), "got: {msg}");
        assert!(msg.contains("remove it and apply again"), "got: {msg}");
        // Refused ahead of the append: no event, and the row as it was.
        assert!(events.appended_batches().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    #[tokio::test]
    async fn archive_policy_happy_path_emits_event_and_marks_archived() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 4));
        events.push_append_result(AppendResult {
            stream_position: 5,
            global_positions: vec![100],
        });

        uc.archive_policy(id, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(4));
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::PolicyArchived(a) => assert_eq!(a.policy_id, id),
            other => panic!("expected PolicyArchived, got {other:?}"),
        }

        let upserts = projections.upserts();
        let last = upserts.last().unwrap();
        assert!(last.archived);
        assert_eq!(last.stream_version, 5);
    }

    /// The stale-projection repair at the `archive_policy` site.
    #[tokio::test]
    async fn archive_policy_heals_a_stale_projection() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        let mut renamed = stale.clone();
        renamed.rescan_interval_hours = 48;
        let bump = diff_policy_fields(id, &stale, &renamed)
            .pop()
            .expect("one changed field");
        let tail = seed_policy_stream(&events, &stale, vec![DomainEvent::PolicyUpdated(bump)]);
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        uc.archive_policy(id, api_actor()).await.expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(tail));
        assert!(matches!(
            batches[1].events[0].event,
            DomainEvent::PolicyArchived(_)
        ));
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert!(last.archived);
        assert_eq!(
            last.rescan_interval_hours, 48,
            "the repaired row carries the field the stale row had missed"
        );
    }

    /// A stream that already says archived satisfies the intent: the call
    /// succeeds and the stale row is repaired, rather than being answered
    /// with a `Validation` error about a state the caller could not see.
    #[tokio::test]
    async fn archive_policy_whose_stream_already_says_archived_succeeds_and_repairs_the_row() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        let tail = seed_policy_stream(
            &events,
            &stale,
            vec![DomainEvent::PolicyArchived(PolicyArchived {
                policy_id: id,
            })],
        );
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        uc.archive_policy(id, api_actor())
            .await
            .expect("idempotent");

        assert_eq!(
            events.appended_batches().len(),
            1,
            "a second PolicyArchived would record an archival that did not happen"
        );
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert!(last.archived);
        assert_eq!(last.stream_version, tail);
    }

    #[tokio::test]
    async fn archive_policy_reports_a_genuine_concurrent_writer_as_contention() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected 0, found 4".into()));
        events.push_append_error(DomainError::Conflict("expected 0, found 7".into()));

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();
        assert!(
            matches!(err, AppError::Domain(DomainError::Contended(_))),
            "got {err:?}"
        );
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn archive_policy_refuses_and_rewrites_nothing_when_the_stream_cannot_be_read() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 9);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 9, found 10".into()));
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("event store down"), "got: {err}");
        assert!(projections.upserts().is_empty(), "nothing is rewritten");
    }

    #[tokio::test]
    async fn archive_policy_propagates_non_conflict_event_store_error() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 0));
        events.push_append_error(DomainError::Invariant("event store down".into()));

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("event store down"));
    }

    #[tokio::test]
    async fn archive_policy_projection_upsert_failure_propagates() {
        let (uc, _events, projections) = make_use_case();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 0));
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));

        let err = uc.archive_policy(id, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("projection write failed"));
    }

    // -- reactivate_policy ---------------------------------------------------
    //
    // Gitops apply may re-declare a YAML
    // whose projection was archived by a previous apply. Reactivation
    // preserves `policy_id` + event-stream history.

    #[tokio::test]
    async fn reactivate_policy_happy_path_emits_event_and_clears_archived() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut p = sample_projection(id, 7);
        p.archived = true;
        projections.insert(p);
        events.push_append_result(AppendResult {
            stream_position: 8,
            global_positions: vec![200],
        });

        uc.reactivate_policy(id, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(7));
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::PolicyReactivated(r) => assert_eq!(r.policy_id, id),
            other => panic!("expected PolicyReactivated, got {other:?}"),
        }

        let upserts = projections.upserts();
        let last = upserts.last().unwrap();
        assert!(!last.archived);
        assert_eq!(last.stream_version, 8);
    }

    #[tokio::test]
    async fn reactivate_policy_rejects_already_active_with_validation_error() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // archived=false (the default sample) → reactivate must reject.
        projections.insert(sample_projection(id, 0));

        let err = uc.reactivate_policy(id, api_actor()).await.unwrap_err();
        let s = err.to_string();
        assert!(s.contains("already active"), "got: {s}");
        // No event must be appended on the validation failure path —
        // mirrors the archive_policy "already archived" symmetry.
        assert!(events.appended_batches().is_empty());
    }

    #[tokio::test]
    async fn reactivate_policy_rejects_unknown_policy_with_not_found() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        // No `insert` — the projection lookup returns None.
        let _ = &projections;

        let err = uc.reactivate_policy(id, api_actor()).await.unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "ScanPolicy",
                ..
            })
        ));
        assert!(events.appended_batches().is_empty());
    }

    /// Reactivation is the asker with **no way out to name**, and the
    /// message is what has to carry that.
    ///
    /// Its only production caller is a gitops apply re-declaring an
    /// archived policy, and that apply reactivates first and applies the
    /// declared spec afterwards — propagating this refusal with `?`, so
    /// the `update_policy` that would converge the row never runs. The
    /// row's value therefore cannot be fixed from here by any supported
    /// route, and an operator who read a constraint name instead would
    /// re-apply forever.
    ///
    /// Refused ahead of `mutate_policy_stream`, which is what keeps the
    /// state recoverable: past the append the stream says active while
    /// the row still says archived, and every retry fails the identical
    /// upsert because the other write paths refuse an archived row.
    #[tokio::test]
    async fn reactivate_policy_refuses_a_stored_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stored = sample_projection(id, 4);
        stored.archived = true;
        stored.quarantine_duration_secs = -7;
        projections.insert(stored);
        let baseline_upserts = projections.upserts().len();

        let err = uc.reactivate_policy(id, api_actor()).await.unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        // The field and the value, as at every other asker.
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-7"), "got: {msg}");
        // And the tail that names the trap rather than a route: the
        // re-declaration that would converge the row is refused before it
        // can apply, so the operator escalates instead of retrying.
        assert!(msg.contains("no supported way out"), "got: {msg}");
        assert!(msg.contains("before it can apply"), "got: {msg}");
        assert!(msg.contains("escalate"), "got: {msg}");
        // Refused ahead of the append: no event, and the row as it was.
        assert!(events.appended_batches().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    /// The stale-projection repair at the `reactivate_policy` site — the
    /// seventh expected-version site on this stream, and the one the
    /// directive's census of six did not name. Its conflict handling was
    /// byte-identical to `archive_policy`'s, so leaving it out would have
    /// left the same deadlock reachable through the gitops
    /// reactivation branch.
    #[tokio::test]
    async fn reactivate_policy_heals_a_stale_projection() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stale = sample_projection(id, 0);
        stale.archived = true;
        // The stream opens active and is archived at position 1; the row
        // is archived but claims version 0.
        let mut active = stale.clone();
        active.archived = false;
        let tail = seed_policy_stream(
            &events,
            &active,
            vec![DomainEvent::PolicyArchived(PolicyArchived {
                policy_id: id,
            })],
        );
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        uc.reactivate_policy(id, api_actor()).await.expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(tail));
        assert!(matches!(
            batches[1].events[0].event,
            DomainEvent::PolicyReactivated(_)
        ));
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert!(!last.archived);
    }

    /// A stream that already says active satisfies the intent.
    #[tokio::test]
    async fn reactivate_policy_whose_stream_already_says_active_succeeds_and_repairs_the_row() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stale = sample_projection(id, 0);
        stale.archived = true;
        let mut active = stale.clone();
        active.archived = false;
        let tail = seed_policy_stream(&events, &active, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 0".into()));

        uc.reactivate_policy(id, api_actor())
            .await
            .expect("idempotent");

        assert_eq!(events.appended_batches().len(), 1);
        let last = projections.upserts().last().cloned().expect("an upsert");
        assert!(!last.archived);
        assert_eq!(last.stream_version, tail);
    }

    #[tokio::test]
    async fn reactivate_policy_refuses_and_rewrites_nothing_when_the_stream_cannot_be_read() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut stale = sample_projection(id, 9);
        stale.archived = true;
        let mut active = stale.clone();
        active.archived = false;
        seed_policy_stream(&events, &active, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 9, found 10".into()));
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let err = uc.reactivate_policy(id, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("event store down"), "got: {err}");
        assert!(projections.upserts().is_empty(), "nothing is rewritten");
    }

    #[tokio::test]
    async fn reactivate_policy_projection_upsert_failure_propagates() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let mut p = sample_projection(id, 2);
        p.archived = true;
        projections.insert(p);
        events.push_append_result(AppendResult {
            stream_position: 3,
            global_positions: vec![10],
        });
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));

        let err = uc.reactivate_policy(id, api_actor()).await.unwrap_err();
        assert!(err.to_string().contains("projection write failed"));
    }

    // -- find_by_id repository error propagates ------------------------------

    #[tokio::test]
    async fn create_policy_propagates_find_by_name_error() {
        // The projection lookup itself fails — the use case should not
        // mint a stream position for a request it can't even validate.
        struct FailingFindByName;
        impl PolicyProjectionRepository for FailingFindByName {
            fn find_by_id(
                &self,
                _id: Uuid,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>>
            {
                Box::pin(async move { Ok(None) })
            }
            fn find_by_name(
                &self,
                _name: &str,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>>
            {
                Box::pin(
                    async move { Err(DomainError::Invariant("projection read failed".into())) },
                )
            }
            fn find_by_name_including_archived(
                &self,
                _name: &str,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<Option<ScanPolicyProjection>>>
            {
                Box::pin(async move { Ok(None) })
            }
            fn list_active(
                &self,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<ScanPolicyProjection>>>
            {
                Box::pin(async move { Ok(Vec::new()) })
            }
            fn list_exclusions_for_policy(
                &self,
                _policy_id: Uuid,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<ExclusionProjection>>>
            {
                Box::pin(async move { Ok(Vec::new()) })
            }
            fn upsert(
                &self,
                _projection: &ScanPolicyProjection,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
                Box::pin(async move { Ok(()) })
            }
            fn upsert_exclusion(
                &self,
                _exclusion: &ExclusionProjection,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
                Box::pin(async move { Ok(()) })
            }
            fn delete_exclusion(
                &self,
                _exclusion_id: Uuid,
            ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
                Box::pin(async move { Ok(()) })
            }
        }

        let events = Arc::new(MockEventStore::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            Arc::new(FailingFindByName),
            artifacts,
            lifecycle,
            storage,
            default_repository_access(),
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );

        let err = uc
            .create_policy(sample_create_command("p"), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("projection read failed"));
        assert!(events.appended_batches().is_empty());
    }

    // -- add_exclusion -------------------------------------------------------

    fn sample_add_exclusion_command(policy_id: Uuid) -> AddExclusionCommand {
        AddExclusionCommand {
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: Some("xz-utils@<5.6.2".into()),
            scope: PolicyScope::Global,
            reason: "patched in container layer".into(),
            expires_at: DateTime::<Utc>::from_timestamp(1_800_000_000, 0),
        }
    }

    fn sample_remove_exclusion_command(
        policy_id: Uuid,
        exclusion_id: Uuid,
    ) -> RemoveExclusionCommand {
        RemoveExclusionCommand {
            policy_id,
            exclusion_id,
            reason: "no longer applicable".into(),
        }
    }

    fn sample_exclusion(exclusion_id: Uuid, policy_id: Uuid) -> ExclusionProjection {
        ExclusionProjection {
            exclusion_id,
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: Some("xz-utils@<5.6.2".into()),
            scope: PolicyScope::Global,
            reason: "patched in container layer".into(),
            added_by_actor_id: None,
            expires_at: DateTime::<Utc>::from_timestamp(1_800_000_000, 0),
        }
    }

    #[tokio::test]
    async fn add_exclusion_nonexistent_parent_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("does not exist"), "got: {s}");

        // No append, no projection writes on rejection.
        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_upserts().is_empty());
    }

    #[tokio::test]
    async fn add_exclusion_archived_parent_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 3);
        p.archived = true;
        projections.insert(p);

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("archived"), "got: {s}");

        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_upserts().is_empty());
    }

    /// The parent's stored window, not the command's: adding an exclusion
    /// re-writes the parent policy row, so a legacy negative value this
    /// call never touches is still in the row the upsert carries.
    ///
    /// This asker is reachable from a live admin route, which is what
    /// makes the tail one step rather than two: the parent is active, so
    /// the desired tree declares it, and a declared `quarantineDuration`
    /// is never negative — the next apply converges the row through
    /// `update_policy`.
    ///
    /// Refused ahead of `mutate_policy_stream`, and the assertions are
    /// what is *not* written. Past the append the CVE would already be
    /// suppressed, the parent upsert alone would fail, and the method
    /// would return before the loosen re-evaluation at its tail — so the
    /// artifacts the exclusion should release would stay held with
    /// nothing queued to release them.
    #[tokio::test]
    async fn add_exclusion_refuses_a_parents_stored_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let mut parent = sample_projection(policy_id, 3);
        parent.quarantine_duration_secs = -9;
        projections.insert(parent);
        let baseline_upserts = projections.upserts().len();

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-9"), "got: {msg}");
        // The one-step way out, spelled as the YAML field an operator
        // edits and the apply that converges the row.
        assert!(msg.contains("quarantineDuration"), "got: {msg}");
        assert!(msg.contains("re-issue this request"), "got: {msg}");
        // Nothing written anywhere: no event, no exclusion row, no
        // parent row.
        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_upserts().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    #[tokio::test]
    async fn add_exclusion_happy_path_emits_event_and_upserts_both_projections() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        // Force a known stream_position so the bumped-version assertion
        // can't pass by coincidence.
        events.push_append_result(AppendResult {
            stream_position: 5,
            global_positions: vec![100],
        });

        let exclusion_id = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();

        assert!(!exclusion_id.is_nil());

        // Exactly one append, on the parent policy stream, with
        // ExpectedVersion::Exact(parent.stream_version).
        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].stream_id, StreamId::policy(policy_id));
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(4));
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::ExclusionAdded(e) => {
                assert_eq!(e.policy_id, policy_id);
                assert_eq!(e.exclusion_id, exclusion_id);
                assert_eq!(e.cve_id, "CVE-2024-3094");
                assert_eq!(e.package_pattern.as_deref(), Some("xz-utils@<5.6.2"));
                assert_eq!(e.scope, PolicyScope::Global);
                assert_eq!(e.reason, "patched in container layer");
                assert!(e.expires_at.is_some());
            }
            other => panic!("expected ExclusionAdded, got {other:?}"),
        }

        // Exclusion projection upserted.
        let exclusion_upserts = projections.exclusion_upserts();
        assert_eq!(exclusion_upserts.len(), 1);
        assert_eq!(exclusion_upserts[0].exclusion_id, exclusion_id);
        assert_eq!(exclusion_upserts[0].policy_id, policy_id);

        // Parent projection upserted with bumped stream_version. (The
        // initial `insert(...)` does NOT go through `upsert`, so the
        // first observed upsert is the bump.)
        let upserts = projections.upserts();
        assert_eq!(upserts.len(), 1);
        assert_eq!(upserts[0].policy_id, policy_id);
        assert_eq!(upserts[0].stream_version, 5);
    }

    /// The stale-projection repair at the `add_exclusion` site.
    ///
    /// An exclusion event changes no policy *field*, but it takes a stream
    /// position and the parent row's `stream_version` moves with it — so
    /// this method is both a producer of the stale version and a victim of
    /// it, and the gitops exclusions stage reaches it with no field diff
    /// to heal the row first.
    #[tokio::test]
    async fn add_exclusion_heals_a_stale_projection() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        let existing = Uuid::new_v4();
        let tail = seed_policy_stream(
            &events,
            &stale,
            vec![DomainEvent::ExclusionAdded(ExclusionAdded {
                policy_id,
                exclusion_id: existing,
                cve_id: "CVE-2026-1111".into(),
                package_pattern: None,
                scope: PolicyScope::Global,
                reason: "already waived".into(),
                expires_at: None,
            })],
        );
        projections.insert(stale);
        events.push_append_result(AppendResult {
            stream_position: 2,
            global_positions: vec![2],
        });
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let new_id = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(tail));
        match &batches[1].events[0].event {
            DomainEvent::ExclusionAdded(a) => assert_eq!(a.exclusion_id, new_id),
            other => panic!("expected ExclusionAdded, got {other:?}"),
        }
        assert_eq!(projections.exclusion_upserts().len(), 1);
        let parent = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(parent.stream_version, 2);
    }

    /// A conflict surviving the re-base is contention, and nothing is
    /// written — neither the exclusion row nor the parent.
    #[tokio::test]
    async fn add_exclusion_reports_a_genuine_concurrent_writer_as_contention() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected 0, found 4".into()));
        events.push_append_error(DomainError::Conflict("expected 0, found 7".into()));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::Domain(DomainError::Contended(_))),
            "got {err:?}"
        );
        assert!(projections.exclusion_upserts().is_empty());
        assert!(projections.upserts().is_empty());
    }

    /// A concurrent archival the caller could not have seen, at the
    /// `add_exclusion` site: an exclusion must not be attached to a
    /// policy the stream says is archived.
    #[tokio::test]
    async fn add_exclusion_refuses_when_the_stream_says_the_policy_was_archived() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        seed_policy_stream(
            &events,
            &stale,
            vec![DomainEvent::PolicyArchived(PolicyArchived { policy_id })],
        );
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        match err {
            AppError::Domain(DomainError::Validation(msg)) => {
                assert!(msg.contains("archived"), "got: {msg}");
            }
            other => panic!("expected Validation, got {other:?}"),
        }
        assert!(projections.exclusion_upserts().is_empty());
        assert!(projections.upserts().is_empty());
    }

    /// Fail-closed: an unreadable stream refuses and writes nothing.
    #[tokio::test]
    async fn add_exclusion_refuses_and_rewrites_nothing_when_the_stream_cannot_be_read() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 9);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 9, found 10".into()));
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("event store down"), "got: {err}");
        assert!(projections.exclusion_upserts().is_empty());
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn add_exclusion_propagates_non_conflict_event_store_error() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        events.push_append_error(DomainError::Invariant("event store down".into()));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("event store down"), "got: {err}");
    }

    #[tokio::test]
    async fn add_exclusion_propagates_upsert_exclusion_failure_after_append() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        projections.fail_next_upsert_exclusion(DomainError::Invariant(
            "exclusion projection write failed".into(),
        ));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("exclusion projection write failed"),
            "got: {err}"
        );

        // Append did succeed — observe one batch even though the use
        // case errored out (documented stale-projection trade-off).
        assert_eq!(events.appended_batches().len(), 1);
        // Parent projection must NOT have been bumped on this failure.
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn add_exclusion_propagates_parent_upsert_failure_after_append() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        projections.fail_next_upsert(DomainError::Invariant("policy upsert failed".into()));

        let err = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("policy upsert failed"),
            "got: {err}"
        );

        // Append succeeded; exclusion upsert succeeded; only the
        // parent-projection upsert failed.
        assert_eq!(events.appended_batches().len(), 1);
        assert_eq!(projections.exclusion_upserts().len(), 1);
    }

    // -- add_exclusion: post-exclusion-add re-evaluation pass ----------------

    use hort_domain::entities::artifact::Artifact;
    use hort_domain::events::{
        IngestSource, ReleaseReason, ScanAssessment, ScanCompleted, SeveritySummary,
    };
    use hort_domain::types::ContentHash;

    const VALID_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn rejected_artifact_for_repo(repo_id: Uuid, name: &str) -> Artifact {
        Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: name.into(),
            name_as_published: name.into(),
            version: Some("1.0.0".into()),
            path: format!("/{name}/1.0.0"),
            size_bytes: 1,
            sha256_checksum: VALID_SHA256.parse::<ContentHash>().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::Rejected,
            // The fixture default places the observation-window anchor
            // 25h ago; with `sample_projection`'s 24h
            // `quarantine_duration_secs` the computed deadline is 1h in
            // the past, so the pass's `effective_quarantine_deadline`
            // resolution lands on the elapsed-window branch
            // (`ResetToReleased` on a clean re-eval). Tests exercising
            // the future-window branch override `quarantine_window_start`
            // (see `*_window_in_future` cases below).
            //
            // Scan-rejected by default, to state what the fixture is.
            // The value is NOT what the pass's eligibility guard (ADR
            // 0041 invariant #6, `Scanner` only) reads: the axis is not
            // a column on the `artifacts` projection, so the repository
            // read clears it and the pass re-derives it from the
            // artifact's `ArtifactRejected` event. A test that means the
            // guard to see an axis seeds it on the stream
            // (`seed_rejected_with_scan` and friends).
            rejection_reason: Some(RejectionReason::Scanner),
            quarantine_window_start: Some(Utc::now() - chrono::Duration::hours(25)),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Build an `ArtifactIngested` PersistedEvent — used to seed the
    /// "no ScanCompleted on artifact stream" path so the pass takes
    /// the best-effort skip.
    fn persisted_artifact_ingested(artifact_id: Uuid, stream_position: u64) -> PersistedEvent {
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: StreamId::artifact(artifact_id),
            stream_position,
            global_position: stream_position,
            event: DomainEvent::ArtifactIngested(hort_domain::events::ArtifactIngested {
                artifact_id,
                repository_id: Uuid::new_v4(),
                name: "x".into(),
                version: None,
                sha256: VALID_SHA256.parse().unwrap(),
                size_bytes: 1,
                source: IngestSource::Direct,
                metadata: serde_json::Value::Null,
                metadata_blob: None,
                upstream_published_at: None,
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(ApiActor {
                user_id: Uuid::new_v4(),
            }),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// Build an `AddExclusionCommand` whose `cve_id` matches every
    /// CVE in the artifact's last `ScanCompleted` (the v1
    /// aggregate-summary exclusion filter decrements one count from
    /// the highest non-zero tier per matching active exclusion). The
    /// helper constructs a global-pattern exclusion so it applies to
    /// every artifact name.
    fn re_eval_exclusion_command(policy_id: Uuid) -> AddExclusionCommand {
        AddExclusionCommand {
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "matches the rejected artifact's only finding".into(),
            expires_at: None,
        }
    }

    /// Put the per-finding blob a
    /// [`persisted_scan_completed`]-shaped `ScanCompleted` points at into
    /// the storage mock: `critical` Critical findings, the first carrying
    /// [`re_eval_exclusion_command`]'s CVE so one exclusion clears exactly
    /// one of them.
    ///
    /// Every loosen-direction fixture needs this, because an exclusion is
    /// matched against a finding's own `vulnerability_id` and a severity
    /// count carries none: without the blob the pass reads the recorded
    /// aggregate as-is and no exclusion can clear anything, so a test
    /// asserting a release would be asserting an outcome production does
    /// not reach.
    ///
    /// `persisted_scan_completed` references a fixed placeholder hash for
    /// any non-clean scan, so the blob is seeded under that hash. The mock
    /// does not enforce `hash(content) == key`, which is what lets the two
    /// stay in step here. A clean scan (`critical == 0`) carries no blob
    /// and seeds nothing.
    fn seed_placeholder_findings_blob(
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        critical: u32,
    ) {
        if critical == 0 {
            return;
        }
        let findings: Vec<Finding> = (0..critical)
            .map(|i| {
                let cve = if i == 0 {
                    "CVE-2024-3094".to_string()
                } else {
                    format!("CVE-2024-OTHER-{i}")
                };
                sample_finding(&cve, SeverityThreshold::Critical)
            })
            .collect();
        storage.insert_content(
            crate::use_cases::test_support::VALID_SHA256
                .parse::<ContentHash>()
                .unwrap(),
            serde_json::to_vec(&findings).unwrap(),
        );
    }

    /// Inserts the seeded `ScanCompleted` + `PolicyEvaluated(Fail)` +
    /// `ArtifactRejected { Scanner }` — the batch the scan path appends
    /// when it rejects — and the rejected artifact, and returns the
    /// artifact id. The artifact is inserted into the shared
    /// `MockArtifactRepository`; the events are seeded onto the artifact
    /// stream so the re-eval pass can read them back via `read_stream`
    /// (the scan summary + the scan-clearable rejection reason), and so
    /// the release sweep reads the verdict the scan path wrote. Caller is
    /// responsible for seeding the per-policy `repository_id` filter via
    /// [`MockArtifactRepository::seed_rejected_for_policy`].
    ///
    /// **The per-finding blob goes into CAS too, and it has to.** The
    /// loosen direction asks the exclusion set about each finding's own
    /// `vulnerability_id`; a severity count carries none, so an exclusion
    /// cannot clear an artifact whose blob the pass could not read. A test
    /// that seeds the `ScanCompleted` alone and then asserts the exclusion
    /// released the artifact is asserting an outcome production does not
    /// reach.
    ///
    /// The first seeded finding carries
    /// [`re_eval_exclusion_command`]'s CVE, so one exclusion clears
    /// exactly one Critical: `critical = 1` becomes clean, `critical = 2`
    /// leaves one blocking finding behind, which is what the callers'
    /// assertions are built on.
    fn seed_rejected_with_scan(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        critical: u32,
    ) -> Uuid {
        let artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        seed_placeholder_findings_blob(storage, critical);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            rejected_with_scan_stream(artifact_id, critical),
        );
        artifact_id
    }

    /// The stream [`seed_rejected_with_scan`] seeds: the scan, its `Fail`
    /// verdict and the `Scanner` rejection, at positions 0..=2.
    fn rejected_with_scan_stream(artifact_id: Uuid, critical: u32) -> Vec<PersistedEvent> {
        vec![
            persisted_scan_completed(artifact_id, critical, 0),
            persisted_policy_evaluated(artifact_id, hort_domain::events::PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
        ]
    }

    /// The stream of an artifact seeded by [`seed_rejected_with_scan`]
    /// with `critical = 0`, after a concurrent blocking rescan committed
    /// on top of it: the seeded stream, extended by the rescan's
    /// `ScanCompleted` and its `PolicyEvaluated(Fail)`. The artifact is
    /// already `Rejected`, so the scan path withholds the
    /// `ArtifactRejected` and appends the verdict alone. Built from
    /// [`rejected_with_scan_stream`], so it stays an extension of what the
    /// pairing read whatever the fixture seeds — a replacement that is not
    /// one could lose the append for a reason other than the race.
    fn rejected_with_scan_after_blocking_rescan(artifact_id: Uuid) -> Vec<PersistedEvent> {
        let mut stream = rejected_with_scan_stream(artifact_id, 0);
        let next = stream.len() as u64;
        stream.push(persisted_scan_completed(artifact_id, 9, next));
        stream.push(persisted_policy_evaluated(
            artifact_id,
            hort_domain::events::PolicyResult::Fail,
            next + 1,
        ));
        stream
    }

    /// Open the observation window of an artifact seeded by
    /// [`seed_rejected_with_scan`]: anchored now, so a loosen landing on
    /// it returns it to the hold rather than releasing it.
    fn open_window(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        artifact_id: Uuid,
    ) {
        let mut artifact = artifacts.get(artifact_id).unwrap();
        artifact.quarantine_window_start = Some(Utc::now());
        artifacts.insert(artifact);
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_no_op_when_no_rejected_artifacts() {
        // Pass-complete log fires with all-zero counts. No state mutation.
        let (uc, events, projections, artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        // Seed the policy filter — even though it's empty, the mock
        // returns no rejected artifacts so the pass takes the early
        // return path.
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        let exclusion_id = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();
        assert!(!exclusion_id.is_nil());

        // Exactly one append (the ExclusionAdded on the policy
        // stream); no artifact-stream commits.
        assert_eq!(events.appended_batches().len(), 1);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_resets_artifact_to_released_when_clean_and_window_elapsed()
    {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        // Severity threshold = Low so a single critical finding would
        // still block — but the new exclusion zeroes that finding.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        let exclusion_id = add_exclusion_then_run_pass(&uc, policy_id).await;

        // One batch was appended: the ExclusionAdded on the policy stream
        // (the async pass commits the ArtifactReEvaluated/ArtifactReleased
        // pair through `MockArtifactLifecycle`, not the event store
        // directly).
        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1, "ExclusionAdded on policy stream");
        assert!(matches!(
            batches[0].events[0].event,
            DomainEvent::ExclusionAdded(_)
        ));

        // The lifecycle mock recorded one commit_transition with two
        // events: ArtifactReEvaluated + ArtifactReleased.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Released
        );
        assert_eq!(committed_events.events.len(), 2);
        match &committed_events.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.artifact_id, artifact_id);
                assert_eq!(e.policy_id, policy_id);
                assert_eq!(
                    e.trigger,
                    ReEvaluationTrigger::ExclusionAdded { exclusion_id }
                );
                assert_eq!(e.previous_status, QuarantineStatus::Rejected);
                assert_eq!(e.new_status, QuarantineStatus::Released);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
        match &committed_events.events[1].event {
            DomainEvent::ArtifactReleased(e) => {
                assert_eq!(e.released_by, ReleaseReason::PolicyReEvaluation);
                // Re-evaluation is system-driven; the variant invariant
                // requires both attribution fields to be `None`.
                assert_eq!(e.released_by_user_id, None);
                assert_eq!(e.justification, None);
                // Domain validate must accept the shape — proves the
                // re-eval emit site honours the variant invariant.
                assert!(e.validate().is_ok());
            }
            other => panic!("expected ArtifactReleased, got {other:?}"),
        }
    }

    /// The loosen direction carries the same refusal: the
    /// `ArtifactReEvaluated` + `ArtifactReleased` pair is two events, and
    /// one short of the cap there is room for neither half alone.
    ///
    /// Same fixture as
    /// `add_exclusion_re_eval_pass_resets_artifact_to_released_when_clean_and_window_elapsed`,
    /// which commits exactly one such pair.
    #[tokio::test]
    async fn add_exclusion_re_eval_pass_refuses_the_pair_that_would_cross_the_cap() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        pad_stream_to(&events, artifact_id, crate::use_cases::STREAM_EVENT_CAP - 1);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "the release pair does not fit, so the artifact stays Rejected and the pass \
             keeps going: {:?}",
            lifecycle.committed_transitions(),
        );
    }

    /// Re-evaluation that resets a Rejected artifact
    /// to Released must thread a `(rejected -1, released +1)` score
    /// delta to the lifecycle port (same tx as the
    /// `ArtifactReEvaluated + ArtifactReleased` append).
    #[tokio::test]
    async fn add_exclusion_re_eval_reset_to_released_threads_score_delta() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let _artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1, "exactly one re-eval transition");
        let (delta_repo, delta) = &deltas[0];
        assert_eq!(*delta_repo, repo_id);
        assert_eq!(delta.rejected_delta, -1);
        assert_eq!(delta.released_delta, 1);
        assert_eq!(delta.quarantined_delta, 0);
        assert!(delta.last_scan_at.is_none());
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_resets_artifact_to_quarantined_when_clean_and_window_in_future(
    ) {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // Anchor = now → computed deadline (anchor + 24h policy
        // duration) is 24h in the future → ResetToQuarantined on Clean.
        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        open_window(&artifacts, artifact_id);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );
        match &committed_events.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.previous_status, QuarantineStatus::Rejected);
                assert_eq!(e.new_status, QuarantineStatus::Quarantined);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
        match &committed_events.events[1].event {
            DomainEvent::ArtifactQuarantined(_) => {}
            other => panic!("expected ArtifactQuarantined, got {other:?}"),
        }
    }

    // -- An in-window loosen, completed by the timer sweep ------------------
    //
    // The combined path: the pass returns a scan-rejected artifact to the
    // hold because its window is still open, the window elapses, and the
    // release sweep — a separate use case reading the same stores — must
    // release it on the re-judgement. Before the sweep read the
    // re-judgement, the stream folded to `Superseded` and the artifact was
    // held forever; both tests below fail on that code at the release.

    /// The release sweep over the stores the policy pass committed into,
    /// run after the window has elapsed. Asserts the artifact released,
    /// and returns the authority the sweep logged on its success line —
    /// the authority the release was actually decided on, not one
    /// re-derived beside it.
    fn run_release_sweep_after_window(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        lifecycle: &Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        projections: &Arc<MockPolicyProjections>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        artifact_id: Uuid,
    ) -> Option<String> {
        let (summary, captured) = sweep_after_window(
            artifacts,
            events,
            lifecycle,
            projections,
            storage,
            artifact_id,
        );
        assert_eq!(
            summary.released,
            vec![artifact_id],
            "the sweep must release the re-judged artifact (skipped for want of a scan \
             authority: {})",
            summary.skipped_no_scan_authority
        );
        let success: Vec<_> = captured
            .iter()
            .filter(|e| e.message() == "released expired artifact")
            .collect();
        assert_eq!(success.len(), 1, "one release, one success line");
        success[0].field("authority").map(str::to_string)
    }

    /// The release sweep over the stores the policy pass committed into,
    /// run after the window has elapsed: its summary, and the audit
    /// events it emitted.
    fn sweep_after_window(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        lifecycle: &Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        projections: &Arc<MockPolicyProjections>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        artifact_id: Uuid,
    ) -> (
        hort_domain::ports::quarantine_release::ReleaseExpiredSummary,
        Vec<crate::use_cases::test_support::tracing_capture::CapturedEvent>,
    ) {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;
        use crate::use_cases::test_support::{
            anchor_resolver_without_evidence, sample_repository, MockContentReferenceIndex,
            MockJobsRepository, MockRepositoryRepository,
        };

        // The window elapses. The sweep never reads it — expiry is the
        // candidate query's concern — but the artifact it is handed is
        // the one that query would hand it.
        let mut artifact = artifacts.get(artifact_id).unwrap();
        artifact.quarantine_window_start = Some(Utc::now() - chrono::Duration::hours(25));
        let repo_id = artifact.repository_id;
        artifacts.insert(artifact);
        let repositories = Arc::new(MockRepositoryRepository::new());
        let mut repo = sample_repository();
        repo.id = repo_id;
        repositories.insert(repo);

        let quarantine = crate::use_cases::quarantine_use_case::QuarantineUseCase::new(
            artifacts.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            lifecycle.clone(),
            repositories,
            projections.clone(),
            Arc::new(MockContentReferenceIndex::new()),
            storage.clone(),
            Arc::new(MockJobsRepository::new()),
            anchor_resolver_without_evidence(),
        );
        capture_audit_events(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(quarantine.release_expired(vec![artifact_id]))
                .unwrap()
        })
    }

    /// The stream an in-window loosen leaves, and the standing it folds
    /// to.
    fn standing_after_pass(
        events: &Arc<MockEventStore>,
        artifact_id: Uuid,
    ) -> scan_history::ScanStanding {
        let stream = events.seeded_stream(&StreamId::artifact(artifact_id));
        scan_history::latest_scan_standing(stream.iter().map(|e| &e.event))
    }

    /// **The defect, end to end.** Rejected on a scan; an exclusion
    /// clears its only finding while the window is still open, so the
    /// pass returns it to `Quarantined`; the window elapses; the timer
    /// sweep releases it — on `PolicyReEvaluation`, the re-judgement's
    /// own authority. Not `ScanSucceeded` or `ScanCleared`: the scan's
    /// recorded verdict is still the `Fail` the rejection acted on.
    ///
    /// Synchronous, because the release sweep's authority is read from
    /// its success line through a capturing subscriber that installs
    /// itself for a runtime this test builds.
    #[test]
    fn an_in_window_loosen_is_released_by_the_timer_sweep_on_the_re_judgement() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        open_window(&artifacts, artifact_id);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(add_exclusion_then_run_pass(&uc, policy_id));

        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
            "premise: the loosen landed in-window and returned the artifact to the hold"
        );
        assert_eq!(
            standing_after_pass(&events, artifact_id),
            scan_history::ScanStanding::ReJudged,
        );

        let authority = run_release_sweep_after_window(
            &artifacts,
            &events,
            &lifecycle,
            &projections,
            &storage,
            artifact_id,
        );
        assert_eq!(
            authority.as_deref(),
            Some("policy_re_evaluation"),
            "released by the timer on the re-judgement"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// **A `reject → record` loosen.** The policy stops enforcing a
    /// verdict that still blocks: the pass un-rejects in-window, and the
    /// re-derived verdict is still `Fail`, merely no longer enforced. The
    /// timer sweep releases it on `PolicyReEvaluation` — not on an
    /// authority that asserts a passing verdict, and not on
    /// `ScanRecorded` either, which would claim the verdict was never
    /// enforced when it was, and then re-judged.
    #[test]
    fn a_reject_to_record_loosen_in_window_is_released_on_the_re_judgement() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        // The policy after the update: the same threshold the Critical
        // finding still crosses, now recorded rather than enforced. The
        // update path writes this projection and then runs the pass with
        // the `PolicyUpdated` trigger, which is what is driven here.
        p.enforcement = ScanEnforcement::Record;
        projections.insert(p);
        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        open_window(&artifacts, artifact_id);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(uc.run_policy_re_evaluation_pass(
                policy_id,
                ReEvaluationTrigger::PolicyUpdated { policy_id },
                hort_domain::events::system_actor(),
            ));

        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
            "premise: the loosen landed in-window and returned the artifact to the hold"
        );
        assert_eq!(
            standing_after_pass(&events, artifact_id),
            scan_history::ScanStanding::ReJudged,
        );

        let authority = run_release_sweep_after_window(
            &artifacts,
            &events,
            &lifecycle,
            &projections,
            &storage,
            artifact_id,
        );
        assert_eq!(authority.as_deref(), Some("policy_re_evaluation"));
    }

    /// **A curator's block under a later scan-axis rejection.** A
    /// curator's block commits after the tighten pass read its page and
    /// before it paired this artifact: the row the pass holds still says
    /// `Quarantined`, the stream it pairs with already carries
    /// `ArtifactRejected(Curator)`. The tighten now refuses that row
    /// rather than re-holding it, so it appends nothing over the block.
    ///
    /// A tighten that did not refuse it appended
    /// `ArtifactRejected(ScanPolicyRetroactive)` on top of the block, and
    /// such streams exist wherever one ran — so the test then commits that
    /// stream as that producer wrote it and pins the rest: an in-window
    /// loosen reads every rejection in force, not the latest scan-axis
    /// one, so it does **not** reverse the scan-axis rejection over the
    /// curator's block — the artifact stays `Rejected`, nothing is
    /// appended — and the timer sweep holds it, because the curator's
    /// block was never lifted by anything entitled to lift it.
    #[test]
    fn a_curator_block_under_a_later_scan_axis_rejection_is_held_by_the_timer_sweep() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();

        // The tightened policy: the stored Critical finding now blocks.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p.clone());

        // The page row: `Quarantined`, window still open.
        let findings = vec![sample_finding("CVE-2024-3094", SeverityThreshold::Critical)];
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Quarantined,
            &findings,
        );
        open_window(&artifacts, artifact_id);

        // What committed after the page was read: the curator's block.
        let stream_id = StreamId::artifact(artifact_id);
        let mut stream = events.seeded_stream(&stream_id);
        stream.push(persisted_policy_evaluated(
            artifact_id,
            hort_domain::events::PolicyResult::Pass,
            1,
        ));
        stream.push(persisted_artifact_rejected(
            artifact_id,
            RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            },
            2,
        ));
        events.seed_stream(stream_id.clone(), stream);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // The tighten pass, over the stale row.
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        rt.block_on(uc.run_policy_re_evaluation_pass(
            policy_id,
            ReEvaluationTrigger::PolicyUpdated { policy_id },
            hort_domain::events::system_actor(),
        ));
        assert_eq!(
            events.seeded_stream(&stream_id).len(),
            3,
            "the tighten refuses the stale row and appends nothing over the block"
        );

        // The stream a tighten that did not refuse the stale row wrote:
        // the re-hold's audit event and a scan-axis rejection on top of
        // the curator's block, committed with the row it moved.
        let mut re_held = artifacts.get(artifact_id).unwrap();
        re_held.quarantine_status = QuarantineStatus::Rejected;
        rt.block_on(lifecycle.commit_transition(
            &re_held,
            AppendEvents {
                stream_id: stream_id.clone(),
                expected_version: ExpectedVersion::Exact(2),
                events: vec![
                    EventToAppend::new(DomainEvent::ArtifactReEvaluated(ArtifactReEvaluated {
                        artifact_id,
                        policy_id,
                        trigger: ReEvaluationTrigger::PolicyUpdated { policy_id },
                        previous_status: QuarantineStatus::Quarantined,
                        new_status: QuarantineStatus::Rejected,
                    })),
                    EventToAppend::new(DomainEvent::ArtifactRejected(ArtifactRejected {
                        artifact_id,
                        rejected_by: RejectionReason::ScanPolicyRetroactive,
                        reason: "scan-policy tighten".into(),
                    })),
                ],
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: hort_domain::events::system_actor(),
            },
            None,
        ))
        .expect("the historical re-hold commits");
        assert_eq!(
            scan_history::last_rejection_reason(&events.seeded_stream(&stream_id)),
            Some(RejectionReason::ScanPolicyRetroactive),
            "premise: the scan-axis rejection now sits on top of the curator's block"
        );

        // The operator loosens `reject → record` while the window is open.
        p.enforcement = ScanEnforcement::Record;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        let before_loosen = events.seeded_stream(&stream_id).len();
        rt.block_on(uc.run_policy_re_evaluation_pass(
            policy_id,
            ReEvaluationTrigger::PolicyUpdated { policy_id },
            hort_domain::events::system_actor(),
        ));
        drop(rt);
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "the loosen must not reverse a scan-axis rejection while the curator's \
             block beneath it is in force"
        );
        assert_eq!(
            events.seeded_stream(&stream_id).len(),
            before_loosen,
            "an ineligible re-evaluation appends nothing"
        );

        assert_eq!(
            standing_after_pass(&events, artifact_id),
            scan_history::ScanStanding::Superseded,
            "the curator's block is still in force"
        );
        let (summary, _) = sweep_after_window(
            &artifacts,
            &events,
            &lifecycle,
            &projections,
            &storage,
            artifact_id,
        );
        assert!(summary.released.is_empty(), "the timer sweep must hold it");
        assert_eq!(summary.skipped_no_scan_authority, 1);
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
    }

    /// Re-evaluation pass emits
    /// `decision_point=re_evaluation` with the variant matching the
    /// outcome. Three sub-cases (StillRejected, ResetToReleased,
    /// ResetToQuarantined) collapse into one test because the mock
    /// fixture is identical except for severity / quarantine_until.
    #[test]
    fn add_exclusion_re_eval_pass_emits_metrics_per_outcome() {
        use crate::metrics::capture_metrics;

        // -- StillRejected: two findings, one excluded → still rejected.
        let snap_still = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_use_case_with_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);
                let _ = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 2);
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                add_exclusion_then_run_pass(&uc, policy_id).await;
            });
        });
        let entries = snap_still.into_vec();
        assert!(
            entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_evaluation_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "decision_point" && l.value() == "re_evaluation")
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "still_rejected")
            }),
            "still_rejected outcome must emit the matching evaluation counter"
        );

        // -- ResetToReleased: window elapsed + Clean.
        let snap_released = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_use_case_with_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);
                let _ = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                add_exclusion_then_run_pass(&uc, policy_id).await;
            });
        });
        let entries = snap_released.into_vec();
        assert!(
            entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_evaluation_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "reset_to_released")
            }),
            "reset_to_released must emit the matching evaluation counter"
        );
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_no_event_when_still_rejected() {
        // Two critical findings, one exclusion → still rejected.
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let _artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 2);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        // Only the policy-stream ExclusionAdded; no artifact-stream
        // commit because the re-eval came back StillRejected.
        assert_eq!(events.appended_batches().len(), 1);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_skips_artifact_with_no_scan_completed() {
        // Best-effort: artifact with no ScanCompleted on its stream
        // is logged + skipped, and the pass continues for any other
        // rejected artifact.
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // Seed artifact A — only an ArtifactIngested event, no
        // ScanCompleted. The pass logs error! and skips it. The fixture
        // default already places the window anchor 25h ago; the deadline
        // branch is not exercised here (the pass aborts on the missing
        // `ScanCompleted` long before re-evaluation runs).
        let a = rejected_artifact_for_repo(repo_id, "no-scan");
        let a_id = a.id;
        artifacts.insert(a);
        events.seed_stream(
            StreamId::artifact(a_id),
            vec![persisted_artifact_ingested(a_id, 0)],
        );

        // Seed artifact B with a real ScanCompleted — pass continues
        // and clears it.
        let b_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);

        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        // Exactly one transition (artifact B). Artifact A was skipped.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].0.id, b_id);
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_re_judges_a_row_whose_commit_lost_a_race() {
        // A `Conflict` on one artifact's commit does not abort the pass,
        // and does not drop the row either: the conflict says only that
        // something reached the stream after the pairing, so the pass
        // re-pairs the row, finds it still `Rejected`, and judges it again
        // — this time the commit wins. Both artifacts end released.
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // Seed two rejected artifacts both with one critical finding.
        let a_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        let b_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        // Inject a Conflict on the next commit_transition (the first
        // rejected artifact processed).
        lifecycle.fail_next_commit(DomainError::Conflict(
            "stale stream version on artifact".into(),
        ));

        add_exclusion_then_run_pass(&uc, policy_id).await;

        // The use case did NOT propagate the conflict, and the raced row
        // was judged on its second attempt.
        let mut committed: Vec<Uuid> = lifecycle
            .committed_transitions()
            .iter()
            .map(|(a, _, _)| a.id)
            .collect();
        committed.sort();
        let mut expected = vec![a_id, b_id];
        expected.sort();
        assert_eq!(committed, expected);
        for id in [a_id, b_id] {
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Released
            );
        }
    }

    #[tokio::test]
    async fn add_exclusion_re_eval_pass_zero_count_logs_pass_complete() {
        // Defence-in-depth: with no rejected artifacts the pass still
        // emits the "exclusion-added re-evaluation pass complete" log
        // and produces no errors. The success contract is "always Ok
        // when the projection-upsert succeeds" — verify the use case
        // returns Ok.
        let (uc, events, projections, _artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        let result = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await;
        assert!(result.is_ok());

        // Only the policy-stream ExclusionAdded.
        assert_eq!(events.appended_batches().len(), 1);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    // -- ADR 0041 invariant #6 — cross-axis re-evaluation conjunction -------
    //
    // The post-exclusion pass releases a now-scan-clean `Rejected`
    // artifact only on the FULL conjunction `scan ∧ curation ∧
    // provenance`. These tests pin the three holds the conjunction adds
    // over the pre-ADR-0041 reason-blind release.

    /// Seed a scan-clean (single critical, cleared by the exclusion)
    /// rejected artifact whose stream carries an `ArtifactRejected` with
    /// the given reason. Returns the artifact id.
    fn seed_rejected_with_reason(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        repo_id: Uuid,
        reason: RejectionReason,
    ) -> Uuid {
        let artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 1, 0),
                persisted_artifact_rejected(artifact_id, reason, 1),
            ],
        );
        artifact_id
    }

    /// (a) A non-`Scanner` rejection is ineligible for a scan re-judgement
    /// — adding a scan exclusion must NOT release a provenance- /
    /// curation- / admin-rejected artifact whose scan now passes. This is
    /// the live cross-axis fail-open the fix closes.
    #[tokio::test]
    async fn re_eval_non_scanner_reason_is_not_released() {
        use hort_domain::events::RejectionReason as RR;
        let non_scanner = [
            RR::Admin,
            RR::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
            RR::Curator {
                curator_id: Uuid::new_v4(),
            },
        ];
        for reason in non_scanner {
            let (uc, events, projections, artifacts, lifecycle, _storage) =
                make_use_case_with_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            let mut p = sample_projection(policy_id, 4);
            p.severity_threshold = SeverityThreshold::Low;
            projections.insert(p);

            seed_rejected_with_reason(&artifacts, &events, repo_id, reason.clone());
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

            add_exclusion_then_run_pass(&uc, policy_id).await;

            // The cross-axis eligibility guard held it: NO transition.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "reason {reason:?} must not be released by a scan exclusion"
            );
        }
    }

    /// (b) Active-provenance precondition: a scan-clean `Scanner`-rejected
    /// artifact under `provenance_mode: Required` with no
    /// `ProvenanceVerified` on its stream must NOT be released (Pending →
    /// held).
    #[tokio::test]
    async fn re_eval_provenance_pending_is_not_released() {
        let (uc, events, projections, artifacts, lifecycle, _cur, _repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        // Required provenance, but no ProvenanceVerified seeded → Pending.
        p.provenance_mode = ProvenanceMode::Required;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "provenance-pending artifact must stay Rejected"
        );
    }

    /// (b) symmetric positive: the SAME artifact WITH a `ProvenanceVerified`
    /// on its stream under `Required` IS released — proves the gate is the
    /// provenance state, not a blanket Required-mode block.
    #[tokio::test]
    async fn re_eval_provenance_verified_under_required_is_released() {
        let (uc, events, projections, artifacts, lifecycle, _cur, _repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.provenance_mode = ProvenanceMode::Required;
        projections.insert(p);

        let artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        seed_placeholder_findings_blob(&storage, 1);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 1, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
                persisted_provenance_verified(artifact_id, 2),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// (c) Active-curation precondition — the case the reason guard
    /// misses: a SCANNER-rejected artifact (eligible) that a curation
    /// `Block` rule (added AFTER the scan rejection) now matches must NOT
    /// be released. The retroactive curation pass never re-marks an
    /// already-`Rejected` artifact, so only this active re-check stops it.
    #[tokio::test]
    async fn re_eval_active_curation_block_is_not_released() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::repository::RepositoryFormat;
        let (uc, events, projections, artifacts, lifecycle, curation, repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // The artifact is "xz-utils"; seed an active Block rule matching it.
        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        // Repository format (the curation format gate input).
        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repo.format = RepositoryFormat::Pypi;
        repos.insert(repo);

        curation.set_rules_for_repo(
            repo_id,
            vec![CurationRule {
                id: Uuid::new_v4(),
                name: "block-xz".into(),
                format: None, // any format
                package_pattern: "xz-*".into(),
                action: CurationRuleAction::Block,
                reason: "supply-chain backdoor".into(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: Some([0xab; 32]),
            }],
        );

        let w = add_exclusion_then_walk(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "an active curation Block must hold the scan-cleared artifact Rejected"
        );
        // Held by the cross-axis gate, not by the scan: the scan cleared.
        assert_eq!(
            (w.loosen.held_cross_axis, w.loosen.still_rejected),
            (1, 0),
            "{:?}",
            w.loosen
        );
    }

    /// **(c) reaches the re-quarantine arm too, and must.** Same
    /// artifact and same active `Block` rule as the test above, except the
    /// observation window is still open — so the verdict is
    /// `ResetToQuarantined` rather than `ResetToReleased`.
    ///
    /// Re-quarantining it would hand it to the timer sweep, and the timer
    /// release asks only the provenance question: `Artifact::release`
    /// takes `(reason, authz, provenance)` and `QuarantineUseCase` holds
    /// no curation port. Nothing else reaches the row either — the
    /// retroactive curation pass walks `list_active_for_repo`, which
    /// excluded this artifact while it was `Rejected`, which is why the
    /// rule never marked it in the first place. So the block would be
    /// dropped rather than deferred, and the window's expiry alone would
    /// release the artifact past it.
    ///
    /// The artifact therefore stays `Rejected`: held either way at this
    /// moment, and still held when the window ends.
    #[tokio::test]
    async fn re_eval_active_curation_block_is_not_re_quarantined_either() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::repository::RepositoryFormat;
        let (uc, events, projections, artifacts, lifecycle, curation, repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // Anchor = now → the computed deadline (anchor + the 24h policy
        // duration) is still in the future, so the scan-clean verdict
        // lands on the re-quarantine arm.
        let mut artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        artifact.quarantine_window_start = Some(Utc::now());
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        seed_placeholder_findings_blob(&storage, 1);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 1, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repo.format = RepositoryFormat::Pypi;
        repos.insert(repo);

        curation.set_rules_for_repo(
            repo_id,
            vec![CurationRule {
                id: Uuid::new_v4(),
                name: "block-xz".into(),
                format: None,
                package_pattern: "xz-*".into(),
                action: CurationRuleAction::Block,
                reason: "supply-chain backdoor".into(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: Some([0xab; 32]),
            }],
        );

        let w = add_exclusion_then_walk(&uc, policy_id).await;

        assert_eq!(
            (w.loosen.held_cross_axis, w.loosen.still_rejected),
            (1, 0),
            "held by the curation gate on the re-quarantine arm: {:?}",
            w.loosen
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "an active curation Block must keep the artifact Rejected rather \
             than re-quarantining it into the timer's candidate population: \
             {:?}",
            lifecycle.committed_transitions(),
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
        );
    }

    /// The counter to the test above: the re-quarantine arm still works.
    /// Same future window, no curation rules — the artifact returns to
    /// `Quarantined`. Without this, "always refuse on the re-quarantine
    /// arm" would pass the test above and strand the whole
    /// still-in-window population.
    #[tokio::test]
    async fn re_eval_re_quarantine_still_fires_when_curation_clears() {
        let (uc, events, projections, artifacts, lifecycle, _curation, repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        let mut artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        artifact.quarantine_window_start = Some(Utc::now());
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        seed_placeholder_findings_blob(&storage, 1);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 1, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repo.format = hort_domain::entities::repository::RepositoryFormat::Pypi;
        repos.insert(repo);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "the re-quarantine still commits");
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Quarantined
        );
    }

    /// (c) symmetric: a curation `Warn` rule (NOT a Block) does not hold
    /// the release — the artifact still releases. Exercises the
    /// `Warn → Cleared` mapping + the repository-format resolution path.
    #[tokio::test]
    async fn re_eval_curation_warn_does_not_block_release() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::repository::RepositoryFormat;
        let (uc, events, projections, artifacts, lifecycle, curation, repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repo.format = RepositoryFormat::Pypi;
        repos.insert(repo);

        curation.set_rules_for_repo(
            repo_id,
            vec![CurationRule {
                id: Uuid::new_v4(),
                name: "warn-xz".into(),
                format: Some(RepositoryFormat::Pypi),
                package_pattern: "xz-*".into(),
                action: CurationRuleAction::Warn,
                reason: "noisy".into(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: Some([0xab; 32]),
            }],
        );

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "Warn does not block release");
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// The clean+eligible happy path through the cross-axis harness: a
    /// `Scanner`-rejected artifact, no curation rules, default
    /// (VerifyIfPresent) provenance → released (as today). Anchors that
    /// the conjunction does not over-block the previously-passing case.
    #[tokio::test]
    async fn re_eval_clean_eligible_artifact_is_released() {
        let (uc, events, projections, artifacts, lifecycle, _cur, _repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// An artifact whose stream carries NO `ArtifactRejected` event (an
    /// unknown reason) is ineligible by default — held, not released.
    #[tokio::test]
    async fn re_eval_unknown_reason_no_rejection_event_is_not_released() {
        let (uc, events, projections, artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        // Seed ONLY a ScanCompleted — no ArtifactRejected on the stream.
        let artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![persisted_scan_completed(artifact_id, 1, 0)],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "an unknown (no ArtifactRejected event) reason is ineligible by default"
        );
    }

    /// Infrastructure-error skip (a): the pairing's stream read fails →
    /// the pass logs + skips the artifact (no transition), it does NOT
    /// abort the pass nor release the artifact.
    #[tokio::test]
    async fn re_eval_hydrate_reason_read_error_skips_artifact() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        // The one read_stream in the loop is the `ArtifactAtVersion`
        // pairing's — the single observation the whole derivation and the
        // append's version come from, so its failure is the only read
        // failure this path has.
        events.fail_next_read_stream(DomainError::Invariant("stream read down".into()));

        // The pass must not abort: add_exclusion still returns Ok.
        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a hydrate read error skips the artifact (no transition)"
        );
    }

    /// The release arm's provenance clearance is answered from the
    /// **paired** stream, not a read of its own.
    ///
    /// `Required` mode is the only mode whose clearance depends on stream
    /// content, so this is where a second read would show up. There is
    /// exactly one read of the artifact stream per candidate: a failure
    /// armed at read 2 never fires, and the `ProvenanceVerified` seeded on
    /// that one stream is what clears the gate and lets the release
    /// commit.
    ///
    /// The ordering this closes: with a read of its own, a
    /// `ProvenanceVerified` landing after the verdict was derived would
    /// clear the gate on evidence the verdict never saw, while the append
    /// still carried the earlier version — so the release would commit
    /// without conflicting.
    #[tokio::test]
    async fn re_eval_provenance_is_answered_from_the_paired_stream() {
        let (uc, events, projections, artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.provenance_mode = ProvenanceMode::Required;
        projections.insert(p);

        // critical = 0 ⇒ clean verdict, no findings blob. The
        // `ProvenanceVerified` rides the same stream the pairing reads.
        let artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 0, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
                persisted_provenance_verified(artifact_id, 2),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        // Armed at a read index that must not exist.
        events.fail_read_stream_at(2, DomainError::Invariant("there is no second read".into()));

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "the paired stream's ProvenanceVerified clears the gate and the \
             release commits"
        );
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
        assert_eq!(
            events.read_stream_call_count(),
            1,
            "the verdict and the provenance clearance come from one \
             observation of the stream"
        );
    }

    /// Infrastructure-error skip (c): the curation-clearance lookup
    /// (`list_for_repo`) fails on the release arm → skip.
    #[tokio::test]
    async fn re_eval_curation_resolve_error_skips_artifact() {
        let (uc, events, projections, artifacts, lifecycle, curation, _repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        // The curation precondition's `list_for_repo` fails.
        curation.fail_next_list_for_repo(DomainError::Invariant("curation lookup down".into()));

        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a curation-resolution error skips the artifact"
        );
    }

    /// `resolve_curation_clearance` fast path: an empty rule set clears
    /// without a repository-format lookup. Indirectly exercised by the
    /// happy-path tests; this pins it explicitly with the cross-axis
    /// harness (no rules seeded, repo seeded but format lookup skipped).
    #[tokio::test]
    async fn re_eval_curation_empty_rules_clears_and_releases() {
        let (uc, events, projections, artifacts, lifecycle, _curation, repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        // Repo seeded but NO curation rules → fast-path Cleared (the
        // format lookup is skipped). The artifact releases.
        let mut repo = crate::use_cases::test_support::sample_repository();
        repo.id = repo_id;
        repos.insert(repo);

        add_exclusion_then_run_pass(&uc, policy_id).await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Released
        );
    }

    /// `resolve_curation_clearance` missing-repo fallback: a curation rule
    /// IS present (so the format lookup runs), but the repository row is
    /// absent → format falls back to `Generic`. An `any`-format Block rule
    /// still matches → held; this pins the `unwrap_or(Generic)` arm.
    #[tokio::test]
    async fn re_eval_curation_missing_repo_falls_back_to_generic() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;
        let (uc, events, projections, artifacts, lifecycle, curation, _repos, storage) =
            make_cross_axis_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);

        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        // No repository row seeded → `repository_format` returns None →
        // coords.format = Generic. An any-format Block still matches.
        curation.set_rules_for_repo(
            repo_id,
            vec![CurationRule {
                id: Uuid::new_v4(),
                name: "block-xz".into(),
                format: None,
                package_pattern: "xz-*".into(),
                action: CurationRuleAction::Block,
                reason: "blocked".into(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: Some([0xab; 32]),
            }],
        );

        add_exclusion_then_run_pass(&uc, policy_id).await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "missing repo falls back to Generic; the any-format Block still holds it"
        );
    }

    // -- remove_exclusion ----------------------------------------------------

    #[tokio::test]
    async fn remove_exclusion_nonexistent_parent_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("does not exist"), "got: {s}");

        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_deletes().is_empty());
    }

    #[tokio::test]
    async fn remove_exclusion_archived_parent_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 2);
        p.archived = true;
        projections.insert(p);

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, Uuid::new_v4()),
                api_actor(),
            )
            .await
            .unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("archived"), "got: {s}");
        assert!(events.appended_batches().is_empty());
    }

    /// The removal half, which the stored-`PolicyScope` asymmetry does
    /// **not** reach: refusing a removal here withdraws nothing, because
    /// dropping an exclusion re-writes the parent policy row and so
    /// cannot complete over an invalid one either way.
    ///
    /// What the refusal replaces is the worse half of that: an append, a
    /// dropped exclusion row, a parent upsert failing on the column's
    /// `CHECK`, and a return before the TIGHTEN re-evaluation — which is
    /// the security-relevant half, since removing a waiver is what should
    /// re-hold the artifacts it had released. Pre-write, the operator
    /// gets one apply that converges the row, after which the removal
    /// runs and enqueues that pass.
    #[tokio::test]
    async fn remove_exclusion_refuses_a_parents_stored_negative_quarantine_window() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let mut parent = sample_projection(policy_id, 2);
        parent.quarantine_duration_secs = -11;
        projections.insert(parent);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        let baseline_upserts = projections.upserts().len();

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("validation"), "got: {msg}");
        assert!(msg.contains("quarantine_duration_secs"), "got: {msg}");
        assert!(msg.contains("-11"), "got: {msg}");
        assert!(msg.contains("quarantineDuration"), "got: {msg}");
        assert!(msg.contains("re-issue this request"), "got: {msg}");
        // The exclusion survives a refused removal, and so does the row.
        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_deletes().is_empty());
        assert_eq!(projections.upserts().len(), baseline_upserts);
    }

    #[tokio::test]
    async fn remove_exclusion_unknown_exclusion_returns_not_found() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 1));
        // Seed a different exclusion so the list is non-empty but the
        // requested id is absent.
        projections.insert_exclusion(sample_exclusion(Uuid::new_v4(), policy_id));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, Uuid::new_v4()),
                api_actor(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "got: {err}");
        assert!(events.appended_batches().is_empty());
    }

    #[tokio::test]
    async fn remove_exclusion_mismatched_parent_policy_returns_validation() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let other_policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 1));
        // Manufacture a faulty-adapter scenario: the lookup key is
        // `policy_id`, but the returned exclusion claims a different
        // owning policy.
        projections.force_exclusion_list_for(
            policy_id,
            vec![sample_exclusion(exclusion_id, other_policy_id)],
        );

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        let s = err.to_string();
        assert!(s.contains("validation"), "got: {s}");
        assert!(s.contains("belongs to a different policy"), "got: {s}",);
        assert!(events.appended_batches().is_empty());
        assert!(projections.exclusion_deletes().is_empty());
    }

    #[tokio::test]
    async fn remove_exclusion_happy_path_emits_event_and_drops_projection() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_result(AppendResult {
            stream_position: 5,
            global_positions: vec![200],
        });

        let mut cmd = sample_remove_exclusion_command(policy_id, exclusion_id);
        cmd.reason = "false positive — confirmed".into();
        uc.remove_exclusion(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].stream_id, StreamId::policy(policy_id));
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(4));
        assert_eq!(batches[0].events.len(), 1);
        match &batches[0].events[0].event {
            DomainEvent::ExclusionRemoved(e) => {
                assert_eq!(e.policy_id, policy_id);
                assert_eq!(e.exclusion_id, exclusion_id);
                assert_eq!(e.reason, "false positive — confirmed");
            }
            other => panic!("expected ExclusionRemoved, got {other:?}"),
        }

        // Exclusion deleted, parent projection bumped.
        assert_eq!(projections.exclusion_deletes(), vec![exclusion_id]);
        let upserts = projections.upserts();
        assert_eq!(upserts.len(), 1);
        assert_eq!(upserts[0].policy_id, policy_id);
        assert_eq!(upserts[0].stream_version, 5);
    }

    /// The stale-projection repair at the `remove_exclusion` site.
    #[tokio::test]
    async fn remove_exclusion_heals_a_stale_projection() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        let tail = seed_policy_stream(
            &events,
            &stale,
            vec![DomainEvent::ExclusionAdded(ExclusionAdded {
                policy_id,
                exclusion_id,
                cve_id: "CVE-2024-3094".into(),
                package_pattern: Some("xz-utils@<5.6.2".into()),
                scope: PolicyScope::Global,
                reason: "patched in container layer".into(),
                expires_at: None,
            })],
        );
        projections.insert(stale);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_result(AppendResult {
            stream_position: 2,
            global_positions: vec![2],
        });
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        uc.remove_exclusion(
            sample_remove_exclusion_command(policy_id, exclusion_id),
            api_actor(),
        )
        .await
        .expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(tail));
        assert_eq!(projections.exclusion_deletes(), vec![exclusion_id]);
        let parent = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(parent.stream_version, 2);
    }

    /// A stream that no longer carries the exclusion satisfies the intent:
    /// appending a second `ExclusionRemoved` would record a removal that
    /// did not happen. The orphaned row is still deleted and the stale
    /// parent repaired.
    #[tokio::test]
    async fn remove_exclusion_whose_stream_already_removed_it_succeeds_and_repairs_the_row() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        let tail = seed_policy_stream(
            &events,
            &stale,
            vec![
                DomainEvent::ExclusionAdded(ExclusionAdded {
                    policy_id,
                    exclusion_id,
                    cve_id: "CVE-2024-3094".into(),
                    package_pattern: None,
                    scope: PolicyScope::Global,
                    reason: "patched in container layer".into(),
                    expires_at: None,
                }),
                DomainEvent::ExclusionRemoved(ExclusionRemoved {
                    policy_id,
                    exclusion_id,
                    reason: "re-triaged".into(),
                }),
            ],
        );
        projections.insert(stale);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_error(DomainError::Conflict("expected version 0, found 2".into()));

        uc.remove_exclusion(
            sample_remove_exclusion_command(policy_id, exclusion_id),
            api_actor(),
        )
        .await
        .expect("idempotent");

        assert_eq!(events.appended_batches().len(), 1);
        assert_eq!(
            projections.exclusion_deletes(),
            vec![exclusion_id],
            "the row the stream contradicts is still dropped"
        );
        let parent = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(parent.stream_version, tail);
    }

    /// A concurrent archival the caller could not have seen, at the
    /// `remove_exclusion` site. The archived check runs before the
    /// already-removed check, so an archived parent refuses rather than
    /// silently draining the row.
    #[tokio::test]
    async fn remove_exclusion_refuses_when_the_stream_says_the_policy_was_archived() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 0);
        seed_policy_stream(
            &events,
            &stale,
            vec![
                DomainEvent::ExclusionAdded(ExclusionAdded {
                    policy_id,
                    exclusion_id,
                    cve_id: "CVE-2024-3094".into(),
                    package_pattern: None,
                    scope: PolicyScope::Global,
                    reason: "patched in container layer".into(),
                    expires_at: None,
                }),
                DomainEvent::PolicyArchived(PolicyArchived { policy_id }),
            ],
        );
        projections.insert(stale);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_error(DomainError::Conflict("expected version 0, found 2".into()));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        match err {
            AppError::Domain(DomainError::Validation(msg)) => {
                assert!(msg.contains("archived"), "got: {msg}");
            }
            other => panic!("expected Validation, got {other:?}"),
        }
        assert!(projections.exclusion_deletes().is_empty());
        assert!(projections.upserts().is_empty());
    }

    /// Fail-closed: an unreadable stream refuses and writes nothing — not
    /// the delete, not the parent.
    #[tokio::test]
    async fn remove_exclusion_refuses_and_rewrites_nothing_when_the_stream_cannot_be_read() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let stale = sample_projection(policy_id, 9);
        seed_policy_stream(&events, &stale, Vec::new());
        projections.insert(stale);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_error(DomainError::Conflict("expected version 9, found 10".into()));
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("event store down"), "got: {err}");
        assert!(projections.exclusion_deletes().is_empty());
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn remove_exclusion_propagates_non_conflict_event_store_error() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_error(DomainError::Invariant("event store down".into()));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("event store down"));
    }

    #[tokio::test]
    async fn remove_exclusion_propagates_delete_failure_after_append() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        projections
            .fail_next_delete_exclusion(DomainError::Invariant("exclusion delete failed".into()));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exclusion delete failed"),
            "got: {err}"
        );
        // Append succeeded.
        assert_eq!(events.appended_batches().len(), 1);
        // Parent projection must NOT have been bumped after a delete
        // failure — the use case stops before the bump.
        assert!(projections.upserts().is_empty());
    }

    #[tokio::test]
    async fn remove_exclusion_propagates_parent_upsert_failure_after_append() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        projections.fail_next_upsert(DomainError::Invariant("policy upsert failed".into()));

        let err = uc
            .remove_exclusion(
                sample_remove_exclusion_command(policy_id, exclusion_id),
                api_actor(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("policy upsert failed"),
            "got: {err}"
        );
        // Append + delete both succeeded; only parent upsert failed.
        assert_eq!(events.appended_batches().len(), 1);
        assert_eq!(projections.exclusion_deletes(), vec![exclusion_id]);
    }

    // -- round-trip ----------------------------------------------------------

    #[tokio::test]
    async fn add_then_remove_exclusion_round_trip_advances_stream_version() {
        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 0));

        // First append → stream_position 1 (advances parent from 0).
        events.push_append_result(AppendResult {
            stream_position: 1,
            global_positions: vec![1],
        });
        let exclusion_id = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();

        // Verify the parent projection now records stream_version=1
        // before the second call reads it back via find_by_id.
        let after_add = projections
            .by_id
            .lock()
            .unwrap()
            .get(&policy_id)
            .cloned()
            .unwrap();
        assert_eq!(after_add.stream_version, 1);

        // Second append → stream_position 2.
        events.push_append_result(AppendResult {
            stream_position: 2,
            global_positions: vec![2],
        });
        uc.remove_exclusion(
            sample_remove_exclusion_command(policy_id, exclusion_id),
            api_actor(),
        )
        .await
        .unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2);
        // Add saw the original parent.stream_version (0).
        assert_eq!(batches[0].expected_version, ExpectedVersion::Exact(0));
        // Remove saw the bumped parent.stream_version (1).
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(1));

        // Final parent projection sits at stream_version=2.
        let final_parent = projections
            .by_id
            .lock()
            .unwrap()
            .get(&policy_id)
            .cloned()
            .unwrap();
        assert_eq!(final_parent.stream_version, 2);

        // Exclusion projection got upserted then deleted.
        assert_eq!(projections.exclusion_upserts().len(), 1);
        assert_eq!(projections.exclusion_deletes(), vec![exclusion_id]);
    }

    #[test]
    fn add_exclusion_command_clone_preserves_fields() {
        let cmd = sample_add_exclusion_command(Uuid::new_v4());
        let cloned = cmd.clone();
        assert_eq!(cmd.policy_id, cloned.policy_id);
        assert_eq!(cmd.cve_id, cloned.cve_id);
        assert_eq!(cmd.package_pattern, cloned.package_pattern);
        assert_eq!(cmd.scope, cloned.scope);
        assert_eq!(cmd.reason, cloned.reason);
        assert_eq!(cmd.expires_at, cloned.expires_at);
    }

    #[test]
    fn remove_exclusion_command_clone_preserves_fields() {
        let cmd = sample_remove_exclusion_command(Uuid::new_v4(), Uuid::new_v4());
        let cloned = cmd.clone();
        assert_eq!(cmd.policy_id, cloned.policy_id);
        assert_eq!(cmd.exclusion_id, cloned.exclusion_id);
        assert_eq!(cmd.reason, cloned.reason);
    }

    // -- helper coverage -----------------------------------------------------

    #[test]
    fn field_change_default_is_unchanged() {
        let v: FieldChange<String> = FieldChange::default();
        assert_eq!(v, FieldChange::Unchanged);
    }

    #[test]
    fn update_policy_command_new_initialises_all_unchanged() {
        let id = Uuid::new_v4();
        let cmd = UpdatePolicyCommand::new(id);
        assert_eq!(cmd.policy_id, id);
        assert_eq!(cmd.name, FieldChange::Unchanged);
        assert_eq!(cmd.scope, FieldChange::Unchanged);
        assert_eq!(cmd.severity_threshold, FieldChange::Unchanged);
        assert_eq!(cmd.quarantine_duration_secs, FieldChange::Unchanged);
        assert_eq!(cmd.require_approval, FieldChange::Unchanged);
        assert_eq!(cmd.provenance_mode, FieldChange::Unchanged);
        assert_eq!(cmd.provenance_backends, FieldChange::Unchanged);
        assert_eq!(cmd.provenance_identities, FieldChange::Unchanged);
        assert_eq!(cmd.max_artifact_age_secs, FieldChange::Unchanged);
        assert_eq!(cmd.license_policy, FieldChange::Unchanged);
        assert_eq!(cmd.negligible_action, FieldChange::Unchanged);
    }

    #[test]
    fn create_policy_command_clone_preserves_fields() {
        let cmd = sample_create_command("x");
        let cloned = cmd.clone();
        assert_eq!(cmd.name, cloned.name);
        assert_eq!(cmd.severity_threshold, cloned.severity_threshold);
    }

    // ------------------------------------------------------------------
    // `hort_curation_decisions_total` emission tests
    // for the `exclude_finding` / `unexclude_finding` decision labels.
    // ------------------------------------------------------------------

    /// Helper — extract every `hort_curation_decisions_total` increment
    /// from a `DebuggingRecorder` snapshot as
    /// `(decision, repository, result, count)` tuples in emission
    /// order. Identical shape to the curation_use_case helper but
    /// duplicated locally so the policy tests don't take a cross-
    /// module dependency on a private fn.
    fn read_curation_decisions(
        snap: metrics_util::debugging::Snapshot,
    ) -> Vec<(String, String, String, u64)> {
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let mut out = Vec::new();
        for (key, _u, _d, value) in snap.into_vec() {
            if key.kind() != MetricKind::Counter
                || key.key().name() != "hort_curation_decisions_total"
            {
                continue;
            }
            let labels: HashMap<&str, &str> =
                key.key().labels().map(|l| (l.key(), l.value())).collect();
            let decision = labels.get("decision").copied().unwrap_or("").to_string();
            let repository = labels.get("repository").copied().unwrap_or("").to_string();
            let result = labels.get("result").copied().unwrap_or("").to_string();
            let count = match value {
                DebugValue::Counter(n) => n,
                other => panic!("expected Counter, got {other:?}"),
            };
            out.push((decision, repository, result, count));
        }
        out
    }

    /// `add_exclusion` happy path with `PolicyScope::Global` →
    /// `{decision=exclude_finding, repository=_all, result=ok}`. Global
    /// scope is cross-repo by definition; `_all` is the canonical
    /// label (cross-repo finding-exclusion).
    #[test]
    fn add_exclusion_global_scope_emits_exclude_finding_with_all_sentinel() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        events.push_append_result(AppendResult {
            stream_position: 5,
            global_positions: vec![100],
        });

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.add_exclusion(sample_add_exclusion_command(policy_id), api_actor()))
                .expect("add_exclusion should succeed");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, n) = &hits[0];
        assert_eq!(d, "exclude_finding");
        assert_eq!(r, "_all"); // Global scope.
        assert_eq!(res, "ok");
        assert_eq!(*n, 1);
    }

    /// `add_exclusion` with `PolicyScope::Repository(id)` is REFUSED,
    /// and the refusal still carries the repo key resolved via the
    /// threaded `RepositoryAccessUseCase`:
    /// `{decision=exclude_finding, repository=<key>, result=invalid}`.
    ///
    /// The label is resolved before the scope is judged on purpose — an
    /// operator reading the counter needs to see *which* repository the
    /// refused request named, and `_all` would say the opposite of what
    /// happened. The event store is never reached: `events` is handed no
    /// append result below and the assertion would fail if one were
    /// consumed.
    #[test]
    fn add_exclusion_repository_scope_is_refused_with_the_resolved_repo_key() {
        use metrics_util::debugging::DebuggingRecorder;

        let repo_id = Uuid::new_v4();
        let repo_access = repository_access_with_key(repo_id, "scoped-repo", true);
        let (uc, events, projections) = make_use_case_with_repo_access(repo_access);
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        let mut cmd = sample_add_exclusion_command(policy_id);
        cmd.scope = PolicyScope::Repository(repo_id);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let mut captured: Option<AppError> = None;
        metrics::with_local_recorder(&recorder, || {
            captured = Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(uc.add_exclusion(cmd, api_actor()))
                    .expect_err("a repository-scoped exclusion must be refused"),
            );
        });

        match captured.expect("add_exclusion must have errored") {
            AppError::Domain(DomainError::Validation(msg)) => assert!(
                msg.contains("not enforced") && msg.contains(&repo_id.to_string()),
                "the refusal must state why the scope cannot be honoured and name the \
                 requested repository, got: {msg}"
            ),
            other => panic!("expected a Validation refusal, got {other:?}"),
        }
        assert!(
            events.appended_batches().is_empty(),
            "a refused exclusion must append no event: {:?}",
            events.appended_batches()
        );

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "exclude_finding");
        assert_eq!(r, "scoped-repo");
        assert_eq!(res, "invalid");
    }

    /// The cardinality knob still governs the label on that refusal:
    /// with `include_repository_label = false`, `metric_label` collapses
    /// to `_all` regardless of scope. Mirrors the curation_use_case
    /// knob-off test.
    #[test]
    fn add_exclusion_with_cardinality_knob_off_emits_all_sentinel() {
        use metrics_util::debugging::DebuggingRecorder;

        let repo_id = Uuid::new_v4();
        // include_label = false → metric_label always returns `_all`.
        let repo_access = repository_access_with_key(repo_id, "scoped-repo", false);
        let (uc, _events, projections) = make_use_case_with_repo_access(repo_access);
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        let mut cmd = sample_add_exclusion_command(policy_id);
        cmd.scope = PolicyScope::Repository(repo_id);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.add_exclusion(cmd, api_actor()))
                .expect_err("a repository-scoped exclusion must be refused");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (_, r, _, _) = &hits[0];
        // Knob off → `_all` even for Repository scope.
        assert_eq!(r, "_all");
    }

    /// `add_exclusion` archived-parent rejection emits
    /// `result=invalid`. The repo label was resolved at the call
    /// boundary (`PolicyScope::Global` here → `_all`).
    #[test]
    fn add_exclusion_archived_parent_emits_invalid_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, _events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.archived = true;
        projections.insert(p);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.add_exclusion(sample_add_exclusion_command(policy_id), api_actor()))
                .expect_err("archived parent must fail");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "exclude_finding");
        assert_eq!(r, "_all");
        assert_eq!(res, "invalid");
    }

    /// A negative stored window is a *refused request*, not a failure:
    /// the counter must say `invalid`. Worth pinning because the refusal
    /// is a `DomainError::Validation` and the shared
    /// `curation_result_for` maps everything that is not a
    /// conflict to `error` — so letting this one propagate to the
    /// generic arm would file an operator mistake in the bucket
    /// operators alert on for broken infrastructure.
    #[test]
    fn add_exclusion_negative_window_emits_invalid_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, _events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let mut parent = sample_projection(policy_id, 4);
        parent.quarantine_duration_secs = -1;
        projections.insert(parent);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.add_exclusion(sample_add_exclusion_command(policy_id), api_actor()))
                .expect_err("a negative stored window must be refused");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "exclude_finding");
        assert_eq!(r, "_all");
        assert_eq!(res, "invalid");
    }

    /// `add_exclusion` event-store conflict emits `result=conflict`.
    /// The 4xx-like signal operators alert on for contention.
    ///
    /// Both appends lose: the first on the row's version, the second on
    /// the version read straight off the stream. That second loss is a
    /// genuine concurrent writer, which `curation_result_for` must still
    /// label `conflict` even though it now arrives as
    /// `DomainError::Contended` (ADR 0060's retryable-busy outcome)
    /// rather than as `Conflict`.
    #[test]
    fn add_exclusion_event_store_conflict_emits_conflict_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let projection = sample_projection(policy_id, 9);
        seed_policy_stream(&events, &projection, Vec::new());
        projections.insert(projection);
        events.push_append_error(DomainError::Conflict("expected 9, found 10".into()));
        events.push_append_error(DomainError::Conflict("expected 0, found 10".into()));

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.add_exclusion(sample_add_exclusion_command(policy_id), api_actor()))
                .expect_err("conflict must propagate");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (_, _, res, _) = &hits[0];
        assert_eq!(res, "conflict");
    }

    /// `remove_exclusion` happy path emits
    /// `{decision=unexclude_finding, repository=_all, result=ok}` for
    /// a `PolicyScope::Global` exclusion (the
    /// `sample_exclusion` fixture's default).
    #[test]
    fn remove_exclusion_global_scope_emits_unexclude_finding_with_all_sentinel() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 7));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_result(AppendResult {
            stream_position: 8,
            global_positions: vec![200],
        });

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.remove_exclusion(
                    sample_remove_exclusion_command(policy_id, exclusion_id),
                    api_actor(),
                ))
                .expect("remove_exclusion should succeed");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "unexclude_finding");
        assert_eq!(r, "_all");
        assert_eq!(res, "ok");
    }

    /// `remove_exclusion` of a `PolicyScope::Repository(id)`
    /// exclusion resolves the repo key for the `unexclude_finding`
    /// label.
    #[test]
    fn remove_exclusion_repository_scope_emits_resolved_repo_key() {
        use metrics_util::debugging::DebuggingRecorder;

        let repo_id = Uuid::new_v4();
        let repo_access = repository_access_with_key(repo_id, "scoped-repo", true);
        let (uc, events, projections) = make_use_case_with_repo_access(repo_access);
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 7));
        let mut excl = sample_exclusion(exclusion_id, policy_id);
        excl.scope = PolicyScope::Repository(repo_id);
        projections.insert_exclusion(excl);
        events.push_append_result(AppendResult {
            stream_position: 8,
            global_positions: vec![200],
        });

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.remove_exclusion(
                    sample_remove_exclusion_command(policy_id, exclusion_id),
                    api_actor(),
                ))
                .expect("remove_exclusion should succeed");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "unexclude_finding");
        assert_eq!(r, "scoped-repo");
        assert_eq!(res, "ok");
    }

    /// The removal half of the same classification, with the `_all`
    /// label its neighbours carry: the refusal happens before the
    /// exclusion is read, so the scope that would resolve a repository
    /// key is not known yet.
    #[test]
    fn remove_exclusion_negative_window_emits_invalid_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, _events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let mut parent = sample_projection(policy_id, 4);
        parent.quarantine_duration_secs = -1;
        projections.insert(parent);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.remove_exclusion(
                    sample_remove_exclusion_command(policy_id, exclusion_id),
                    api_actor(),
                ))
                .expect_err("a negative stored window must be refused");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, r, res, _) = &hits[0];
        assert_eq!(d, "unexclude_finding");
        assert_eq!(r, "_all");
        assert_eq!(res, "invalid");
    }

    /// `remove_exclusion` event-store conflict emits
    /// `unexclude_finding/conflict`.
    #[test]
    fn remove_exclusion_event_store_conflict_emits_conflict_metric() {
        use metrics_util::debugging::DebuggingRecorder;

        let (uc, events, projections) = make_use_case();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        let projection = sample_projection(policy_id, 9);
        // The exclusion is on the stream too, so the re-decide still
        // wants to remove it and the second append is a real race rather
        // than an already-satisfied intent.
        seed_policy_stream(
            &events,
            &projection,
            vec![DomainEvent::ExclusionAdded(ExclusionAdded {
                policy_id,
                exclusion_id,
                cve_id: "CVE-2024-3094".into(),
                package_pattern: Some("xz-utils@<5.6.2".into()),
                scope: PolicyScope::Global,
                reason: "patched in container layer".into(),
                expires_at: None,
            })],
        );
        projections.insert(projection);
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_error(DomainError::Conflict("stale".into()));
        events.push_append_error(DomainError::Conflict("raced".into()));

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(uc.remove_exclusion(
                    sample_remove_exclusion_command(policy_id, exclusion_id),
                    api_actor(),
                ))
                .expect_err("a conflict surviving the re-base must propagate");
        });

        let hits = read_curation_decisions(snapshotter.snapshot());
        assert_eq!(hits.len(), 1);
        let (d, _, res, _) = &hits[0];
        assert_eq!(d, "unexclude_finding");
        assert_eq!(res, "conflict");
    }

    // ---------------------------------------------------------------------
    // run_policy_re_evaluation_pass — ADR 0041 Item 2 (generalised both-
    // directions pass + paginated population port)
    // ---------------------------------------------------------------------

    use hort_domain::types::{ComponentRelation, Finding};
    use sha2::{Digest, Sha256};

    /// Build an active (`Released` by default) artifact under `repo_id`.
    /// The tighten direction lists these via `list_active_for_policy`.
    fn active_artifact_for_repo(repo_id: Uuid, name: &str, status: QuarantineStatus) -> Artifact {
        Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: name.into(),
            name_as_published: name.into(),
            version: Some("1.0.0".into()),
            path: format!("/{name}/1.0.0"),
            size_bytes: 1,
            sha256_checksum: VALID_SHA256.parse::<ContentHash>().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: status,
            rejection_reason: None,
            quarantine_window_start: Some(Utc::now() - chrono::Duration::hours(25)),
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn sample_finding(vuln: &str, sev: SeverityThreshold) -> Finding {
        Finding {
            purl: format!("pkg:generic/{}@1", vuln.to_ascii_lowercase()),
            vulnerability_id: vuln.into(),
            severity: sev,
            cvss_score: None,
            title: "t".into(),
            fixed_versions: vec![],
            source_scanner: "trivy".into(),
            references: vec![],
            aliases: vec![],
            informational_class: None,
            severity_basis: hort_domain::types::SeverityBasis::Assessed,
            component_relation: ComponentRelation::NotEstablished,
            statement: hort_domain::types::FindingStatement::Unstated,
            advisory_published_at: None,
        }
    }

    /// Seed an active artifact whose stored `ScanCompleted` references a
    /// per-finding blob in CAS carrying `findings`. Returns the artifact id.
    /// Used by the tighten-direction tests so `evaluate_scan_result` reads a
    /// real verdict source rather than the empty (always-Clean) fallback.
    fn seed_active_with_findings(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        status: QuarantineStatus,
        findings: &[Finding],
    ) -> Uuid {
        let artifact = active_artifact_for_repo(repo_id, "xz-utils", status);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);

        let (finding_count, findings_blob) = if findings.is_empty() {
            (0u32, None)
        } else {
            let bytes = serde_json::to_vec(findings).unwrap();
            let hash_hex = hex::encode(Sha256::digest(&bytes));
            let blob_hash: ContentHash = hash_hex.parse().unwrap();
            storage.insert_content(blob_hash.clone(), bytes);
            (findings.len() as u32, Some(blob_hash))
        };
        let summary = SeveritySummary {
            critical: findings
                .iter()
                .filter(|f| f.severity == SeverityThreshold::Critical)
                .count() as u32,
            high: findings
                .iter()
                .filter(|f| f.severity == SeverityThreshold::High)
                .count() as u32,
            medium: 0,
            low: 0,
            negligible: 0,
        };
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: StreamId::artifact(artifact_id),
                stream_position: 0,
                global_position: 0,
                event: DomainEvent::ScanCompleted(ScanCompleted {
                    artifact_id,
                    scanner: "trivy".into(),
                    finding_count,
                    severity_summary: summary,
                    findings_blob,
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: api_actor(),
                event_version: 1,
                stored_at: Utc::now(),
            }],
        );
        artifact_id
    }

    fn policy_updated_trigger(policy_id: Uuid) -> ReEvaluationTrigger {
        ReEvaluationTrigger::PolicyUpdated { policy_id }
    }

    /// Loosen direction through the generalised pass: a `Rejected`
    /// scan-rejected artifact whose findings now clear under the policy +
    /// exclusion set is `Released` (window elapsed). Proves the generalised
    /// pass threads the loosen body and stamps the `PolicyUpdated` trigger.
    #[tokio::test]
    async fn run_pass_loosen_releases_clean_artifact() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        // Threshold Low so a single critical would block; the exclusion
        // matches the seeded finding's CVE and drops it on re-eval.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        // One matching exclusion so the re-eval clears the finding.
        projections.insert_exclusion(ExclusionProjection {
            exclusion_id: Uuid::new_v4(),
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "cleared".into(),
            added_by_actor_id: None,
            expires_at: None,
        });

        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        // No active artifacts for the tighten direction.
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "one loosen transition");
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Released
        );
        match &committed_events.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.trigger, ReEvaluationTrigger::PolicyUpdated { policy_id });
                assert_eq!(e.previous_status, QuarantineStatus::Rejected);
                assert_eq!(e.new_status, QuarantineStatus::Released);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
    }

    /// The same loosen as [`run_pass_loosen_releases_clean_artifact`] —
    /// the findings now clear — over a stream whose scanner rejection sits
    /// on top of a rejection no re-judgement lifts. The pass reads every
    /// rejection in force, not the latest, so the artifact stays `Rejected`
    /// and nothing is appended: a corruption tombstone is not released by
    /// an exclusion, and neither is an admin rejection.
    #[tokio::test]
    async fn run_pass_loosen_does_not_reverse_a_scan_rejection_over_an_unwaivable_one() {
        for beneath in [RejectionReason::Corruption, RejectionReason::Admin] {
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            let mut p = sample_projection(policy_id, 4);
            p.severity_threshold = SeverityThreshold::Low;
            projections.insert(p);
            projections.insert_exclusion(ExclusionProjection {
                exclusion_id: Uuid::new_v4(),
                policy_id,
                cve_id: "CVE-2024-3094".into(),
                package_pattern: None,
                scope: PolicyScope::Global,
                reason: "cleared".into(),
                added_by_actor_id: None,
                expires_at: None,
            });

            let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
            // The unwaivable rejection first, the scan's own over it.
            let stream_id = StreamId::artifact(artifact_id);
            let mut stream = vec![persisted_artifact_rejected(artifact_id, beneath.clone(), 0)];
            stream.extend(
                rejected_with_scan_stream(artifact_id, 1)
                    .into_iter()
                    .map(|mut e| {
                        e.stream_position += 1;
                        e.global_position += 1;
                        e
                    }),
            );
            events.seed_stream(stream_id.clone(), stream);
            let before = events.seeded_stream(&stream_id).len();
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![]);

            uc.run_policy_re_evaluation_pass(
                policy_id,
                policy_updated_trigger(policy_id),
                hort_domain::events::system_actor(),
            )
            .await;

            assert!(
                lifecycle.committed_transitions().is_empty(),
                "{beneath:?} is in force beneath the scanner rejection"
            );
            assert_eq!(events.seeded_stream(&stream_id).len(), before);
            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::Rejected
            );
        }
    }

    /// **The fail-open the bounded blob had to be stopped from
    /// opening.** The loosen direction's whole purpose is to release a
    /// `Rejected` artifact whose findings an exclusion now clears — and
    /// it matches exclusions by CVE id against the hydrated per-finding
    /// list. Over a blob holding only the most severe of a set too large
    /// to store, "every finding is excluded" is a statement about the
    /// subset: the findings it dropped name CVEs the operator was never
    /// asked about, and the artifact would be released on them.
    ///
    /// The pairing with
    /// [`run_pass_loosen_releases_clean_artifact`] above is the whole
    /// assertion: identical fixture and an exclusion covering every CVE
    /// in the blob, differing only in whether the blob is the complete
    /// set. Complete releases; bounded stays `Rejected` on the recorded
    /// counts, which carry no CVE id for an exclusion to subtract.
    #[tokio::test]
    async fn run_pass_loosen_does_not_release_on_a_truncated_blob_every_exclusion_covers() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        projections.insert_exclusion(ExclusionProjection {
            exclusion_id: Uuid::new_v4(),
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "the only CVE the bounded blob holds".into(),
            added_by_actor_id: None,
            expires_at: None,
        });

        // The same fixture `run_pass_loosen_releases_clean_artifact`
        // releases on — one Critical, excluded — except that the scan
        // records nine Criticals and the blob holds only this one.
        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        let bounded = ScanCompleted {
            artifact_id,
            scanner: "trivy".into(),
            finding_count: 9,
            severity_summary: SeveritySummary {
                critical: 9,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            findings_blob: Some(VALID_SHA256.parse::<ContentHash>().unwrap()),
            findings_blob_retained: Some(1),
            assessment: ScanAssessment::Analysed,
        };
        bounded
            .validate()
            .expect("the fixture must be an event a producer could write");
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: StreamId::artifact(artifact_id),
                    stream_position: 0,
                    global_position: 0,
                    event: DomainEvent::ScanCompleted(bounded),
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: api_actor(),
                    event_version: 1,
                    stored_at: Utc::now(),
                },
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert_eq!(
            lifecycle.committed_transitions().len(),
            0,
            "an exclusion covering every finding a bounded blob holds must not release \
             the artifact",
        );
        assert_eq!(
            artifacts
                .get(artifact_id)
                .expect("the artifact is still there")
                .quarantine_status,
            QuarantineStatus::Rejected,
        );
    }

    /// Loosen direction driven by `enforcement` alone: a
    /// scan-rejected artifact whose findings STILL cross the threshold is
    /// released purely because the policy flipped `reject → record`. No
    /// exclusion, no rescan — the same stored evidence, re-judged under
    /// the bumped policy, through release authority #5.
    #[tokio::test]
    async fn run_pass_loosen_un_rejects_when_enforcement_flips_to_record() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        // Threshold Low: the seeded critical finding blocks under
        // `reject`. The ONLY thing that clears it is the enforcement mode.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.enforcement = ScanEnforcement::Record;
        projections.insert(p);

        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "one loosen transition");
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Released,
            "flipping enforcement to record must un-reject the population it \
             declared non-gating"
        );
        match &committed_events.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.previous_status, QuarantineStatus::Rejected);
                assert_eq!(e.new_status, QuarantineStatus::Released);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
    }

    /// The complement: under `enforcement: record` the TIGHTEN direction
    /// re-holds nothing, because a recorded verdict blocks nothing. This
    /// is what keeps a `record`-mode policy change from re-quarantining
    /// the very population it just un-gated.
    #[tokio::test]
    async fn run_pass_tighten_under_record_enforcement_re_holds_nothing() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        p.enforcement = ScanEnforcement::Record;
        projections.insert(p);

        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        // A Critical finding — which WOULD re-hold under `reject` (see
        // `run_pass_tighten_re_holds_now_failing_released_artifact`, the
        // identical setup with the default enforcement).
        let findings = vec![sample_finding("CVE-2024-0001", SeverityThreshold::Critical)];
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a recorded verdict holds nothing, so the tighten walk is all no-ops"
        );
    }

    /// Tighten direction: a `Released` artifact whose stored findings now
    /// fail under the bumped policy is re-held (`Rejected`) with
    /// `ScanPolicyRetroactive`. The timer window anchor is preserved.
    #[tokio::test]
    async fn run_pass_tighten_re_holds_now_failing_released_artifact() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        // Threshold High → a Critical finding blocks. (DefaultPolicy would
        // also block critical, but pin it explicitly.)
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);

        // No rejected artifacts (loosen no-op).
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        let findings = vec![sample_finding("CVE-2024-0001", SeverityThreshold::Critical)];
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        let anchor = artifacts.get(artifact_id).unwrap().quarantine_window_start;
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "one tighten re-hold");
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Rejected
        );
        assert_eq!(
            committed_artifact.rejection_reason,
            Some(RejectionReason::ScanPolicyRetroactive)
        );
        // The timer window anchor is NOT re-opened.
        assert_eq!(
            committed_artifact.quarantine_window_start, anchor,
            "tighten re-hold must preserve the observation-window anchor"
        );
        assert_eq!(committed_events.events.len(), 2);
        match &committed_events.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.trigger, ReEvaluationTrigger::PolicyUpdated { policy_id });
                assert_eq!(e.previous_status, QuarantineStatus::Released);
                assert_eq!(e.new_status, QuarantineStatus::Rejected);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
        match &committed_events.events[1].event {
            DomainEvent::ArtifactRejected(r) => {
                assert_eq!(r.rejected_by, RejectionReason::ScanPolicyRetroactive);
            }
            other => panic!("expected ArtifactRejected, got {other:?}"),
        }
    }

    /// Seed an active artifact whose stored `ScanCompleted` records
    /// `critical` Critical findings and a `findings_blob` hash that is
    /// **not** in CAS — the shape a tighten pass meets after at-rest loss
    /// of the blob. Returns the artifact id.
    fn seed_active_with_unreadable_findings(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        repo_id: Uuid,
        status: QuarantineStatus,
        critical: u32,
    ) -> Uuid {
        let artifact = active_artifact_for_repo(repo_id, "xz-utils", status);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        // `persisted_scan_completed` points at the placeholder hash; the
        // storage mock is left empty, so `StoragePort::get` misses.
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![persisted_scan_completed(artifact_id, critical, 0)],
        );
        artifact_id
    }

    /// **An unreadable findings blob is not an empty finding set.** The
    /// artifact's own `ScanCompleted` records a Critical; the blob that
    /// detailed it is gone from CAS. Substituting an empty list evaluates
    /// clean, `reject_from_scan_policy_retroactive` turns clean into a
    /// no-op, and the artifact stays `Released` against a threshold its
    /// own scan breached. The recorded counts are evidence, and the
    /// tighten walk judges them.
    #[tokio::test]
    async fn run_pass_tighten_re_holds_when_the_findings_blob_is_unreadable() {
        let (uc, events, projections, artifacts, lifecycle, _storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        let artifact_id = seed_active_with_unreadable_findings(
            &artifacts,
            &events,
            repo_id,
            QuarantineStatus::Released,
            1,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "a Critical nobody could read must not leave the artifact released"
        );
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Rejected
        );
        assert_eq!(
            committed_artifact.rejection_reason,
            Some(RejectionReason::ScanPolicyRetroactive)
        );
        match &committed_events.events[1].event {
            DomainEvent::ArtifactRejected(r) => {
                assert_eq!(r.rejected_by, RejectionReason::ScanPolicyRetroactive);
            }
            other => panic!("expected ArtifactRejected, got {other:?}"),
        }
    }

    /// Seed an active artifact whose stored `ScanCompleted` records
    /// `recorded_critical` Critical findings but whose `findings_blob`
    /// holds only `retained` — the shape a re-evaluation pass meets
    /// after a finding set too large for the 8 MiB blob cap was bounded
    /// to its most severe (`ScanCompleted.findings_blob_retained`).
    ///
    /// The retained findings are seeded into CAS and are deliberately
    /// **harmless**: `Low`, which no `High`-threshold policy blocks on.
    /// So a path that decided over the blob would decide clean, and only
    /// a path that decided over the recorded counts re-holds. That gap
    /// is what the tests below measure.
    fn seed_active_with_truncated_findings(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        status: QuarantineStatus,
        recorded_critical: u32,
        retained: u32,
    ) -> Uuid {
        let artifact = active_artifact_for_repo(repo_id, "xz-utils", status);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);

        let harmless: Vec<Finding> = (0..retained)
            .map(|i| sample_finding(&format!("CVE-2024-RETAINED-{i}"), SeverityThreshold::Low))
            .collect();
        let bytes = serde_json::to_vec(&harmless).unwrap();
        let blob_hash: ContentHash = hex::encode(Sha256::digest(&bytes)).parse().unwrap();
        storage.insert_content(blob_hash.clone(), bytes);

        let scan = ScanCompleted {
            artifact_id,
            scanner: "trivy".into(),
            finding_count: recorded_critical,
            severity_summary: SeveritySummary {
                critical: recorded_critical,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            findings_blob: Some(blob_hash),
            findings_blob_retained: Some(retained),
            assessment: ScanAssessment::Analysed,
        };
        scan.validate()
            .expect("the fixture must be an event a producer could write");
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: StreamId::artifact(artifact_id),
                stream_position: 0,
                global_position: 0,
                event: DomainEvent::ScanCompleted(scan),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: api_actor(),
                event_version: 1,
                stored_at: Utc::now(),
            }],
        );
        artifact_id
    }

    /// **A truncated findings blob is not the complete finding set.**
    /// The artifact's own `ScanCompleted` records nine Criticals; the
    /// blob behind it holds one harmless `Low`, because the complete set
    /// did not fit the cap. Deciding over the blob evaluates clean,
    /// `reject_from_scan_policy_retroactive` turns clean into a no-op,
    /// and the artifact stays `Released` against a threshold its own
    /// scan breached. The recorded counts are of the complete set, and
    /// the tighten walk judges them.
    #[tokio::test]
    async fn run_pass_tighten_re_holds_when_the_findings_blob_is_truncated() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        let artifact_id = seed_active_with_truncated_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            9,
            1,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "nine recorded Criticals must not leave the artifact released because the \
             one finding that fit the blob happens to be harmless"
        );
        let (committed_artifact, committed_events, _meta) = &transitions[0];
        assert_eq!(committed_artifact.id, artifact_id);
        assert_eq!(
            committed_artifact.quarantine_status,
            QuarantineStatus::Rejected
        );
        assert_eq!(
            committed_artifact.rejection_reason,
            Some(RejectionReason::ScanPolicyRetroactive)
        );
        match &committed_events.events[1].event {
            DomainEvent::ArtifactRejected(r) => {
                assert_eq!(r.rejected_by, RejectionReason::ScanPolicyRetroactive);
            }
            other => panic!("expected ArtifactRejected, got {other:?}"),
        }
    }

    /// The exclusion set does not reach the truncated arm either, and
    /// here it is the **releasing** direction that matters: an exclusion
    /// naming every CVE the blob happens to hold would clear the subset
    /// and release an artifact whose dropped findings name CVEs nobody
    /// was asked about. Both retained CVEs are excluded; the artifact is
    /// still re-held on the counts.
    #[tokio::test]
    async fn run_pass_tighten_truncated_blob_ignores_the_exclusion_set() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        for i in 0..2 {
            projections.insert_exclusion(ExclusionProjection {
                exclusion_id: Uuid::new_v4(),
                policy_id,
                cve_id: format!("CVE-2024-RETAINED-{i}"),
                package_pattern: None,
                scope: PolicyScope::Global,
                reason: "every CVE the bounded blob holds".into(),
                added_by_actor_id: None,
                expires_at: None,
            });
        }
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        seed_active_with_truncated_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            9,
            2,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "excluding every CVE a bounded blob happens to hold says nothing about the \
             findings it dropped"
        );
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Rejected
        );
    }

    /// The exclusion set does not reach the unreadable arm. Same fixture
    /// as above plus an active exclusion: the summary records a count and
    /// no vulnerability id, so there is nothing for the exclusion to be
    /// matched against and the artifact is still re-held. Without this
    /// the obvious shape of the fix — route the unreadable arm through the
    /// summary filter the loosen path once used — would subtract the
    /// Critical for an exclusion that may be about a different CVE
    /// entirely.
    #[tokio::test]
    async fn run_pass_tighten_unreadable_blob_ignores_the_exclusion_set() {
        let (uc, events, projections, artifacts, lifecycle, _storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        projections.insert_exclusion(ExclusionProjection {
            exclusion_id: Uuid::new_v4(),
            policy_id,
            cve_id: "CVE-2024-UNRELATED".into(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "about a different vulnerability".into(),
            added_by_actor_id: None,
            expires_at: None,
        });
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        seed_active_with_unreadable_findings(
            &artifacts,
            &events,
            repo_id,
            QuarantineStatus::Released,
            1,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(
            transitions.len(),
            1,
            "an exclusion the counts cannot be matched against must not \
             subtract one of them"
        );
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Rejected
        );
    }

    /// **Invariant #4 survives the fix.** The over-correction to guard
    /// against is reading every absence as unreadable: an artifact with no
    /// `ScanCompleted` at all has no evidence it violates anything, and a
    /// tighten must leave it exactly as it is. This is the whole
    /// never-scanned population, so getting it wrong re-holds the estate.
    #[tokio::test]
    async fn run_pass_tighten_over_an_unscanned_artifact_is_still_a_noop() {
        let (uc, events, projections, artifacts, lifecycle, _storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        // The strictest posture available: if anything could re-hold an
        // artifact with no evidence, this policy would.
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.negligible_action = NegligibleAction::Block;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        let artifact =
            active_artifact_for_repo(repo_id, "never-scanned", QuarantineStatus::Released);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        // Deliberately no stream at all: no `ScanCompleted`, no blob.
        events.seed_stream(StreamId::artifact(artifact_id), vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a tighten never re-rejects an artifact with no evidence it \
             violates (ADR 0041 invariant #4)"
        );
    }

    /// The same no-op for the other genuine absence: a scan that ran and
    /// found nothing records no `findings_blob`, and its summary is all
    /// zeros by the `ScanCompleted` validator's own rule. Pinned
    /// separately from the test above because it is a different reason
    /// reaching the same arm.
    #[tokio::test]
    async fn run_pass_tighten_over_a_clean_scan_is_still_a_noop() {
        let (uc, events, projections, artifacts, lifecycle, _storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.negligible_action = NegligibleAction::Block;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        seed_active_with_unreadable_findings(
            &artifacts,
            &events,
            repo_id,
            QuarantineStatus::Released,
            // `critical = 0` ⇒ `persisted_scan_completed` records no
            // blob, which is the clean-scan shape rather than a loss.
            0,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a clean scan records no blob; that absence is not a failed read"
        );
    }

    /// No-op branch: an active artifact whose stored findings stay clean
    /// under the bumped policy produces NO `ArtifactReEvaluated` (the
    /// `Ok(None)` threaded contract from Item 1).
    #[tokio::test]
    async fn run_pass_tighten_clean_verdict_is_noop_no_event() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        // A single High finding under threshold High does NOT block
        // (the CVE tier-walk blocks at >= threshold only via the
        // accumulator's escalation; a lone High under High threshold is
        // a Warn → Clean). Use a Low finding to be unambiguous.
        let findings = vec![sample_finding("CVE-2024-0002", SeverityThreshold::Low)];
        let _artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "clean tighten verdict must NOT append any transition / ArtifactReEvaluated"
        );
    }

    /// Idempotency: a second pass over the same stored evidence + policy
    /// re-reaches the same verdict, so the re-held artifact (now `Rejected`)
    /// is no longer in the active population, and the second run is a
    /// complete no-op (zero new transitions).
    #[tokio::test]
    async fn run_pass_is_idempotent_second_run_all_no_ops() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        let findings = vec![sample_finding("CVE-2024-0003", SeverityThreshold::Critical)];
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        // First pass re-holds.
        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        // The MockArtifactLifecycle wrote the Rejected status back to the
        // shared repo, so the artifact is no longer active.
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );

        // Second pass: the artifact is no longer in the active population
        // (it is Rejected), and the loosen set is empty, so the pass is a
        // complete no-op — no NEW transition.
        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;
        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "second run must add no new transitions (verdict-idempotent)"
        );
    }

    /// The tighten direction paginates past the old 10 000 `LimitedList`
    /// cap with NO silent truncation: seed `LIMIT_LIST_MAX_ITEMS + 5`
    /// now-failing active artifacts and assert EVERY one is re-held (the
    /// pass walks `list_active_for_policy` pages until exhaustion).
    #[tokio::test]
    async fn run_pass_tighten_paginates_past_10k_with_no_truncation() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        // One shared findings blob (same critical CVE) reused across every
        // artifact — every artifact stores a ScanCompleted pointing at it.
        let findings = vec![sample_finding("CVE-2024-9999", SeverityThreshold::Critical)];
        let bytes = serde_json::to_vec(&findings).unwrap();
        let hash_hex = hex::encode(Sha256::digest(&bytes));
        let blob_hash: ContentHash = hash_hex.parse().unwrap();
        storage.insert_content(blob_hash.clone(), bytes);

        let population = hort_domain::types::LIMIT_LIST_MAX_ITEMS as usize + 5;
        for i in 0..population {
            let artifact = active_artifact_for_repo(repo_id, "bulk", QuarantineStatus::Released);
            // Distinct path/version so the rows are distinct; reuse one
            // checksum (the mock does not enforce checksum uniqueness).
            let mut a = artifact;
            a.version = Some(format!("1.0.{i}"));
            a.path = format!("/bulk/1.0.{i}");
            let artifact_id = a.id;
            artifacts.insert(a);
            events.seed_stream(
                StreamId::artifact(artifact_id),
                vec![PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: StreamId::artifact(artifact_id),
                    stream_position: 0,
                    global_position: 0,
                    event: DomainEvent::ScanCompleted(ScanCompleted {
                        artifact_id,
                        scanner: "trivy".into(),
                        finding_count: 1,
                        severity_summary: SeveritySummary {
                            critical: 1,
                            high: 0,
                            medium: 0,
                            low: 0,
                            negligible: 0,
                        },
                        findings_blob: Some(blob_hash.clone()),
                        findings_blob_retained: None,
                        assessment: ScanAssessment::Analysed,
                    }),
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: api_actor(),
                    event_version: 1,
                    stored_at: Utc::now(),
                }],
            );
        }
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        // EVERY artifact past the old 10k cap is processed and re-held —
        // proof the pass paginates the whole population (no LimitedList
        // truncate-and-warn fail-open).
        assert_eq!(
            lifecycle.committed_transitions().len(),
            population,
            "all {population} now-failing artifacts must be re-held — no silent truncation"
        );
    }

    /// Mixed multi-page tighten population: now-failing and still-clean
    /// artifacts interleaved across more than one page, so each page mixes
    /// rows that leave the active set (re-held) with rows that stay
    /// (clean): every now-failing artifact must be re-held exactly once and
    /// every clean one left untouched — no skips, no double-processing.
    #[tokio::test]
    async fn run_pass_tighten_mixed_population_reaches_every_row_once() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        // Critical blob (now-failing) + a low-only blob (stays clean).
        let crit = vec![sample_finding("CVE-FAIL", SeverityThreshold::Critical)];
        let crit_bytes = serde_json::to_vec(&crit).unwrap();
        let crit_hash: ContentHash = hex::encode(Sha256::digest(&crit_bytes)).parse().unwrap();
        storage.insert_content(crit_hash.clone(), crit_bytes);
        let low = vec![sample_finding("CVE-OK", SeverityThreshold::Low)];
        let low_bytes = serde_json::to_vec(&low).unwrap();
        let low_hash: ContentHash = hex::encode(Sha256::digest(&low_bytes)).parse().unwrap();
        storage.insert_content(low_hash.clone(), low_bytes);

        // 1 500 artifacts (> one 1 000-item page); even idx fail, odd clean.
        let population = 1_500usize;
        let mut expected_re_held = 0usize;
        for i in 0..population {
            let mut a = active_artifact_for_repo(repo_id, "mix", QuarantineStatus::Released);
            a.version = Some(format!("1.0.{i}"));
            a.path = format!("/mix/1.0.{i}");
            let artifact_id = a.id;
            artifacts.insert(a);
            let fails = i % 2 == 0;
            if fails {
                expected_re_held += 1;
            }
            let blob_hash = if fails {
                crit_hash.clone()
            } else {
                low_hash.clone()
            };
            let summary = if fails {
                SeveritySummary {
                    critical: 1,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                }
            } else {
                SeveritySummary {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 1,
                    negligible: 0,
                }
            };
            events.seed_stream(
                StreamId::artifact(artifact_id),
                vec![PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: StreamId::artifact(artifact_id),
                    stream_position: 0,
                    global_position: 0,
                    event: DomainEvent::ScanCompleted(ScanCompleted {
                        artifact_id,
                        scanner: "trivy".into(),
                        finding_count: 1,
                        severity_summary: summary,
                        findings_blob: Some(blob_hash),
                        findings_blob_retained: None,
                        assessment: ScanAssessment::Analysed,
                    }),
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: api_actor(),
                    event_version: 1,
                    stored_at: Utc::now(),
                }],
            );
        }
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        // Exactly the now-failing half is re-held; the clean half stays
        // Released. Proves the keyset walk neither skips nor re-processes
        // when a page mixes re-held (leaving the set) and clean (staying).
        assert_eq!(
            lifecycle.committed_transitions().len(),
            expected_re_held,
            "every now-failing artifact re-held exactly once across the mixed multi-page walk"
        );
        let still_released = artifacts
            .snapshot_all()
            .into_iter()
            .filter(|a| a.quarantine_status == QuarantineStatus::Released)
            .count();
        assert_eq!(
            still_released,
            population - expected_re_held,
            "every clean artifact stays Released — none skipped or wrongly re-held"
        );
    }

    /// An absent / archived policy is a best-effort no-op (a concurrent
    /// archive raced the enqueue) — no transitions, no panic.
    #[tokio::test]
    async fn run_pass_missing_policy_is_noop() {
        let (uc, _events, _projections, _artifacts, lifecycle, _storage) =
            make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        // No projection seeded → find_by_id returns None.
        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// A non-scan-clearable rejection (e.g. `Curator`) in the loosen set is
    /// held — the generalised pass honours the eligibility guard.
    #[tokio::test]
    async fn run_pass_loosen_holds_non_scan_clearable_rejection() {
        let (uc, events, projections, artifacts, lifecycle, _storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        // Curator-rejected artifact — ineligible for scan re-judgement.
        let mut artifact = rejected_artifact_for_repo(repo_id, "manual-block");
        artifact.rejection_reason = Some(RejectionReason::Curator {
            curator_id: Uuid::new_v4(),
        });
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 0, 0),
                persisted_artifact_rejected(
                    artifact_id,
                    RejectionReason::Curator {
                        curator_id: Uuid::new_v4(),
                    },
                    1,
                ),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a Curator rejection is not scan-clearable; the loosen pass must hold it"
        );
    }

    // =====================================================================
    // ADR 0041 Item 3 — async trigger wiring (enqueue the worker task)
    // =====================================================================

    /// Find the single `policy-reevaluation` enqueue and return its
    /// `(policy_id, trigger)` params, asserting the kind + that exactly
    /// one such task was enqueued.
    fn assert_one_reeval_enqueue(
        jobs: &crate::use_cases::test_support::MockJobsRepository,
    ) -> (Uuid, ReEvaluationTrigger) {
        let calls = jobs.enqueue_calls();
        let reeval: Vec<_> = calls
            .iter()
            .filter(|(kind, _, _)| kind == "policy-reevaluation")
            .collect();
        assert_eq!(
            reeval.len(),
            1,
            "exactly ONE policy-reevaluation task per mutation (got {})",
            reeval.len()
        );
        let params = &reeval[0].1;
        let policy_id: Uuid =
            serde_json::from_value(params["policy_id"].clone()).expect("policy_id param");
        let trigger: ReEvaluationTrigger =
            serde_json::from_value(params["trigger"].clone()).expect("trigger param");
        (policy_id, trigger)
    }

    /// A gate-affecting `update_policy` (severity threshold) enqueues ONE
    /// `policy-reevaluation` task carrying the policy-scoped
    /// `PolicyUpdated` trigger.
    #[tokio::test]
    async fn update_policy_gate_field_enqueues_one_reevaluation() {
        let (uc, _events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 3));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        uc.update_policy(cmd, api_actor()).await.unwrap();

        let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(policy_id, id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::PolicyUpdated { policy_id: id }
        );
    }

    /// An `enforcement` change enqueues a re-evaluation pass in BOTH
    /// directions. `record → reject` re-holds the now-non-compliant
    /// population (skipping it would be fail-OPEN — the exact gap
    /// ADR 0041 closed); `reject → record` un-rejects it (skipping it
    /// would strand the population `Rejected` forever).
    #[tokio::test]
    async fn update_policy_enforcement_change_enqueues_reevaluation_in_both_directions() {
        for (from, to) in [
            (ScanEnforcement::Reject, ScanEnforcement::Record),
            (ScanEnforcement::Record, ScanEnforcement::Reject),
        ] {
            let (uc, _events, projections, jobs) = make_use_case_with_jobs();
            let id = Uuid::new_v4();
            let mut p = sample_projection(id, 3);
            p.enforcement = from;
            projections.insert(p);

            let mut cmd = UpdatePolicyCommand::new(id);
            cmd.enforcement = FieldChange::Set(to);
            uc.update_policy(cmd, api_actor()).await.unwrap();

            let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
            assert_eq!(policy_id, id, "{from} -> {to}");
            assert_eq!(
                trigger,
                ReEvaluationTrigger::PolicyUpdated { policy_id: id },
                "{from} -> {to}"
            );
        }
    }

    /// How many `policy-reevaluation` tasks have been enqueued so far.
    /// The repair tests count across TWO `update_policy` calls, where
    /// [`assert_one_reeval_enqueue`]'s single-call assertion is the wrong
    /// shape — "none yet" and "exactly one by the end" are two readings of
    /// the same counter.
    fn reeval_enqueue_count(jobs: &crate::use_cases::test_support::MockJobsRepository) -> usize {
        jobs.enqueue_calls()
            .iter()
            .filter(|(kind, _, _)| kind == "policy-reevaluation")
            .count()
    }

    /// Re-seed the stream the mock serves from the batches it has already
    /// accepted, as a store that kept what it was given would.
    ///
    /// The mock records appends but answers `read_stream` only from
    /// `seed_stream`, so a test driving two calls over one store has to
    /// carry the first call's committed batch forward itself — otherwise
    /// the second call's re-base folds a stream that forgot the append the
    /// test is about. The events come out of `appended_batches()` rather
    /// than a hand-written copy, so the stream the re-base reads is the one
    /// the first call actually produced. `created_from` is the projection
    /// as it was BEFORE those appends, because `PolicyCreated`'s snapshot
    /// is the stream's starting state.
    fn reseed_stream_from_committed_appends(
        events: &MockEventStore,
        created_from: &ScanPolicyProjection,
    ) -> u64 {
        let committed: Vec<DomainEvent> = events
            .appended_batches()
            .iter()
            .flat_map(|batch| batch.events.iter().map(|e| e.event.clone()))
            .collect();
        seed_policy_stream(events, created_from, committed)
    }

    /// **The pass a failed projection write drops.** A gate-affecting
    /// update commits its append and then fails its projection write, so
    /// `update_policy` returns at the write — before the enqueue. The
    /// retry's re-base finds the stream already stating the update and
    /// appends nothing, which makes the repair the only code in the system
    /// still positioned to notice that the committed change never had its
    /// re-evaluation pass scheduled. Exactly ONE pass across the two
    /// calls: none from the first (it never reached its enqueue), one from
    /// the repair.
    #[tokio::test]
    async fn update_policy_repair_enqueues_the_pass_the_failed_projection_write_dropped() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        let original = sample_projection(id, 0);
        seed_policy_stream(&events, &original, Vec::new());
        projections.insert(original.clone());

        // Call 1: the append lands at version 1; the projection write
        // fails, leaving the row at version 0 with the old threshold.
        events.push_append_result(AppendResult {
            stream_position: 1,
            global_positions: vec![1],
        });
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));
        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        uc.update_policy(cmd, api_actor())
            .await
            .expect_err("the projection write fails, so the call fails");
        assert_eq!(
            reeval_enqueue_count(&jobs),
            0,
            "the first call returns at the failed projection write, before its \
             enqueue — this is the pass that goes missing",
        );

        let tail = reseed_stream_from_committed_appends(&events, &original);
        assert_eq!(tail, 1, "PolicyCreated plus the committed PolicyUpdated");

        // Call 2 (the retry): the stale row's version is refused, the
        // re-base finds the stream already states the update, so nothing
        // is appended — and the owed pass is enqueued anyway.
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));
        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        uc.update_policy(cmd, api_actor()).await.expect("repairs");

        let repaired = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(
            repaired.severity_threshold,
            SeverityThreshold::Critical,
            "the row is repaired from the stream",
        );
        assert_eq!(repaired.stream_version, tail);
        let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(policy_id, id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::PolicyUpdated { policy_id: id }
        );
    }

    /// The same failed-write-then-retry shape with a **name-only** update:
    /// the repair writes the row and enqueues nothing. The repair's
    /// question is "was the row behind on a gate-affecting value", not
    /// "was the row behind" — otherwise every repair becomes a population
    /// pass.
    #[tokio::test]
    async fn update_policy_repair_of_a_name_only_update_enqueues_nothing() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        let original = sample_projection(id, 0);
        seed_policy_stream(&events, &original, Vec::new());
        projections.insert(original.clone());

        events.push_append_result(AppendResult {
            stream_position: 1,
            global_positions: vec![1],
        });
        projections.fail_next_upsert(DomainError::Invariant("projection write failed".into()));
        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        uc.update_policy(cmd, api_actor())
            .await
            .expect_err("the projection write fails, so the call fails");

        let tail = reseed_stream_from_committed_appends(&events, &original);
        assert_eq!(tail, 1);

        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));
        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        uc.update_policy(cmd, api_actor()).await.expect("repairs");

        let repaired = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(repaired.name, "renamed", "the row is still repaired");
        assert_eq!(
            reeval_enqueue_count(&jobs),
            0,
            "a name-only repair alters no stored-findings verdict — no pass",
        );
    }

    /// A repair whose stale row was behind only on a **non-gate** field
    /// enqueues nothing. Reached without a second call: the row sat one
    /// version behind its stream already, and the update it is asked for
    /// is the one the stream states.
    #[tokio::test]
    async fn update_policy_repair_not_behind_on_a_gate_field_enqueues_nothing() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        let mut rescanned = stale.clone();
        rescanned.rescan_interval_hours = 48;
        let bump = diff_policy_fields(id, &stale, &rescanned)
            .pop()
            .expect("one changed field");
        assert!(
            !bump.field.is_gate_affecting(),
            "the premise: rescan interval is not a gate field",
        );
        let tail = seed_policy_stream(&events, &stale, vec![DomainEvent::PolicyUpdated(bump)]);
        projections.insert(stale);
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.rescan_interval_hours = FieldChange::Set(48);
        uc.update_policy(cmd, api_actor()).await.expect("repairs");

        let repaired = projections.upserts().last().cloned().expect("an upsert");
        assert_eq!(repaired.rescan_interval_hours, 48);
        assert_eq!(repaired.stream_version, tail);
        assert_eq!(
            reeval_enqueue_count(&jobs),
            0,
            "the row was behind, but not on a gate-affecting value",
        );
    }

    /// A re-base that DOES append a gate-affecting field enqueues once,
    /// not twice. The appended path reads the batch that landed and the
    /// repair path reads the two rows; they are two answers to one
    /// question and never both fire for one call.
    #[tokio::test]
    async fn update_policy_healed_append_of_a_gate_field_enqueues_exactly_once() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        let stale = sample_projection(id, 0);
        // The stream is one event ahead of the row on a non-gate field,
        // so the first append is refused and the re-base appends the
        // gate change the command asks for.
        let mut rescanned = stale.clone();
        rescanned.rescan_interval_hours = 48;
        let bump = diff_policy_fields(id, &stale, &rescanned)
            .pop()
            .expect("one changed field");
        let tail = seed_policy_stream(&events, &stale, vec![DomainEvent::PolicyUpdated(bump)]);
        projections.insert(stale);
        // LIFO: the result for the SECOND append is pushed first.
        events.push_append_result(AppendResult {
            stream_position: 2,
            global_positions: vec![2],
        });
        events.push_append_error(DomainError::Conflict("expected version 0, found 1".into()));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        uc.update_policy(cmd, api_actor()).await.expect("heals");

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 2, "one refused attempt, one that lands");
        assert_eq!(batches[1].expected_version, ExpectedVersion::Exact(tail));
        let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(policy_id, id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::PolicyUpdated { policy_id: id }
        );
    }

    /// The `FieldChange::Set` branch emits exactly one
    /// `PolicyField::Enforcement` event carrying the lowercase wire
    /// strings, and mutates the upserted projection. Same-value is a
    /// no-op (and therefore enqueues no population pass).
    #[tokio::test]
    async fn update_policy_set_enforcement_emits_one_event_and_mutates_projection() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let p = sample_projection(id, 0);
        assert_eq!(p.enforcement, ScanEnforcement::Reject);
        projections.insert(p);

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.enforcement = FieldChange::Set(ScanEnforcement::Record);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        let batches = events.appended_batches();
        assert_eq!(batches.len(), 1, "single atomic batch");
        assert_eq!(batches[0].events.len(), 1, "exactly one event");
        match &batches[0].events[0].event {
            DomainEvent::PolicyUpdated(u) => {
                assert_eq!(u.field, PolicyField::Enforcement);
                assert_eq!(u.previous_value, serde_json::Value::String("reject".into()));
                assert_eq!(u.new_value, serde_json::Value::String("record".into()));
            }
            other => panic!("expected PolicyUpdated, got {other:?}"),
        }

        assert_eq!(
            projections.upserts().last().unwrap().enforcement,
            ScanEnforcement::Record,
            "projection reflects the new enforcement mode"
        );
    }

    #[tokio::test]
    async fn update_policy_set_enforcement_to_same_value_yields_zero_events() {
        let (uc, events, projections) = make_use_case();
        let id = Uuid::new_v4();
        let p = sample_projection(id, 0);
        assert_eq!(p.enforcement, ScanEnforcement::Reject);
        projections.insert(p);
        let baseline_upserts = projections.upserts().len();

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.enforcement = FieldChange::Set(ScanEnforcement::Reject);

        uc.update_policy(cmd, api_actor()).await.unwrap();

        assert!(events.appended_batches().is_empty(), "no event on no-op");
        assert_eq!(
            projections.upserts().len(),
            baseline_upserts,
            "no new upsert on no-op"
        );
    }

    /// **Enqueue-once coalescing.** A multi-field gate update
    /// (`update_policy` emits one `PolicyUpdated` event PER changed field)
    /// must enqueue exactly ONE re-evaluation task, not one per field.
    #[tokio::test]
    async fn update_policy_multi_gate_field_enqueues_exactly_one_reevaluation() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 3));

        // THREE gate-affecting fields change in one update.
        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.severity_threshold = FieldChange::Set(SeverityThreshold::Critical);
        cmd.license_policy = FieldChange::Set(serde_json::json!({ "denied": ["GPL-3.0"] }));
        cmd.negligible_action = FieldChange::Set(NegligibleAction::Block);
        uc.update_policy(cmd, api_actor()).await.unwrap();

        // Three PolicyUpdated events emitted …
        assert_eq!(
            events.appended_batches()[0].events.len(),
            3,
            "three gate fields → three PolicyUpdated events",
        );
        // … but ONE re-evaluation task (coalesced).
        let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(policy_id, id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::PolicyUpdated { policy_id: id }
        );
    }

    /// A non-gate-only `update_policy` (name + scope + quarantine duration
    /// + require_approval + provenance + scan_backends + rescan interval)
    /// changes the policy but enqueues ZERO re-evaluation tasks — none of
    /// those fields alters a stored-findings scan verdict.
    #[tokio::test]
    async fn update_policy_non_gate_fields_enqueue_no_reevaluation() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 3));

        let mut cmd = UpdatePolicyCommand::new(id);
        cmd.name = FieldChange::Set("renamed".into());
        cmd.quarantine_duration_secs = FieldChange::Set(48 * 3600);
        cmd.require_approval = FieldChange::Set(false);
        cmd.provenance_mode = FieldChange::Set(ProvenanceMode::Required);
        cmd.scan_backends = FieldChange::Set(vec!["osv".into()]);
        cmd.rescan_interval_hours = FieldChange::Set(12);
        uc.update_policy(cmd, api_actor()).await.unwrap();

        // The update committed (events appended) …
        assert!(!events.appended_batches().is_empty(), "update committed");
        // … but no gate field changed → no re-evaluation enqueued.
        assert!(
            jobs.enqueue_calls()
                .iter()
                .all(|(kind, _, _)| kind != "policy-reevaluation"),
            "non-gate-field update must NOT enqueue a re-evaluation pass",
        );
    }

    /// A same-value (no-op) `update_policy` emits zero events AND enqueues
    /// no re-evaluation.
    #[tokio::test]
    async fn update_policy_noop_enqueues_no_reevaluation() {
        let (uc, _events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        projections.insert(sample_projection(id, 3));

        // Every field Unchanged → zero events, early return.
        uc.update_policy(UpdatePolicyCommand::new(id), api_actor())
            .await
            .unwrap();

        assert!(
            jobs.enqueue_calls().is_empty(),
            "a no-op update must enqueue nothing",
        );
    }

    /// `add_exclusion` (a loosen) enqueues ONE re-evaluation task with the
    /// `ExclusionAdded` trigger carrying the just-minted exclusion id.
    #[tokio::test]
    async fn add_exclusion_enqueues_reevaluation_with_exclusion_added_trigger() {
        let (uc, _events, projections, jobs) = make_use_case_with_jobs();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        let exclusion_id = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await
            .unwrap();

        let (enq_policy, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(enq_policy, policy_id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::ExclusionAdded { exclusion_id },
            "the enqueued trigger must name the just-added exclusion",
        );
    }

    /// `remove_exclusion` (a tighten) enqueues ONE re-evaluation task with
    /// the `ExclusionRemoved` trigger carrying the removed exclusion id.
    #[tokio::test]
    async fn remove_exclusion_enqueues_reevaluation_with_exclusion_removed_trigger() {
        let (uc, events, projections, jobs) = make_use_case_with_jobs();
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        projections.insert_exclusion(sample_exclusion(exclusion_id, policy_id));
        events.push_append_result(AppendResult {
            stream_position: 5,
            global_positions: vec![200],
        });

        uc.remove_exclusion(
            sample_remove_exclusion_command(policy_id, exclusion_id),
            api_actor(),
        )
        .await
        .unwrap();

        let (enq_policy, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(enq_policy, policy_id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::ExclusionRemoved { exclusion_id },
        );
    }

    /// `reactivate_policy` enqueues ONE re-evaluation task (the
    /// policy-scoped `PolicyUpdated` trigger) — reactivation re-arms the
    /// gate over the in-scope population.
    #[tokio::test]
    async fn reactivate_policy_enqueues_reevaluation() {
        let (uc, _events, projections, jobs) = make_use_case_with_jobs();
        let id = Uuid::new_v4();
        let mut p = sample_projection(id, 3);
        p.archived = true;
        projections.insert(p);

        uc.reactivate_policy(id, api_actor()).await.unwrap();

        let (policy_id, trigger) = assert_one_reeval_enqueue(&jobs);
        assert_eq!(policy_id, id);
        assert_eq!(
            trigger,
            ReEvaluationTrigger::PolicyUpdated { policy_id: id }
        );
    }

    /// A best-effort enqueue failure does NOT fail the policy mutation —
    /// the mutation already committed; the queue hiccup is logged and
    /// swallowed (`add_exclusion` still returns `Ok`).
    #[tokio::test]
    async fn enqueue_failure_does_not_fail_the_mutation() {
        let (uc, _events, projections, jobs) = make_use_case_with_jobs();
        let policy_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        jobs.fail_next_enqueue(DomainError::Invariant("simulated queue down".into()));

        // add_exclusion must still succeed despite the enqueue error.
        let result = uc
            .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
            .await;
        assert!(
            result.is_ok(),
            "enqueue failure must not roll back the committed mutation",
        );
    }

    /// A swallowed enqueue failure fires the alertable
    /// `hort_policy_reevaluation_enqueue_failed_total` counter — the only
    /// signal that a gate-affecting mutation committed but its re-evaluation
    /// pass never ran — AND the policy mutation still succeeds (the error is
    /// swallowed, not propagated). A bare counter: no labels.
    #[test]
    fn enqueue_failure_emits_alertable_counter_and_mutation_still_succeeds() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let mut result_ok = false;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _events, projections, jobs) = make_use_case_with_jobs();
                let policy_id = Uuid::new_v4();
                projections.insert(sample_projection(policy_id, 4));
                jobs.fail_next_enqueue(DomainError::Invariant("simulated queue down".into()));

                let result = uc
                    .add_exclusion(sample_add_exclusion_command(policy_id), api_actor())
                    .await;
                result_ok = result.is_ok();
            });
        });

        // The mutation succeeded despite the enqueue error.
        assert!(
            result_ok,
            "enqueue failure must not roll back the committed mutation",
        );

        let entries = snap.into_vec();
        let failed = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_reevaluation_enqueue_failed_total"
            })
            .expect("enqueue-failed counter must fire on a swallowed enqueue error");
        match &failed.3 {
            DebugValue::Counter(n) => assert_eq!(*n, 1, "one swallowed enqueue failure"),
            other => panic!("expected Counter, got {other:?}"),
        }
        // Bare counter — no labels.
        assert_eq!(
            failed.0.key().labels().count(),
            0,
            "the enqueue-failed counter must carry no labels",
        );
    }

    // =====================================================================
    // ADR 0041 §5 — outcome metric + completeness signal
    // =====================================================================

    /// A loosen pass that releases an artifact fires
    /// `hort_policy_reevaluation_artifacts_total{result="released"}` and
    /// sets the `hort_policy_reevaluation_population` completeness gauge.
    #[test]
    fn run_pass_loosen_release_emits_released_result_and_population() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_use_case_with_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);
                // Zero blocking findings → the scan re-evaluates Clean;
                // the fixture window is elapsed (25h ago) and the
                // cross-axis conjunction clears (no curation rules,
                // VerifyIfPresent provenance with no events) → Released.
                let _ = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                artifacts.seed_active_for_policy(policy_id, vec![]);
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
            });
        });
        let entries = snap.into_vec();

        // result=released counter == 1, no high-cardinality labels.
        let released = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_reevaluation_artifacts_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "released")
            })
            .expect("released result counter");
        match &released.3 {
            DebugValue::Counter(n) => assert_eq!(*n, 1, "one released artifact"),
            other => panic!("expected Counter, got {other:?}"),
        }
        for forbidden in &["policy_id", "artifact_id", "repository"] {
            assert!(
                !released.0.key().labels().any(|l| l.key() == *forbidden),
                "forbidden label `{forbidden}` on the re-evaluation result counter",
            );
        }

        // completeness gauge set to the walked population (1 loosen + 0
        // tighten).
        let pop = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Gauge
                    && ck.key().name() == "hort_policy_reevaluation_population"
            })
            .expect("population gauge");
        match &pop.3 {
            DebugValue::Gauge(v) => assert_eq!(*v, 1.0, "population = 1 loosen candidate"),
            other => panic!("expected Gauge, got {other:?}"),
        }
    }

    /// A tighten pass that re-holds an artifact fires
    /// `hort_policy_reevaluation_artifacts_total{result="re_held"}`.
    #[test]
    fn run_pass_tighten_rehold_emits_re_held_result() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_full_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::High;
                projections.insert(p);
                artifacts.seed_rejected_for_policy(policy_id, vec![]);
                let findings = vec![sample_finding("CVE-2024-0001", SeverityThreshold::Critical)];
                let _ = seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &findings,
                );
                artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
            });
        });
        let entries = snap.into_vec();

        let re_held = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_reevaluation_artifacts_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "re_held")
            })
            .expect("re_held result counter");
        match &re_held.3 {
            DebugValue::Counter(n) => assert_eq!(*n, 1, "one re-held artifact"),
            other => panic!("expected Counter, got {other:?}"),
        }
    }

    /// A pass whose verdicts are all unchanged fires
    /// `hort_policy_reevaluation_artifacts_total{result="unchanged"}` (a
    /// still-clean tighten candidate) and still sets the population gauge.
    #[test]
    fn run_pass_unchanged_emits_unchanged_result_and_population() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_full_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                projections.insert(sample_projection(policy_id, 4));
                artifacts.seed_rejected_for_policy(policy_id, vec![]);
                // A lone Low finding under threshold High → Clean → no-op.
                let findings = vec![sample_finding("CVE-2024-0002", SeverityThreshold::Low)];
                let _ = seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &findings,
                );
                artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
            });
        });
        let entries = snap.into_vec();

        let unchanged = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_policy_reevaluation_artifacts_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "unchanged")
            })
            .expect("unchanged result counter");
        match &unchanged.3 {
            DebugValue::Counter(n) => assert_eq!(*n, 1, "one unchanged artifact"),
            other => panic!("expected Counter, got {other:?}"),
        }

        let pop = entries
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Gauge
                    && ck.key().name() == "hort_policy_reevaluation_population"
            })
            .expect("population gauge");
        match &pop.3 {
            DebugValue::Gauge(v) => assert_eq!(*v, 1.0, "population = 1 tighten candidate"),
            _ => panic!("expected Gauge"),
        }
    }

    // ---- The pairing contract, under an actual interleaving ------------
    //
    // These two are the only tests in the file that construct the race the
    // `ArtifactAtVersion` contract exists for, in both directions. Every
    // other re-evaluation test here is serial: the stream never changes
    // between the evidence read and the append, so a site that read the
    // version late would pass them all. That is exactly how the wrong
    // order survived at four call sites.
    //
    // The mechanism is two mock capabilities acting together:
    //
    // - `MockEventStore::set_stream_after_next_read` — the pairing's read
    //   serves the OLD stream, and the concurrent verdict is installed
    //   immediately afterwards. There is exactly one read of the artifact
    //   stream per candidate now (asserted below), so "after the next
    //   read" is precisely "after the pairing".
    // - `MockArtifactLifecycle::with_optimistic_concurrency` — the commit
    //   checks its `ExpectedVersion` against the store's current tail, the
    //   way the Postgres adapter's in-transaction append does. Without it
    //   the mock accepts any version and both tests would pass vacuously.
    //
    // Each test runs the SAME fixture twice: once serially, to prove the
    // derivation really does decide to transition (otherwise "nothing
    // committed" would prove nothing), and once with the interleaving
    // armed, where the stale decision's append must lose.

    /// Harness with the optimistic-concurrency check armed — see the
    /// block comment above. Mirrors `make_full_re_eval_harness`
    /// otherwise.
    #[allow(clippy::type_complexity)]
    fn make_interleaving_harness() -> (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
    ) {
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(
            crate::use_cases::test_support::MockArtifactLifecycle::new(
                artifacts.clone(),
                events.clone(),
            )
            .with_optimistic_concurrency(),
        );
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            storage.clone(),
            default_repository_access(),
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, artifacts, lifecycle, storage)
    }

    /// Both directions skip a candidate whose stream breached the event
    /// cap, rather than deriving a verdict from its oldest prefix. The
    /// tighten direction is the one worth pinning: its verdict comes from
    /// the latest `ScanCompleted`'s findings blob, and over a truncated
    /// prefix "the latest" is a superseded scan — which, in this
    /// direction, would re-hold an artifact on findings a later clean scan
    /// already replaced.
    #[tokio::test]
    async fn tighten_skips_a_candidate_whose_stream_breached_the_event_cap() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);

        let findings = vec![sample_finding("CVE-2024-0001", SeverityThreshold::Critical)];
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        // Push the same stream past the cap. The failing `ScanCompleted`
        // stays at position 0, inside any capped read.
        let stream_id = StreamId::artifact(artifact_id);
        let mut over_cap = vec![persisted_scan_completed(artifact_id, 1, 0)];
        over_cap.extend(
            (1..crate::use_cases::STREAM_EVENT_CAP + 1)
                .map(|i| persisted_scan_completed(artifact_id, 1, i)),
        );
        events.seed_stream(stream_id, over_cap);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no re-hold from evidence the read cannot prove it saw the tail of"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released,
            "the candidate is skipped, not transitioned"
        );
    }

    /// Loosen direction (`re_evaluate_one_rejected` → `commit_re_evaluation`):
    /// a release decided from evidence that a blocking scan superseded
    /// must NOT commit.
    ///
    /// The artifact is `Rejected` with a clean scan on its stream and an
    /// elapsed observation window, so the pass derives `ResetToReleased`.
    /// A blocking `ScanCompleted` + `ArtifactRejected` then commits
    /// between the evidence read and the release append. Because the
    /// version came from the same read as the evidence, the append carries
    /// the pre-verdict version and loses — the artifact stays `Rejected`.
    ///
    /// With the version read at commit time instead, it would already
    /// contain the blocking verdict, the append would succeed, and the
    /// paired projection write would put `Released` over a `Rejected` the
    /// scanner had just decided.
    #[tokio::test]
    async fn loosen_release_does_not_commit_over_a_scan_verdict_that_landed_mid_derivation() {
        // -- Serial control: the derivation does decide to release.
        let (uc, events, projections, artifacts, lifecycle, storage) = make_interleaving_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let control = lifecycle.committed_transitions();
        assert_eq!(control.len(), 1, "control: the release commits");
        assert_eq!(control[0].0.quarantine_status, QuarantineStatus::Released);

        // -- Same fixture, with a blocking verdict committing between the
        //    pairing's read and the release append.
        let (uc, events, projections, artifacts, lifecycle, storage) = make_interleaving_harness();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let artifact_id_2 = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        // The concurrent writer: a blocking rescan's `ScanCompleted` and
        // verdict, landing at positions 3 and 4 on top of the three seeded
        // events. Installed right after the pairing's read, so the
        // derivation runs on the clean evidence the read returned while
        // the stream has already moved on.
        events.set_stream_after_next_read(
            StreamId::artifact(artifact_id_2),
            rejected_with_scan_after_blocking_rescan(artifact_id_2),
        );

        let pass = uc
            .run_policy_re_evaluation_pass(
                policy_id,
                policy_updated_trigger(policy_id),
                hort_domain::events::system_actor(),
            )
            .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a release derived from superseded evidence must lose the append, \
             not overwrite the newer verdict"
        );
        assert_eq!(
            artifacts.get(artifact_id_2).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "the artifact stays Rejected"
        );
        assert_eq!(
            events.read_stream_call_count(),
            2,
            "one observation per attempt: the evidence and the append's \
             version come from the pairing's single read, and after the lost \
             race from the re-pair's single read"
        );
        // The re-paired attempt judged the row on the blocking verdict.
        assert_eq!(walked(pass).loosen.still_rejected, 1);
        // Both runs used the same fixture shape; the ids differ only
        // because each harness mints its own artifact.
        assert_ne!(artifact_id, artifact_id_2);
    }

    /// Tighten direction (`re_evaluate_one_active` → `commit_tighten`):
    /// a re-hold decided from evidence that a NEWER clean scan superseded
    /// must NOT commit. Same defect, the other direction — here the stale
    /// decision would overwrite a newer clean verdict rather than release
    /// on a stale clean one.
    ///
    /// The artifact is `Released` with failing findings on its stream, so
    /// the pass derives a re-hold. A clean `ScanCompleted` then commits
    /// between the evidence read and the re-hold append; the append
    /// carries the pre-verdict version and loses, so the artifact stays
    /// `Released`.
    #[tokio::test]
    async fn tighten_re_hold_does_not_commit_over_a_clean_verdict_that_landed_mid_derivation() {
        let findings = vec![sample_finding("CVE-2024-0001", SeverityThreshold::Critical)];

        // -- Serial control: the derivation does decide to re-hold.
        let (uc, events, projections, artifacts, lifecycle, storage) = make_interleaving_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let control = lifecycle.committed_transitions();
        assert_eq!(control.len(), 1, "control: the re-hold commits");
        assert_eq!(control[0].0.quarantine_status, QuarantineStatus::Rejected);

        // -- Same fixture, with a clean verdict committing between the
        //    pairing's read and the re-hold append.
        let (uc, events, projections, artifacts, lifecycle, storage) = make_interleaving_harness();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::High;
        projections.insert(p);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        let artifact_id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &findings,
        );
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        // The concurrent writer: a clean re-scan at position 1, landing
        // right after the pairing's read. The pass's verdict was derived
        // from the failing findings at position 0.
        events.set_stream_after_next_read(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 1, 0),
                persisted_scan_completed(artifact_id, 0, 1),
            ],
        );

        let pass = uc
            .run_policy_re_evaluation_pass(
                policy_id,
                policy_updated_trigger(policy_id),
                hort_domain::events::system_actor(),
            )
            .await;

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a re-hold derived from superseded evidence must lose the append, \
             not overwrite the newer clean verdict"
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Released,
            "the artifact stays Released"
        );
        assert_eq!(
            events.read_stream_call_count(),
            2,
            "one observation per attempt: the stored findings and the \
             append's version come from the pairing's single read, and after \
             the lost race from the re-pair's single read"
        );
        // The re-paired attempt judged the row on the newer clean scan.
        assert_eq!(walked(pass).tighten.unchanged, 1);
    }

    // ------------------------------------------------------------------
    // `hort_quarantine_released_total` — the re-evaluation release is
    // counted.
    //
    // The counter is about RELEASES, whatever authority issued them, so
    // the third authority has to appear on it alongside the timer sweep
    // and the curator's waive. The three tests below pin the reason
    // label, the arm, and the position relative to the append — the
    // same properties the manual release's pair pins in
    // `curation_use_case`
    // (`waive_happy_path_emits_quarantine_released_total_with_curator_reason`
    // and `waive_denied_does_not_emit_quarantine_released_total`).
    // ------------------------------------------------------------------

    /// Helper — read every `hort_quarantine_released_total` increment
    /// from a `capture_metrics` snapshot as `(reason, count)` pairs in
    /// emission order. Same local-duplication rationale as
    /// [`read_curation_decisions`]: the curation tests have an identical
    /// reader, and duplicating it keeps these tests off a private fn in
    /// another module.
    fn read_quarantine_released(snap: metrics_util::debugging::Snapshot) -> Vec<(String, u64)> {
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let mut out = Vec::new();
        for (key, _u, _d, value) in snap.into_vec() {
            if key.kind() != MetricKind::Counter
                || key.key().name() != "hort_quarantine_released_total"
            {
                continue;
            }
            let reason = key
                .key()
                .labels()
                .find(|l| l.key() == "reason")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            let count = match value {
                DebugValue::Counter(n) => n,
                other => panic!("expected Counter, got {other:?}"),
            };
            out.push((reason, count));
        }
        out
    }

    /// A loosen pass that releases one artifact ticks
    /// `hort_quarantine_released_total{reason=policy_re_evaluation}`
    /// exactly once — one tick per released artifact, exactly as the
    /// timer sweep ticks per artifact and not per pass.
    ///
    /// Fixture is the serial control half of
    /// [`loosen_release_does_not_commit_over_a_scan_verdict_that_landed_mid_derivation`],
    /// which already pins that this shape commits the release; the
    /// third test below reuses its interleaved half for the
    /// lost-append case, so "ticks once" and "ticks zero" differ in
    /// nothing but whether the append won.
    #[test]
    fn loosen_release_emits_quarantine_released_total_with_policy_re_evaluation_reason() {
        use crate::metrics::capture_metrics;

        let mut committed = 0usize;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, lifecycle, storage) =
                    make_interleaving_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);
                let _artifact_id =
                    seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                artifacts.seed_active_for_policy(policy_id, vec![]);

                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;

                committed = lifecycle.committed_transitions().len();
            });
        });

        assert_eq!(committed, 1, "premise: the release commits");
        assert_eq!(
            read_quarantine_released(snap),
            vec![("policy_re_evaluation".to_string(), 1)],
            "the re-evaluation release must tick the release counter once, \
             with reason=policy_re_evaluation"
        );
    }

    /// The re-quarantine arm is not a release and ticks nothing. Same
    /// fixture as
    /// [`add_exclusion_re_eval_pass_resets_artifact_to_quarantined_when_clean_and_window_in_future`]
    /// (clean scan, observation window still open), which pins that the
    /// companion event is `ArtifactQuarantined`. The artifact stays
    /// held — downloads blocked — so counting it as a release would
    /// overstate what the operator's dashboard says was let out.
    #[test]
    fn loosen_re_quarantine_does_not_emit_quarantine_released_total() {
        use crate::metrics::capture_metrics;

        let mut companion = None;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, lifecycle, storage) =
                    make_use_case_with_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);

                // Anchor = now → the computed deadline (anchor + the 24h
                // policy duration) is still in the future, so a clean
                // scan re-quarantines rather than releasing.
                let mut artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
                artifact.quarantine_window_start = Some(Utc::now());
                let artifact_id = artifact.id;
                artifacts.insert(artifact);
                seed_placeholder_findings_blob(&storage, 1);
                events.seed_stream(
                    StreamId::artifact(artifact_id),
                    vec![
                        persisted_scan_completed(artifact_id, 1, 0),
                        persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
                    ],
                );
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);

                add_exclusion_then_run_pass(&uc, policy_id).await;

                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1, "premise: the re-quarantine commits");
                companion = Some(transitions[0].1.events[1].event.clone());
            });
        });

        assert!(
            matches!(companion, Some(DomainEvent::ArtifactQuarantined(_))),
            "premise: the committed companion is a re-quarantine, got {companion:?}"
        );
        assert!(
            read_quarantine_released(snap).is_empty(),
            "the re-quarantine arm released nothing and must not tick \
             hort_quarantine_released_total"
        );
    }

    /// A release whose append LOSES its optimistic-concurrency race
    /// released nothing and ticks nothing. This is what holds the
    /// emission inside `commit_re_evaluation`'s `Ok` arm: a tick placed
    /// beside the `re_evaluate` call, or at the caller's
    /// `ResetToReleased` branch, would count this artifact as released
    /// while it stays `Rejected`.
    ///
    /// Fixture is the interleaved half of
    /// [`loosen_release_does_not_commit_over_a_scan_verdict_that_landed_mid_derivation`]:
    /// a blocking scan verdict commits between the evidence read and the
    /// release append, so the append carries the pre-verdict version and
    /// loses.
    #[test]
    fn loosen_release_that_loses_the_append_does_not_emit_quarantine_released_total() {
        use crate::metrics::capture_metrics;

        let mut committed = 1usize;
        let mut status = None;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, lifecycle, storage) =
                    make_interleaving_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                let mut p = sample_projection(policy_id, 4);
                p.severity_threshold = SeverityThreshold::Low;
                projections.insert(p);
                let artifact_id =
                    seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                artifacts.seed_active_for_policy(policy_id, vec![]);

                // The concurrent writer: a blocking rescan's
                // `ScanCompleted` and verdict, extending the seeded stream
                // right after the pairing's read. The derivation still
                // decides to release.
                events.set_stream_after_next_read(
                    StreamId::artifact(artifact_id),
                    rejected_with_scan_after_blocking_rescan(artifact_id),
                );

                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;

                committed = lifecycle.committed_transitions().len();
                status = artifacts.get(artifact_id).map(|a| a.quarantine_status);
            });
        });

        assert_eq!(committed, 0, "premise: the release append loses");
        assert_eq!(
            status,
            Some(QuarantineStatus::Rejected),
            "premise: the artifact stays Rejected"
        );
        assert!(
            read_quarantine_released(snap).is_empty(),
            "a release whose append lost counts no release"
        );
    }

    // =====================================================================
    // Loosen direction: the window is decided twice, on two clocks
    // =====================================================================
    //
    // `run_policy_re_evaluation_pass` reads `now` once and derives each
    // candidate's arm against it; `commit_re_evaluation` then hands
    // `Artifact::re_evaluate` a fresh `Utc::now()`, and the entity decides
    // the window again. An artifact whose deadline falls between the two
    // reads is derived onto the re-quarantine arm and lands, inside the
    // entity, on the release arm.
    //
    // The seam is the one await that sits strictly between the two reads
    // and is reached only once the pass has committed to a reset arm: the
    // anchor resolver's upstream-mapping read inside `commit_re_evaluation`
    // (it reads mappings only for an artifact carrying an
    // `upstream_published_at`). `DeadlineCrossingMappings` holds that read
    // open until the artifact's deadline has passed, so the second clock is
    // past the deadline while the first was before it — deterministically,
    // not by racing the scheduler. Every test asserts the read happened
    // exactly once: with no commit reached, "nothing was released" would
    // prove nothing about the second clock.

    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, RepositoryUpstreamMappingRepository,
    };

    /// The margin between the fixture's deadline and the moment the
    /// fixture is built. The pass must read its `now` inside it — all
    /// in-memory mocks — so a pass that overran it shows up as a failed
    /// premise (the seam's read began after the deadline), never as a
    /// silently-passing test.
    const DEADLINE_MARGIN_MS: i64 = 1_500;

    /// The upstream-mapping read of the anchor resolver, held open until
    /// `deadline` is in the past. Returns no mappings, so the artifact's
    /// upstream publish claim is untrusted and the anchor is unchanged.
    struct DeadlineCrossingMappings {
        deadline: DateTime<Utc>,
        calls: std::sync::atomic::AtomicUsize,
        waited: std::sync::atomic::AtomicBool,
    }

    impl DeadlineCrossingMappings {
        fn new(deadline: DateTime<Utc>) -> Self {
            Self {
                deadline,
                calls: std::sync::atomic::AtomicUsize::new(0),
                waited: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Whether the read **began before the deadline** — it entered
        /// its wait loop. The read starts after the pass's `now`, so this
        /// implies the pass's `now` was before the deadline too and the
        /// pass derived the re-quarantine arm. `calls() == 1` alone does
        /// not: under a provenance that clears, a pass whose `now` was
        /// already late derives the release arm and reaches the read as
        /// well, and every other assertion then holds without a crossing.
        fn waited(&self) -> bool {
            self.waited.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Both halves of the race tests' premise.
        fn assert_crossed(&self) {
            assert_eq!(self.calls(), 1, "premise: the commit was reached");
            assert!(
                self.waited(),
                "premise: the read began before the deadline, so the pass derived \
                 the re-quarantine arm and the crossing happened inside the commit"
            );
        }
    }

    impl RepositoryUpstreamMappingRepository for DeadlineCrossingMappings {
        fn list_for_repository(
            &self,
            _repository_id: Uuid,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>>
        {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                while Utc::now() <= self.deadline {
                    self.waited.store(true, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Ok(Vec::new())
            })
        }

        fn list_all(
            &self,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>>
        {
            unreachable!("the anchor resolver reads one repository's mappings")
        }

        fn upsert(
            &self,
            _mapping: RepositoryUpstreamMapping,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            unreachable!("the anchor resolver does not write mappings")
        }

        fn delete(
            &self,
            _repository_id: Uuid,
            _path_prefix: &str,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<()>> {
            unreachable!("the anchor resolver does not write mappings")
        }

        fn list_managed_by_gitops(
            &self,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<Vec<RepositoryUpstreamMapping>>>
        {
            unreachable!("the anchor resolver reads one repository's mappings")
        }
    }

    /// One clean-scan, scan-rejected candidate whose observation window
    /// closes `DEADLINE_MARGIN_MS` from now, under a policy with the given
    /// provenance mode, and a pass whose anchor resolver holds the
    /// commit-time read open across that deadline. Returns the use case,
    /// the lifecycle double, the artifact repository, the seam, the
    /// policy and the artifact.
    #[allow(clippy::type_complexity)]
    fn deadline_crossing_fixture(
        provenance_mode: ProvenanceMode,
    ) -> (
        PolicyUseCase,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<DeadlineCrossingMappings>,
        Uuid,
        Uuid,
    ) {
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(crate::use_cases::test_support::MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let curation_rules =
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
        let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());

        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.provenance_mode = provenance_mode;
        let window = chrono::Duration::seconds(p.quarantine_duration_secs);
        projections.insert(p);

        let deadline = Utc::now() + chrono::Duration::milliseconds(DEADLINE_MARGIN_MS);
        let mut artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        artifact.quarantine_window_start = Some(deadline - window);
        // Present so the anchor resolver reaches the mapping read — the
        // seam. With no mapping trusting it, it moves no anchor.
        artifact.upstream_published_at = Some(deadline - window - chrono::Duration::days(1));
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        // critical = 0 ⇒ clean verdict, no findings blob; no
        // `ProvenanceVerified`, so `Required` derives `Pending`.
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 0, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        let gate = Arc::new(DeadlineCrossingMappings::new(deadline));
        let anchor_resolver = Arc::new(QuarantineAnchorResolver::new(
            Arc::new(crate::use_cases::test_support::MockArtifactRepository::new()),
            Arc::new(crate::use_cases::test_support::MockContentReferenceIndex::new()),
            Arc::new(crate::use_cases::test_support::MockPolicyProjectionRepository::new()),
            gate.clone() as Arc<dyn RepositoryUpstreamMappingRepository>,
        ));
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events),
            projections,
            artifacts.clone(),
            lifecycle.clone(),
            storage,
            default_repository_access(),
            curation_rules,
            jobs,
            HashMap::new(),
            anchor_resolver,
        );
        (uc, lifecycle, artifacts, gate, policy_id, artifact_id)
    }

    /// **The fail-open.** Scan clean, curation clear, provenance
    /// `Required` and never verified. The pass's `now` is before the
    /// deadline, so it derives `ResetToQuarantined`; the entity's clock
    /// is past it, so the entity takes the release arm. The release arm's
    /// provenance gate must see the artifact's real clearance (`Pending`)
    /// and refuse: the artifact stays `Rejected`, as it would under a pass
    /// started a moment later. It must not be released under a provenance
    /// nothing verified.
    #[tokio::test]
    async fn loosen_does_not_release_unverified_required_provenance_when_the_deadline_passes_mid_pass(
    ) {
        let (uc, lifecycle, artifacts, gate, policy_id, artifact_id) =
            deadline_crossing_fixture(ProvenanceMode::Required);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        gate.assert_crossed();
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "no release under unverified Required provenance: {:?}",
            lifecycle.committed_transitions(),
        );
        assert_eq!(
            artifacts.get(artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
        );
    }

    /// Same crossing, with a provenance mode that clears — so the
    /// entity's release is legitimate and commits. The audit event and
    /// the score delta must describe that release, not the re-quarantine
    /// the pass derived: `new_status` is what the entity reached, and the
    /// delta is computed from the same value.
    #[tokio::test]
    async fn loosen_audit_and_score_carry_the_status_reached_when_the_deadline_passes_mid_pass() {
        let (uc, lifecycle, _artifacts, gate, policy_id, artifact_id) =
            deadline_crossing_fixture(ProvenanceMode::VerifyIfPresent);

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        gate.assert_crossed();
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "the release commits");
        let (committed, batch, _) = &transitions[0];
        assert_eq!(committed.id, artifact_id);
        assert_eq!(committed.quarantine_status, QuarantineStatus::Released);
        assert!(
            matches!(batch.events[1].event, DomainEvent::ArtifactReleased(_)),
            "premise: the entity took the release arm"
        );
        match &batch.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.previous_status, QuarantineStatus::Rejected);
                assert_eq!(
                    e.new_status,
                    QuarantineStatus::Released,
                    "the audit event names the transition that was appended"
                );
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
        let deltas = lifecycle.score_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].1.rejected_delta, -1);
        assert_eq!(deltas[0].1.released_delta, 1);
        assert_eq!(deltas[0].1.quarantined_delta, 0);
    }

    /// `hort_policy_reevaluation_artifacts_total` by `result`, out of a
    /// captured snapshot.
    fn reevaluation_results(snap: metrics_util::debugging::Snapshot) -> HashMap<String, u64> {
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let mut by_result = HashMap::new();
        for (ck, _, _, value) in snap.into_vec() {
            if ck.kind() != MetricKind::Counter
                || ck.key().name() != "hort_policy_reevaluation_artifacts_total"
            {
                continue;
            }
            let result = ck
                .key()
                .labels()
                .find(|l| l.key() == "result")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            let n = match value {
                DebugValue::Counter(n) => n,
                other => panic!("expected Counter, got {other:?}"),
            };
            by_result.insert(result, n);
        }
        by_result
    }

    /// Run one deadline-crossing pass under a metrics capture, assert the
    /// crossing's premise, and return the outcome counter by `result`.
    fn crossing_pass_results(provenance_mode: ProvenanceMode) -> HashMap<String, u64> {
        use crate::metrics::capture_metrics;

        let mut gate = None;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _lifecycle, _artifacts, g, policy_id, _artifact_id) =
                    deadline_crossing_fixture(provenance_mode);
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
                gate = Some(g);
            });
        });
        gate.expect("the pass ran").assert_crossed();
        reevaluation_results(snap)
    }

    /// The pass's outcome metric counts the same crossing as a release:
    /// `hort_policy_reevaluation_artifacts_total{result="released"}` must
    /// agree with `hort_quarantine_released_total`, which already ticks
    /// off the appended event.
    #[test]
    fn loosen_outcome_metric_counts_the_status_reached_when_the_deadline_passes_mid_pass() {
        let by_result = crossing_pass_results(ProvenanceMode::VerifyIfPresent);
        assert_eq!(
            by_result.get("released").copied().unwrap_or(0),
            1,
            "{by_result:?}"
        );
        assert_eq!(
            by_result.get("unchanged").copied().unwrap_or(0),
            0,
            "{by_result:?}"
        );
    }

    /// The crossing the entity refuses — `Required` provenance nothing
    /// verified — is a hold, not a malfunction: it lands in `unchanged`,
    /// where a pass started a moment later counts the same artifact
    /// (derived onto the release arm and held on provenance before the
    /// commit). Labelled `not_judged`, it would report a row the pass did
    /// judge as one it could not, and — as `skipped` — fail the job over
    /// a hold.
    #[test]
    fn loosen_outcome_metric_counts_a_refused_crossing_as_held() {
        let by_result = crossing_pass_results(ProvenanceMode::Required);
        assert_eq!(
            by_result.get("unchanged").copied().unwrap_or(0),
            1,
            "{by_result:?}"
        );
        assert_eq!(
            by_result.get("released").copied().unwrap_or(0),
            0,
            "{by_result:?}"
        );
    }

    /// One scan-clean, scan-rejected candidate whose window opened just
    /// now — so the pass derives the re-quarantine arm and the entity
    /// takes it — under `Required` provenance nothing verified.
    #[allow(clippy::type_complexity)]
    fn in_window_required_fixture() -> (
        PolicyUseCase,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Uuid,
    ) {
        let (uc, events, projections, artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        p.provenance_mode = ProvenanceMode::Required;
        projections.insert(p);

        let mut artifact = rejected_artifact_for_repo(repo_id, "xz-utils");
        artifact.quarantine_window_start = Some(Utc::now());
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![
                persisted_scan_completed(artifact_id, 0, 0),
                persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 1),
            ],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        (uc, lifecycle, policy_id)
    }

    /// The in-window re-quarantine keeps the artifact held, so the
    /// outcome metric counts it `unchanged` — never `released`, which
    /// the tally reserves for a commit that reached `Released`.
    #[test]
    fn loosen_outcome_metric_counts_the_in_window_re_quarantine_as_unchanged() {
        use crate::metrics::capture_metrics;

        let mut committed = 0;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, lifecycle, policy_id) = in_window_required_fixture();
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
                committed = lifecycle.committed_transitions().len();
            });
        });
        assert_eq!(committed, 1, "premise: the re-quarantine commits");

        let by_result = reevaluation_results(snap);
        assert_eq!(
            by_result.get("unchanged").copied().unwrap_or(0),
            1,
            "{by_result:?}"
        );
        assert_eq!(
            by_result.get("released").copied().unwrap_or(0),
            0,
            "{by_result:?}"
        );
    }

    /// A refusal the provenance leg does not explain is not a hold. The
    /// entity is asked again with provenance cleared, and a candidate it
    /// refuses either way — here one not in `Rejected`, which
    /// `re_evaluate` does not accept — was not held by provenance, even
    /// though the window is closed and provenance is `Pending`. The
    /// population read cannot hand the pass such a row, so the refusal is
    /// an impossible answer, and an impossible answer is not a judged row:
    /// owed, never `Superseded`, which only a re-read may establish.
    #[tokio::test]
    async fn loosen_commit_refused_for_a_reason_other_than_provenance_is_owed() {
        let (uc, events, _projections, _artifacts, lifecycle, _storage) =
            make_use_case_with_re_eval_harness();
        let mut artifact = rejected_artifact_for_repo(Uuid::new_v4(), "xz-utils");
        artifact.quarantine_status = QuarantineStatus::Quarantined;
        artifact.rejection_reason = Some(RejectionReason::Scanner);
        artifact.quarantine_deadline = None;
        let artifact_id = artifact.id;
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![persisted_scan_completed(artifact_id, 0, 0)],
        );
        // Unchecked: this test hands the commit a row the population read
        // cannot produce, on purpose, to reach the entity's own refusal.
        let paired = ArtifactAtVersion::pair(
            &*events,
            artifact,
            OverCapStream::Tolerate,
            RowExpectation::Unchecked,
        )
        .await
        .unwrap();
        let policy_id = Uuid::new_v4();

        let committed = uc
            .commit_re_evaluation(
                paired,
                // The seeded stream records no rejection.
                &CondemnationsInForce::from_events(std::iter::empty()),
                policy_id,
                policy_updated_trigger(policy_id),
                ProvenanceClearance::Pending,
                CurationClearance::Cleared,
                &hort_domain::events::system_actor(),
            )
            .await;

        assert_eq!(committed, LoosenCommit::Skipped);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// A commit that reached neither re-evaluation target lands in no
    /// outcome bucket — folding it into either would report a transition
    /// that did not happen — and is not judged: the pass cannot say what
    /// the row came to, so it still owes it.
    #[test]
    fn loosen_commit_outside_the_re_evaluation_targets_is_not_judged() {
        for reached in [
            QuarantineStatus::None,
            QuarantineStatus::Rejected,
            QuarantineStatus::ScanIndeterminate,
        ] {
            assert_eq!(
                LoosenCommit::Reached(reached).into_attempt(Uuid::new_v4()),
                Attempt::Labelled(LoosenRow::NotJudged(NotJudged::Skipped)),
                "{reached:?}",
            );
        }
    }

    /// The other side of passing the derived clearance on the
    /// re-quarantine arm: inside the window, a `Pending` provenance does
    /// not gate. The artifact goes back to `Quarantined` and the timer
    /// release applies the provenance precondition at window end.
    #[tokio::test]
    async fn loosen_re_quarantines_in_window_under_unverified_required_provenance() {
        let (uc, lifecycle, policy_id) = in_window_required_fixture();

        uc.run_policy_re_evaluation_pass(
            policy_id,
            policy_updated_trigger(policy_id),
            hort_domain::events::system_actor(),
        )
        .await;

        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "the re-quarantine commits");
        assert_eq!(
            transitions[0].0.quarantine_status,
            QuarantineStatus::Quarantined
        );
        match &transitions[0].1.events[0].event {
            DomainEvent::ArtifactReEvaluated(e) => {
                assert_eq!(e.new_status, QuarantineStatus::Quarantined);
            }
            other => panic!("expected ArtifactReEvaluated, got {other:?}"),
        }
    }

    // =====================================================================
    // Pass completeness — the keyset walk reaches every row, every walked
    // row carries exactly one label, and the `jobs` row says what the pass
    // could not do.
    // =====================================================================

    use crate::task_handlers::policy_reevaluation::outcome_of;
    use crate::use_cases::test_support::PolicyPopulation;
    use hort_domain::ports::task_handler::TaskOutcome;

    fn walked(pass: ReEvaluationPass) -> WalkedPass {
        match pass {
            ReEvaluationPass::Walked(w) => w,
            other => panic!("expected a walked pass, got {other:?}"),
        }
    }

    /// Every walked row carries exactly one label: per direction, and in
    /// the folded four-value taxonomy the metric reports.
    fn assert_every_row_labelled(w: &WalkedPass) {
        let l = &w.loosen;
        assert_eq!(
            l.population,
            l.reset_released
                + l.reset_quarantined
                + l.still_rejected
                + l.held_cross_axis
                + l.not_judged.total(),
            "loosen: {l:?}"
        );
        let t = &w.tighten;
        assert_eq!(
            t.population,
            t.re_held + t.unchanged + t.not_judged.total(),
            "tighten: {t:?}"
        );
        assert!(
            t.summary_fallback.total() <= t.re_held,
            "the summary-fallback re-holds are a subset of the re-holds: {t:?}"
        );
        assert_eq!(
            w.population(),
            w.released() + w.re_held() + w.unchanged() + w.not_judged().total(),
            "{w:?}"
        );
    }

    /// Run the pass and map it exactly as the worker's handler does.
    async fn pass_and_outcome(
        uc: &PolicyUseCase,
        policy_id: Uuid,
    ) -> (ReEvaluationPass, TaskOutcome) {
        let trigger = policy_updated_trigger(policy_id);
        let pass = uc
            .run_policy_re_evaluation_pass(policy_id, trigger, hort_domain::events::system_actor())
            .await;
        let outcome = outcome_of(policy_id, trigger, pass.clone());
        (pass, outcome)
    }

    fn failed_reason(outcome: TaskOutcome) -> String {
        match outcome {
            TaskOutcome::Failed { reason, retry } => {
                assert!(retry, "an incomplete pass is retryable: {reason}");
                reason
            }
            other => panic!("expected a retryable Failed, got {other:?}"),
        }
    }

    fn completed_summary(outcome: TaskOutcome) -> serde_json::Value {
        match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    /// `n` scan-rejected artifacts in `repo_id`, each over a scan with
    /// `critical` Critical findings (see [`seed_rejected_with_scan`]).
    fn seed_rejected_bulk(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        n: usize,
        critical: u32,
    ) -> Vec<Uuid> {
        (0..n)
            .map(|_| seed_rejected_with_scan(artifacts, events, storage, repo_id, critical))
            .collect()
    }

    /// The loosen population is walked to its end, past one page and past
    /// the `LIMIT_LIST_MAX_ITEMS` cap the read used to carry, and every row
    /// is reached exactly once: the walk counts 10 005 rows and the tally
    /// labels 10 005 of them still-rejected, so a row read twice or never
    /// would show in either number.
    #[tokio::test]
    async fn run_pass_loosen_walks_past_the_old_cap_reaching_every_row_once() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let population = hort_domain::types::LIMIT_LIST_MAX_ITEMS as usize + 5;
        seed_rejected_bulk(&artifacts, &events, &storage, repo_id, population, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(w.loosen.population, population as u64);
        assert_eq!(w.loosen.still_rejected, population as u64);
        assert_eq!(w.loosen_walk, WalkEnd::Exhausted);
        assert_eq!(
            artifacts.policy_page_reads(PolicyPopulation::Rejected),
            11,
            "ten full pages and the short one that ends the walk"
        );
        assert!(lifecycle.committed_transitions().is_empty());
        assert_every_row_labelled(&w);
        let summary = completed_summary(outcome);
        assert_eq!(summary["loosen_population"], population as u64);
    }

    /// A page whose every row releases leaves the rejected set entirely,
    /// and the next page still reaches the rows after it.
    #[tokio::test]
    async fn run_pass_loosen_page_that_releases_every_row_still_reaches_the_next_page() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        // No findings and an elapsed window: every row releases.
        let ids = seed_rejected_bulk(&artifacts, &events, &storage, repo_id, 1_500, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(w.loosen.population, 1_500);
        assert_eq!(w.loosen.reset_released, 1_500);
        assert_eq!(lifecycle.committed_transitions().len(), 1_500);
        for id in ids {
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Released
            );
        }
        assert_every_row_labelled(&w);
        assert_eq!(completed_summary(outcome)["released"], 1_500);
    }

    /// The same for a page whose every row is re-quarantined — a row that
    /// leaves `Rejected` for `Quarantined` has left the loosen population
    /// just as a released one has. Those rows are then active, and the
    /// tighten walk passes over each of them: the loosen walk judged them.
    /// Its cursor still moves past every one, so the active rows
    /// interleaved with them by id — 600 here, across three tighten pages
    /// mostly made of skipped rows — are all reached and judged.
    #[tokio::test]
    async fn run_pass_loosen_page_that_re_quarantines_every_row_still_reaches_the_next_page() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let ids = seed_rejected_bulk(&artifacts, &events, &storage, repo_id, 1_500, 0);
        for id in &ids {
            open_window(&artifacts, *id);
        }
        for _ in 0..600 {
            seed_active_with_findings(
                &artifacts,
                &events,
                &storage,
                repo_id,
                QuarantineStatus::Released,
                &[],
            );
        }
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(w.loosen.population, 1_500);
        assert_eq!(w.loosen.reset_quarantined, 1_500);
        assert_eq!(w.tighten.population, 600);
        assert_eq!(w.tighten.unchanged, 600);
        for id in ids {
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Quarantined
            );
        }
        assert_every_row_labelled(&w);
        assert!(matches!(outcome, TaskOutcome::Completed { .. }));
    }

    /// **Neither direction steps over a row when another writer removes
    /// one the walk has already passed.** After the first page of each
    /// direction is cut, the smallest-id row of that page — already behind
    /// the cursor — is soft-deleted. Under an offset every later row would
    /// move one rank down and the second page would start one row late;
    /// under the keyset every remaining row is still reached.
    #[tokio::test]
    async fn run_pass_neither_direction_steps_over_a_row_when_a_passed_row_is_removed() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        // Loosen: still rejected (one Critical under threshold High).
        seed_rejected_bulk(&artifacts, &events, &storage, repo_id, 2_500, 1);
        // Tighten: still clean (one Low under threshold High).
        let low = vec![sample_finding("CVE-2024-LOW", SeverityThreshold::Low)];
        for _ in 0..2_500 {
            seed_active_with_findings(
                &artifacts,
                &events,
                &storage,
                repo_id,
                QuarantineStatus::Released,
                &low,
            );
        }
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        artifacts.on_policy_page_read(Box::new(|population, call, rows| {
            if call != 0 {
                return;
            }
            let in_population = |a: &Artifact| match population {
                PolicyPopulation::Rejected => a.quarantine_status == QuarantineStatus::Rejected,
                PolicyPopulation::Active => a.quarantine_status == QuarantineStatus::Released,
            };
            let first = rows
                .values()
                .filter(|a| in_population(a) && a.deleted_at.is_none())
                .map(|a| a.id)
                .min()
                .expect("a populated first page");
            rows.get_mut(&first).unwrap().deleted_at = Some(Utc::now());
        }));

        let w = walked(
            uc.run_policy_re_evaluation_pass(
                policy_id,
                policy_updated_trigger(policy_id),
                hort_domain::events::system_actor(),
            )
            .await,
        );

        assert_eq!(w.loosen.population, 2_500, "{:?}", w.loosen);
        assert_eq!(w.loosen.still_rejected, 2_500);
        assert_eq!(w.tighten.population, 2_500, "{:?}", w.tighten);
        assert_eq!(w.tighten.unchanged, 2_500);
        assert_every_row_labelled(&w);
    }

    /// **Every exit from both per-row bodies lands in exactly one label**,
    /// with a pre-commit and a commit-stage obstruction in each direction,
    /// and the job fails on the owed rows alone, naming their count and
    /// ids.
    #[tokio::test]
    async fn run_pass_labels_every_walked_row_exactly_once() {
        use crate::use_cases::STREAM_EVENT_CAP;

        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));

        // ---- loosen rows ----
        let released = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        let re_quarantined = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        open_window(&artifacts, re_quarantined);
        let still_rejected = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        let held = rejected_artifact_for_repo(repo_id, "curator-held");
        let held_id = held.id;
        artifacts.insert(held);
        events.seed_stream(
            StreamId::artifact(held_id),
            vec![
                persisted_scan_completed(held_id, 0, 0),
                persisted_artifact_rejected(
                    held_id,
                    RejectionReason::Curator {
                        curator_id: Uuid::new_v4(),
                    },
                    1,
                ),
            ],
        );
        let no_scan = rejected_artifact_for_repo(repo_id, "no-scan");
        let no_scan_id = no_scan.id;
        artifacts.insert(no_scan);
        events.seed_stream(
            StreamId::artifact(no_scan_id),
            vec![
                persisted_artifact_ingested(no_scan_id, 0),
                persisted_artifact_rejected(no_scan_id, RejectionReason::Scanner, 1),
            ],
        );
        // Pre-commit skip: a stream past the cap cannot be read to its tail.
        let loosen_over_cap = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        pad_stream_to(&events, loosen_over_cap, STREAM_EVENT_CAP + 1);
        // Commit-stage skip: the release pair does not fit under the cap.
        let loosen_at_cap = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        pad_stream_to(&events, loosen_at_cap, STREAM_EVENT_CAP - 1);
        // Skipped: the release loses its append race, and loses it again
        // after the re-pair — nothing moved the row out of the population.
        let loosen_raced = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        // Superseded: the release loses its race and the re-read row has
        // been soft-deleted by then.
        let loosen_left = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);

        // ---- tighten rows ----
        let critical = vec![sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)];
        let low = vec![sample_finding("CVE-2024-LOW", SeverityThreshold::Low)];
        let active = |findings: &[Finding]| {
            seed_active_with_findings(
                &artifacts,
                &events,
                &storage,
                repo_id,
                QuarantineStatus::Released,
                findings,
            )
        };
        let re_held = active(&critical);
        let still_clean = active(&low);
        let tighten_over_cap = active(&critical);
        pad_stream_to(&events, tighten_over_cap, STREAM_EVENT_CAP + 1);
        let tighten_at_cap = active(&critical);
        pad_stream_to(&events, tighten_at_cap, STREAM_EVENT_CAP - 1);
        let tighten_raced = active(&critical);
        let tighten_left = active(&critical);

        // Every commit for these four loses its version race, on every
        // attempt.
        lifecycle.fail_commits_carrying(
            move |c| {
                [loosen_raced, loosen_left, tighten_raced, tighten_left].contains(&c.artifact.id)
            },
            DomainError::Conflict("a concurrent writer appended first".into()),
        );
        // Between the page read and the re-read, another writer takes two
        // of them out of their direction's population.
        artifacts.on_policy_page_read(Box::new(move |population, _call, rows| match population {
            PolicyPopulation::Rejected => {
                rows.get_mut(&loosen_left).unwrap().deleted_at = Some(Utc::now());
            }
            PolicyPopulation::Active => {
                rows.get_mut(&tighten_left).unwrap().quarantine_status = QuarantineStatus::Rejected;
            }
        }));
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(
            w.loosen,
            LoosenTallies {
                population: 9,
                still_rejected: 1,
                reset_quarantined: 1,
                reset_released: 1,
                held_cross_axis: 1,
                not_judged: NotJudgedTallies {
                    skipped: 3,
                    superseded: 1,
                    undecidable: 1,
                },
            }
        );
        // The released and the re-quarantined row are active by the time
        // the tighten walk runs, and it passes over both: the loosen walk
        // committed their transitions, so they are judged once.
        assert_eq!(
            w.tighten,
            TightenTallies {
                population: 6,
                re_held: 1,
                summary_fallback: SummaryFallbackTallies::default(),
                unchanged: 1,
                not_judged: NotJudgedTallies {
                    skipped: 3,
                    superseded: 1,
                    undecidable: 0,
                },
            }
        );
        assert_every_row_labelled(&w);
        assert_eq!(
            (w.population(), w.released(), w.re_held(), w.unchanged()),
            (15, 1, 1, 4)
        );
        let mut skipped_ids = w.skipped_ids.clone();
        skipped_ids.sort();
        let mut expected = vec![
            loosen_over_cap,
            loosen_at_cap,
            loosen_raced,
            tighten_over_cap,
            tighten_at_cap,
            tighten_raced,
        ];
        expected.sort();
        assert_eq!(skipped_ids, expected);

        let reason = failed_reason(outcome);
        assert!(
            reason.contains("6 artifacts could not be judged"),
            "{reason}"
        );
        for id in expected {
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
        assert!(reason.contains("population=15"), "{reason}");
        assert!(
            reason.contains("skipped=6 superseded=2 undecidable=1"),
            "{reason}"
        );
        // The rows the pass could judge were judged; the raced rows keep
        // the status nobody changed — the tighten one still `Released`,
        // still failing the policy, which is exactly why the job fails.
        for (id, status) in [
            (released, QuarantineStatus::Released),
            (re_quarantined, QuarantineStatus::Quarantined),
            (still_rejected, QuarantineStatus::Rejected),
            (re_held, QuarantineStatus::Rejected),
            (still_clean, QuarantineStatus::Released),
            (loosen_raced, QuarantineStatus::Rejected),
            (tighten_raced, QuarantineStatus::Released),
            (tighten_left, QuarantineStatus::Rejected),
        ] {
            assert_eq!(artifacts.get(id).unwrap().quarantine_status, status);
        }
    }

    /// A pre-commit obstruction alone, in the loosen direction: the pass
    /// fails the job with the count, rather than completing.
    #[tokio::test]
    async fn run_pass_loosen_pre_commit_skip_fails_the_job() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        events.fail_next_read_stream(DomainError::Invariant("stream read down".into()));

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(w.loosen.not_judged.skipped, 1);
        assert_eq!(w.skipped_ids, vec![id]);
        let reason = failed_reason(outcome);
        assert!(
            reason.contains("1 artifact could not be judged"),
            "{reason}"
        );
        assert!(reason.contains(&id.to_string()), "{reason}");
    }

    /// A pre-commit obstruction alone, in the tighten direction.
    #[tokio::test]
    async fn run_pass_tighten_pre_commit_skip_fails_the_job() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let critical = vec![sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)];
        let id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &critical,
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        events.fail_next_read_stream(DomainError::Invariant("stream read down".into()));

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(w.tighten.not_judged.skipped, 1);
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        let reason = failed_reason(outcome);
        assert!(
            reason.contains("1 artifact could not be judged"),
            "{reason}"
        );
        assert!(reason.contains(&id.to_string()), "{reason}");
    }

    /// A commit-stage obstruction alone in each direction: the pair that
    /// would cross the event cap is refused, and the row is owed.
    #[tokio::test]
    async fn run_pass_commit_stage_skip_fails_the_job_in_either_direction() {
        use crate::use_cases::STREAM_EVENT_CAP;

        for direction in [PolicyPopulation::Rejected, PolicyPopulation::Active] {
            let (uc, events, projections, artifacts, _lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            projections.insert(sample_projection(policy_id, 4));
            let id = match direction {
                PolicyPopulation::Rejected => {
                    seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0)
                }
                PolicyPopulation::Active => seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
                ),
            };
            pad_stream_to(&events, id, STREAM_EVENT_CAP - 1);
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            let w = walked(pass);
            assert_eq!(w.not_judged().skipped, 1, "{direction:?}: {w:?}");
            assert_eq!(w.skipped_ids, vec![id], "{direction:?}");
            let reason = failed_reason(outcome);
            assert!(
                reason.contains("1 artifact could not be judged"),
                "{direction:?}: {reason}"
            );
        }
    }

    /// **A pass whose only unjudged rows were superseded or undecidable
    /// completes**, with those counts in `result_summary`. Superseded here
    /// is measured, not inferred: each row's commit lost its version race,
    /// the pass re-read it, and another writer had taken it out of the
    /// direction's population by then — the loosen row soft-deleted, the
    /// tighten row re-held. Undecidable has nothing to re-derive from.
    /// Failing on either would turn a healthy pass on a busy registry — or
    /// every future pass over one unscannable artifact — red.
    #[tokio::test]
    async fn run_pass_superseded_and_undecidable_rows_complete_the_job() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let raced = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        let tighten_raced = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
        );
        let no_scan = rejected_artifact_for_repo(repo_id, "no-scan");
        let no_scan_id = no_scan.id;
        artifacts.insert(no_scan);
        events.seed_stream(
            StreamId::artifact(no_scan_id),
            vec![
                persisted_artifact_ingested(no_scan_id, 0),
                persisted_artifact_rejected(no_scan_id, RejectionReason::Scanner, 1),
            ],
        );
        lifecycle.fail_commits_carrying(
            move |c| c.artifact.id == raced || c.artifact.id == tighten_raced,
            DomainError::Conflict("a concurrent writer appended first".into()),
        );
        artifacts.on_policy_page_read(Box::new(move |population, _call, rows| match population {
            PolicyPopulation::Rejected => {
                rows.get_mut(&raced).unwrap().deleted_at = Some(Utc::now());
            }
            PolicyPopulation::Active => {
                rows.get_mut(&tighten_raced).unwrap().quarantine_status =
                    QuarantineStatus::Rejected;
            }
        }));
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(
            w.not_judged(),
            NotJudgedTallies {
                skipped: 0,
                superseded: 2,
                undecidable: 1,
            }
        );
        let summary = completed_summary(outcome);
        assert_eq!(summary["superseded"], 2);
        assert_eq!(summary["undecidable"], 1);
        assert_eq!(summary["skipped"], 0);
        assert_eq!(summary["not_judged"], 3);
        assert_eq!(summary["population"], 3);
        // The other writer's outcomes stand, and the pass appended nothing.
        assert!(artifacts.get(raced).unwrap().deleted_at.is_some());
        assert_eq!(
            artifacts.get(tighten_raced).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// **A failed repository-format read leaves the row owed, in either
    /// direction.** The row's role and the curation format gate both need
    /// the format, so no verdict was derived: the row is `skipped`, the job
    /// fails naming it, and the row keeps the status it had.
    #[tokio::test]
    async fn run_pass_a_failed_repository_format_read_is_owed_in_either_direction() {
        for loosen in [true, false] {
            let repositories =
                Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new());
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness_reading(
                    repositories.clone(),
                    Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new()),
                );
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            projections.insert(sample_projection(policy_id, 4));
            let (id, status) = if loosen {
                let id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
                (id, QuarantineStatus::Rejected)
            } else {
                let id = seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
                );
                (id, QuarantineStatus::Released)
            };
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
            repositories
                .fail_next_find_by_id(DomainError::Invariant("repository store down".into()));

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            let w = walked(pass);
            let owed = if loosen {
                w.loosen.not_judged
            } else {
                w.tighten.not_judged
            };
            assert_eq!(owed.skipped, 1, "loosen={loosen}");
            assert_eq!(w.not_judged().total(), 1, "loosen={loosen}");
            assert_eq!(w.skipped_ids, vec![id], "loosen={loosen}");
            assert_eq!(artifacts.get(id).unwrap().quarantine_status, status);
            assert!(lifecycle.committed_transitions().is_empty());
            let reason = failed_reason(outcome);
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
    }

    /// **A failed curation read leaves the loosen row owed, on both arms
    /// that read it**: the release arm's conjunction and the re-quarantine
    /// arm's curation conjunct could not be evaluated, so nothing is
    /// appended and the pass still owes the row its verdict.
    #[tokio::test]
    async fn run_pass_a_failed_loosen_curation_read_is_owed() {
        for window_open in [false, true] {
            let curation_rules =
                Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new());
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness_reading(
                    Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
                    curation_rules.clone(),
                );
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            projections.insert(sample_projection(policy_id, 4));
            let id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
            if window_open {
                open_window(&artifacts, id);
            }
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![]);
            curation_rules
                .fail_next_list_for_repo(DomainError::Invariant("curation store down".into()));

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            let w = walked(pass);
            assert_eq!(w.loosen.not_judged.skipped, 1, "window_open={window_open}");
            assert_eq!(w.skipped_ids, vec![id], "window_open={window_open}");
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Rejected
            );
            assert!(lifecycle.committed_transitions().is_empty());
            let reason = failed_reason(outcome);
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
    }

    /// **A tighten commit that fails for a reason other than a lost
    /// version race leaves the row owed** — only a `Conflict` says another
    /// writer judged it.
    #[tokio::test]
    async fn run_pass_a_tighten_commit_failure_other_than_a_conflict_is_owed() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        lifecycle.fail_commits_carrying(
            move |c| c.artifact.id == id,
            DomainError::Invariant("event store down".into()),
        );

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(
            w.tighten.not_judged,
            NotJudgedTallies {
                skipped: 1,
                superseded: 0,
                undecidable: 0,
            }
        );
        assert_eq!(w.skipped_ids, vec![id]);
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        let reason = failed_reason(outcome);
        assert!(reason.contains(&id.to_string()), "{reason}");
    }

    /// **The tighten body labels an entity refusal `skipped`** — the row's
    /// status is one `reject_from_scan_policy_retroactive` does not accept.
    /// The adapter's status filter keeps such a row off the page, so the
    /// body is called directly with one; the answer is impossible through
    /// the walk, and an impossible answer is not a judged row. Never
    /// `superseded`, which only a re-read may establish.
    #[tokio::test]
    async fn tighten_entity_refusal_of_a_row_outside_the_active_population_is_owed() {
        let (uc, events, _projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            Uuid::new_v4(),
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
        );
        let mut artifact = artifacts.get(id).unwrap();
        artifact.quarantine_status = QuarantineStatus::Rejected;

        let row = uc
            .re_evaluate_one_active(
                artifact,
                policy_id,
                policy_updated_trigger(policy_id),
                &sample_projection(policy_id, 4),
                &[],
                Utc::now(),
                &hort_domain::events::system_actor(),
            )
            .await;

        assert_eq!(row, TightenRow::NotJudged(NotJudged::Skipped));
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// A page read that fails mid-walk stops that direction, fails the
    /// job, and leaves the transitions already applied standing.
    #[tokio::test]
    async fn run_pass_loosen_page_read_failure_mid_walk_fails_and_keeps_applied_releases() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        seed_rejected_bulk(&artifacts, &events, &storage, repo_id, 1_500, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        artifacts.fail_policy_page_read_at(
            PolicyPopulation::Rejected,
            1,
            DomainError::Invariant("connection reset".into()),
        );

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(
            w.loosen_walk,
            WalkEnd::PageReadFailed {
                walked: 1_000,
                error: "connection reset".into(),
            }
        );
        assert_eq!(w.loosen.reset_released, 1_000);
        assert_every_row_labelled(&w);
        let still_released = artifacts
            .snapshot_all()
            .into_iter()
            .filter(|a| a.quarantine_status == QuarantineStatus::Released)
            .count();
        assert_eq!(still_released, 1_000, "the releases already applied stand");
        let reason = failed_reason(outcome);
        assert!(
            reason.contains("the loosen walk stopped after 1000 rows"),
            "{reason}"
        );
        assert!(reason.contains("connection reset"), "{reason}");
    }

    /// The tighten direction's page read failing mid-walk is its own fact
    /// on the row.
    #[tokio::test]
    async fn run_pass_tighten_page_read_failure_fails_the_job() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-LOW", SeverityThreshold::Low)],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        artifacts.fail_policy_page_read_at(
            PolicyPopulation::Active,
            0,
            DomainError::Invariant("connection reset".into()),
        );

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(w.loosen_walk, WalkEnd::Exhausted);
        assert!(matches!(
            w.tighten_walk,
            WalkEnd::PageReadFailed { walked: 0, .. }
        ));
        assert_eq!(w.population(), 0);
        let reason = failed_reason(outcome);
        assert!(
            reason.contains("the tighten walk stopped after 0 rows"),
            "{reason}"
        );
        assert!(!reason.contains("loosen walk"), "{reason}");
    }

    /// A projection or exclusion load failure walks nothing: the job
    /// fails retryably, and the population gauge reads 0 rather than the
    /// previous pass's value.
    #[test]
    fn run_pass_pre_flight_failure_fails_the_job_and_zeroes_the_gauge() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        for read in [PreflightRead::Policy, PreflightRead::Exclusions] {
            let mut result = None;
            let snap = capture_metrics(|| {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let (uc, events, projections, artifacts, _lifecycle, storage) =
                        make_full_re_eval_harness();
                    let policy_id = Uuid::new_v4();
                    let repo_id = Uuid::new_v4();
                    projections.insert(sample_projection(policy_id, 4));
                    seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
                    artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                    // A previous pass left the gauge non-zero.
                    set_policy_reevaluation_population(42);
                    let err = DomainError::Invariant("projection store down".into());
                    match read {
                        PreflightRead::Policy => projections.fail_next_find_by_id(err),
                        PreflightRead::Exclusions => projections.fail_next_list_exclusions(err),
                    }
                    result = Some(pass_and_outcome(&uc, policy_id).await);
                });
            });
            let (pass, outcome) = result.expect("the pass ran");
            match pass {
                ReEvaluationPass::PreflightAborted { read: got, .. } => assert_eq!(got, read),
                other => panic!("expected PreflightAborted, got {other:?}"),
            }
            let reason = failed_reason(outcome);
            assert!(reason.contains("walked nothing"), "{reason}");
            assert!(reason.contains(read.as_str()), "{reason}");
            let gauge = snap
                .into_vec()
                .into_iter()
                .filter(|(ck, _, _, _)| {
                    ck.kind() == MetricKind::Gauge
                        && ck.key().name() == "hort_policy_reevaluation_population"
                })
                .map(|(_, _, _, v)| v)
                .next_back()
                .expect("population gauge");
            assert_eq!(gauge, DebugValue::Gauge(0.0.into()), "{read:?}");
        }
    }

    /// A missing or an archived policy is a legitimate no-op: the job
    /// completes, says the policy was absent, and is not retried.
    #[tokio::test]
    async fn run_pass_absent_policy_completes_without_retry() {
        for archived in [false, true] {
            let (uc, _events, projections, _artifacts, lifecycle, _storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            if archived {
                let mut p = sample_projection(policy_id, 4);
                p.archived = true;
                projections.insert(p);
            }
            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            assert_eq!(pass, ReEvaluationPass::PolicyAbsent);
            let summary = completed_summary(outcome);
            assert_eq!(summary["policy_absent"], true, "archived={archived}");
            assert_eq!(summary["population"], 0);
            assert!(lifecycle.committed_transitions().is_empty());
        }
    }

    /// A complete pass completes, and its `result_summary` carries every
    /// count under the one documented shape.
    #[tokio::test]
    async fn run_pass_complete_pass_carries_every_count_in_the_summary() {
        let (uc, events, projections, artifacts, _lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let (_pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let summary = completed_summary(outcome);
        assert_eq!(
            summary,
            serde_json::json!({
                "policy_id": policy_id,
                "trigger": policy_updated_trigger(policy_id),
                "policy_absent": false,
                // Two loosen rows, then the re-held candidate in the
                // tighten walk — which passes over the row the loosen walk
                // released, so it is counted once.
                "population": 3,
                "released": 1,
                "re_held": 1,
                "unchanged": 1,
                "not_judged": 0,
                "skipped": 0,
                "superseded": 0,
                "undecidable": 0,
                "loosen_population": 2,
                "reset_released": 1,
                "reset_quarantined": 0,
                "still_rejected": 1,
                "held_cross_axis": 0,
                "tighten_population": 1,
                "tighten_unchanged": 0,
                "summary_fallback_re_held": 0,
                "summary_fallback_unreadable": 0,
                "summary_fallback_truncated": 0,
                "summary_fallback_artifacts": [],
                "summary_fallback_reasons": {},
            })
        );
    }

    /// **Idempotence, at a fixed clock.** The pass reads `now` once per
    /// execution and it feeds exclusion expiry and the window decision,
    /// so "the second run changes nothing" is a statement about one
    /// instant: both runs here are handed the same `now`. Released,
    /// re-quarantined, re-held and unchanged rows all in one fixture; the
    /// second run leaves every status as the first left it and appends
    /// nothing.
    #[tokio::test]
    async fn run_pass_twice_at_one_instant_appends_nothing_the_second_time() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        let in_window = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        open_window(&artifacts, in_window);
        seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
        for findings in [
            vec![sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
            vec![sample_finding("CVE-2024-LOW", SeverityThreshold::Low)],
        ] {
            seed_active_with_findings(
                &artifacts,
                &events,
                &storage,
                repo_id,
                QuarantineStatus::Released,
                &findings,
            );
        }
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        let trigger = policy_updated_trigger(policy_id);
        let now = Utc::now();
        let statuses = || {
            let mut s: Vec<(Uuid, String)> = artifacts
                .snapshot_all()
                .into_iter()
                .map(|a| (a.id, a.quarantine_status.to_string()))
                .collect();
            s.sort();
            s
        };

        let first = walked(
            uc.run_policy_re_evaluation_pass_at(
                policy_id,
                trigger,
                now,
                hort_domain::events::system_actor(),
            )
            .await,
        );
        assert_eq!(
            (
                first.released(),
                first.re_held(),
                first.loosen.reset_quarantined
            ),
            (1, 1, 1),
            "premise: the first run transitions in every way the fixture offers"
        );
        let after_first = statuses();
        let commits_after_first = lifecycle.committed_transitions().len();

        let second = walked(
            uc.run_policy_re_evaluation_pass_at(
                policy_id,
                trigger,
                now,
                hort_domain::events::system_actor(),
            )
            .await,
        );
        assert_eq!(statuses(), after_first);
        assert_eq!(
            lifecycle.committed_transitions().len(),
            commits_after_first,
            "the second run appends no event"
        );
        assert_eq!((second.released(), second.re_held()), (0, 0));
        assert_eq!(second.not_judged().total(), 0);
    }

    /// **Over the same findings, the two directions cannot disagree about
    /// one artifact.** The loosen direction releases a row in one pass;
    /// the pass's own tighten walk passes over it, so the tighten
    /// direction's judgement of that row is the next pass's — over the
    /// same, still readable findings — and it must leave the row alone, or
    /// every other pass would release and re-hold it. This is the verdict
    /// agreement the in-pass skip rests on, pinned as a regression; it
    /// holds with or without the skip, so it is not evidence for it.
    /// (Over *different* readings the directions can disagree: a blob the
    /// tighten walk cannot read falls back to severity counts no exclusion
    /// applies to — see
    /// `run_pass_a_loosen_transition_is_not_reversed_by_a_diverging_second_reading`.)
    ///
    /// The fixture exercises each verdict input the two directions could
    /// treat differently: an exclusion clearing the only blocking finding
    /// on its CVE id, a constituent's filesystem claim the role narrowing
    /// must drop on both sides (ADR 0064 D2), and the license step — the
    /// one step only the tighten side runs — under a blocking license
    /// policy, a malformed one, and none.
    #[tokio::test]
    async fn run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk() {
        for license_policy in [
            serde_json::Value::Null,
            serde_json::json!({
                "action": "Block",
                "denied_licenses": ["GPL-3.0-only"],
                "allowed_licenses": ["MIT"],
            }),
            serde_json::json!("not-an-object"),
        ] {
            let repo_id = Uuid::new_v4();
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_constituent_re_eval_harness(repo_id);
            let policy_id = Uuid::new_v4();
            let mut p = sample_projection(policy_id, 4);
            p.severity_threshold = SeverityThreshold::High;
            p.license_policy = license_policy.clone();
            projections.insert(p);
            projections.insert_exclusion(ExclusionProjection {
                exclusion_id: Uuid::new_v4(),
                policy_id,
                cve_id: "CVE-2024-EXCLUDED".into(),
                package_pattern: None,
                scope: PolicyScope::Global,
                reason: "not reachable".into(),
                added_by_actor_id: None,
                expires_at: None,
            });
            let id = seed_rejected_with_findings(
                &artifacts,
                &events,
                &storage,
                repo_id,
                &[
                    sample_bytes_finding("CVE-2024-EXCLUDED", SeverityThreshold::Critical),
                    sample_filesystem_finding("CVE-2024-LAYER", SeverityThreshold::Critical),
                ],
            );
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
            let trigger = policy_updated_trigger(policy_id);
            let now = Utc::now();

            let first = walked(
                uc.run_policy_re_evaluation_pass_at(
                    policy_id,
                    trigger,
                    now,
                    hort_domain::events::system_actor(),
                )
                .await,
            );
            assert_eq!(first.released(), 1, "{license_policy}: {first:?}");
            assert_eq!(
                first.tighten.population, 0,
                "{license_policy}: the pass that released it does not judge it again"
            );
            assert_eq!(first.re_held(), 0, "{license_policy}: {first:?}");
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Released,
                "{license_policy}"
            );
            let commits = lifecycle.committed_transitions().len();

            let second = walked(
                uc.run_policy_re_evaluation_pass_at(
                    policy_id,
                    trigger,
                    now,
                    hort_domain::events::system_actor(),
                )
                .await,
            );
            // The tighten direction's own judgement of the released row,
            // over the findings the release was decided on.
            assert_eq!(
                (second.tighten.population, second.tighten.unchanged),
                (1, 1),
                "{license_policy}: {second:?}"
            );
            assert_eq!((second.released(), second.re_held()), (0, 0));
            assert_eq!(lifecycle.committed_transitions().len(), commits);
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Released,
                "{license_policy}"
            );
        }
    }

    /// The pass-end metrics a captured pass emitted:
    /// `hort_policy_reevaluation_artifacts_total` by `result`, and the last
    /// value `hort_policy_reevaluation_population` was set to.
    fn pass_end_metrics(
        snap: metrics_util::debugging::Snapshot,
    ) -> (HashMap<String, u64>, Option<f64>) {
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        let mut by_result: HashMap<String, u64> = HashMap::new();
        let mut gauge = None;
        for (ck, _, _, value) in snap.into_vec() {
            match (ck.kind(), ck.key().name(), value) {
                (
                    MetricKind::Counter,
                    "hort_policy_reevaluation_artifacts_total",
                    DebugValue::Counter(n),
                ) => {
                    let result = ck
                        .key()
                        .labels()
                        .find(|l| l.key() == "result")
                        .map(|l| l.value().to_string())
                        .unwrap_or_default();
                    *by_result.entry(result).or_default() += n;
                }
                (
                    MetricKind::Gauge,
                    "hort_policy_reevaluation_population",
                    DebugValue::Gauge(v),
                ) => {
                    gauge = Some(v.into_inner());
                }
                _ => {}
            }
        }
        (by_result, gauge)
    }

    /// `not_judged` is a `result` value of its own, and the four values
    /// sum to the population gauge for the pass.
    #[test]
    fn run_pass_not_judged_metric_closes_the_population_identity() {
        use crate::metrics::capture_metrics;

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_full_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                projections.insert(sample_projection(policy_id, 4));
                seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
                let no_scan = rejected_artifact_for_repo(repo_id, "no-scan");
                let no_scan_id = no_scan.id;
                artifacts.insert(no_scan);
                events.seed_stream(
                    StreamId::artifact(no_scan_id),
                    vec![
                        persisted_artifact_ingested(no_scan_id, 0),
                        persisted_artifact_rejected(no_scan_id, RejectionReason::Scanner, 1),
                    ],
                );
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
                uc.run_policy_re_evaluation_pass(
                    policy_id,
                    policy_updated_trigger(policy_id),
                    hort_domain::events::system_actor(),
                )
                .await;
            });
        });
        let (by_result, gauge) = pass_end_metrics(snap);
        assert_eq!(
            by_result.get("not_judged").copied(),
            Some(1),
            "{by_result:?}"
        );
        assert_eq!(
            by_result.get("unchanged").copied(),
            Some(1),
            "{by_result:?}"
        );
        assert_eq!(
            gauge,
            Some(by_result.values().sum::<u64>() as f64),
            "{by_result:?}"
        );
    }

    // =====================================================================
    // A stale page row never justifies a decision its stream contradicts.
    // =====================================================================
    //
    // Both walks pair a row from a page read earlier with a stream read
    // now. A condemnation — or a waive lifting one — that commits in
    // between is in the stream and in the version the pairing fixes, but
    // not in the row, and the append does not conflict.
    //
    // The race is produced at the seam itself, not by the scheduler: the
    // artifact repository's page-read hook runs after the page is cut and
    // before the walk pairs any of its rows, and commits the foreign
    // transition there as the adapter would — the row and its events
    // together, the events through the production validator.

    /// Commit one foreign transition on `artifact_id` from inside the
    /// page-read hook: `transition` moves the stored row through the
    /// domain and returns the events it produced, which are validated as
    /// the event store would validate them and published onto the stream
    /// the walk is about to pair, at its current tail.
    fn commit_foreign(
        rows: &mut HashMap<Uuid, Artifact>,
        events: &MockEventStore,
        artifact_id: Uuid,
        transition: impl FnOnce(&mut Artifact) -> Vec<DomainEvent>,
    ) {
        use crate::use_cases::test_support::{validate_batch_for_append, PairedEventStore};
        let row = rows.get_mut(&artifact_id).expect("the row is stored");
        let produced = transition(row);
        let stream_id = StreamId::artifact(artifact_id);
        let batch = AppendEvents {
            expected_version: events.current_expected_version(&stream_id),
            stream_id,
            events: produced.into_iter().map(EventToAppend::new).collect(),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: api_actor(),
        };
        validate_batch_for_append(&batch).expect("a foreign write a producer could make");
        events.publish_committed(&batch);
    }

    /// A curator's block, through the domain's own transition.
    fn block_by_curator(curator_id: Uuid) -> impl FnOnce(&mut Artifact) -> Vec<DomainEvent> {
        move |row| {
            vec![DomainEvent::ArtifactRejected(
                row.block_by_curator(curator_id, "curator block".into())
                    .expect("a curator may block an active artifact"),
            )]
        }
    }

    fn rejections(events: &MockEventStore, artifact_id: Uuid) -> Vec<RejectionReason> {
        events
            .seeded_stream(&StreamId::artifact(artifact_id))
            .iter()
            .filter_map(|e| match &e.event {
                DomainEvent::ArtifactRejected(r) => Some(r.rejected_by.clone()),
                _ => None,
            })
            .collect()
    }

    fn re_evaluations(events: &MockEventStore, artifact_id: Uuid) -> usize {
        events
            .seeded_stream(&StreamId::artifact(artifact_id))
            .iter()
            .filter(|e| matches!(e.event, DomainEvent::ArtifactReEvaluated(_)))
            .count()
    }

    /// **The tighten walk takes a curator's block under its row and
    /// appends no second `ArtifactRejected`.** Two rows fail the tightened
    /// policy on the same page; a curator blocks one of them between the
    /// page read and the pairing. The blocked row is refused — its stream
    /// keeps exactly the curator's rejection, which stays the latest reason
    /// the curator's worklist shows, and the projection keeps the status
    /// the block set — and is owed: `skipped`, the job fails retryably
    /// naming it. The other row, which nothing touched, is re-held in the
    /// same pass, so a refusal that fired on every row fails this test as
    /// surely as one that fired on none.
    ///
    /// The lifecycle double checks every commit's version, and the blocked
    /// row's re-hold would have passed that check: the version the pairing
    /// read already contains the block.
    #[tokio::test]
    async fn tighten_appends_no_second_rejection_over_a_curator_block_under_its_row() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let critical = vec![sample_finding("CVE-2024-3094", SeverityThreshold::Critical)];
        let blocked = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Quarantined,
            &critical,
        );
        let ordinary = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &critical,
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        let curator_id = Uuid::new_v4();
        let foreign = events.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = fired.clone();
        artifacts.on_policy_page_read(Box::new(move |population, call, rows| {
            if population != PolicyPopulation::Active || call != 0 {
                return;
            }
            assert_eq!(
                rows[&blocked].quarantine_status,
                QuarantineStatus::Quarantined,
                "premise: the page was cut with the row uncondemned"
            );
            commit_foreign(rows, &foreign, blocked, block_by_curator(curator_id));
            hook_fired.store(true, std::sync::atomic::Ordering::SeqCst);
        }));

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "premise: the block landed between the page read and the pairing"
        );
        assert_eq!(w.tighten.population, 2, "premise: both rows were paged");

        // The blocked row: one rejection on its stream, the curator's.
        assert_eq!(
            rejections(&events, blocked),
            vec![RejectionReason::Curator { curator_id }],
            "no second ArtifactRejected over the curator's block"
        );
        assert_eq!(re_evaluations(&events, blocked), 0);
        assert_eq!(
            scan_history::last_rejection_reason(
                &events.seeded_stream(&StreamId::artifact(blocked))
            ),
            Some(RejectionReason::Curator { curator_id }),
            "the stream's latest reason — the curator's worklist — is still the block"
        );
        assert_eq!(
            artifacts.get(blocked).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "the projection carries the curator's block"
        );

        // The ordinary row: re-held by the same pass.
        assert_eq!(
            rejections(&events, ordinary),
            vec![RejectionReason::ScanPolicyRetroactive]
        );
        assert_eq!(
            artifacts.get(ordinary).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
        assert_eq!(
            lifecycle
                .committed_transitions()
                .iter()
                .map(|(a, _, _)| a.id)
                .collect::<Vec<_>>(),
            vec![ordinary],
            "exactly one commit, the ordinary row's"
        );

        assert_eq!(w.tighten.re_held, 1, "{:?}", w.tighten);
        assert_eq!(w.tighten.not_judged.skipped, 1, "{:?}", w.tighten);
        assert_eq!(w.skipped_ids, vec![blocked]);
        let reason = failed_reason(outcome);
        assert!(reason.contains(&blocked.to_string()), "{reason}");
        assert_every_row_labelled(&w);
    }

    /// Same seam, a corruption tombstone under a `Released` row: the
    /// condemnation the curator's waive cannot reach. Refused alike.
    #[tokio::test]
    async fn tighten_appends_no_second_rejection_over_a_tombstone_under_its_row() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let critical = vec![sample_finding("CVE-2024-3094", SeverityThreshold::Critical)];
        let tombstoned = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &critical,
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        let foreign = events.clone();
        artifacts.on_policy_page_read(Box::new(move |population, call, rows| {
            if population == PolicyPopulation::Active && call == 0 {
                commit_foreign(rows, &foreign, tombstoned, |row| {
                    let other: ContentHash = "0".repeat(64).parse().unwrap();
                    row.tombstone_from_corruption(other, Utc::now())
                        .expect("a released artifact can be tombstoned")
                });
            }
        }));

        let (pass, _outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(
            rejections(&events, tombstoned),
            vec![RejectionReason::Corruption]
        );
        assert_eq!(re_evaluations(&events, tombstoned), 0);
        assert!(lifecycle.committed_transitions().is_empty());
        assert_eq!(w.tighten.not_judged.skipped, 1, "{:?}", w.tighten);
    }

    /// **The loosen walk takes a curator's waive under its row and does
    /// not judge the stale `Rejected` row.** Two scan-rejected rows pass
    /// the loosened policy; a curator waives one of them between the page
    /// read and the pairing, releasing it. The waived row is refused: no
    /// re-evaluation is appended, the artifact stays `Released` — never
    /// pulled back into the hold over a waive the pass did not see — and
    /// it is owed rather than counted as judged. The other row is released
    /// by the same pass, so a refusal on every row fails this test too.
    ///
    /// What the refusal adds in this direction is the label and the job's
    /// outcome, and the test pins exactly that: the stream behind the
    /// stale row has nothing in force, and a scan re-judgement of an empty
    /// set is ineligible on its own, so without the refusal the row is
    /// counted `held_cross_axis` — judged, by a pass that never judged
    /// it — and the job completes green.
    #[tokio::test]
    async fn loosen_does_not_judge_a_row_a_curator_waive_released_under_its_page() {
        use hort_domain::entities::artifact::ReleaseAuthorization;
        use hort_domain::entities::condemnations::CondemnationsInForce;
        use hort_domain::events::ReleaseReason;

        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let waived = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        // In-window, so judging the stale row would return it to the hold.
        open_window(&artifacts, waived);
        let ordinary = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        let foreign = events.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = fired.clone();
        artifacts.on_policy_page_read(Box::new(move |population, call, rows| {
            if population != PolicyPopulation::Rejected || call != 0 {
                return;
            }
            assert_eq!(
                rows[&waived].quarantine_status,
                QuarantineStatus::Rejected,
                "premise: the page was cut with the row condemned"
            );
            let stream = foreign.seeded_stream(&StreamId::artifact(waived));
            let condemnations = CondemnationsInForce::from_events(stream.iter().map(|e| &e.event));
            commit_foreign(rows, &foreign, waived, |row| {
                let mut released = row
                    .release(
                        ReleaseReason::Curator,
                        ReleaseAuthorization::CuratorWaiver,
                        ProvenanceClearance::NotRequired,
                        &condemnations,
                    )
                    .expect("a curator may waive a scan rejection");
                released.released_by_user_id = Some(Uuid::new_v4());
                released.justification = Some("reviewed upstream".into());
                vec![DomainEvent::ArtifactReleased(released)]
            });
            hook_fired.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "premise: the waive landed between the page read and the pairing"
        );
        assert_eq!(w.loosen.population, 2, "premise: both rows were paged");

        // The waived row: the waive is the stream's last word.
        assert_eq!(
            events.seeded_stream(&StreamId::artifact(waived)).len(),
            4,
            "the three seeded events and the waive, nothing after it"
        );
        assert!(matches!(
            events
                .seeded_stream(&StreamId::artifact(waived))
                .last()
                .map(|e| &e.event),
            Some(DomainEvent::ArtifactReleased(r)) if r.released_by == ReleaseReason::Curator
        ));
        assert_eq!(re_evaluations(&events, waived), 0);
        assert_eq!(
            artifacts.get(waived).unwrap().quarantine_status,
            QuarantineStatus::Released,
            "not pulled back into the hold"
        );

        // The ordinary row: released by the same pass.
        assert_eq!(re_evaluations(&events, ordinary), 1);
        assert_eq!(
            artifacts.get(ordinary).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        assert_eq!(
            lifecycle
                .committed_transitions()
                .iter()
                .map(|(a, _, _)| a.id)
                .collect::<Vec<_>>(),
            vec![ordinary]
        );

        assert_eq!(w.loosen.reset_released, 1, "{:?}", w.loosen);
        assert_eq!(
            w.loosen.held_cross_axis, 0,
            "a stale row is not a judged one: {:?}",
            w.loosen
        );
        assert_eq!(w.loosen.not_judged.skipped, 1, "{:?}", w.loosen);
        assert_eq!(w.skipped_ids, vec![waived]);
        let reason = failed_reason(outcome);
        assert!(reason.contains(&waived.to_string()), "{reason}");
        assert_every_row_labelled(&w);
    }

    /// **A legacy corruption tombstone is paired and held cross-axis, not
    /// skipped.** Its stream carries the scrub's `ArtifactCorrupted` with no
    /// `ArtifactRejected` companion. The fold reads the corruption axis off
    /// that event, so the row paged as condemned **pairs** — the
    /// `RowExpectation::Condemned` it was paged under is satisfied — and the
    /// re-judgement is refused as ineligible before any scan verdict is
    /// read: labelled `held_cross_axis`, nothing appended, the artifact
    /// still `Rejected`, and the job completes. A fold blind to the event
    /// found nothing in force, refused the pairing, and reported the row
    /// among the `skipped` ids on every pass.
    #[tokio::test]
    async fn loosen_pairs_a_legacy_corruption_tombstone_and_holds_it_cross_axis() {
        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let tombstoned = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 0);
        let stream_id = StreamId::artifact(tombstoned);
        let mut corrupted = persisted_scan_completed(tombstoned, 0, 2);
        corrupted.event = DomainEvent::ArtifactCorrupted(hort_domain::events::ArtifactCorrupted {
            artifact_id: tombstoned,
            computed_hash: format!("{:064x}", 0xC0_22u32).parse().unwrap(),
            expected_hash: format!("{:064x}", 0xA1u32).parse().unwrap(),
            detected_at: Utc::now(),
        });
        events.seed_stream(
            stream_id.clone(),
            vec![
                persisted_scan_completed(tombstoned, 0, 0),
                persisted_policy_evaluated(tombstoned, hort_domain::events::PolicyResult::Pass, 1),
                corrupted,
            ],
        );
        let before = events.seeded_stream(&stream_id).len();
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);

        assert_eq!(w.loosen.population, 1, "premise: the row was paged");
        assert_eq!(w.loosen.held_cross_axis, 1, "{:?}", w.loosen);
        assert_eq!(w.loosen.not_judged.skipped, 0, "{:?}", w.loosen);
        assert!(w.skipped_ids.is_empty(), "{:?}", w.skipped_ids);
        assert_every_row_labelled(&w);
        let summary = completed_summary(outcome);
        assert_eq!(summary["held_cross_axis"], 1, "{summary}");

        assert!(lifecycle.committed_transitions().is_empty());
        assert_eq!(events.seeded_stream(&stream_id).len(), before);
        assert_eq!(
            artifacts.get(tombstoned).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
    }

    /// The race heals on retry: the next pass pages the row as it now is.
    /// After the curator's block, the tighten population no longer holds
    /// the row and the loosen walk pairs it as the coherent `Rejected` row
    /// it is — held, because a curator's block is not scan-clearable — and
    /// the job completes.
    #[tokio::test]
    async fn the_next_pass_over_a_refused_stale_row_completes() {
        let (uc, events, projections, artifacts, _lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let critical = vec![sample_finding("CVE-2024-3094", SeverityThreshold::Critical)];
        let blocked = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Quarantined,
            &critical,
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        let curator_id = Uuid::new_v4();
        let foreign = events.clone();
        let mut once = Some(block_by_curator(curator_id));
        artifacts.on_policy_page_read(Box::new(move |population, _call, rows| {
            if population == PolicyPopulation::Active {
                if let Some(block) = once.take() {
                    commit_foreign(rows, &foreign, blocked, block);
                }
            }
        }));

        let (_, first) = pass_and_outcome(&uc, policy_id).await;
        assert!(failed_reason(first).contains(&blocked.to_string()));

        let (pass, second) = pass_and_outcome(&uc, policy_id).await;
        let w = walked(pass);
        assert_eq!(w.tighten.population, 0, "{:?}", w.tighten);
        assert_eq!(w.loosen.held_cross_axis, 1, "{:?}", w.loosen);
        assert!(
            matches!(second, TaskOutcome::Completed { .. }),
            "{second:?}"
        );
        assert_eq!(
            rejections(&events, blocked),
            vec![RejectionReason::Curator { curator_id }]
        );
    }

    /// **A historically incoherent row is refused on every pass**, not
    /// once: a `Released` row over a corruption tombstone a curator's waive
    /// was never entitled to lift — the stream a waive that read only the
    /// latest rejection reason could leave. Nothing about the row changes
    /// between passes, so each pass skips it and fails naming it; the
    /// attempt budget is what ends that (see the dispatcher's test of the
    /// same row).
    #[tokio::test]
    async fn a_historically_incoherent_row_is_refused_on_every_pass() {
        use hort_domain::events::ReleaseReason;

        let (uc, events, projections, artifacts, lifecycle, storage) =
            make_versioned_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        let critical = vec![sample_finding("CVE-2024-3094", SeverityThreshold::Critical)];
        let incoherent = seed_active_with_findings(
            &artifacts,
            &events,
            &storage,
            repo_id,
            QuarantineStatus::Released,
            &critical,
        );
        let stream_id = StreamId::artifact(incoherent);
        let mut stream = events.seeded_stream(&stream_id);
        stream.push(persisted_artifact_rejected(
            incoherent,
            RejectionReason::Corruption,
            1,
        ));
        stream.push(persisted_artifact_rejected(
            incoherent,
            RejectionReason::Provenance,
            2,
        ));
        stream.push(crate::use_cases::test_support::persisted_artifact_released(
            incoherent,
            ReleaseReason::Curator,
            3,
        ));
        for e in &stream {
            e.event
                .validate_for_storage()
                .expect("premise: writable events");
        }
        events.seed_stream(stream_id.clone(), stream);
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

        for attempt in 1..=3 {
            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            let w = walked(pass);
            assert_eq!(w.tighten.not_judged.skipped, 1, "attempt {attempt}");
            assert!(
                failed_reason(outcome).contains(&incoherent.to_string()),
                "attempt {attempt}"
            );
        }
        assert!(lifecycle.committed_transitions().is_empty());
        assert_eq!(
            rejections(&events, incoherent),
            vec![RejectionReason::Corruption, RejectionReason::Provenance]
        );
    }

    // =====================================================================
    // A lost version race is re-paired once and judged, never labelled
    // from the conflict alone.
    // =====================================================================

    /// A storage port that runs one armed action at the next blob read.
    /// Every per-row body reads the findings blob after its pairing and
    /// before its commit, so the action lands exactly in the window a lost
    /// version race needs — another writer appending to the stream the
    /// pass has already paired.
    struct RaceAtNextBlobRead {
        inner: Arc<crate::use_cases::test_support::MockStoragePort>,
        action: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl RaceAtNextBlobRead {
        fn arm(&self, action: impl FnOnce() + Send + 'static) {
            *self.action.lock().unwrap() = Some(Box::new(action));
        }

        fn fired(&self) -> bool {
            self.action.lock().unwrap().is_none()
        }
    }

    impl StoragePort for RaceAtNextBlobRead {
        fn put(
            &self,
            stream: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<hort_domain::ports::storage::PutResult>>
        {
            self.inner.put(stream)
        }
        fn get(
            &self,
            hash: &ContentHash,
        ) -> BoxFuture<
            '_,
            hort_domain::error::DomainResult<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        > {
            if let Some(action) = self.action.lock().unwrap().take() {
                action();
            }
            self.inner.get(hash)
        }
        fn get_range(
            &self,
            hash: &ContentHash,
            range: hort_domain::types::ByteRange,
        ) -> BoxFuture<
            '_,
            hort_domain::error::DomainResult<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        > {
            self.inner.get_range(hash, range)
        }
        fn exists(
            &self,
            hash: &ContentHash,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<bool>> {
            self.inner.exists(hash)
        }
        fn size_of(
            &self,
            hash: &ContentHash,
        ) -> BoxFuture<'_, hort_domain::error::DomainResult<u64>> {
            self.inner.size_of(hash)
        }
    }

    type RacingHarness = (
        PolicyUseCase,
        Arc<MockEventStore>,
        Arc<MockPolicyProjections>,
        Arc<crate::use_cases::test_support::MockArtifactRepository>,
        Arc<crate::use_cases::test_support::MockArtifactLifecycle>,
        Arc<crate::use_cases::test_support::MockStoragePort>,
        Arc<RaceAtNextBlobRead>,
    );

    /// [`make_full_re_eval_harness`] with the lifecycle double checking
    /// every append's expected version against the paired store — so a
    /// conflict is the real thing, caused by a real append — and with the
    /// blob reads going through [`RaceAtNextBlobRead`].
    fn make_racing_re_eval_harness() -> RacingHarness {
        use crate::use_cases::repository_access::RbacAccess;
        let events = Arc::new(MockEventStore::new());
        let projections = Arc::new(MockPolicyProjections::new());
        let artifacts = Arc::new(crate::use_cases::test_support::MockArtifactRepository::new());
        let lifecycle = Arc::new(
            crate::use_cases::test_support::MockArtifactLifecycle::new(
                artifacts.clone(),
                events.clone(),
            )
            .with_optimistic_concurrency(),
        );
        let storage = Arc::new(crate::use_cases::test_support::MockStoragePort::new());
        let race = Arc::new(RaceAtNextBlobRead {
            inner: storage.clone(),
            action: Mutex::new(None),
        });
        let uc = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events.clone()),
            projections.clone(),
            artifacts.clone(),
            lifecycle.clone(),
            race.clone(),
            Arc::new(RepositoryAccessUseCase::new(
                Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
                RbacAccess::Disabled,
                true,
            )),
            Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new()),
            Arc::new(crate::use_cases::test_support::MockJobsRepository::default()),
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        (uc, events, projections, artifacts, lifecycle, storage, race)
    }

    /// Append `event` to the artifact's stream as another writer would —
    /// through the paired store, so the pass's next commit against an older
    /// version loses.
    fn foreign_append(events: &MockEventStore, artifact_id: Uuid, event: DomainEvent) {
        crate::use_cases::test_support::PairedEventStore::publish_committed(
            events,
            &AppendEvents {
                stream_id: StreamId::artifact(artifact_id),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend::new(event)],
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: hort_domain::events::system_actor(),
            },
        );
    }

    /// An append that judges nothing: a promotion request, which any caller
    /// with write access to the source repository can make at any time.
    fn promotion_requested(artifact_id: Uuid) -> DomainEvent {
        DomainEvent::PromotionRequested(hort_domain::events::PromotionRequested {
            artifact_id,
            source_repository_id: Uuid::new_v4(),
            target_repository_id: Uuid::new_v4(),
        })
    }

    /// The loosen release fixture of
    /// [`run_pass_loosen_releases_clean_artifact`]: one scan-rejected
    /// artifact whose only Critical finding a fresh exclusion clears, so
    /// the pass derives a release — and reads the findings blob to do it.
    fn seed_loosen_release_through_a_blob(
        projections: &MockPolicyProjections,
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        policy_id: Uuid,
    ) -> Uuid {
        let repo_id = Uuid::new_v4();
        let mut p = sample_projection(policy_id, 4);
        p.severity_threshold = SeverityThreshold::Low;
        projections.insert(p);
        projections.insert_exclusion(ExclusionProjection {
            exclusion_id: Uuid::new_v4(),
            policy_id,
            cve_id: "CVE-2024-3094".into(),
            package_pattern: None,
            scope: PolicyScope::Global,
            reason: "cleared".into(),
            added_by_actor_id: None,
            expires_at: None,
        });
        let id = seed_rejected_with_scan(artifacts, events, storage, repo_id, 1);
        artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
        artifacts.seed_active_for_policy(policy_id, vec![]);
        id
    }

    /// One `Released` artifact carrying a Critical finding against the
    /// default High threshold: the tighten direction owes it a re-hold.
    fn seed_tighten_re_hold(
        projections: &MockPolicyProjections,
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        policy_id: Uuid,
    ) -> Uuid {
        let repo_id = Uuid::new_v4();
        projections.insert(sample_projection(policy_id, 4));
        let id = seed_active_with_findings(
            artifacts,
            events,
            storage,
            repo_id,
            QuarantineStatus::Released,
            &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
        );
        artifacts.seed_rejected_for_policy(policy_id, vec![]);
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        id
    }

    /// **An artifact that fails the tightened policy does not keep serving
    /// behind a completed job.** Between the pairing and the re-hold,
    /// another caller requests promotion of the released artifact; the
    /// re-hold loses its version race. Nobody judged the row — so the pass
    /// re-pairs it, finds it still `Released`, derives the verdict again
    /// from the fresh stream and re-holds it. The status is asserted, not
    /// only the outcome: a label inferred from the conflict completed this
    /// job with the artifact still `Released`.
    #[tokio::test]
    async fn run_pass_tighten_a_race_lost_to_an_append_that_judges_nothing_still_re_holds() {
        let (uc, events, projections, artifacts, lifecycle, storage, race) =
            make_racing_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id);
        let writer = events.clone();
        race.arm(move || foreign_append(&writer, id, promotion_requested(id)));

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

        assert!(race.fired(), "the other writer appended inside the window");
        let w = walked(pass);
        assert_eq!(
            w.tighten,
            TightenTallies {
                population: 1,
                re_held: 1,
                summary_fallback: SummaryFallbackTallies::default(),
                unchanged: 0,
                not_judged: NotJudgedTallies::default(),
            }
        );
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Rejected,
            "the artifact failing the tightened policy no longer serves"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        let summary = completed_summary(outcome);
        assert_eq!(summary["re_held"], 1);
        assert_eq!(summary["superseded"], 0);
        // The re-hold landed after the other writer's append, on the
        // version the re-pair read.
        let stream = events.seeded_stream(&StreamId::artifact(id));
        assert!(matches!(
            stream[stream.len() - 3].event,
            DomainEvent::PromotionRequested(_)
        ));
        assert!(matches!(
            stream.last().unwrap().event,
            DomainEvent::ArtifactRejected(_)
        ));
    }

    /// The loosen twin: the release loses its race to an append that
    /// judges nothing, the re-pair finds the row still `Rejected`, and the
    /// same derivation over the fresh stream releases it.
    #[tokio::test]
    async fn run_pass_loosen_a_race_lost_to_an_append_that_judges_nothing_still_releases() {
        let (uc, events, projections, artifacts, lifecycle, storage, race) =
            make_racing_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_loosen_release_through_a_blob(
            &projections,
            &artifacts,
            &events,
            &storage,
            policy_id,
        );
        // Page the tighten walk over the same repository, so the release
        // the re-pair commits lands in a population the pass walks next.
        let repo_id = artifacts.get(id).unwrap().repository_id;
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        let writer = events.clone();
        race.arm(move || foreign_append(&writer, id, promotion_requested(id)));

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

        assert!(race.fired(), "the other writer appended inside the window");
        let w = walked(pass);
        assert_eq!(w.loosen.reset_released, 1, "{:?}", w.loosen);
        assert_eq!(w.not_judged(), NotJudgedTallies::default());
        // A release committed after a re-pair is a committed transition
        // like any other: the tighten walk passes over it.
        assert_eq!(w.tighten.population, 0, "{:?}", w.tighten);
        assert_eq!(w.population(), 1);
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        assert_eq!(completed_summary(outcome)["released"], 1);
    }

    /// **`superseded` is a re-read's measurement.** The race is lost to a
    /// writer that did judge the row — the tighten row re-held by someone
    /// else, the loosen row soft-deleted — and the re-pair sees it outside
    /// the population. The pass appends nothing and the job completes.
    #[tokio::test]
    async fn run_pass_a_race_lost_to_a_writer_that_moved_the_row_out_is_superseded() {
        for loosen in [true, false] {
            let (uc, events, projections, artifacts, lifecycle, storage, race) =
                make_racing_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let id = if loosen {
                seed_loosen_release_through_a_blob(
                    &projections,
                    &artifacts,
                    &events,
                    &storage,
                    policy_id,
                )
            } else {
                seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id)
            };
            let (writer, rows) = (events.clone(), artifacts.clone());
            race.arm(move || {
                let mut row = rows.get(id).unwrap();
                let event = if loosen {
                    DomainEvent::ArtifactDeleted(row.delete(Utc::now()).unwrap())
                } else {
                    row.quarantine_status = QuarantineStatus::Rejected;
                    persisted_artifact_rejected(
                        id,
                        RejectionReason::Curator {
                            curator_id: Uuid::new_v4(),
                        },
                        0,
                    )
                    .event
                };
                foreign_append(&writer, id, event);
                rows.insert(row);
            });

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

            assert!(race.fired(), "loosen={loosen}");
            let w = walked(pass);
            assert_eq!(
                w.not_judged(),
                NotJudgedTallies {
                    skipped: 0,
                    superseded: 1,
                    undecidable: 0,
                },
                "loosen={loosen}"
            );
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "loosen={loosen}"
            );
            let row = artifacts.get(id).unwrap();
            if loosen {
                assert!(row.deleted_at.is_some());
                assert_eq!(row.quarantine_status, QuarantineStatus::Rejected);
            } else {
                assert_eq!(row.quarantine_status, QuarantineStatus::Rejected);
            }
            assert_eq!(
                completed_summary(outcome)["superseded"],
                1,
                "loosen={loosen}"
            );
        }
    }

    /// A re-read that finds no live row — the adapter's answer for a row
    /// soft-deleted since — is the row leaving the population too.
    #[tokio::test]
    async fn run_pass_a_re_read_that_finds_no_live_row_is_superseded() {
        for loosen in [true, false] {
            let (uc, events, projections, artifacts, lifecycle, storage, race) =
                make_racing_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let id = if loosen {
                seed_loosen_release_through_a_blob(
                    &projections,
                    &artifacts,
                    &events,
                    &storage,
                    policy_id,
                )
            } else {
                seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id)
            };
            let writer = events.clone();
            race.arm(move || foreign_append(&writer, id, promotion_requested(id)));
            artifacts.fail_next_find_by_id(DomainError::NotFound {
                entity: "Artifact",
                id: id.to_string(),
            });

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

            let w = walked(pass);
            assert_eq!(w.not_judged().superseded, 1, "loosen={loosen}: {w:?}");
            assert_eq!(w.not_judged().skipped, 0, "loosen={loosen}");
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "loosen={loosen}"
            );
            assert!(
                matches!(outcome, TaskOutcome::Completed { .. }),
                "loosen={loosen}: {outcome:?}"
            );
        }
    }

    /// A re-read that fails says nothing about the row, which is still
    /// owed: `skipped`, the job fails retryably, the status stands.
    #[tokio::test]
    async fn run_pass_a_failed_re_read_after_a_lost_race_is_owed() {
        for loosen in [true, false] {
            let (uc, events, projections, artifacts, lifecycle, storage, race) =
                make_racing_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let (id, status) = if loosen {
                let id = seed_loosen_release_through_a_blob(
                    &projections,
                    &artifacts,
                    &events,
                    &storage,
                    policy_id,
                );
                (id, QuarantineStatus::Rejected)
            } else {
                let id =
                    seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id);
                (id, QuarantineStatus::Released)
            };
            let writer = events.clone();
            race.arm(move || foreign_append(&writer, id, promotion_requested(id)));
            artifacts.fail_next_find_by_id(DomainError::Invariant("artifact store down".into()));

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

            let w = walked(pass);
            assert_eq!(w.not_judged().skipped, 1, "loosen={loosen}: {w:?}");
            assert_eq!(w.skipped_ids, vec![id], "loosen={loosen}");
            assert_eq!(artifacts.get(id).unwrap().quarantine_status, status);
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "loosen={loosen}"
            );
            let reason = failed_reason(outcome);
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
    }

    /// **One re-pair, never a loop.** A row whose commit loses its race on
    /// the re-paired attempt too is `skipped`: still owed, the status
    /// unchanged — in the tighten direction an artifact that fails the
    /// policy and still serves, which is why the job must fail rather than
    /// complete. Exactly two commits are attempted.
    #[tokio::test]
    async fn run_pass_a_second_lost_race_is_owed_and_ends_the_attempts() {
        for loosen in [true, false] {
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let (id, status) = if loosen {
                let id = seed_loosen_release_through_a_blob(
                    &projections,
                    &artifacts,
                    &events,
                    &storage,
                    policy_id,
                );
                (id, QuarantineStatus::Rejected)
            } else {
                let id =
                    seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id);
                (id, QuarantineStatus::Released)
            };
            let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = attempts.clone();
            lifecycle.fail_commits_carrying(
                move |c| {
                    if c.artifact.id == id {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    c.artifact.id == id
                },
                DomainError::Conflict("a concurrent writer appended first".into()),
            );

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

            let w = walked(pass);
            assert_eq!(
                w.not_judged(),
                NotJudgedTallies {
                    skipped: 1,
                    superseded: 0,
                    undecidable: 0,
                },
                "loosen={loosen}"
            );
            assert_eq!(
                attempts.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "the first commit and one after the re-pair; loosen={loosen}"
            );
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                status,
                "loosen={loosen}"
            );
            let reason = failed_reason(outcome);
            assert!(
                reason.contains("1 artifact could not be judged and is still owed a verdict"),
                "{reason}"
            );
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
    }

    /// **A loosen commit that fails for a reason other than a lost race
    /// leaves the row owed** — an event-store outage is not another
    /// writer's judgement, and the row stays `Rejected`.
    #[tokio::test]
    async fn run_pass_a_loosen_commit_failure_other_than_a_conflict_is_owed() {
        let (uc, events, projections, artifacts, lifecycle, storage) = make_full_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_loosen_release_through_a_blob(
            &projections,
            &artifacts,
            &events,
            &storage,
            policy_id,
        );
        lifecycle.fail_commits_carrying(
            move |c| c.artifact.id == id,
            DomainError::Invariant("event store down".into()),
        );

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

        let w = walked(pass);
        assert_eq!(
            w.loosen.not_judged,
            NotJudgedTallies {
                skipped: 1,
                superseded: 0,
                undecidable: 0,
            }
        );
        assert_eq!(w.skipped_ids, vec![id]);
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Rejected
        );
        let reason = failed_reason(outcome);
        assert!(reason.contains(&id.to_string()), "{reason}");
    }

    /// The population each direction re-reads a row against is the status
    /// set its page read admits, live rows only.
    #[test]
    fn direction_admits_exactly_its_page_reads_statuses_and_only_live_rows() {
        for status in [
            QuarantineStatus::None,
            QuarantineStatus::Quarantined,
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            QuarantineStatus::ScanIndeterminate,
        ] {
            let mut row = crate::use_cases::test_support::sample_artifact(status);
            assert_eq!(
                Direction::Loosen.admits(&row),
                status == QuarantineStatus::Rejected,
                "{status:?}"
            );
            assert_eq!(
                Direction::Tighten.admits(&row),
                matches!(
                    status,
                    QuarantineStatus::Released | QuarantineStatus::Quarantined
                ),
                "{status:?}"
            );
            row.deleted_at = Some(Utc::now());
            assert!(!Direction::Loosen.admits(&row), "{status:?}");
            assert!(!Direction::Tighten.admits(&row), "{status:?}");
        }
    }

    // =====================================================================
    // The gauge on an absent policy, and the skipped-id cap through a pass.
    // =====================================================================

    /// A pass over a missing or archived policy walks nothing, so the
    /// population gauge reads 0 rather than the previous pass's value — a
    /// stale gauge reads as a population this pass covered.
    #[test]
    fn run_pass_absent_policy_zeroes_the_population_gauge() {
        use crate::metrics::capture_metrics;
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;

        for archived in [false, true] {
            let snap = capture_metrics(|| {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let (uc, _events, projections, _artifacts, _lifecycle, _storage) =
                        make_full_re_eval_harness();
                    let policy_id = Uuid::new_v4();
                    if archived {
                        let mut p = sample_projection(policy_id, 4);
                        p.archived = true;
                        projections.insert(p);
                    }
                    set_policy_reevaluation_population(42);
                    let (pass, _outcome) = pass_and_outcome(&uc, policy_id).await;
                    assert_eq!(pass, ReEvaluationPass::PolicyAbsent);
                });
            });
            let gauge = snap
                .into_vec()
                .into_iter()
                .filter(|(ck, _, _, _)| {
                    ck.kind() == MetricKind::Gauge
                        && ck.key().name() == "hort_policy_reevaluation_population"
                })
                .map(|(_, _, _, v)| v)
                .next_back()
                .expect("population gauge");
            assert_eq!(gauge, DebugValue::Gauge(0.0.into()), "archived={archived}");
        }
    }

    /// **The skipped-id list stops at [`SKIPPED_IDS_SHOWN`] and the count
    /// does not**, driven through a real pass: every commit fails, so every
    /// walked row is owed. The ids kept are the first ones in walk order —
    /// ascending id — and the cut note appears only past the cap.
    #[tokio::test]
    async fn run_pass_skipped_ids_are_capped_and_the_count_is_exact() {
        for n in [SKIPPED_IDS_SHOWN, SKIPPED_IDS_SHOWN + 2] {
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            projections.insert(sample_projection(policy_id, 4));
            let mut ids = seed_rejected_bulk(&artifacts, &events, &storage, repo_id, n, 0);
            ids.sort();
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![]);
            lifecycle
                .fail_commits_carrying(|_| true, DomainError::Invariant("event store down".into()));

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

            let w = walked(pass);
            assert_eq!(w.not_judged().skipped, n as u64);
            assert_eq!(w.skipped_ids, ids[..SKIPPED_IDS_SHOWN].to_vec(), "n={n}");
            let reason = failed_reason(outcome);
            assert!(
                reason.contains(&format!("{n} artifacts could not be judged")),
                "{reason}"
            );
            assert_eq!(
                reason.contains("(first 10 shown)"),
                n > SKIPPED_IDS_SHOWN,
                "{reason}"
            );
            for id in &ids[SKIPPED_IDS_SHOWN..] {
                assert!(!reason.contains(&id.to_string()), "{reason}");
            }
        }
    }

    // ---------------------------------------------------------------------
    // An operator-driven pass: the trigger it stamps and the actor it
    // appends under, through the real handler
    // ---------------------------------------------------------------------

    mod operator_driven_pass {
        use super::*;
        use crate::task_handlers::PolicyReEvaluationHandler;
        use hort_domain::events::{system_actor, timer_actor};
        use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};
        use hort_domain::ports::task_handler::{TaskContext, TaskHandler, TaskOutcome};

        /// The context the dispatcher builds: the `jobs` row as claimed,
        /// and — whatever the row says — the timer as the context's actor.
        /// The timer is deliberately kept here, so a pass that appended
        /// under the context's actor would show it.
        fn dispatched(params: &serde_json::Value, actor_id: Option<Uuid>) -> TaskContext {
            let now = Utc::now();
            let job_id = Uuid::new_v4();
            TaskContext {
                task_job_id: job_id,
                actor: timer_actor(),
                correlation_id: Uuid::new_v4(),
                job_row: JobRow {
                    id: job_id,
                    kind: "policy-reevaluation".to_string(),
                    status: JobStatus::Running,
                    params: Some(params.clone()),
                    actor_id,
                    priority: 0,
                    trigger_source: "manual".to_string(),
                    attempts: 1,
                    created_at: now,
                    updated_at: now,
                    completed_at: None,
                    last_error: None,
                    result_summary: None,
                    kind_fields: KindFields::Other,
                },
            }
        }

        /// One artifact per direction: a scan-rejected one whose only
        /// finding the policy's exclusion now clears (the loosen walk
        /// releases it), and a released one carrying a Critical the
        /// policy's `Low` threshold now blocks (the tighten walk re-holds
        /// it). Neither change is driven by anything but the pass.
        fn seed_both_directions(
            projections: &MockPolicyProjections,
            artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
            events: &Arc<MockEventStore>,
            storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
            policy_id: Uuid,
        ) -> (Uuid, Uuid) {
            let repo_id = Uuid::new_v4();
            let mut p = sample_projection(policy_id, 4);
            p.severity_threshold = SeverityThreshold::Low;
            projections.insert(p);
            projections.insert_exclusion(ExclusionProjection {
                exclusion_id: Uuid::new_v4(),
                policy_id,
                cve_id: "CVE-2024-3094".into(),
                package_pattern: None,
                scope: PolicyScope::Global,
                reason: "cleared".into(),
                added_by_actor_id: None,
                expires_at: None,
            });
            let rejected = seed_rejected_with_scan(artifacts, events, storage, repo_id, 1);
            let active = seed_active_with_findings(
                artifacts,
                events,
                storage,
                repo_id,
                QuarantineStatus::Released,
                &[sample_finding(
                    "CVE-2024-OTHER",
                    SeverityThreshold::Critical,
                )],
            );
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
            (rejected, active)
        }

        /// Drive the real handler over a seeded population and return what
        /// it committed, keyed by artifact: the status, the trigger on the
        /// `ArtifactReEvaluated`, and the envelope's actor.
        async fn drive(
            trigger: ReEvaluationTrigger,
            actor_id: Option<Uuid>,
        ) -> (
            Uuid,
            Uuid,
            Vec<(Uuid, QuarantineStatus, ReEvaluationTrigger, Actor)>,
        ) {
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let (rejected, active) =
                seed_both_directions(&projections, &artifacts, &events, &storage, policy_id);
            let params = serde_json::json!({ "policy_id": policy_id, "trigger": trigger });
            let handler = PolicyReEvaluationHandler::new(Arc::new(uc));
            let outcome = handler
                .run(&params, dispatched(&params, actor_id))
                .await
                .expect("the handler reports through its outcome");
            match outcome {
                TaskOutcome::Completed { result_summary } => {
                    assert_eq!(result_summary["trigger"], serde_json::json!(trigger));
                    assert_eq!(result_summary["released"], serde_json::json!(1));
                    assert_eq!(result_summary["re_held"], serde_json::json!(1));
                }
                other => panic!("expected a completed pass, got {other:?}"),
            }
            let committed = lifecycle
                .committed_transitions()
                .into_iter()
                .map(|(artifact, append, _)| {
                    let trigger = match &append.events[0].event {
                        DomainEvent::ArtifactReEvaluated(e) => e.trigger,
                        other => panic!("a pass commit opens with its audit event: {other:?}"),
                    };
                    (
                        artifact.id,
                        artifact.quarantine_status,
                        trigger,
                        append.actor,
                    )
                })
                .collect();
            (rejected, active, committed)
        }

        fn by_artifact(
            committed: &[(Uuid, QuarantineStatus, ReEvaluationTrigger, Actor)],
            id: Uuid,
        ) -> &(Uuid, QuarantineStatus, ReEvaluationTrigger, Actor) {
            let mut hits = committed.iter().filter(|c| c.0 == id);
            let hit = hits.next().expect("the pass committed this artifact");
            assert!(hits.next().is_none(), "one commit per artifact");
            hit
        }

        /// **An operator-driven pass names the operator, in both
        /// directions.** The row the route wrote carries the operator's id;
        /// the context the dispatcher hands over carries the timer. Every
        /// commit the pass makes carries the operator-requested trigger and
        /// appends under `Actor::Api` for that operator — not the timer,
        /// not the system actor, and no policy-change trigger.
        #[tokio::test]
        async fn an_operator_driven_pass_names_the_operator_on_every_commit() {
            let operator = Uuid::new_v4();
            let (rejected, active, committed) =
                drive(ReEvaluationTrigger::OperatorRequestedPass, Some(operator)).await;
            assert_eq!(committed.len(), 2, "{committed:?}");
            assert_eq!(
                by_artifact(&committed, rejected).1,
                QuarantineStatus::Released
            );
            assert_eq!(
                by_artifact(&committed, active).1,
                QuarantineStatus::Rejected
            );
            for (_, _, trigger, actor) in &committed {
                assert_eq!(*trigger, ReEvaluationTrigger::OperatorRequestedPass);
                assert_eq!(
                    *actor,
                    Actor::Api(ApiActor { user_id: operator }),
                    "the envelope names the operator who asked for the pass"
                );
            }
        }

        /// **A policy-driven pass is unchanged.** Its row names no
        /// requester, so every commit appends under the system actor —
        /// the trail runs through the policy event its trigger names —
        /// and never under the timer the dispatcher's context carries.
        #[tokio::test]
        async fn a_policy_driven_pass_still_appends_under_the_system_actor() {
            let policy_change = ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: Uuid::new_v4(),
            };
            let (rejected, active, committed) = drive(policy_change, None).await;
            assert_eq!(committed.len(), 2, "{committed:?}");
            assert_eq!(
                by_artifact(&committed, rejected).1,
                QuarantineStatus::Released
            );
            assert_eq!(
                by_artifact(&committed, active).1,
                QuarantineStatus::Rejected
            );
            for (_, _, trigger, actor) in &committed {
                assert_eq!(*trigger, policy_change);
                assert_eq!(*actor, system_actor());
                assert_ne!(*actor, timer_actor());
            }
        }

        /// **The row a policy mutation writes is a system-driven pass.**
        /// An API caller adds an exclusion; the row the mutation enqueues
        /// is handed, exactly as written, to the worker. Every commit the
        /// pass makes appends under the system actor — not under the
        /// caller whose mutation enqueued it, and not under the timer the
        /// dispatcher's context carries. The handler turns the row's
        /// requester into the envelope actor, so this holds only because
        /// the mutation path records no requester on the row; a test that
        /// built the row by hand would not see a writer that started to.
        #[tokio::test]
        async fn the_row_a_policy_mutation_writes_runs_under_the_system_actor() {
            let jobs = Arc::new(crate::use_cases::test_support::MockJobsRepository::default());
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness_enqueuing_into(
                    Arc::new(crate::use_cases::test_support::MockRepositoryRepository::new()),
                    Arc::new(crate::use_cases::test_support::MockCurationRuleRepository::new()),
                    jobs.clone(),
                );
            let policy_id = Uuid::new_v4();
            let (rejected, active) =
                seed_both_directions(&projections, &artifacts, &events, &storage, policy_id);
            let caller = Actor::Api(ApiActor {
                user_id: Uuid::new_v4(),
            });
            let uc = Arc::new(uc);

            let exclusion_id = uc
                .add_exclusion(re_eval_exclusion_command(policy_id), caller.clone())
                .await
                .unwrap();
            let mut rows: Vec<_> = jobs
                .enqueue_calls()
                .into_iter()
                .filter(|(kind, _, _)| kind == "policy-reevaluation")
                .collect();
            assert_eq!(rows.len(), 1, "the mutation enqueues one pass: {rows:?}");
            let (_, params, actor_id) = rows.remove(0);
            assert_eq!(
                serde_json::from_value::<ReEvaluationTrigger>(params["trigger"].clone()).unwrap(),
                ReEvaluationTrigger::ExclusionAdded { exclusion_id },
                "premise: the row carries the mutation's own trigger"
            );

            let outcome = PolicyReEvaluationHandler::new(uc)
                .run(&params, dispatched(&params, actor_id))
                .await
                .unwrap();
            assert!(
                matches!(outcome, TaskOutcome::Completed { .. }),
                "{outcome:?}"
            );
            let committed = lifecycle.committed_transitions();
            assert_eq!(committed.len(), 2, "one commit per direction");
            for (artifact, append, _) in &committed {
                assert!([rejected, active].contains(&artifact.id));
                assert_ne!(append.actor, caller, "the mutation's caller drove no pass");
                assert_ne!(append.actor, timer_actor());
                assert_eq!(append.actor, system_actor());
            }
        }

        /// **The attempt after a lost race still names the operator.**
        /// Each artifact's first commit loses its version race to another
        /// writer, so both directions re-pair and commit on a second
        /// attempt. That second attempt is a separate call site per
        /// direction, and it appends under the operator who asked for the
        /// pass exactly as the first would have — a row another writer
        /// touched mid-pass is no exception to "every event an
        /// operator-driven pass appends names the operator".
        #[tokio::test]
        async fn the_attempt_after_a_lost_race_still_names_the_operator() {
            let operator = Uuid::new_v4();
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let (rejected, active) =
                seed_both_directions(&projections, &artifacts, &events, &storage, policy_id);
            // Each artifact's first commit loses its version race; the second lands.
            let seen = Mutex::new(std::collections::HashSet::new());
            lifecycle.fail_commits_carrying(
                move |c| seen.lock().unwrap().insert(c.artifact.id),
                DomainError::Conflict("a concurrent writer appended first".into()),
            );
            let params = serde_json::json!({
                "policy_id": policy_id,
                "trigger": ReEvaluationTrigger::OperatorRequestedPass,
            });
            PolicyReEvaluationHandler::new(Arc::new(uc))
                .run(&params, dispatched(&params, Some(operator)))
                .await
                .unwrap();
            let committed = lifecycle.committed_transitions();
            assert_eq!(
                committed.len(),
                2,
                "one commit per direction, each on its second attempt"
            );
            for (artifact, append, _) in &committed {
                assert!([rejected, active].contains(&artifact.id));
                assert_eq!(append.actor, Actor::Api(ApiActor { user_id: operator }));
            }
        }

        /// **End to end: a lost pass is recovered
        /// without touching the policy.** The exclusion is added and its
        /// pass never runs — the enqueue is the mutation's best-effort
        /// side effect, and here nothing claims it — so the artifact it
        /// clears stays `Rejected`. The operator invokes a pass for the
        /// policy as it stands. The loosen re-judges the scan-axis
        /// rejection in-window and returns the artifact to the hold; the
        /// fold reads that as `ReJudged` — which it does only for a
        /// trigger that re-derives a verdict — and the timer sweep then
        /// releases it on the re-judgement's own authority.
        ///
        /// Synchronous for the same reason as the in-window loosen test
        /// it mirrors: the sweep's authority is read off its log line
        /// through a subscriber installed for a runtime built here.
        #[test]
        fn an_operator_recovers_a_lost_pass_without_mutating_the_policy() {
            let (uc, events, projections, artifacts, lifecycle, storage) =
                make_use_case_with_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            let mut p = sample_projection(policy_id, 4);
            p.severity_threshold = SeverityThreshold::Low;
            projections.insert(p);
            let artifact_id = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
            open_window(&artifacts, artifact_id);
            artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            // The mutation commits; its pass is lost.
            rt.block_on(uc.add_exclusion(re_eval_exclusion_command(policy_id), api_actor()))
                .unwrap();
            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::Rejected,
                "premise: with its pass lost, the exclusion has reached nothing"
            );
            let policy_appends = || {
                events
                    .appended_batches()
                    .iter()
                    .filter(|b| b.stream_id == StreamId::policy(policy_id))
                    .count()
            };
            let policy_appends_before = policy_appends();
            assert_eq!(
                policy_appends_before, 1,
                "premise: the mutation's own append is visible, so an append by the \
                 recovery would be too"
            );

            // The operator asks for the pass.
            let operator = Uuid::new_v4();
            let params = serde_json::json!({
                "policy_id": policy_id,
                "trigger": ReEvaluationTrigger::OperatorRequestedPass,
            });
            let outcome = rt
                .block_on(
                    PolicyReEvaluationHandler::new(Arc::new(uc))
                        .run(&params, dispatched(&params, Some(operator))),
                )
                .unwrap();
            assert!(
                matches!(outcome, TaskOutcome::Completed { .. }),
                "{outcome:?}"
            );
            assert_eq!(
                policy_appends(),
                policy_appends_before,
                "the recovery wrote nothing to the policy"
            );

            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::Quarantined,
                "the in-window loosen returned the artifact to the hold"
            );
            let stream = events.seeded_stream(&StreamId::artifact(artifact_id));
            let re_evaluated: Vec<_> = stream
                .iter()
                .filter_map(|e| match &e.event {
                    DomainEvent::ArtifactReEvaluated(r) => Some((r.trigger, e.actor.clone())),
                    _ => None,
                })
                .collect();
            assert_eq!(
                re_evaluated,
                [(
                    ReEvaluationTrigger::OperatorRequestedPass,
                    Actor::Api(ApiActor { user_id: operator }),
                )]
            );
            assert_eq!(
                standing_after_pass(&events, artifact_id),
                scan_history::ScanStanding::ReJudged,
                "an operator-driven pass re-judges a scan-axis rejection"
            );

            let authority = run_release_sweep_after_window(
                &artifacts,
                &events,
                &lifecycle,
                &projections,
                &storage,
                artifact_id,
            );
            assert_eq!(authority.as_deref(), Some("policy_re_evaluation"));
            assert_eq!(
                artifacts.get(artifact_id).unwrap().quarantine_status,
                QuarantineStatus::Released
            );
        }
    }

    // =====================================================================
    // A pass judges each artifact once, and names a re-hold it took on the
    // recorded severity counts.
    // =====================================================================

    /// The content hash `seed_rejected_with_scan` and
    /// `seed_active_with_unreadable_findings` point their `ScanCompleted`
    /// at.
    fn placeholder_blob() -> ContentHash {
        crate::use_cases::test_support::VALID_SHA256
            .parse()
            .unwrap()
    }

    /// The findings blob the artifact's latest `ScanCompleted` names.
    fn findings_blob_of(events: &MockEventStore, artifact_id: Uuid) -> ContentHash {
        events
            .seeded_stream(&StreamId::artifact(artifact_id))
            .iter()
            .rev()
            .find_map(|e| match &e.event {
                DomainEvent::ScanCompleted(s) => s.findings_blob.clone(),
                _ => None,
            })
            .expect("the fixture seeds a scan with a findings blob")
    }

    /// The `new_status` of every `ArtifactReEvaluated` committed to the
    /// artifact's stream, in stream order.
    fn re_evaluated_statuses(events: &MockEventStore, artifact_id: Uuid) -> Vec<QuarantineStatus> {
        events
            .seeded_stream(&StreamId::artifact(artifact_id))
            .iter()
            .filter_map(|e| match &e.event {
                DomainEvent::ArtifactReEvaluated(r) => Some(r.new_status),
                _ => None,
            })
            .collect()
    }

    /// Seed an active artifact whose latest `ScanCompleted` records
    /// `critical` Critical findings and names a findings blob that is
    /// present, reads whole, and is not a finding list. The bytes are
    /// stored under their own content hash, so the read is an ordinary
    /// one and only the decode fails — the `Unreadable` arm a
    /// read-recovery promise gets wrong, because the next pass reads the
    /// same bytes.
    fn seed_active_with_undecodable_findings(
        artifacts: &Arc<crate::use_cases::test_support::MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        storage: &Arc<crate::use_cases::test_support::MockStoragePort>,
        repo_id: Uuid,
        critical: u32,
    ) -> Uuid {
        let artifact = active_artifact_for_repo(repo_id, "xz-utils", QuarantineStatus::Released);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);
        let bytes = br#"{"not": "a finding list"}"#.to_vec();
        let blob_hash: ContentHash = hex::encode(Sha256::digest(&bytes)).parse().unwrap();
        storage.insert_content(blob_hash.clone(), bytes);
        let scan = ScanCompleted {
            artifact_id,
            scanner: "trivy".into(),
            finding_count: critical,
            severity_summary: SeveritySummary {
                critical,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            findings_blob: Some(blob_hash),
            findings_blob_retained: None,
            assessment: ScanAssessment::Analysed,
        };
        scan.validate()
            .expect("the fixture must be an event a producer could write");
        events.seed_stream(
            StreamId::artifact(artifact_id),
            vec![PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: StreamId::artifact(artifact_id),
                stream_position: 0,
                global_position: 0,
                event: DomainEvent::ScanCompleted(scan),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: api_actor(),
                event_version: 1,
                stored_at: Utc::now(),
            }],
        );
        artifact_id
    }

    /// **A loosen transition is not reversed in the same pass by a second
    /// reading that diverges from the first** — for both moving outcomes,
    /// a release and a re-quarantine (window still open), since both land
    /// in the population the tighten walk pages next.
    ///
    /// The divergence is forced, because over one reading the two
    /// directions agree and a fixture that does not diverge passes with
    /// or without the skip: the loosen walk reads the findings blob — whose
    /// only Critical a fresh exclusion clears — and commits on it, and
    /// every later reading of that blob finds it gone. The tighten walk's
    /// reading would then fall back to the recorded counts, which no
    /// exclusion reaches, and re-hold. The pass must end with the loosen
    /// walk's status and one `ArtifactReEvaluated`.
    ///
    /// The second pass is the premise, measured rather than assumed: with
    /// no loosen transition of its own for the artifact, the tighten walk
    /// judges it on exactly that diverged reading, and re-holds it.
    #[tokio::test]
    async fn run_pass_a_loosen_transition_is_not_reversed_by_a_diverging_second_reading() {
        for in_window in [false, true] {
            let (uc, events, projections, artifacts, _lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let id = seed_loosen_release_through_a_blob(
                &projections,
                &artifacts,
                &events,
                &storage,
                policy_id,
            );
            if in_window {
                open_window(&artifacts, id);
            }
            let repo_id = artifacts.get(id).unwrap().repository_id;
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
            storage.lose_after_reads(placeholder_blob(), 1);
            let reached = if in_window {
                QuarantineStatus::Quarantined
            } else {
                QuarantineStatus::Released
            };
            let trigger = policy_updated_trigger(policy_id);
            let now = Utc::now();

            let w = walked(
                uc.run_policy_re_evaluation_pass_at(
                    policy_id,
                    trigger,
                    now,
                    hort_domain::events::system_actor(),
                )
                .await,
            );

            assert_eq!(
                (w.loosen.reset_released, w.loosen.reset_quarantined),
                if in_window { (0, 1) } else { (1, 0) },
                "in_window={in_window}: {w:?}"
            );
            assert_eq!(
                w.tighten,
                TightenTallies::default(),
                "in_window={in_window}: the pass does not judge what it just moved"
            );
            assert_eq!(w.population(), 1, "in_window={in_window}");
            assert_every_row_labelled(&w);
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                reached,
                "in_window={in_window}"
            );
            assert_eq!(
                re_evaluated_statuses(&events, id),
                vec![reached],
                "in_window={in_window}: one ArtifactReEvaluated, the loosen walk's"
            );

            let next = walked(
                uc.run_policy_re_evaluation_pass_at(
                    policy_id,
                    trigger,
                    now,
                    hort_domain::events::system_actor(),
                )
                .await,
            );
            assert_eq!(
                (next.loosen.population, next.tighten.re_held),
                (0, 1),
                "in_window={in_window}: premise — the second reading re-holds: {next:?}"
            );
            assert_eq!(
                next.tighten.summary_fallback,
                SummaryFallbackTallies {
                    unreadable: 1,
                    truncated: 0,
                },
                "in_window={in_window}"
            );
            assert_eq!(
                re_evaluated_statuses(&events, id),
                vec![reached, QuarantineStatus::Rejected],
                "in_window={in_window}"
            );
        }
    }

    /// **A loosen row another writer moved mid-pass is judged by the
    /// tighten walk.** A curator waives the scan rejection between the
    /// loosen walk's pairing and its commit; the release loses its version
    /// race, the re-read row is `Released` and so outside the loosen
    /// population — `superseded`. The loosen walk committed nothing for
    /// it, so it earns no place in the set the tighten walk skips, and the
    /// tighten walk pages and judges it like any other active row. One
    /// artifact with two row outcomes here is a concurrent move, not a
    /// pass judging one artifact twice.
    #[tokio::test]
    async fn run_pass_a_loosen_row_another_writer_moved_mid_pass_is_judged_by_the_tighten_walk() {
        let (uc, events, projections, artifacts, lifecycle, storage, race) =
            make_racing_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_loosen_release_through_a_blob(
            &projections,
            &artifacts,
            &events,
            &storage,
            policy_id,
        );
        let repo_id = artifacts.get(id).unwrap().repository_id;
        artifacts.seed_active_for_policy(policy_id, vec![repo_id]);
        let (writer, rows) = (events.clone(), artifacts.clone());
        race.arm(move || {
            let mut row = rows.get(id).unwrap();
            row.quarantine_status = QuarantineStatus::Released;
            foreign_append(
                &writer,
                id,
                DomainEvent::ArtifactReleased(hort_domain::events::ArtifactReleased {
                    artifact_id: id,
                    released_by: ReleaseReason::Curator,
                    released_by_user_id: Some(Uuid::new_v4()),
                    justification: Some("waived".into()),
                }),
            );
            rows.insert(row);
        });

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

        assert!(race.fired(), "the waive landed inside the window");
        let w = walked(pass);
        assert_eq!(
            w.loosen.not_judged,
            NotJudgedTallies {
                skipped: 0,
                superseded: 1,
                undecidable: 0,
            }
        );
        assert_eq!(
            w.tighten,
            TightenTallies {
                population: 1,
                unchanged: 1,
                ..TightenTallies::default()
            },
            "the moved row is judged by the tighten walk"
        );
        assert_eq!(w.population(), 2);
        assert_every_row_labelled(&w);
        assert!(lifecycle.committed_transitions().is_empty());
        assert_eq!(
            artifacts.get(id).unwrap().quarantine_status,
            QuarantineStatus::Released
        );
        let summary = completed_summary(outcome);
        assert_eq!(summary["superseded"], 1);
        assert_eq!(summary["tighten_population"], 1);
        assert_eq!(summary["tighten_unchanged"], 1);
    }

    /// **A re-hold taken on the recorded severity counts is a re-hold, and
    /// is named as one.** Each way the findings cannot be used — the
    /// three `Unreadable` subpaths (a blob absent from CAS, a read that
    /// fails, and a read that succeeds and does not decode) and a
    /// `Truncated` blob — re-holds the artifact on its counts. The re-hold
    /// is counted in `re_held` and in `summary_fallback_re_held`, under its
    /// cause, with the artifact named, and the reason it carries does not
    /// tell the operator that running the pass again heals the evidence.
    #[tokio::test]
    async fn run_pass_a_re_hold_on_recorded_counts_is_counted_and_named_with_its_cause() {
        #[derive(Debug, Clone, Copy)]
        enum Fault {
            BlobAbsent,
            ReadFails,
            DoesNotDecode,
            Truncated,
        }
        for fault in [
            Fault::BlobAbsent,
            Fault::ReadFails,
            Fault::DoesNotDecode,
            Fault::Truncated,
        ] {
            let (uc, events, projections, artifacts, _lifecycle, storage) =
                make_full_re_eval_harness();
            let policy_id = Uuid::new_v4();
            let repo_id = Uuid::new_v4();
            projections.insert(sample_projection(policy_id, 4));
            artifacts.seed_rejected_for_policy(policy_id, vec![]);
            let released = QuarantineStatus::Released;
            let (id, cause) = match fault {
                Fault::BlobAbsent => (
                    seed_active_with_unreadable_findings(&artifacts, &events, repo_id, released, 1),
                    SummaryFallbackCause::Unreadable,
                ),
                Fault::ReadFails => {
                    let id = seed_active_with_unreadable_findings(
                        &artifacts, &events, repo_id, released, 1,
                    );
                    storage.inject_read_failure(placeholder_blob(), b"[".to_vec());
                    (id, SummaryFallbackCause::Unreadable)
                }
                Fault::DoesNotDecode => (
                    seed_active_with_undecodable_findings(
                        &artifacts, &events, &storage, repo_id, 1,
                    ),
                    SummaryFallbackCause::Unreadable,
                ),
                Fault::Truncated => (
                    seed_active_with_truncated_findings(
                        &artifacts, &events, &storage, repo_id, released, 9, 1,
                    ),
                    SummaryFallbackCause::Truncated,
                ),
            };
            artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

            let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
            let w = walked(pass);

            let mut expected = SummaryFallbackTallies::default();
            match cause {
                SummaryFallbackCause::Unreadable => expected.unreadable = 1,
                SummaryFallbackCause::Truncated => expected.truncated = 1,
            }
            assert_eq!(w.tighten.re_held, 1, "{fault:?}: {w:?}");
            assert_eq!(w.tighten.summary_fallback, expected, "{fault:?}");
            assert_eq!(w.summary_fallback_ids, vec![(id, cause)], "{fault:?}");
            assert_every_row_labelled(&w);
            assert_eq!(
                artifacts.get(id).unwrap().quarantine_status,
                QuarantineStatus::Rejected,
                "{fault:?}"
            );

            let summary = completed_summary(outcome);
            assert_eq!(summary["re_held"], 1, "{fault:?}");
            assert_eq!(summary["summary_fallback_re_held"], 1, "{fault:?}");
            assert_eq!(
                (
                    summary["summary_fallback_unreadable"].clone(),
                    summary["summary_fallback_truncated"].clone()
                ),
                (
                    serde_json::json!(expected.unreadable),
                    serde_json::json!(expected.truncated)
                ),
                "{fault:?}"
            );
            assert_eq!(
                summary["summary_fallback_artifacts"],
                serde_json::json!([{ "artifact_id": id, "cause": cause.as_str() }]),
                "{fault:?}"
            );
            assert_eq!(
                summary["summary_fallback_reasons"],
                serde_json::json!({ cause.as_str(): cause.reason() }),
                "{fault:?}"
            );
        }
    }

    /// The two reasons say what the evidence is and what moves the
    /// artifact — valid evidence first, then a pass — and neither offers a
    /// re-run of the pass as the repair. `Unreadable` names all three of
    /// its subpaths without claiming which one occurred; `Truncated` says
    /// no pass recovers it.
    #[test]
    fn summary_fallback_reasons_name_the_repair_sequence_and_promise_no_rerun() {
        for cause in [
            SummaryFallbackCause::Unreadable,
            SummaryFallbackCause::Truncated,
        ] {
            let reason = cause.reason();
            for promise in ["re-run", "rerun", "retry", "again", "transient"] {
                assert!(
                    !reason.to_lowercase().contains(promise),
                    "{cause:?} promises a re-run ({promise}): {reason}"
                );
            }
            assert!(reason.contains("re-scan the artifact"), "{reason}");
            assert!(reason.contains("then run a re-evaluation pass"), "{reason}");
            assert!(reason.contains("neither step moves it alone"), "{reason}");
            assert!(reason.contains("no exclusion can apply"), "{reason}");
            assert!(reason.contains("curator waive"), "{reason}");
        }
        let unreadable = SummaryFallbackCause::Unreadable.reason();
        for subpath in ["absent from CAS", "could not be read", "did not decode"] {
            assert!(unreadable.contains(subpath), "{unreadable}");
        }
        assert!(unreadable.contains("restore the findings blob"));
        assert!(SummaryFallbackCause::Truncated
            .reason()
            .contains("No re-evaluation pass recovers this"));
    }

    /// **The cause rides the committed row, through the re-pair.** The
    /// re-hold's first attempt reads the findings whole and loses its
    /// version race; by the re-pair the blob is gone, and the re-hold that
    /// commits is decided on the recorded counts. The pass reports that
    /// basis — the one the committed verdict was derived from — and not
    /// the first attempt's.
    #[tokio::test]
    async fn run_pass_the_summary_fallback_cause_is_the_committed_attempts() {
        let (uc, events, projections, artifacts, lifecycle, storage, race) =
            make_racing_re_eval_harness();
        let policy_id = Uuid::new_v4();
        let id = seed_tighten_re_hold(&projections, &artifacts, &events, &storage, policy_id);
        let blob = findings_blob_of(&events, id);
        let (writer, store) = (events.clone(), storage.clone());
        race.arm(move || {
            // The first reading is served; every later one finds it gone.
            store.lose_after_reads(blob, 1);
            foreign_append(&writer, id, promotion_requested(id));
        });

        let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;

        assert!(race.fired(), "the other writer appended inside the window");
        let w = walked(pass);
        assert_eq!(w.tighten.re_held, 1, "{w:?}");
        assert_eq!(
            w.tighten.summary_fallback,
            SummaryFallbackTallies {
                unreadable: 1,
                truncated: 0,
            }
        );
        assert_eq!(
            w.summary_fallback_ids,
            vec![(id, SummaryFallbackCause::Unreadable)]
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        assert_eq!(completed_summary(outcome)["summary_fallback_re_held"], 1);
    }

    /// **The population identity, over a pass with every outcome.** A
    /// release and a re-quarantine (each read once, then the blob lost, so
    /// a second judgement would diverge), an undecidable loosen row, and
    /// in the tighten walk a re-hold on findings, two on recorded counts
    /// (one per cause) and a still-clean row. Every artifact the loosen
    /// walk moved has exactly one row outcome and one `ArtifactReEvaluated`;
    /// the four result values sum to the population gauge and to
    /// `population`; the summary-fallback count is the two count-based
    /// re-holds and no more than `re_held`.
    #[test]
    fn run_pass_population_identity_holds_over_every_outcome_and_the_fallback_subset() {
        use crate::metrics::capture_metrics;

        let mut seen = None;
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, events, projections, artifacts, _lifecycle, storage) =
                    make_full_re_eval_harness();
                let policy_id = Uuid::new_v4();
                let repo_id = Uuid::new_v4();
                projections.insert(sample_projection(policy_id, 4));
                projections.insert_exclusion(ExclusionProjection {
                    exclusion_id: Uuid::new_v4(),
                    policy_id,
                    cve_id: "CVE-2024-3094".into(),
                    package_pattern: None,
                    scope: PolicyScope::Global,
                    reason: "cleared".into(),
                    added_by_actor_id: None,
                    expires_at: None,
                });
                // ---- loosen rows ----
                let released = seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
                let re_quarantined =
                    seed_rejected_with_scan(&artifacts, &events, &storage, repo_id, 1);
                open_window(&artifacts, re_quarantined);
                // Both loosen rows read the one placeholder blob; no later
                // reading of it succeeds.
                storage.lose_after_reads(placeholder_blob(), 2);
                let no_scan = rejected_artifact_for_repo(repo_id, "no-scan");
                let no_scan_id = no_scan.id;
                artifacts.insert(no_scan);
                events.seed_stream(
                    StreamId::artifact(no_scan_id),
                    vec![
                        persisted_artifact_ingested(no_scan_id, 0),
                        persisted_artifact_rejected(no_scan_id, RejectionReason::Scanner, 1),
                    ],
                );
                // ---- tighten rows ----
                let on_findings = seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &[sample_finding("CVE-2024-CRIT", SeverityThreshold::Critical)],
                );
                let undecodable = seed_active_with_undecodable_findings(
                    &artifacts, &events, &storage, repo_id, 1,
                );
                let truncated = seed_active_with_truncated_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    9,
                    1,
                );
                let still_clean = seed_active_with_findings(
                    &artifacts,
                    &events,
                    &storage,
                    repo_id,
                    QuarantineStatus::Released,
                    &[sample_finding("CVE-2024-LOW", SeverityThreshold::Low)],
                );
                artifacts.seed_rejected_for_policy(policy_id, vec![repo_id]);
                artifacts.seed_active_for_policy(policy_id, vec![repo_id]);

                let (pass, outcome) = pass_and_outcome(&uc, policy_id).await;
                let moved = [
                    (released, QuarantineStatus::Released),
                    (re_quarantined, QuarantineStatus::Quarantined),
                ]
                .map(|(id, status)| {
                    (
                        status,
                        artifacts.get(id).unwrap().quarantine_status,
                        re_evaluated_statuses(&events, id),
                    )
                });
                let tightened = [on_findings, undecodable, truncated, still_clean]
                    .map(|id| artifacts.get(id).unwrap().quarantine_status);
                seen = Some((
                    walked(pass),
                    completed_summary(outcome),
                    moved,
                    tightened,
                    undecodable,
                    truncated,
                ));
            });
        });
        let (w, summary, moved, tightened, undecodable, truncated) = seen.expect("the pass ran");

        for (expected, status, re_evaluated) in moved {
            assert_eq!(status, expected);
            assert_eq!(
                re_evaluated,
                vec![expected],
                "one judgement, the loosen walk's"
            );
        }
        assert_eq!(
            tightened,
            [
                QuarantineStatus::Rejected,
                QuarantineStatus::Rejected,
                QuarantineStatus::Rejected,
                QuarantineStatus::Released,
            ]
        );
        assert_eq!(
            w.tighten,
            TightenTallies {
                population: 4,
                re_held: 3,
                summary_fallback: SummaryFallbackTallies {
                    unreadable: 1,
                    truncated: 1,
                },
                unchanged: 1,
                not_judged: NotJudgedTallies::default(),
            }
        );
        assert_every_row_labelled(&w);
        assert_eq!(
            (
                w.population(),
                w.released(),
                w.re_held(),
                w.unchanged(),
                w.not_judged().total()
            ),
            (7, 1, 3, 2, 1)
        );
        let mut named = w.summary_fallback_ids.clone();
        named.sort_by_key(|(id, _)| *id);
        let mut expected_named = vec![
            (undecodable, SummaryFallbackCause::Unreadable),
            (truncated, SummaryFallbackCause::Truncated),
        ];
        expected_named.sort_by_key(|(id, _)| *id);
        assert_eq!(named, expected_named);
        for (key, value) in [
            ("population", 7),
            ("released", 1),
            ("re_held", 3),
            ("unchanged", 2),
            ("not_judged", 1),
            ("summary_fallback_re_held", 2),
            ("tighten_population", 4),
            ("loosen_population", 3),
        ] {
            assert_eq!(summary[key], value, "{key}");
        }

        let (by_result, gauge) = pass_end_metrics(snap);
        let expected: HashMap<String, u64> = [
            ("released", 1),
            ("re_held", 3),
            ("unchanged", 2),
            ("not_judged", 1),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        assert_eq!(by_result, expected);
        assert_eq!(gauge, Some(7.0));
        assert_eq!(by_result.values().sum::<u64>() as f64, gauge.unwrap());
    }

    /// Past [`SUMMARY_FALLBACK_IDS_SHOWN`] the named ids are cut and the
    /// counts stay exact, per cause and in total, on the summary.
    #[test]
    fn summary_fallback_ids_are_capped_and_the_counts_stay_exact() {
        let mut pass = WalkedPass::default();
        let mut ids = Vec::new();
        for i in 0..SUMMARY_FALLBACK_IDS_SHOWN + 2 {
            let cause = if i % 2 == 0 {
                SummaryFallbackCause::Unreadable
            } else {
                SummaryFallbackCause::Truncated
            };
            let id = Uuid::new_v4();
            ids.push((id, cause));
            pass.tighten.population += 1;
            pass.tighten
                .record(TightenRow::ReHeld(VerdictEvidence::RecordedCounts(cause)));
            pass.note_summary_fallback(id, cause);
        }
        pass.tighten.population += 1;
        pass.tighten
            .record(TightenRow::ReHeld(VerdictEvidence::Findings));

        assert_eq!(
            pass.summary_fallback_ids,
            ids[..SUMMARY_FALLBACK_IDS_SHOWN].to_vec()
        );
        let summary = pass.result_summary(Uuid::nil(), policy_updated_trigger(Uuid::nil()), false);
        let shown = SUMMARY_FALLBACK_IDS_SHOWN as u64;
        assert_eq!(summary["re_held"], shown + 3);
        assert_eq!(summary["summary_fallback_re_held"], shown + 2);
        assert_eq!(summary["summary_fallback_unreadable"], shown / 2 + 1);
        assert_eq!(summary["summary_fallback_truncated"], shown / 2 + 1);
        assert_eq!(
            summary["summary_fallback_artifacts"]
                .as_array()
                .map(Vec::len),
            Some(SUMMARY_FALLBACK_IDS_SHOWN)
        );
        assert_eq!(
            summary["summary_fallback_reasons"],
            serde_json::json!({
                "unreadable": SummaryFallbackCause::Unreadable.reason(),
                "truncated": SummaryFallbackCause::Truncated.reason(),
            })
        );
    }
}
