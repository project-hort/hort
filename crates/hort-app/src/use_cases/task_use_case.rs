//! Admin-task enqueue use case.
//!
//! # Responsibilities
//!
//! 1. **Kind validation** — rejects any `kind` not in the v1
//!    allowlist literals (CPU-only, fail-fast). Returns
//!    `AppError::Domain(DomainError::Validation(…))`.
//!
//! 2. **RBAC gate** — checks `Permission::AdminTaskInvoke` against the
//!    caller's resolved grants via [`RbacEvaluator::authorize`], plus —
//!    for a destructive invocation — the destructive authority that
//!    invocation needs (`Permission::DestroyContent` or
//!    `Permission::DestroyRecord`), through the same `authorize`.
//!    Denial is logged at `info!` (audit signal, not error) and returns
//!    `AppError::Domain(DomainError::Forbidden(…))`.
//!
//! 3. **`jobs` INSERT** — delegates to [`JobsRepository::enqueue_task`].
//!    Returns the new row's id as `Uuid`.
//!
//! 4. **`TaskInvoked` append** — appends to the kind-routed audit stream
//!    ([`TaskUseCase::task_audit_stream`]): destructive kinds → the
//!    never-deleted
//!    [`StreamId::eventstore_retention`] audit-meta stream (the derived
//!    `admin-<v5-uuid>` id); every other kind → the single
//!    global authz stream ([`StreamId::authorization`]).
//!
//! 5. **Compensating delete** — if the event-store append fails, attempts a
//!    best-effort `JobsRepository::delete_job` to undo the INSERT. The
//!    delete is scoped to a still-`pending` row, because that is the only
//!    row it is entitled to remove: a claimed row is executing, and
//!    deleting it would also free the durable single-flight idempotency
//!    key (ADR 0028) that stops a destructive kind running twice.
//!
//!    This is NOT a true two-phase commit, and it leaves the `jobs` row
//!    without an audit event in **two** distinguishable ways — the row is
//!    in a different state in each, and so is the recovery:
//!
//!    - *the delete failed* (`Err`): the row is still `pending` and
//!      unclaimed. It idles until a worker claims it, and an operator who
//!      purges it has undone the enqueue.
//!    - *the delete matched no row*
//!      (`CompensatingDelete::NoLongerPending`): a worker claimed the row
//!      inside the append window, so the row is `running` (or already
//!      terminal) and the task is executing un-audited. It does **not**
//!      idle, and purging it does not undo what it did — the execution has
//!      to be reconciled from the task's own side effects.
//!
//!    Both land on the operator-visible `error!` path, with messages that
//!    say which one happened. A doc comment on this limitation is placed on
//!    the compensating path below.
//!
//! # Observability
//!
//! - RBAC denial → `info!` log with `actor_user_id`, `kind`.
//! - `enqueue` instrumented with `#[tracing::instrument(skip(self))]`
//!   (architect-skill anti-pattern: do NOT use `#[instrument(err)]`).
//!
//! # In-process kinds
//!
//! A kind in [`IN_PROCESS_TASK_KINDS`] is never queued: its state lives
//! on the server replica that receives the invocation, so a worker could
//! not see it. [`TaskUseCase::run_in_process`] runs it inside the request
//! instead — authorize, audit (`TaskInvoked`, **before** the run), run the
//! registered [`InProcessTask`], and record the outcome as one terminal
//! `jobs` row under the audited id. [`TaskUseCase::enqueue`] refuses such
//! a kind, because a queued row of it is a row nothing will ever claim.
//!
//! # Transaction semantics
//!
//! The `EventStore` port does not expose a way to share a `sqlx` transaction
//! with the `JobsRepository` port. The honest v1 contract is therefore:
//! insert the row → append the event. Failure of the append triggers a
//! compensating delete (best-effort). A future change that adds shared-
//! transaction support to the event-store port can replace this with a true
//! atomic two-phase write.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use uuid::Uuid;

use hort_domain::entities::api_token::TokenKind;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::rbac::Permission;
use hort_domain::error::DomainError;
use hort_domain::events::{
    describe_repository_scope, task_invocation_destructive_authority,
    task_invocation_repository_scope, task_kind_is_destructive, task_kind_runs_in_process, Actor,
    ApiActor, DomainEvent, StreamId, TaskInvoked, ADMIN_INVOKABLE_TASK_KINDS,
    IN_PROCESS_TASK_KINDS,
};
use hort_domain::ports::event_store::{AppendEvents, EventToAppend, ExpectedVersion};
use hort_domain::ports::jobs_repository::{
    CompensatingDelete, EnqueueOutcome, InProcessRunOutcome, InProcessRunRecord, JobRow,
    JobsRepository, ListJobsFilter, ListJobsPage, TriggerSource,
};
use hort_domain::ports::BoxFuture;
use hort_domain::types::task_tier::queue_priority;
use hort_domain::types::IdempotencyKey;

use crate::error::{AppError, AppResult};
use crate::event_store_publisher::EventStorePublisher;
use crate::rbac::RbacEvaluator;
use crate::use_cases::{
    append_any_with_conflict_retry, event_append_backoff, EVENT_APPEND_RETRY_ATTEMPTS,
};

/// `jobs.trigger_source` every admin task invoke carries.
///
/// The POST is operator-initiated even when the operator is a chart
/// CronJob, and [`TriggerSource::Manual`] is the only member of the set
/// that fits "an outside caller asked us to enqueue this". An earlier
/// draft passed `"api"`, which is in no version of the set and surfaced
/// as a 23514 constraint violation → 500 to the caller; taking the value
/// from the enum is what makes that spelling impossible.
const ADMIN_INVOKE_TRIGGER_SOURCE: &str = TriggerSource::Manual.as_str();

/// A task that runs inside the server process that receives its
/// invocation — the executor of an [`IN_PROCESS_TASK_KINDS`] member.
///
/// Deliberately a different trait from
/// [`TaskHandler`](hort_domain::ports::task_handler::TaskHandler): an
/// in-process task acts on state local to the replica that serves the
/// protocol, and a worker that registered it would run it against a
/// process that has none of that state. Not implementing `TaskHandler`
/// is what keeps it out of a worker's dispatch table.
pub trait InProcessTask: Send + Sync {
    /// The task kind this executes; an [`IN_PROCESS_TASK_KINDS`] member.
    fn kind(&self) -> &'static str;

    /// Run once. Infallible by signature: a run that could not do its
    /// job says so as [`InProcessRunOutcome::Failed`], which is recorded
    /// on the run's `jobs` row like any other outcome.
    fn run<'a>(&'a self, params: &'a serde_json::Value) -> BoxFuture<'a, InProcessRunOutcome>;
}

/// The result of [`TaskUseCase::run_in_process`]: the id of the run's
/// terminal `jobs` row (and of its `TaskInvoked`), and how it ended.
#[derive(Debug, Clone, PartialEq)]
pub struct InProcessRun {
    pub job_id: Uuid,
    pub outcome: InProcessRunOutcome,
}

/// Application use case for admin-task enqueue operations.
pub struct TaskUseCase {
    jobs: Arc<dyn JobsRepository>,
    events: Arc<EventStorePublisher>,
    rbac: Arc<ArcSwap<RbacEvaluator>>,
    in_process: HashMap<&'static str, Arc<dyn InProcessTask>>,
}

impl TaskUseCase {
    /// Construct a new `TaskUseCase`.
    pub fn new(
        jobs: Arc<dyn JobsRepository>,
        events: Arc<EventStorePublisher>,
        rbac: Arc<ArcSwap<RbacEvaluator>>,
    ) -> Self {
        Self {
            jobs,
            events,
            rbac,
            in_process: HashMap::new(),
        }
    }

    /// Register the executor of an in-process task kind.
    ///
    /// # Errors
    ///
    /// `Validation` when `task.kind()` is not an [`IN_PROCESS_TASK_KINDS`]
    /// member (it would never be reached: the invoke path only runs
    /// members in-process) or already has an executor (two executors for
    /// one kind leave which one runs to registration order).
    pub fn with_in_process_task(mut self, task: Arc<dyn InProcessTask>) -> AppResult<Self> {
        let kind = task.kind();
        if !task_kind_runs_in_process(kind) {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "task kind {kind:?} is not an in-process kind; expected one of \
                 {IN_PROCESS_TASK_KINDS:?}"
            ))));
        }
        if self.in_process.insert(kind, task).is_some() {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "in-process task kind {kind:?} registered twice"
            ))));
        }
        Ok(self)
    }

    /// Authorize `actor` to invoke task `kind`, **before** semantic param
    /// validation, idempotency probe, or port I/O.
    ///
    /// Two-factor, fail-safe-by-AND:
    ///
    /// 1. The existing coarse gate — `Permission::AdminTaskInvoke` via
    ///    [`RbacEvaluator::authorize`] (unchanged for every kind).
    /// 2. **For destructive invocations only**: every
    ///    `retention-purge` / `eventstore-archive`, plus
    ///    `retention-evaluate` in execute mode (including the default):
    ///    the caller must additionally hold the destructive authority
    ///    that invocation needs —
    ///    [`Permission::DestroyContent`] for the artifact-content kinds,
    ///    [`Permission::DestroyRecord`] for `eventstore-archive` —
    ///    through the **same** [`RbacEvaluator::authorize`] the coarse
    ///    gate uses, so one grant model decides both factors.
    ///
    /// Ordinary kinds keep **exactly** today's `AdminTaskInvoke`-only
    /// gate — zero behaviour change for `noop`/`scan`/etc.
    ///
    /// **Neither destructive authority is implied by `Admin`.** Both are
    /// in `ADMIN_ORTHOGONAL_PERMISSIONS`, so an admin caller with no such
    /// grant is refused here: destructive authority is conferred by an
    /// explicit, audited grant rather than inherited from the admin bit,
    /// and the evaluator is where that is enforced rather than restated.
    ///
    /// **And one of the two is refused to a machine identity outright.**
    /// A `TokenKind::ServiceAccount` caller is refused
    /// [`Permission::DestroyRecord`] before the grant set is consulted
    /// at all — `Permission::service_account_refusal`, the domain's one
    /// declaration of what no service account may hold. This is the
    /// *identity* half of that rule and it has to live here, because
    /// the three declaration/mint points that carry the other half all
    /// key on the form of the declaration: a hand-written
    /// `subject: { kind: user }` naming an SA's backing user is
    /// syntactically ordinary, materialises unchanged at apply, and the
    /// linter's rejection of it is downgradable to `Pass`. Refusing a
    /// form of declaration is not refusing an identity. `destroy_content`
    /// is deliberately **not** refused — scheduled storage reclamation is
    /// exactly what a machine identity is for, and the shipped
    /// `cronjob-tasks` SA holds it.
    ///
    /// Factor 2 reads [`task_invocation_destructive_authority`], the domain's
    /// single answer to "will this call destroy anything, and under whose
    /// authority?". The invoke handler's durable per-UTC-day idempotency
    /// key (ADR 0028) reads the same function, so the authority an
    /// invocation needs and the single-flight claim it takes cannot come
    /// apart. Re-deriving either one locally is how they came apart
    /// before — and a *second* function answering "which authority" beside
    /// one answering "whether" would re-open it one level up.
    ///
    /// **The destructive authority is asked at the invocation's own
    /// repository scope.** An invocation that names a repository in its
    /// params (only `retention-evaluate` can — see
    /// [`task_invocation_repository_scope`]) is asked
    /// `authorize(actor, authority, Some(repository_id))`, so a grant
    /// scoped to that repository authorizes it; an invocation that names
    /// none is asked with `None` exactly as before. The asymmetry is the
    /// guarantee rather than an accident of the evaluator: a
    /// repository-less grant matches either question
    /// (`RbacEvaluator`'s `None => true` scope arm), and a
    /// repository-scoped grant matches only the scoped one, so a narrow
    /// grant can never authorize an instance-wide destruction.
    ///
    /// The scope read here is the *same call* the handler makes to
    /// confine its run, so the repository this gate answers about and
    /// the repository the run evaluates are one value by construction.
    /// Factor 1 is deliberately **not** scoped: `AdminTaskInvoke` is
    /// "may this caller drive admin tasks at all", a question most kinds
    /// have no repository for, and narrowing it would let a
    /// repository-scoped `AdminTaskInvoke` grant admit a task invoke it
    /// does not admit today.
    ///
    /// Denial is logged at `info!` (audit signal, NOT `err`) naming the
    /// missing authority and returns
    /// `AppError::Domain(DomainError::Forbidden(…))`. Called both at the
    /// handler boundary (so an unauthorized caller is rejected before
    /// param-validate / idempotency lookup) **and** internally by
    /// [`Self::enqueue`] (defense-in-depth — a direct use-case caller is
    /// still gated).
    ///
    /// **This gate decides acceptance, not execution.** A destructive
    /// invocation it admits becomes a queued `jobs` row, and the worker
    /// re-checks the requester named on that row against the live
    /// authority state before calling the handler
    /// ([`crate::destructive_task_reauthorization`]) — so authority
    /// revoked while the row waited stops it. The two are deliberately
    /// separate decisions over the same two factors: this one has a
    /// caller to answer with a 403, the other has only the row and the
    /// log.
    #[tracing::instrument(skip(self))]
    pub fn authorize_kind(
        &self,
        actor: &CallerPrincipal,
        kind: &str,
        params: &serde_json::Value,
    ) -> AppResult<()> {
        let rbac = self.rbac.load();

        // Factor 1 — the unchanged coarse `AdminTaskInvoke` gate.
        if !rbac.authorize(actor, Permission::AdminTaskInvoke, None) {
            tracing::info!(
                actor_user_id = %actor.user_id,
                kind,
                "TaskUseCase authz denied — Permission::AdminTaskInvoke not held",
            );
            return Err(AppError::Domain(DomainError::Forbidden(format!(
                "Permission::AdminTaskInvoke required to invoke task kind {kind:?}"
            ))));
        }

        // Factor 2 — a destructive invocation needs the destructive
        // authority for what it destroys, through the same evaluator and
        // the same grant model as factor 1. Which authority (and whether
        // one is needed at all) is the domain's single answer, shared with
        // the idempotency-key derivation; this gate does not re-derive it.
        let required_authority = task_invocation_destructive_authority(kind, params)?;
        // …and *over what*. The scope is a second, orthogonal question
        // about the same params, read through the domain's single
        // resolution of it — the same call the handler confining the run
        // makes with its own `kind()`, so the repository this gate
        // answers about and the repository the run evaluates cannot come
        // apart. It is deliberately not folded into the authority
        // answer: a scoped dry run needs no destructive authority and is
        // still confined, so a scope carried inside `Ok(Some(_))` would
        // have nowhere to live on the one path that proves the point.
        //
        // Unreadable is an error, propagated here before any grant is
        // consulted: a scope that cannot be read is not an instance-wide
        // run, and treating it as one would widen an operator's narrow
        // request into the broadest possible one.
        let repository_scope = task_invocation_repository_scope(kind, params)?;
        if let Some(authority) = required_authority {
            // Factor 2a — the identity refusal, asked **before** the
            // grants are consulted because it is not a question about
            // grants. A machine identity may not hold every destructive
            // authority (`destroy_record`: nothing reconstructs a
            // sealed audit stream), and the three declaration/mint
            // points that refuse it all key on the *form of the
            // declaration* — a `serviceAccount`-subject envelope, or a
            // `--permission` on the mint. A hand-written
            // `subject: { kind: user }` naming the SA's backing user is
            // syntactically ordinary, passes the per-spec validator
            // unchanged, and the linter's rejection of it is
            // downgradable to `Pass`. So the identity has to be refused
            // where the caller is, which is here. Membership comes from
            // the domain's one declaration, read by all five points.
            if let Some(reason) = actor
                .token_kind
                .filter(|kind| *kind == TokenKind::ServiceAccount)
                .and_then(|_| authority.service_account_refusal())
            {
                tracing::info!(
                    actor_user_id = %actor.user_id,
                    kind,
                    required_permission = %authority,
                    "TaskUseCase authz denied — a ServiceAccount caller may not hold this \
                     destructive authority, whatever the grant set says",
                );
                return Err(AppError::Domain(DomainError::Forbidden(format!(
                    "task kind {kind:?} requires Permission::{authority}, which a \
                     ServiceAccount may not hold: {reason}"
                ))));
            }
            // Factor 2b — the authority, asked at the invocation's own
            // scope. `user_grants_authorize`'s `None => true` arm means
            // a repository-less grant still covers a scoped run, so
            // nothing an operator holds today stops working; what is new
            // is that a grant scoped to *this* repository now matches.
            //
            // An instance-wide invocation keeps asking with `None`, and
            // the asymmetry is the whole guarantee: a repository-scoped
            // grant does not match a `None` question, so a narrow grant
            // can never authorize the broad action. Asking per
            // repository and accepting any single match would hand every
            // scoped grant holder the instance.
            if !rbac.authorize(actor, authority, repository_scope) {
                tracing::info!(
                    actor_user_id = %actor.user_id,
                    kind,
                    required_permission = %authority,
                    repository_scope = ?repository_scope,
                    "TaskUseCase authz denied — destructive task kind requires its \
                     destructive permission in addition to Permission::AdminTaskInvoke",
                );
                return Err(AppError::Domain(DomainError::Forbidden(format!(
                    "destructive task kind {kind:?} requires Permission::{authority} \
                     {scope} in addition to Permission::AdminTaskInvoke",
                    scope = describe_repository_scope(repository_scope),
                ))));
            }
            tracing::info!(
                actor_user_id = %actor.user_id,
                kind,
                granted_permission = %authority,
                repository_scope = ?repository_scope,
                "destructive admin task authorized (Permission::AdminTaskInvoke + the \
                 invocation's destructive permission)",
            );
        }

        Ok(())
    }

    /// Route the audit `TaskInvoked` for task `kind` to the correct
    /// event stream.
    ///
    /// Destructive kinds (`retention-purge`, `eventstore-archive`,
    /// `retention-evaluate` — the **closed** domain set classified by
    /// [`task_kind_is_destructive`] / `DESTRUCTIVE_TASK_KINDS`) route to
    /// [`StreamId::eventstore_retention`], the never-deleted audit-meta
    /// stream (the derived `admin-<v5-uuid>` id) that
    /// `EventStore::delete_stream` / `archive_stream` are forbidden to
    /// touch. The point: an `eventstore-archive` or
    /// `retention-purge` of the Authorization category cannot truncate
    /// its own invocation trail, because the trail does not live on the
    /// Authorization stream.
    ///
    /// Every other kind (`noop`, `scan`, …) — and, fail-safe, any
    /// unrecognised string the upstream `ADMIN_INVOKABLE_TASK_KINDS` allowlist
    /// would have rejected — routes to [`StreamId::authorization`],
    /// exactly as before: zero behaviour change for non-destructive
    /// kinds.
    ///
    /// Pure, zero-I/O, total. Reuses the existing closed domain
    /// classifier — it does **not** introduce a parallel destructive-kind
    /// list (a new classifier here would be the scope-creep regression
    /// `DESTRUCTIVE_TASK_KINDS`'s doc warns against).
    ///
    /// **Per kind, deliberately — not per invocation.** Unlike the
    /// destructive-authority gate and the durable idempotency key,
    /// which both read
    /// [`task_invocation_destructive_authority`](hort_domain::events::task_invocation_destructive_authority),
    /// audit routing asks the coarser question on purpose: a
    /// `retention-evaluate` dry run's `TaskInvoked` belongs on the
    /// never-deleted stream with the executions it is deciding about, so
    /// the two are readable as one trail and neither can be truncated by
    /// the kind it audits. Narrowing this to the invocation would scatter
    /// that trail across two streams for no gain.
    ///
    /// **Split emit-sites (intentional):**
    /// `TaskUseCase` only ever emits `TaskInvoked`; the `TaskFailed`
    /// audit record is emitted by
    /// [`TaskDispatcher::record_outcome_for_row`](crate::task_dispatcher::TaskDispatcher),
    /// which is where a `jobs` row's result state is written. This
    /// shared pure helper is what both call, so the invocation and the
    /// failure of one run cannot come to disagree about which stream
    /// they belong on — a destructive kind's pair stays whole on the
    /// exempt stream, where an `eventstore-archive` cannot truncate the
    /// record of its own failure.
    #[must_use]
    pub fn task_audit_stream(kind: &str) -> StreamId {
        if task_kind_is_destructive(kind) {
            StreamId::eventstore_retention()
        } else {
            StreamId::authorization()
        }
    }

    /// Enqueue an admin task.
    ///
    /// Steps:
    /// 1. Validate `kind` is in the v1 allowlist.
    /// 2. Per-invocation authz via [`Self::authorize_kind`] (coarse
    ///    `AdminTaskInvoke` AND, for destructive invocations, the
    ///    destructive permission that invocation needs).
    /// 3. Insert a `jobs` row with `status='pending'` via `JobsRepository::enqueue_task`.
    /// 4. Append `TaskInvoked` on the kind-routed audit stream
    ///    ([`Self::task_audit_stream`] — destructive kinds land on the
    ///    never-deleted `eventstore_retention()` stream; all others on
    ///    `authorization()`).
    /// 5. If the append fails, attempt a compensating delete (best-effort).
    ///
    /// Returns the [`EnqueueOutcome`] on success — [`EnqueueOutcome::Enqueued`]
    /// for a fresh insert (the common case) or [`EnqueueOutcome::Duplicate`]
    /// when an `idempotency_key` collides with an existing row's
    /// per-UTC-day claim (ADR 0028).
    ///
    /// # `idempotency_key` semantics
    ///
    /// - `None` preserves today's behaviour exactly: the DB-side
    ///   partial-unique check is inert, every call produces a fresh
    ///   `EnqueueOutcome::Enqueued`. Non-destructive call sites pass
    ///   `None`.
    /// - `Some(k)` engages the `jobs_idempotency_key_uq` partial-unique
    ///   index. A second call with the same key returns
    ///   `EnqueueOutcome::Duplicate { existing_job_id }` — the existing
    ///   row's id, no new insert (the original
    ///   enqueue already owns the jobs row). The key is derived
    ///   server-side for destructive kinds.
    ///
    /// # Audit semantics
    ///
    /// Both branches emit `TaskInvoked`. On the `Duplicate` branch the
    /// event carries `duplicate_of: Some(existing_job_id)`, so a dedup
    /// hit is auditable distinct from a fresh enqueue rather than
    /// double-counting as one.
    ///
    /// # RBAC denial
    ///
    /// Denial is logged at `info!` (audit signal). The returned error is
    /// `AppError::Domain(DomainError::Forbidden(…))`.
    ///
    /// # Compensating-delete limitation
    ///
    /// The INSERT and the event-store append are not inside a shared
    /// Postgres transaction (the `EventStore` port does not expose one).
    /// If the append fails, we attempt `delete_job` to undo the INSERT.
    /// If that delete does not roll the row back, the `jobs` row exists
    /// without an audit event.
    ///
    /// An orphaned row is one with no corresponding `TaskInvoked` event on
    /// the kind-routed audit stream (the `authorization()` stream for
    /// ordinary kinds, the `eventstore_retention()` audit-meta stream for
    /// destructive kinds) for the same `job_id`. Searching for it by
    /// `status='pending'` alone finds only the case where the delete
    /// errored: when it returned
    /// [`CompensatingDelete::NoLongerPending`] the row is `running` or
    /// already terminal, because a worker claimed it before the delete
    /// reached it. Removing that row is not a recovery — the task is
    /// executing, or has executed, and only its own side effects say what
    /// it did.
    #[tracing::instrument(skip(self))]
    pub async fn enqueue(
        &self,
        actor: &CallerPrincipal,
        kind: &str,
        params: &serde_json::Value,
        idempotency_key: Option<&IdempotencyKey>,
    ) -> AppResult<EnqueueOutcome> {
        // 1. Validate kind before doing any I/O.
        if !ADMIN_INVOKABLE_TASK_KINDS.contains(&kind) {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "unknown task kind {kind:?}; expected one of {ADMIN_INVOKABLE_TASK_KINDS:?}"
            ))));
        }
        // 1b. An in-process kind is never queued: no worker handles it, so
        //     the row would sit `pending` forever while the caller was
        //     told it had been accepted.
        if task_kind_runs_in_process(kind) {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "task kind {kind:?} runs in the server process that receives the \
                 invocation and is never queued"
            ))));
        }

        // 2. Per-kind authz (defense-in-depth: the handler calls this
        //    first, before param-validate / idempotency probe; calling it
        //    again here keeps a direct use-case caller independently
        //    gated). Shared logic — no parallel evaluator.
        self.authorize_kind(actor, kind, params)?;

        // 3. Insert jobs row. The ordinal is decided from `(kind,
        //    trigger_source)`, not named here; see
        //    `ADMIN_INVOKE_TRIGGER_SOURCE` for why this path's trigger
        //    source is `'manual'`.
        let outcome = self
            .jobs
            .enqueue_task(
                kind,
                params,
                Some(actor.user_id),
                queue_priority(kind, ADMIN_INVOKE_TRIGGER_SOURCE),
                ADMIN_INVOKE_TRIGGER_SOURCE,
                idempotency_key,
            )
            .await?;

        // 4. Resolve the audit shape from the outcome.
        //
        //    Both
        //    branches emit `TaskInvoked`, with `duplicate_of` flagging
        //    the dedup hit. On the `Duplicate` branch, `task_job_id`
        //    carries the *existing* row's id — the row that was
        //    logically enqueued — and `duplicate_of = Some(existing_id)`
        //    marks this as a DB partial-unique-index dedup event so
        //    reviewers can reconstruct dedup decisions from the audit
        //    stream without correlating against the `jobs` table.
        let (audit_job_id, duplicate_of, is_fresh_enqueue) = match outcome {
            EnqueueOutcome::Enqueued { job_id } => (job_id, None, true),
            EnqueueOutcome::Duplicate { existing_job_id } => {
                (existing_job_id, Some(existing_job_id), false)
            }
        };

        // 5. Compute params digest and append TaskInvoked. The audit
        //    stream is kind-dependent:
        //    destructive kinds route to the never-deleted
        //    `eventstore_retention()` audit-meta stream so a destructive
        //    run cannot truncate its own invocation trail; every other
        //    kind stays on `authorization()` (no behaviour change).
        let params_digest = TaskInvoked::compute_params_digest(params);
        let stream_id = Self::task_audit_stream(kind);
        let event = DomainEvent::TaskInvoked(TaskInvoked {
            task_job_id: audit_job_id,
            kind: kind.to_string(),
            params_digest,
            duplicate_of,
        });
        let correlation_id = Uuid::new_v4();

        // Bounded CAS retry through the crate's one `ExpectedVersion::Any`
        // conflict-retry helper. `Any` means the adapter re-reads the
        // stream tail itself on every attempt, so a losing
        // `DomainError::Conflict` is resolved by re-invoking `append`
        // with a fresh, byte-identical `AppendEvents` — this append
        // protects no decision taken from the stream's content, which is
        // exactly the shape that helper is for. Only `Conflict` is
        // retried; any other error fails fast and consumes none of the
        // budget, and an exhausted budget returns the final `Conflict`
        // verbatim into the compensating-delete path below.
        //
        // `TaskFailed`, the other half of this audit pair, appends to the
        // stream `task_audit_stream` routes it to through the same helper
        // and the same budget. The two halves are written to one stream on
        // purpose, so one of them retrying while the other did not left
        // the pair with two durability promises — and the half that could
        // vanish under contention did so as a log line only.
        let append_result = append_any_with_conflict_retry(
            self.events.as_ref(),
            EVENT_APPEND_RETRY_ATTEMPTS,
            event_append_backoff,
            || AppendEvents {
                stream_id: stream_id.clone(),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend::new(event.clone())],
                correlation_id,
                causation_id: None,
                actor: Actor::Api(ApiActor {
                    user_id: actor.user_id,
                }),
            },
        )
        .await;

        // A `Conflict` can only reach here with the budget spent — the
        // helper absorbs every intermediate one — so this is the
        // exhausted-budget signal and not a first-attempt failure.
        if let Err(DomainError::Conflict(_)) = &append_result {
            tracing::warn!(
                job_id = %audit_job_id,
                kind,
                attempts = EVENT_APPEND_RETRY_ATTEMPTS,
                "TaskInvoked append retry budget exhausted (transient contention)",
            );
        }

        if let Err(append_err) = append_result {
            // 6. Compensating delete — best-effort; log the outcome but do
            //    NOT mask the original error.
            //
            //    **Only the fresh-enqueue branch compensates.** On the
            //    `Duplicate` branch the existing row is owned by the
            //    prior enqueue's audit chain; deleting it would corrupt
            //    that chain (and undo a prior successful audit). We
            //    surface the append error to the caller verbatim; the
            //    next same-day enqueue will dedup against the existing
            //    row again, and the operator-visible failure is the
            //    missing TaskInvoked on the duplicate event itself.
            //
            // Limitation, in two shapes — the `jobs` row exists without an
            // audit event either way, but the row is in a different state
            // and the recovery differs (see the module-level doc):
            //
            //  - the compensating delete errors: the row is still
            //    `pending` and unclaimed, so purging it undoes the enqueue;
            //  - the compensating delete matches nothing
            //    (`NoLongerPending`): a worker claimed the row inside the
            //    append window and the task is executing un-audited.
            //    Purging the row does not undo what it did.
            tracing::warn!(
                job_id = %audit_job_id,
                kind,
                duplicate = !is_fresh_enqueue,
                error = %append_err,
                "TaskInvoked append failed",
            );
            if is_fresh_enqueue {
                match self.jobs.delete_job(audit_job_id).await {
                    // The insert is undone; nothing ran and nothing is
                    // owed an audit event.
                    Ok(CompensatingDelete::RolledBack) => {}
                    Ok(CompensatingDelete::NoLongerPending) => {
                        tracing::error!(
                            job_id = %audit_job_id,
                            kind,
                            "compensating delete of jobs row matched no pending row — the \
                             row was already claimed and the task is executing with no \
                             TaskInvoked audit event; operator should inspect jobs WHERE \
                             id = job_id, which is no longer pending, and reconcile the \
                             execution from its own side effects",
                        );
                    }
                    Err(del_err) => {
                        tracing::error!(
                            job_id = %audit_job_id,
                            kind,
                            error = %del_err,
                            "compensating delete of jobs row failed — row may be orphaned \
                             and still pending; operator should inspect jobs WHERE \
                             id = job_id",
                        );
                    }
                }
            }
            return Err(append_err.into());
        }

        Ok(outcome)
    }

    /// Run an [`IN_PROCESS_TASK_KINDS`] member inside this request.
    ///
    /// Steps:
    /// 1. Validate `kind` is admin-invokable **and** in-process.
    /// 2. Per-invocation authz via [`Self::authorize_kind`] — the same
    ///    gate a queued invocation passes.
    /// 3. Choose the run's id and append its `TaskInvoked` on the
    ///    kind-routed audit stream **before** running anything: an
    ///    in-process task acts immediately, so an audit append that fails
    ///    afterwards would leave an action with no record of who asked
    ///    for it. A failed append returns the error and nothing runs.
    /// 4. Run the registered [`InProcessTask`].
    /// 5. Record the outcome as one terminal `jobs` row under the audited
    ///    id ([`JobsRepository::record_in_process_run`]) — the row an
    ///    operator reads back through `GET /api/v1/admin/tasks/{id}`, and
    ///    the newest-completed input the kind's boot-time liveness gauge
    ///    reads.
    ///
    /// # Errors
    ///
    /// `Validation` for an unknown or queued kind; `Forbidden` from the
    /// authz gate; `Invariant` when no executor is registered for the
    /// kind (a composition defect); the event-store error when the audit
    /// append fails (nothing ran); and the repository error when the run
    /// happened but its row could not be written — logged at `error!`
    /// with the outcome, because the work is done and only its record is
    /// missing.
    #[tracing::instrument(skip(self))]
    pub async fn run_in_process(
        &self,
        actor: &CallerPrincipal,
        kind: &str,
        params: &serde_json::Value,
    ) -> AppResult<InProcessRun> {
        if !ADMIN_INVOKABLE_TASK_KINDS.contains(&kind) || !task_kind_runs_in_process(kind) {
            return Err(AppError::Domain(DomainError::Validation(format!(
                "task kind {kind:?} does not run in-process; expected one of \
                 {IN_PROCESS_TASK_KINDS:?}"
            ))));
        }
        self.authorize_kind(actor, kind, params)?;
        let task = self.in_process.get(kind).cloned().ok_or_else(|| {
            AppError::Domain(DomainError::Invariant(format!(
                "no in-process executor registered for task kind {kind:?}"
            )))
        })?;

        let job_id = Uuid::new_v4();
        let started_at = chrono::Utc::now();
        let stream_id = Self::task_audit_stream(kind);
        let event = DomainEvent::TaskInvoked(TaskInvoked {
            task_job_id: job_id,
            kind: kind.to_string(),
            params_digest: TaskInvoked::compute_params_digest(params),
            duplicate_of: None,
        });
        let correlation_id = Uuid::new_v4();
        append_any_with_conflict_retry(
            self.events.as_ref(),
            EVENT_APPEND_RETRY_ATTEMPTS,
            event_append_backoff,
            || AppendEvents {
                stream_id: stream_id.clone(),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend::new(event.clone())],
                correlation_id,
                causation_id: None,
                actor: Actor::Api(ApiActor {
                    user_id: actor.user_id,
                }),
            },
        )
        .await
        .inspect_err(|err| {
            tracing::warn!(
                %job_id,
                kind,
                error = %err,
                "TaskInvoked append failed; the in-process task was not run",
            );
        })?;

        let outcome = task.run(params).await;

        let record = InProcessRunRecord {
            job_id,
            kind: kind.to_string(),
            params: params.clone(),
            actor_id: actor.user_id,
            started_at,
            finished_at: chrono::Utc::now(),
            outcome,
        };
        if let Err(err) = self.jobs.record_in_process_run(&record).await {
            tracing::error!(
                %job_id,
                kind,
                outcome = ?record.outcome,
                error = %err,
                "in-process task ran but its jobs row could not be written; the TaskInvoked \
                 audit event names a job id with no row",
            );
            return Err(err.into());
        }
        Ok(InProcessRun {
            job_id,
            outcome: record.outcome,
        })
    }

    /// List jobs with optional filtering and cursor-based pagination.
    ///
    /// Delegates to [`JobsRepository::list_jobs`]. Read-only — no RBAC
    /// check beyond requiring a valid principal at the handler layer.
    #[tracing::instrument(skip(self))]
    pub async fn list_jobs(
        &self,
        filter: ListJobsFilter,
        limit: u32,
        cursor: Option<Uuid>,
    ) -> AppResult<ListJobsPage> {
        self.jobs
            .list_jobs(filter, limit, cursor)
            .await
            .map_err(AppError::from)
    }

    /// Fetch a single jobs row by id.
    ///
    /// Returns `Ok(None)` when the row does not exist. Read-only.
    #[tracing::instrument(skip(self))]
    pub async fn get_job(&self, job_id: Uuid) -> AppResult<Option<JobRow>> {
        self.jobs.get_job(job_id).await.map_err(AppError::from)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use uuid::Uuid;

    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::events::{
        DomainEvent, PersistedEvent, StreamCategory, StreamId, TaskInvoked,
        ADMIN_INVOKABLE_TASK_KINDS,
    };
    use hort_domain::ports::event_store::{
        AppendEvents, AppendResult, EventStore, ReadFrom, SubscribeFrom,
    };
    use hort_domain::ports::jobs_repository::{
        InProcessRunOutcome, JobsRepository, ResultWriteOutcome, ScanJob,
    };
    use hort_domain::ports::BoxFuture;
    use hort_domain::types::ContentHash;

    use crate::rbac::RbacEvaluator;
    use crate::use_cases::test_support::tracing_capture::capture_audit_events;
    use crate::use_cases::test_support::{MockEventStore, MockJobsRepository};

    // -----------------------------------------------------------------------
    // Mock infrastructure
    // -----------------------------------------------------------------------

    /// Mock that panics on any call — used for the "port must never be called"
    /// assertions (RBAC denial, kind validation failure).
    struct PanicJobsRepository;

    impl JobsRepository for PanicJobsRepository {
        fn claim_scan_jobs<'a>(
            &'a self,
            _worker_id: &'a str,
            _batch_size: u32,
            _lock_duration: Duration,
        ) -> BoxFuture<'a, DomainResult<Vec<ScanJob>>> {
            panic!("PanicJobsRepository::claim_scan_jobs must not be called");
        }
        fn mark_completed<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _result_summary: serde_json::Value,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            panic!("PanicJobsRepository::mark_completed must not be called");
        }
        fn reschedule<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _backoff: Duration,
            _last_error: &'a str,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            panic!("PanicJobsRepository::reschedule must not be called");
        }
        fn mark_failed<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _last_error: &'a str,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            panic!("PanicJobsRepository::mark_failed must not be called");
        }
        fn enqueue_scan<'a>(
            &'a self,
            _artifact_id: Uuid,
            _repository_id: Uuid,
            _content_hash: &'a ContentHash,
            _format: &'a str,
            _priority: i16,
            _trigger_source: &'a str,
        ) -> BoxFuture<'a, DomainResult<Uuid>> {
            panic!("PanicJobsRepository::enqueue_scan must not be called");
        }
        fn enqueue_task<'a>(
            &'a self,
            _kind: &'a str,
            _params: &'a serde_json::Value,
            _actor_id: Option<Uuid>,
            _priority: i16,
            _trigger_source: &'a str,
            _idempotency_key: Option<&'a IdempotencyKey>,
        ) -> BoxFuture<'a, DomainResult<EnqueueOutcome>> {
            panic!("PanicJobsRepository::enqueue_task must not be called");
        }
        fn delete_job<'a>(
            &'a self,
            _job_id: Uuid,
        ) -> BoxFuture<'a, DomainResult<CompensatingDelete>> {
            panic!("PanicJobsRepository::delete_job must not be called");
        }
    }

    /// Mock that panics on any call — used for the "event store must never be
    /// called" assertions (RBAC denial, kind validation failure).
    struct PanicEventStore;

    impl EventStore for PanicEventStore {
        fn append(&self, _batch: AppendEvents) -> BoxFuture<'_, DomainResult<AppendResult>> {
            panic!("PanicEventStore::append must not be called");
        }
        fn read_stream(
            &self,
            _stream_id: &StreamId,
            _from: ReadFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
            panic!("PanicEventStore::read_stream must not be called");
        }
        fn read_category(
            &self,
            _category: StreamCategory,
            _from: SubscribeFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
            panic!("PanicEventStore::read_category must not be called");
        }
        fn delete_stream(
            &self,
            _stream_id: StreamId,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>> {
            panic!("PanicEventStore::delete_stream must not be called");
        }
        fn archive_stream(
            &self,
            _stream_id: StreamId,
            _target: &str,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>> {
            panic!("PanicEventStore::archive_stream must not be called");
        }
    }

    /// Recorded call to `enqueue_task`.
    #[derive(Debug, Clone)]
    struct EnqueueCall {
        kind: String,
        params: serde_json::Value,
        actor_id: Option<Uuid>,
        /// The idempotency key passed by the
        /// caller (cloned, since the mock cannot retain the borrow).
        /// `None` is the non-destructive default; `Some(_)` is the
        /// destructive-cron path.
        idempotency_key: Option<IdempotencyKey>,
    }

    /// Recorded call to `delete_job`.
    #[derive(Debug, Clone)]
    struct DeleteCall {
        job_id: Uuid,
    }

    /// Mock `JobsRepository` that records calls and returns a fixed `Uuid`.
    struct RecordingJobsRepository {
        enqueue_calls: Mutex<Vec<EnqueueCall>>,
        delete_calls: Mutex<Vec<DeleteCall>>,
        return_id: Uuid,
        enqueue_error: Option<DomainError>,
        /// When `Some`, `enqueue_task` returns
        /// `EnqueueOutcome::Duplicate { existing_job_id }` instead of
        /// `Enqueued`. Used by the unit tests pinning the
        /// pass-through semantics on the Duplicate branch.
        duplicate_existing_id: Option<Uuid>,
        /// What the compensating `delete_job` reports. The use case
        /// branches three ways on it, so the double has to be able to
        /// produce all three; `Ok(RolledBack)` is the default — the
        /// delete removed the still-unclaimed row it inserted.
        delete_outcome: DomainResult<CompensatingDelete>,
    }

    impl RecordingJobsRepository {
        fn new(return_id: Uuid) -> Self {
            Self {
                enqueue_calls: Mutex::new(Vec::new()),
                delete_calls: Mutex::new(Vec::new()),
                return_id,
                enqueue_error: None,
                duplicate_existing_id: None,
                delete_outcome: Ok(CompensatingDelete::RolledBack),
            }
        }

        /// Make `enqueue_task` return
        /// `EnqueueOutcome::Duplicate { existing_job_id }` instead of
        /// the default `Enqueued` outcome.
        fn with_duplicate(existing: Uuid) -> Self {
            Self {
                enqueue_calls: Mutex::new(Vec::new()),
                delete_calls: Mutex::new(Vec::new()),
                return_id: Uuid::nil(),
                enqueue_error: None,
                duplicate_existing_id: Some(existing),
                delete_outcome: Ok(CompensatingDelete::RolledBack),
            }
        }

        /// Make the compensating `delete_job` report that the row was no
        /// longer `pending` — the statement matched nothing because a
        /// worker claimed the row inside the append window.
        fn with_delete_no_longer_pending(mut self) -> Self {
            self.delete_outcome = Ok(CompensatingDelete::NoLongerPending);
            self
        }

        /// Make the compensating `delete_job` fail outright — an
        /// infrastructure error, distinct from "matched nothing".
        fn with_delete_error(mut self, err: DomainError) -> Self {
            self.delete_outcome = Err(err);
            self
        }

        fn enqueue_calls(&self) -> Vec<EnqueueCall> {
            self.enqueue_calls.lock().unwrap().clone()
        }

        fn delete_calls(&self) -> Vec<DeleteCall> {
            self.delete_calls.lock().unwrap().clone()
        }
    }

    impl JobsRepository for RecordingJobsRepository {
        fn claim_scan_jobs<'a>(
            &'a self,
            _worker_id: &'a str,
            _batch_size: u32,
            _lock_duration: Duration,
        ) -> BoxFuture<'a, DomainResult<Vec<ScanJob>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn mark_completed<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _result_summary: serde_json::Value,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            Box::pin(async { Ok(ResultWriteOutcome::Applied) })
        }
        fn reschedule<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _backoff: Duration,
            _last_error: &'a str,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            Box::pin(async { Ok(ResultWriteOutcome::Applied) })
        }
        fn mark_failed<'a>(
            &'a self,
            _job_id: Uuid,
            _attempt: u32,
            _last_error: &'a str,
        ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
            Box::pin(async { Ok(ResultWriteOutcome::Applied) })
        }
        fn enqueue_scan<'a>(
            &'a self,
            _artifact_id: Uuid,
            _repository_id: Uuid,
            _content_hash: &'a ContentHash,
            _format: &'a str,
            _priority: i16,
            _trigger_source: &'a str,
        ) -> BoxFuture<'a, DomainResult<Uuid>> {
            Box::pin(async { Ok(Uuid::nil()) })
        }
        fn enqueue_task<'a>(
            &'a self,
            kind: &'a str,
            params: &'a serde_json::Value,
            actor_id: Option<Uuid>,
            _priority: i16,
            _trigger_source: &'a str,
            idempotency_key: Option<&'a IdempotencyKey>,
        ) -> BoxFuture<'a, DomainResult<EnqueueOutcome>> {
            self.enqueue_calls.lock().unwrap().push(EnqueueCall {
                kind: kind.to_string(),
                params: params.clone(),
                actor_id,
                idempotency_key: idempotency_key.cloned(),
            });
            if let Some(ref e) = self.enqueue_error {
                let e = e.clone();
                Box::pin(async move { Err(e) })
            } else if let Some(existing) = self.duplicate_existing_id {
                Box::pin(async move {
                    Ok(EnqueueOutcome::Duplicate {
                        existing_job_id: existing,
                    })
                })
            } else {
                let id = self.return_id;
                Box::pin(async move { Ok(EnqueueOutcome::Enqueued { job_id: id }) })
            }
        }
        fn delete_job<'a>(
            &'a self,
            job_id: Uuid,
        ) -> BoxFuture<'a, DomainResult<CompensatingDelete>> {
            self.delete_calls
                .lock()
                .unwrap()
                .push(DeleteCall { job_id });
            let outcome = self.delete_outcome.clone();
            Box::pin(async move { outcome })
        }
    }

    /// Recorded call to `EventStore::append`.
    #[derive(Debug, Clone)]
    struct AppendCall {
        batch: AppendEvents,
    }

    /// Mock `EventStore` that records appends and can be configured to fail.
    struct RecordingEventStore {
        append_calls: Mutex<Vec<AppendCall>>,
        fail_on_append: bool,
    }

    impl RecordingEventStore {
        fn new() -> Self {
            Self {
                append_calls: Mutex::new(Vec::new()),
                fail_on_append: false,
            }
        }

        fn new_failing() -> Self {
            Self {
                append_calls: Mutex::new(Vec::new()),
                fail_on_append: true,
            }
        }

        fn append_calls(&self) -> Vec<AppendCall> {
            self.append_calls.lock().unwrap().clone()
        }
    }

    impl EventStore for RecordingEventStore {
        fn append(&self, batch: AppendEvents) -> BoxFuture<'_, DomainResult<AppendResult>> {
            self.append_calls.lock().unwrap().push(AppendCall {
                batch: batch.clone(),
            });
            if self.fail_on_append {
                Box::pin(async { Err(DomainError::Conflict("mock event-store conflict".into())) })
            } else {
                Box::pin(async {
                    Ok(AppendResult {
                        stream_position: 0,
                        global_positions: vec![0],
                    })
                })
            }
        }
        fn read_stream(
            &self,
            _stream_id: &StreamId,
            _from: ReadFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn read_category(
            &self,
            _category: StreamCategory,
            _from: SubscribeFrom,
            _max_count: u64,
        ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_stream(
            &self,
            _stream_id: StreamId,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>> {
            Box::pin(async { Ok(hort_domain::ports::event_store::SealOutcome::Sealed) })
        }
        fn archive_stream(
            &self,
            _stream_id: StreamId,
            _target: &str,
            _authority: hort_domain::ports::event_store::SealAuthority,
        ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>> {
            Box::pin(async { Ok(hort_domain::ports::event_store::SealOutcome::Sealed) })
        }
    }

    // -----------------------------------------------------------------------
    // RBAC helpers
    // -----------------------------------------------------------------------

    /// Build an `RbacEvaluator` that grants `Permission::AdminTaskInvoke`
    /// to any caller carrying the `"task-admin"` claim (claim-based
    /// subject model — `Claims(["task-admin"])`).
    fn rbac_with_task_invoke() -> Arc<ArcSwap<RbacEvaluator>> {
        let grant = PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(vec!["task-admin".to_string()]),
            repository_id: None,
            permission: Permission::AdminTaskInvoke,
            created_at: chrono::Utc::now(),
            managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
            managed_by_digest: None,
        };
        let evaluator = RbacEvaluator::new(vec![grant]);
        Arc::new(ArcSwap::from_pointee(evaluator))
    }

    /// Build an `RbacEvaluator` granting `AdminTaskInvoke` to the
    /// `"task-admin"` claim **plus** both destructive permissions to the
    /// `"destructive"` claim — the two-factor shape a destructive caller
    /// needs now that factor 2 is a grant rather than a claim.
    fn rbac_with_task_invoke_and_destructive() -> Arc<ArcSwap<RbacEvaluator>> {
        let evaluator = RbacEvaluator::new(vec![
            claim_grant(&["task-admin"], Permission::AdminTaskInvoke),
            claim_grant(&["destructive"], Permission::DestroyContent),
            claim_grant(&["destructive"], Permission::DestroyRecord),
        ]);
        Arc::new(ArcSwap::from_pointee(evaluator))
    }

    /// A global claims-subject grant.
    fn claim_grant(required: &[&str], permission: Permission) -> PermissionGrant {
        PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(required.iter().map(|c| (*c).to_string()).collect()),
            repository_id: None,
            permission,
            created_at: chrono::Utc::now(),
            managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    /// Build an `RbacEvaluator` that has NO grants at all (denies everything).
    fn rbac_deny_all() -> Arc<ArcSwap<RbacEvaluator>> {
        let evaluator = RbacEvaluator::new(vec![]);
        Arc::new(ArcSwap::from_pointee(evaluator))
    }

    /// Build a `CallerPrincipal` that carries the `"task-admin"` claim.
    fn caller_with_task_admin_role() -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test-user".into(),
            username: "test-user".into(),
            email: "test@example.com".into(),
            claims: vec!["task-admin".into()],
            token_kind: None,
            issued_at: chrono::Utc::now(),
            token_cap: None,
        }
    }

    /// Build a `CallerPrincipal` carrying `task-admin` AND `destructive`
    /// — both factors under [`rbac_with_task_invoke_and_destructive`],
    /// i.e. authorised for every destructive kind.
    fn caller_with_destructive_grants() -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "destructive-user".into(),
            username: "destructive-user".into(),
            email: "destructive@example.com".into(),
            claims: vec!["task-admin".into(), "destructive".into()],
            token_kind: None,
            issued_at: chrono::Utc::now(),
            token_cap: None,
        }
    }

    /// Build a `CallerPrincipal` carrying the synthetic `admin` claim —
    /// a full admin, who holds every authority **except** the
    /// admin-orthogonal ones.
    fn caller_admin() -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "admin-user".into(),
            username: "admin-user".into(),
            email: "admin@example.com".into(),
            claims: vec!["admin".into()],
            token_kind: None,
            issued_at: chrono::Utc::now(),
            token_cap: None,
        }
    }

    /// Build a `CallerPrincipal` that carries no claims.
    fn caller_no_roles() -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "no-roles-user".into(),
            username: "no-roles-user".into(),
            email: "noroles@example.com".into(),
            claims: vec![],
            token_kind: None,
            issued_at: chrono::Utc::now(),
            token_cap: None,
        }
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    /// Test 6 — happy path: RBAC says yes, jobs returns Uuid, event store accepts.
    #[tokio::test]
    async fn enqueue_happy_path() {
        let expected_job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(expected_job_id));
        let events = Arc::new(RecordingEventStore::new());
        let rbac = rbac_with_task_invoke();
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac,
        );

        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({"dry_run": false});
        let result = use_case.enqueue(&actor, "noop", &params, None).await;

        // Returned outcome matches what jobs returned.
        let outcome = result.expect("expected Ok");
        assert_eq!(
            outcome,
            EnqueueOutcome::Enqueued {
                job_id: expected_job_id
            }
        );

        // jobs port received correct (kind, params, actor_id, idempotency_key) tuple.
        let calls = jobs.enqueue_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].kind, "noop");
        assert_eq!(calls[0].params, params);
        assert_eq!(calls[0].actor_id, Some(actor.user_id));
        assert!(
            calls[0].idempotency_key.is_none(),
            "non-destructive caller passes None"
        );

        // Event store received exactly one TaskInvoked on Authorization stream.
        let append_calls = events.append_calls();
        assert_eq!(append_calls.len(), 1);
        let batch = &append_calls[0].batch;
        assert_eq!(batch.stream_id.category, StreamCategory::Authorization);
        assert_eq!(batch.events.len(), 1);
        match &batch.events[0].event {
            DomainEvent::TaskInvoked(payload) => {
                assert_eq!(payload.task_job_id, expected_job_id);
                assert_eq!(payload.kind, "noop");
                // params_digest validates as a 64-char lowercase hex string.
                assert_eq!(payload.params_digest.len(), 64);
                assert!(payload
                    .params_digest
                    .chars()
                    .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
            }
            other => panic!("expected TaskInvoked, got {other:?}"),
        }
    }

    /// Test 7 — RBAC denial: jobs and event store are never called.
    #[tokio::test]
    async fn enqueue_rbac_denied_does_not_call_ports() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let rbac = rbac_deny_all();
        let use_case = TaskUseCase::new(jobs, events, rbac);

        let actor = caller_no_roles();
        let params = serde_json::json!({});
        let result = use_case.enqueue(&actor, "noop", &params, None).await;

        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Forbidden(_)))),
            "expected Forbidden, got {result:?}"
        );
    }

    /// Test 8 — unknown kind: no port calls.
    #[tokio::test]
    async fn enqueue_unknown_kind_returns_validation_error() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        // Even with a fully-authorised RBAC, kind validation fires first.
        let rbac = rbac_with_task_invoke();
        let use_case = TaskUseCase::new(jobs, events, rbac);

        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({});
        let result = use_case.enqueue(&actor, "bogus-kind", &params, None).await;

        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Validation(_)))),
            "expected Validation, got {result:?}"
        );
    }

    /// `"scan"` is rejected at the generic enqueue. The row this would
    /// have written carries none of the four scan-typed columns the
    /// claim's `decide_kind_fields` requires, so it could only ever be
    /// an unclaimable row — the source is closed here rather than
    /// terminally resolved at claim time. Operator rescans use
    /// `ManualRescanUseCase` → `JobsRepository::enqueue_scan`.
    #[tokio::test]
    async fn enqueue_rejects_bare_scan_kind() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let rbac = rbac_with_task_invoke();
        let use_case = TaskUseCase::new(jobs, events, rbac);

        let actor = caller_with_task_admin_role();
        let result = use_case
            .enqueue(&actor, "scan", &serde_json::json!({}), None)
            .await;

        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Validation(_)))),
            "a bare scan enqueue must be refused, not written as a poison row; got {result:?}"
        );
    }

    /// Test 9 — event-store append failure triggers compensating delete.
    #[tokio::test]
    async fn enqueue_event_store_failure_triggers_compensating_delete() {
        let expected_job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(expected_job_id));
        let events = Arc::new(RecordingEventStore::new_failing());
        let rbac = rbac_with_task_invoke();
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac,
        );

        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({"kind": "test"});
        let result = use_case.enqueue(&actor, "noop", &params, None).await;

        // Overall enqueue fails.
        assert!(result.is_err(), "expected Err after event-store failure");

        // Compensating delete was called with the correct job_id.
        let delete_calls = jobs.delete_calls();
        assert_eq!(delete_calls.len(), 1);
        assert_eq!(delete_calls[0].job_id, expected_job_id);
    }

    /// Test 10 — params_digest in the emitted TaskInvoked matches blake3 of params.
    #[tokio::test]
    async fn enqueue_params_digest_matches_blake3_of_params() {
        let expected_job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(expected_job_id));
        let events = Arc::new(RecordingEventStore::new());
        let rbac = rbac_with_task_invoke();
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac,
        );

        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({"target": "npm-registry", "limit": 42});
        use_case
            .enqueue(&actor, "cron-rescan-tick", &params, None)
            .await
            .unwrap();

        let append_calls = events.append_calls();
        assert_eq!(append_calls.len(), 1);
        let DomainEvent::TaskInvoked(payload) = &append_calls[0].batch.events[0].event else {
            panic!("expected TaskInvoked");
        };

        // Re-compute the expected digest and compare.
        let expected_digest = TaskInvoked::compute_params_digest(&params);
        assert_eq!(payload.params_digest, expected_digest);
    }

    /// Test — every queued value in `ADMIN_INVOKABLE_TASK_KINDS` is
    /// accepted, and every in-process one is refused without touching a
    /// port (a queued row of it is a row no worker will ever claim).
    #[tokio::test]
    async fn enqueue_all_valid_kinds_accepted() {
        for kind in ADMIN_INVOKABLE_TASK_KINDS {
            if task_kind_runs_in_process(kind) {
                let use_case = TaskUseCase::new(
                    Arc::new(PanicJobsRepository),
                    crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore)),
                    rbac_with_task_invoke_and_destructive(),
                );
                let result = use_case
                    .enqueue(
                        &caller_with_destructive_grants(),
                        kind,
                        &serde_json::json!({}),
                        None,
                    )
                    .await;
                assert!(
                    matches!(
                        &result,
                        Err(AppError::Domain(DomainError::Validation(msg))) if msg.contains("never queued")
                    ),
                    "an in-process kind {kind:?} must be refused, got {result:?}"
                );
                continue;
            }
            let job_id = Uuid::new_v4();
            let jobs = Arc::new(RecordingJobsRepository::new(job_id));
            let events = Arc::new(RecordingEventStore::new());
            // Caller carries BOTH factors (AdminTaskInvoke + both
            // destructive permissions) so this "every valid kind is
            // accepted" assertion holds across ordinary AND destructive
            // kinds under the per-kind destructive tier.
            let rbac = rbac_with_task_invoke_and_destructive();
            let use_case = TaskUseCase::new(
                Arc::clone(&jobs) as _,
                crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
                rbac,
            );
            let actor = caller_with_destructive_grants();
            let params = serde_json::json!({});
            let result = use_case.enqueue(&actor, kind, &params, None).await;
            assert!(
                result.is_ok(),
                "expected Ok for valid kind {kind:?}, got {result:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // In-process runs
    // -----------------------------------------------------------------------

    /// An in-process task whose outcome is scripted and whose runs are
    /// counted.
    struct ScriptedTask {
        kind: &'static str,
        outcome: InProcessRunOutcome,
        runs: Mutex<usize>,
    }

    impl ScriptedTask {
        fn new(kind: &'static str, outcome: InProcessRunOutcome) -> Self {
            Self {
                kind,
                outcome,
                runs: Mutex::new(0),
            }
        }
        fn runs(&self) -> usize {
            *self.runs.lock().unwrap()
        }
    }

    impl InProcessTask for ScriptedTask {
        fn kind(&self) -> &'static str {
            self.kind
        }
        fn run<'a>(&'a self, _params: &'a serde_json::Value) -> BoxFuture<'a, InProcessRunOutcome> {
            *self.runs.lock().unwrap() += 1;
            let outcome = self.outcome.clone();
            Box::pin(async move { outcome })
        }
    }

    fn completed() -> InProcessRunOutcome {
        InProcessRunOutcome::Completed {
            result_summary: serde_json::json!({"orphan_count": 0}),
        }
    }

    fn in_process_use_case(
        jobs: Arc<MockJobsRepository>,
        events: Arc<RecordingEventStore>,
        task: Arc<ScriptedTask>,
    ) -> TaskUseCase {
        TaskUseCase::new(
            jobs as _,
            crate::event_store_publisher::wrap_for_test(events),
            rbac_with_task_invoke(),
        )
        .with_in_process_task(task)
        .expect("staging-sweep is an in-process kind")
    }

    #[test]
    fn with_in_process_task_refuses_a_queued_kind_and_a_second_executor() {
        let base = || {
            TaskUseCase::new(
                Arc::new(PanicJobsRepository),
                crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore)),
                rbac_deny_all(),
            )
        };
        let queued = Arc::new(ScriptedTask::new("noop", completed()));
        let err = base()
            .with_in_process_task(queued)
            .err()
            .expect("a queued kind must be refused");
        assert!(
            matches!(&err, AppError::Domain(DomainError::Validation(m)) if m.contains("not an in-process kind")),
            "{err:?}"
        );

        let first = Arc::new(ScriptedTask::new("staging-sweep", completed()));
        let second = Arc::new(ScriptedTask::new("staging-sweep", completed()));
        let err = base()
            .with_in_process_task(first)
            .unwrap()
            .with_in_process_task(second)
            .err()
            .expect("a second executor must be refused");
        assert!(
            matches!(&err, AppError::Domain(DomainError::Validation(m)) if m.contains("registered twice")),
            "{err:?}"
        );
    }

    /// The happy path: audit first, then run, then one terminal row under
    /// the audited id carrying the outcome, the params and the actor.
    #[tokio::test]
    async fn run_in_process_audits_runs_and_records_one_row_under_the_audited_id() {
        let jobs = Arc::new(MockJobsRepository::new());
        let events = Arc::new(RecordingEventStore::new());
        let task = Arc::new(ScriptedTask::new("staging-sweep", completed()));
        let use_case = in_process_use_case(jobs.clone(), events.clone(), task.clone());
        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({});

        let run = use_case
            .run_in_process(&actor, "staging-sweep", &params)
            .await
            .expect("the run succeeds");

        assert_eq!(run.outcome, completed());
        assert_eq!(task.runs(), 1);

        let appends = events.append_calls();
        assert_eq!(appends.len(), 1);
        assert_eq!(
            appends[0].batch.stream_id.category,
            StreamCategory::Authorization
        );
        match &appends[0].batch.events[0].event {
            DomainEvent::TaskInvoked(payload) => {
                assert_eq!(payload.task_job_id, run.job_id);
                assert_eq!(payload.kind, "staging-sweep");
                assert_eq!(
                    payload.params_digest,
                    TaskInvoked::compute_params_digest(&params)
                );
                assert_eq!(payload.duplicate_of, None);
            }
            other => panic!("expected TaskInvoked, got {other:?}"),
        }

        let rows = jobs.in_process_runs();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].job_id, run.job_id);
        assert_eq!(rows[0].kind, "staging-sweep");
        assert_eq!(rows[0].actor_id, actor.user_id);
        assert_eq!(rows[0].params, params);
        assert_eq!(rows[0].outcome, completed());
        assert!(rows[0].finished_at >= rows[0].started_at);
    }

    /// A failed run is recorded as failed, and returned as such.
    #[tokio::test]
    async fn run_in_process_records_a_failed_outcome() {
        let failed = InProcessRunOutcome::Failed {
            reason: "blind".into(),
        };
        let jobs = Arc::new(MockJobsRepository::new());
        let task = Arc::new(ScriptedTask::new("staging-sweep", failed.clone()));
        let use_case =
            in_process_use_case(jobs.clone(), Arc::new(RecordingEventStore::new()), task);
        let run = use_case
            .run_in_process(
                &caller_with_task_admin_role(),
                "staging-sweep",
                &serde_json::json!({}),
            )
            .await
            .unwrap();
        assert_eq!(run.outcome, failed);
        assert_eq!(jobs.in_process_runs()[0].outcome, failed);
    }

    /// No audit, no run: an append that fails stops the task from
    /// running, writes no row, and says why in the log.
    #[test]
    fn run_in_process_does_not_run_when_the_audit_append_fails() {
        let jobs = Arc::new(MockJobsRepository::new());
        let task = Arc::new(ScriptedTask::new("staging-sweep", completed()));
        let use_case = in_process_use_case(
            jobs.clone(),
            Arc::new(RecordingEventStore::new_failing()),
            task.clone(),
        );
        let (result, events) = capture_audit_events(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(use_case.run_in_process(
                    &caller_with_task_admin_role(),
                    "staging-sweep",
                    &serde_json::json!({}),
                ))
        });
        let err = result.expect_err("a failed audit append must fail the call");
        assert!(
            matches!(err, AppError::Domain(DomainError::Conflict(_))),
            "{err:?}"
        );
        assert_eq!(task.runs(), 0, "nothing runs un-audited");
        assert!(jobs.in_process_runs().is_empty());
        assert!(
            events.iter().any(|e| e.level == tracing::Level::WARN
                && e.fields.get("kind").map(String::as_str) == Some("staging-sweep")
                && e.fields.contains_key("error")
                && e.fields
                    .get("message")
                    .is_some_and(|m| m.contains("was not run"))),
            "the refused run must be logged with its kind and error: {events:?}"
        );
    }

    /// The run happened but its row could not be written: the error is
    /// returned (and logged) rather than reported as success.
    #[tokio::test]
    async fn run_in_process_surfaces_a_row_write_failure() {
        let jobs = Arc::new(MockJobsRepository::new());
        jobs.fail_next_in_process_run(DomainError::Invariant("row write failed".into()));
        let task = Arc::new(ScriptedTask::new("staging-sweep", completed()));
        let use_case = in_process_use_case(
            jobs.clone(),
            Arc::new(RecordingEventStore::new()),
            task.clone(),
        );
        let err = use_case
            .run_in_process(
                &caller_with_task_admin_role(),
                "staging-sweep",
                &serde_json::json!({}),
            )
            .await
            .expect_err("a failed row write must fail the call");
        assert!(
            matches!(err, AppError::Domain(DomainError::Invariant(_))),
            "{err:?}"
        );
        assert_eq!(task.runs(), 1);
    }

    /// Refusals before anything happens: a queued kind, an unknown kind,
    /// an unauthorized caller, and an in-process kind with no executor.
    #[tokio::test]
    async fn run_in_process_refuses_before_touching_any_port() {
        let panicking = |rbac| {
            TaskUseCase::new(
                Arc::new(PanicJobsRepository),
                crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore)),
                rbac,
            )
        };
        let actor = caller_with_task_admin_role();
        let params = serde_json::json!({});

        for kind in ["noop", "not-a-kind"] {
            let err = panicking(rbac_with_task_invoke())
                .run_in_process(&actor, kind, &params)
                .await
                .expect_err("only in-process kinds run in-process");
            assert!(
                matches!(&err, AppError::Domain(DomainError::Validation(m)) if m.contains("does not run in-process")),
                "{kind}: {err:?}"
            );
        }

        let err = panicking(rbac_deny_all())
            .run_in_process(&caller_no_roles(), "staging-sweep", &params)
            .await
            .expect_err("an unauthorized caller is refused");
        assert!(
            matches!(err, AppError::Domain(DomainError::Forbidden(_))),
            "{err:?}"
        );

        let err = panicking(rbac_with_task_invoke())
            .run_in_process(&actor, "staging-sweep", &params)
            .await
            .expect_err("no executor registered");
        assert!(
            matches!(&err, AppError::Domain(DomainError::Invariant(m)) if m.contains("no in-process executor")),
            "{err:?}"
        );
    }

    /// Test 11 — unknown kind fails before RBAC, even for unauthorized
    /// caller. This pins the order-of-checks invariant: kind validation
    /// (CPU-only, fail-fast) must fire before RBAC (requires port calls).
    #[tokio::test]
    async fn enqueue_unknown_kind_before_rbac_even_for_unauthorized_caller() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let rbac = rbac_deny_all();
        let use_case = TaskUseCase::new(jobs, events, rbac);
        let actor = caller_no_roles();
        let result = use_case
            .enqueue(&actor, "bogus-kind", &serde_json::json!({}), None)
            .await;
        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Validation(_)))),
            "kind validation must fire before RBAC; got {result:?}"
        );
    }

    // -- Per-kind destructive tier ------------------------------------------

    /// `authorize_kind`: ordinary kind requires only `AdminTaskInvoke`
    /// (zero behaviour change for `noop`).
    #[tokio::test]
    async fn authorize_kind_ordinary_allows_with_admin_task_invoke_only() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let use_case = TaskUseCase::new(jobs, events, rbac_with_task_invoke());
        let actor = caller_with_task_admin_role();
        assert!(use_case
            .authorize_kind(&actor, "noop", &serde_json::json!({}))
            .is_ok());
    }

    /// `authorize_kind`: a caller WITHOUT `AdminTaskInvoke` is denied an
    /// ordinary kind (unchanged coarse gate).
    #[tokio::test]
    async fn authorize_kind_ordinary_denied_without_admin_task_invoke() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let use_case = TaskUseCase::new(jobs, events, rbac_deny_all());
        let actor = caller_no_roles();
        assert!(matches!(
            use_case.authorize_kind(&actor, "noop", &serde_json::json!({})),
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
    }

    /// Helper: a `TaskUseCase` over panicking ports (authz must answer
    /// before any port is touched) with the given evaluator.
    fn authz_only_use_case(rbac: Arc<ArcSwap<RbacEvaluator>>) -> TaskUseCase {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        TaskUseCase::new(jobs, events, rbac)
    }

    /// `authorize_kind`: a destructive kind is DENIED when the caller
    /// holds `AdminTaskInvoke` but neither destructive permission.
    #[tokio::test]
    async fn authorize_kind_destructive_denied_without_the_destructive_permission() {
        let use_case = authz_only_use_case(rbac_with_task_invoke_and_destructive());
        let actor = caller_with_task_admin_role(); // AdminTaskInvoke only
        for kind in [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ] {
            let r = use_case.authorize_kind(&actor, kind, &serde_json::json!({}));
            assert!(
                matches!(r, Err(AppError::Domain(DomainError::Forbidden(_)))),
                "destructive kind {kind:?} must be Forbidden without its destructive \
                 permission; got {r:?}"
            );
        }
    }

    /// `authorize_kind`: a destructive kind is ALLOWED when the caller
    /// holds `AdminTaskInvoke` AND the destructive permission that kind
    /// needs.
    #[tokio::test]
    async fn authorize_kind_destructive_allowed_with_the_destructive_permission() {
        let use_case = authz_only_use_case(rbac_with_task_invoke_and_destructive());
        let actor = caller_with_destructive_grants();
        for kind in [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ] {
            assert!(
                use_case
                    .authorize_kind(&actor, kind, &serde_json::json!({}))
                    .is_ok(),
                "destructive kind {kind:?} must be allowed with its destructive permission"
            );
        }
    }

    /// **The confusion case.** The two authorities are split by what is
    /// destroyed, so holding the record authority must not authorise a
    /// purge, and holding the content authority must not authorise an
    /// archive. Asserted in both directions over the same caller shape,
    /// because one grant conferring both is exactly the collapse the
    /// split exists to prevent.
    #[tokio::test]
    async fn authorize_kind_one_destructive_permission_does_not_authorise_the_other() {
        // Holds only `destroy_record`.
        let record_only = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            claim_grant(&["task-admin"], Permission::AdminTaskInvoke),
            claim_grant(&["task-admin"], Permission::DestroyRecord),
        ])));
        let use_case = authz_only_use_case(record_only);
        let actor = caller_with_task_admin_role();
        for kind in ["retention-purge", "retention-evaluate"] {
            let r = use_case.authorize_kind(&actor, kind, &serde_json::json!({}));
            assert!(
                matches!(r, Err(AppError::Domain(DomainError::Forbidden(_)))),
                "destroy_record must not authorise {kind:?}, which destroys content; got {r:?}"
            );
        }
        assert!(
            use_case
                .authorize_kind(&actor, "eventstore-archive", &serde_json::json!({}))
                .is_ok(),
            "destroy_record is exactly the authority eventstore-archive needs"
        );

        // Holds only `destroy_content`.
        let content_only = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            claim_grant(&["task-admin"], Permission::AdminTaskInvoke),
            claim_grant(&["task-admin"], Permission::DestroyContent),
        ])));
        let use_case = authz_only_use_case(content_only);
        let r = use_case.authorize_kind(&actor, "eventstore-archive", &serde_json::json!({}));
        assert!(
            matches!(r, Err(AppError::Domain(DomainError::Forbidden(_)))),
            "destroy_content must not authorise an archive, which destroys the record; got {r:?}"
        );
        for kind in ["retention-purge", "retention-evaluate"] {
            assert!(
                use_case
                    .authorize_kind(&actor, kind, &serde_json::json!({}))
                    .is_ok(),
                "destroy_content is exactly the authority {kind:?} needs"
            );
        }
    }

    /// A `ServiceAccount` principal, built the way the shipped
    /// `cronjob-tasks` svc-token arrives: `TokenKind::ServiceAccount`,
    /// no claims (SAs never consume `ClaimMappings`), and a cap that is
    /// a snapshot of its own grants at issuance.
    fn caller_service_account(cap: Vec<Permission>) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::from_u128(0x5A),
            external_id: "sa:cronjob-tasks".into(),
            username: "sa:cronjob-tasks".into(),
            email: "sa+cronjob-tasks@example.invalid".into(),
            claims: vec![],
            token_kind: Some(TokenKind::ServiceAccount),
            issued_at: chrono::Utc::now(),
            token_cap: Some(hort_domain::entities::api_token::TokenCap {
                permissions: cap,
                repository_ids: None,
                per_repository_permissions: None,
            }),
        }
    }

    /// A global `User`-subject grant — the shape a
    /// `serviceAccount`-subject gitops grant resolves to at apply
    /// (ADR 0037), **and** the shape a hand-written
    /// `subject: { kind: user }` naming the SA's backing user produces.
    /// The two are indistinguishable once materialised, which is the
    /// whole reason the runtime gate below exists.
    fn user_grant(user_id: Uuid, permission: Permission) -> PermissionGrant {
        PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::User(user_id),
            repository_id: None,
            permission,
            created_at: chrono::Utc::now(),
            managed_by: hort_domain::entities::managed_by::ManagedBy::GitOps,
            managed_by_digest: Some([0u8; 32]),
        }
    }

    /// The acceptance criterion for a machine identity holding the
    /// content-destructive authority through the grant path that
    /// exists: a token minted for the SA authorises `retention-purge`
    /// and `retention-evaluate` in execute mode, and does **not**
    /// authorise `eventstore-archive`.
    ///
    /// The grants here reach the identity through a **direct `User`
    /// subject**, not a `serviceAccount` one, deliberately: that is the
    /// path the three declaration/mint checks do not close. The
    /// apply-parse validator only sees a `serviceAccount` arm, the
    /// linter's rejection of this shape is downgradable to `Pass`, and
    /// both SA mint functions screen `declared_permissions` rather than
    /// the grant table. So the cap below *also* carries
    /// `DestroyRecord` — the strongest form of the test, in which every
    /// upstream check has been walked around and the runtime gate is
    /// the only thing left.
    #[tokio::test]
    async fn authorize_kind_service_account_may_destroy_content_but_never_the_record() {
        let sa = caller_service_account(vec![
            Permission::AdminTaskInvoke,
            Permission::DestroyContent,
            Permission::DestroyRecord,
        ]);
        let rbac = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            user_grant(sa.user_id, Permission::AdminTaskInvoke),
            user_grant(sa.user_id, Permission::DestroyContent),
            // Present on purpose: the refusal below must not depend on
            // the grant being absent.
            user_grant(sa.user_id, Permission::DestroyRecord),
        ])));
        let use_case = authz_only_use_case(rbac);

        for kind in ["retention-purge", "retention-evaluate"] {
            assert!(
                use_case
                    .authorize_kind(&sa, kind, &serde_json::json!({}))
                    .is_ok(),
                "a machine identity holding destroy_content must be authorised for {kind:?} \
                 in execute mode — that is what the grant is for"
            );
        }

        let r = use_case.authorize_kind(&sa, "eventstore-archive", &serde_json::json!({}));
        let Err(AppError::Domain(DomainError::Forbidden(message))) = r else {
            panic!("a ServiceAccount caller must be refused eventstore-archive; got {r:?}");
        };
        assert!(
            message.contains("which a ServiceAccount may not hold"),
            "the refusal must name the identity, not a missing grant: {message}"
        );
        assert!(
            message.contains("nothing reconstructs a sealed stream"),
            "the refusal must name why: {message}"
        );
    }

    /// The identity refusal is scoped to the credential form, not to
    /// the authority: the same grant set and the same cap authorise
    /// `eventstore-archive` for a non-ServiceAccount caller. Without
    /// this counter-assertion the test above would also pass if the
    /// gate had simply stopped authorising `destroy_record` for
    /// everyone.
    #[tokio::test]
    async fn authorize_kind_record_authority_still_reachable_for_a_human_identity() {
        let human = CallerPrincipal {
            token_kind: Some(TokenKind::CliSession),
            ..caller_service_account(vec![Permission::AdminTaskInvoke, Permission::DestroyRecord])
        };
        let rbac = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            user_grant(human.user_id, Permission::AdminTaskInvoke),
            user_grant(human.user_id, Permission::DestroyRecord),
        ])));
        let use_case = authz_only_use_case(rbac);
        assert!(
            use_case
                .authorize_kind(&human, "eventstore-archive", &serde_json::json!({}))
                .is_ok(),
            "the record authority must stay reachable for a human identity that holds it"
        );
    }

    /// A grant alone does not suffice, and this is the frozen-cap trap
    /// (ADR 0012) stated as a test: the identity holds `destroy_content`
    /// in the live grant table, and the invocation is still refused,
    /// because the token's cap was snapshotted before the grant existed
    /// and the cap leg of `RbacEvaluator::authorize` is an AND.
    ///
    /// This is why adding the grant to the gitops tree is only half of
    /// provisioning a machine identity for the retention tasks — the
    /// token has to be re-minted too. `cronjob-tasks` is PAT-only with
    /// no `fallbackRotation`, so no reconciler interval closes it for an
    /// operator.
    #[tokio::test]
    async fn authorize_kind_grant_without_the_cap_is_still_refused() {
        // Cap frozen at `admin_task_invoke` — the shipped mint before
        // the content permission was declared.
        let sa = caller_service_account(vec![Permission::AdminTaskInvoke]);
        let rbac = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            user_grant(sa.user_id, Permission::AdminTaskInvoke),
            // Applied after the token was minted.
            user_grant(sa.user_id, Permission::DestroyContent),
        ])));
        let use_case = authz_only_use_case(rbac);
        let r = use_case.authorize_kind(&sa, "retention-purge", &serde_json::json!({}));
        assert!(
            matches!(r, Err(AppError::Domain(DomainError::Forbidden(_)))),
            "a grant the token's frozen cap does not carry authorises nothing; got {r:?}"
        );

        // Rotating the token re-snapshots the cap, and the same grant
        // set then authorises the same invocation — so the refusal above
        // is the cap, not the grant.
        let rotated = caller_service_account(vec![
            Permission::AdminTaskInvoke,
            Permission::DestroyContent,
        ]);
        assert!(
            use_case
                .authorize_kind(&rotated, "retention-purge", &serde_json::json!({}))
                .is_ok(),
            "after rotation the same grant set must authorise the invocation"
        );
    }

    /// **Neither destructive authority is implied by `Admin`.** An admin
    /// principal with no destructive grant is refused every destructive
    /// kind; the same principal with the grant is admitted. This is the
    /// tightening the capability exists for — an admin bit nobody decided
    /// to confer destructive authority with no longer confers it.
    #[tokio::test]
    async fn authorize_kind_destructive_is_not_implied_by_admin() {
        let admin = caller_admin();

        // An admin holds `AdminTaskInvoke` by the short-circuit, so factor
        // 1 passes with an empty grant set and factor 2 is what refuses.
        let use_case = authz_only_use_case(rbac_deny_all());
        assert!(
            use_case
                .authorize_kind(&admin, "noop", &serde_json::json!({}))
                .is_ok(),
            "an ordinary kind is still implied by Admin — only the destructive \
             authorities are orthogonal"
        );
        for kind in [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ] {
            let r = use_case.authorize_kind(&admin, kind, &serde_json::json!({}));
            assert!(
                matches!(r, Err(AppError::Domain(DomainError::Forbidden(_)))),
                "an admin without the grant must be refused {kind:?}; got {r:?}"
            );
        }

        // The same admin, with the grants applied on the `admin` claim.
        let granted = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            claim_grant(&["admin"], Permission::DestroyContent),
            claim_grant(&["admin"], Permission::DestroyRecord),
        ])));
        let use_case = authz_only_use_case(granted);
        for kind in [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ] {
            assert!(
                use_case
                    .authorize_kind(&admin, kind, &serde_json::json!({}))
                    .is_ok(),
                "an admin holding the explicit grant must be admitted to {kind:?}"
            );
        }
    }

    /// `authorize_kind`: a destructive kind is still DENIED for a caller
    /// who holds the destructive permission but NOT `AdminTaskInvoke`
    /// (the two-factor AND — the destructive authority alone is
    /// insufficient).
    #[tokio::test]
    async fn authorize_kind_destructive_denied_with_permission_but_no_admin_task_invoke() {
        let destructive_only = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            claim_grant(&["destructive"], Permission::DestroyContent),
            claim_grant(&["destructive"], Permission::DestroyRecord),
        ])));
        let use_case = authz_only_use_case(destructive_only);
        let mut actor = caller_no_roles();
        actor.claims = vec!["destructive".into()];
        assert!(matches!(
            use_case.authorize_kind(&actor, "retention-purge", &serde_json::json!({}),),
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
    }

    #[test]
    fn authorize_kind_retention_dry_run_needs_no_destructive_permission() {
        let use_case = authz_only_use_case(rbac_with_task_invoke_and_destructive());
        let actor = caller_with_task_admin_role();

        assert!(use_case
            .authorize_kind(
                &actor,
                "retention-evaluate",
                &serde_json::json!({ "mode": "dry_run" }),
            )
            .is_ok());
        assert!(matches!(
            use_case.authorize_kind(
                &actor,
                "retention-evaluate",
                &serde_json::json!({ "mode": "execute" }),
            ),
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
    }

    #[test]
    fn authorize_kind_retention_mode_defaults_to_execute_and_rejects_unknown() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let use_case = TaskUseCase::new(jobs, events, rbac_with_task_invoke());
        let actor = caller_with_task_admin_role();

        assert!(matches!(
            use_case.authorize_kind(&actor, "retention-evaluate", &serde_json::json!({})),
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
        assert!(matches!(
            use_case.authorize_kind(
                &actor,
                "retention-evaluate",
                &serde_json::json!({ "mode": "unknown" }),
            ),
            Err(AppError::Domain(DomainError::Validation(_)))
        ));
    }

    /// Defense-in-depth: a direct `enqueue` call (bypassing the handler)
    /// is still gated by the same per-kind authz — a destructive kind
    /// without its destructive permission is denied even though ports
    /// would otherwise run.
    #[tokio::test]
    async fn enqueue_destructive_denied_without_permission_does_not_call_ports() {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        let use_case = TaskUseCase::new(jobs, events, rbac_with_task_invoke());
        let actor = caller_with_task_admin_role(); // AdminTaskInvoke only
        let result = use_case
            .enqueue(&actor, "retention-purge", &serde_json::json!({}), None)
            .await;
        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Forbidden(_)))),
            "direct enqueue of destructive kind must stay gated; got {result:?}"
        );
    }

    #[tokio::test]
    async fn enqueue_retention_mode_enforces_defense_in_depth() {
        let preview_job_id = Uuid::new_v4();
        let preview_jobs = Arc::new(RecordingJobsRepository::new(preview_job_id));
        let preview_events = Arc::new(RecordingEventStore::new());
        let preview_use_case = TaskUseCase::new(
            Arc::clone(&preview_jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&preview_events)),
            rbac_with_task_invoke(),
        );
        let actor = caller_with_task_admin_role();
        let result = preview_use_case
            .enqueue(
                &actor,
                "retention-evaluate",
                &serde_json::json!({ "mode": "dry_run" }),
                None,
            )
            .await;
        assert_eq!(
            result.expect("dry-run enqueue should need no destructive claim"),
            EnqueueOutcome::Enqueued {
                job_id: preview_job_id
            }
        );
        assert_eq!(preview_jobs.enqueue_calls().len(), 1);
        assert_eq!(preview_events.append_calls().len(), 1);

        let denied_use_case = TaskUseCase::new(
            Arc::new(PanicJobsRepository),
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore)),
            rbac_with_task_invoke(),
        );
        let denied = denied_use_case
            .enqueue(
                &actor,
                "retention-evaluate",
                &serde_json::json!({ "mode": "execute" }),
                None,
            )
            .await;
        assert!(matches!(
            denied,
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
    }

    /// Defense-in-depth: a direct `enqueue` of a destructive kind WITH
    /// both factors succeeds and reaches the ports.
    #[tokio::test]
    async fn enqueue_destructive_allowed_with_permission_reaches_ports() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke_and_destructive(),
        );
        let actor = caller_with_destructive_grants();
        let result = use_case
            .enqueue(&actor, "retention-purge", &serde_json::json!({}), None)
            .await;
        assert_eq!(
            result.expect("destructive enqueue should succeed"),
            EnqueueOutcome::Enqueued { job_id }
        );
        assert_eq!(jobs.enqueue_calls().len(), 1);
        assert_eq!(events.append_calls().len(), 1);
    }

    // -- Destructive-kind TaskInvoked audit-stream routing --

    /// `task_audit_stream`: each of the three destructive kinds — the
    /// closed `DESTRUCTIVE_TASK_KINDS` set from the domain helper — routes
    /// to the never-deleted `eventstore_retention()` audit-meta stream so
    /// an `eventstore-archive`/`retention-purge` cannot truncate its own
    /// invocation trail.
    #[test]
    fn task_audit_stream_destructive_kinds_route_to_eventstore_retention() {
        let exempt = StreamId::eventstore_retention();
        for kind in [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ] {
            assert_eq!(
                TaskUseCase::task_audit_stream(kind),
                exempt,
                "destructive kind {kind:?} must route to the exempt audit-meta stream"
            );
        }
    }

    /// `task_audit_stream`: representative non-destructive kinds AND
    /// unrecognised strings route to `authorization()` (fail-safe — an
    /// unknown input must never be treated as destructive).
    #[test]
    fn task_audit_stream_non_destructive_and_unknown_route_to_authorization() {
        let authz = StreamId::authorization();
        for kind in ["noop", "scan", "staging-sweep", "", "totally-unknown-kind"] {
            assert_eq!(
                TaskUseCase::task_audit_stream(kind),
                authz,
                "non-destructive/unknown kind {kind:?} must route to the authorization stream"
            );
        }
    }

    /// End-to-end: a destructive-kind `enqueue` appends `TaskInvoked` on
    /// `eventstore_retention()` (not `authorization()`).
    #[tokio::test]
    async fn enqueue_destructive_appends_taskinvoked_on_eventstore_retention() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke_and_destructive(),
        );
        let actor = caller_with_destructive_grants();
        use_case
            .enqueue(&actor, "eventstore-archive", &serde_json::json!({}), None)
            .await
            .expect("destructive enqueue should succeed");

        let append_calls = events.append_calls();
        assert_eq!(append_calls.len(), 1);
        let batch = &append_calls[0].batch;
        assert_eq!(
            batch.stream_id,
            StreamId::eventstore_retention(),
            "destructive TaskInvoked must land on the exempt audit-meta stream"
        );
        assert!(matches!(batch.events[0].event, DomainEvent::TaskInvoked(_)));
    }

    /// No regression: a non-destructive `enqueue` still appends
    /// `TaskInvoked` on the `authorization()` stream.
    #[tokio::test]
    async fn enqueue_non_destructive_still_appends_taskinvoked_on_authorization() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );
        let actor = caller_with_task_admin_role();
        use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), None)
            .await
            .expect("non-destructive enqueue should succeed");

        let append_calls = events.append_calls();
        assert_eq!(append_calls.len(), 1);
        assert_eq!(
            append_calls[0].batch.stream_id,
            StreamId::authorization(),
            "non-destructive TaskInvoked must remain on the authorization stream"
        );
    }

    // -- idempotency_key thread-through (ADR 0028) ---------------------------

    /// `TaskUseCase::enqueue` threads `Some(idempotency_key)` through to
    /// `JobsRepository::enqueue_task` unchanged. Pins the "use case makes
    /// no decision about destructive-vs-not" contract —
    /// the handler owns the classification.
    #[tokio::test]
    async fn enqueue_threads_idempotency_key_through_to_port() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let key = IdempotencyKey::try_from("cron:noop:2026-06-03").expect("valid");
        let actor = caller_with_task_admin_role();
        let outcome = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), Some(&key))
            .await
            .expect("enqueue with idempotency key should succeed");
        assert_eq!(outcome, EnqueueOutcome::Enqueued { job_id });

        let calls = jobs.enqueue_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].idempotency_key.as_ref(),
            Some(&key),
            "use case must thread the key straight through"
        );
    }

    /// `TaskUseCase::enqueue` MUST emit `TaskInvoked` on the `Duplicate`
    /// branch too, with `duplicate_of = Some(existing_job_id)` flagging
    /// the dedup hit. `task_job_id` carries the existing row's id (the
    /// row that was logically enqueued). The use case still passes the
    /// outcome through verbatim and does NOT compensate-delete the
    /// existing row.
    #[tokio::test]
    async fn enqueue_duplicate_outcome_emits_taskinvoked_with_duplicate_of_some() {
        let existing_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::with_duplicate(existing_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let key = IdempotencyKey::try_from("cron:noop:2026-06-03").expect("valid");
        let actor = caller_with_task_admin_role();
        let outcome = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), Some(&key))
            .await
            .expect("duplicate outcome must surface as Ok");
        assert_eq!(
            outcome,
            EnqueueOutcome::Duplicate {
                existing_job_id: existing_id
            },
            "use case must pass through the Duplicate outcome verbatim"
        );

        // TaskInvoked IS emitted on the Duplicate branch.
        let append_calls = events.append_calls();
        assert_eq!(
            append_calls.len(),
            1,
            "Duplicate branch must emit TaskInvoked"
        );
        let batch = &append_calls[0].batch;
        let DomainEvent::TaskInvoked(payload) = &batch.events[0].event else {
            panic!("expected TaskInvoked, got something else");
        };
        assert_eq!(
            payload.task_job_id, existing_id,
            "TaskInvoked.task_job_id must be the existing row's id on Duplicate"
        );
        assert_eq!(
            payload.duplicate_of,
            Some(existing_id),
            "TaskInvoked.duplicate_of must be Some(existing_id) on Duplicate"
        );

        // And no compensating delete — the existing row is not ours to
        // remove.
        assert_eq!(
            jobs.delete_calls().len(),
            0,
            "Duplicate branch must NOT compensate-delete"
        );
    }

    /// The fresh-enqueue branch emits
    /// `TaskInvoked` with `duplicate_of = None` (the baseline shape).
    #[tokio::test]
    async fn enqueue_fresh_outcome_emits_taskinvoked_with_duplicate_of_none() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(RecordingEventStore::new());
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let actor = caller_with_task_admin_role();
        let outcome = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), None)
            .await
            .expect("fresh enqueue must succeed");
        assert_eq!(outcome, EnqueueOutcome::Enqueued { job_id });

        let append_calls = events.append_calls();
        assert_eq!(append_calls.len(), 1);
        let DomainEvent::TaskInvoked(payload) = &append_calls[0].batch.events[0].event else {
            panic!("expected TaskInvoked, got something else");
        };
        assert_eq!(payload.task_job_id, job_id);
        assert_eq!(
            payload.duplicate_of, None,
            "TaskInvoked.duplicate_of must be None on the fresh-enqueue branch"
        );
    }

    // -- Bounded CAS-retry on the TaskInvoked append (issue #86) ------------
    //
    // These use the shared `test_support::MockEventStore` (rather than the
    // local `RecordingEventStore` above) because only the shared mock has
    // the `fail_next_append` / `fail_all_appends` / one-shot-vs-persistent
    // injection hooks the #62 precedent established for exercising a
    // bounded retry loop.

    /// A single `Conflict` on the first attempt is absorbed by the retry
    /// loop: the second attempt (a fresh `AppendEvents`, same event)
    /// succeeds, `enqueue` returns `Ok`, and the event lands durably
    /// exactly once (the mock never records a failed attempt, so
    /// `appended_batches().len() == 1` also proves the retry re-appends
    /// rather than double-appending).
    #[tokio::test]
    async fn enqueue_retries_taskinvoked_append_once_on_conflict() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(MockEventStore::new());
        events.fail_next_append(DomainError::Conflict(
            "stream authorization concurrent append at position 0".into(),
        ));
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let actor = caller_with_task_admin_role();
        let outcome = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), None)
            .await
            .expect("a single conflict must be absorbed by the retry loop");
        assert_eq!(outcome, EnqueueOutcome::Enqueued { job_id });

        let batches = events.appended_batches();
        assert_eq!(
            batches.len(),
            1,
            "the winning append must land exactly once, not twice"
        );
        assert!(
            jobs.delete_calls().is_empty(),
            "a recovered append must never trigger the compensating delete"
        );
    }

    /// Pathological contention — EVERY append attempt conflicts. The
    /// bounded retry loop must exhaust
    /// ([`EVENT_APPEND_RETRY_ATTEMPTS`]) and fall through to exactly
    /// today's failure behaviour: the error is surfaced, and — on the
    /// fresh-enqueue branch — the compensating delete fires.
    #[tokio::test]
    async fn enqueue_exhausted_retry_surfaces_error_and_compensates_on_fresh_branch() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(MockEventStore::new());
        events.fail_all_appends(DomainError::Conflict(
            "stream authorization concurrent append at position 0".into(),
        ));
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let actor = caller_with_task_admin_role();
        let result = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), None)
            .await;
        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Conflict(_)))),
            "exhaustion must surface the original Conflict error; got {result:?}"
        );

        assert!(
            events.appended_batches().is_empty(),
            "no TaskInvoked should be durably appended when every retry conflicts"
        );
        // Fresh-enqueue branch: exactly today's compensating-delete
        // behaviour on append failure.
        let delete_calls = jobs.delete_calls();
        assert_eq!(delete_calls.len(), 1);
        assert_eq!(delete_calls[0].job_id, job_id);
    }

    /// Same exhaustion as above, but on the `Duplicate` branch — the
    /// existing compensating-delete gating (fresh-enqueue only) must be
    /// unchanged by the retry: no delete on exhaustion either.
    #[tokio::test]
    async fn enqueue_exhausted_retry_does_not_compensate_on_duplicate_branch() {
        let existing_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::with_duplicate(existing_id));
        let events = Arc::new(MockEventStore::new());
        events.fail_all_appends(DomainError::Conflict(
            "stream authorization concurrent append at position 0".into(),
        ));
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let key = IdempotencyKey::try_from("cron:noop:2026-06-03").expect("valid");
        let actor = caller_with_task_admin_role();
        let result = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), Some(&key))
            .await;
        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Conflict(_)))),
            "exhaustion must surface the original Conflict error; got {result:?}"
        );

        assert!(
            jobs.delete_calls().is_empty(),
            "the Duplicate branch must never compensate-delete, even on retry exhaustion"
        );
    }

    /// A genuine (non-`Conflict`) append error must fail fast on the
    /// FIRST attempt — no retry. Proven indirectly: `fail_next_append`
    /// is one-shot, so if the loop retried, the second attempt would
    /// hit the mock's default success path and `enqueue` would return
    /// `Ok`; asserting `Err` here pins that no second attempt occurs.
    #[tokio::test]
    async fn enqueue_non_conflict_append_error_does_not_retry() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let events = Arc::new(MockEventStore::new());
        events.fail_next_append(DomainError::Invariant("event store append down".into()));
        let use_case = TaskUseCase::new(
            Arc::clone(&jobs) as _,
            crate::event_store_publisher::wrap_for_test(Arc::clone(&events)),
            rbac_with_task_invoke(),
        );

        let actor = caller_with_task_admin_role();
        let result = use_case
            .enqueue(&actor, "noop", &serde_json::json!({}), None)
            .await;
        assert!(
            matches!(result, Err(AppError::Domain(DomainError::Invariant(_)))),
            "a non-Conflict append error must propagate on the first attempt, unretried; \
             got {result:?}"
        );
        assert!(
            events.appended_batches().is_empty(),
            "no TaskInvoked should be durably appended when the append itself fails"
        );
        let delete_calls = jobs.delete_calls();
        assert_eq!(delete_calls.len(), 1);
        assert_eq!(delete_calls[0].job_id, job_id);
    }

    // -- Compensating-delete outcomes (three branches) ---------------------
    //
    // The compensating delete has three outcomes and each is a separate
    // branch of the failure path, because each leaves the operator a
    // different job: nothing to do (`RolledBack`), a row that is still
    // pending and purgeable (`Err`), and a task executing with no audit
    // event (`NoLongerPending`). The two non-success branches are only
    // distinguishable to an operator through the log line, so the log is
    // what these tests assert.
    //
    // The capture machinery mirrors `use_cases/repository_access.rs`: a
    // global passthrough subscriber poisons the callsite-interest cache
    // with `sometimes()` so a sibling test cannot cache `Never` for our
    // callsite, one mutex serialises install + drive + observe, and each
    // test layers a thread-local subscriber over the global one.

    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Registry;

    #[derive(Clone, Default)]
    struct CapturingLayer {
        records: Arc<Mutex<Vec<(tracing::Level, String)>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for CapturingLayer
    where
        S: tracing::Subscriber,
    {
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
            let mut visitor = MessageVisitor::default();
            event.record(&mut visitor);
            self.records
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.combined));
        }
    }

    #[derive(Default)]
    struct MessageVisitor {
        combined: String,
    }

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.combined
                .push_str(&format!("{}={:?} ", field.name(), value));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.combined
                .push_str(&format!("{}={} ", field.name(), value));
        }
    }

    /// Serialises the subscriber install + drive + observe sequence; the
    /// callsite-interest cache is process-global, so two tests doing this
    /// at once race.
    static TRACING_TEST_MUTEX: Mutex<()> = Mutex::new(());

    fn install_global_passthrough_subscriber() {
        use std::sync::OnceLock;
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let global = Registry::default().with(CapturingLayer::default());
            let _ = tracing::subscriber::set_global_default(global);
        });
    }

    /// Drive one `enqueue` whose `TaskInvoked` append fails under a
    /// thread-local capturing subscriber, and return the enqueue's result
    /// alongside every record it emitted.
    ///
    /// Synchronous (`#[test]` + own current-thread runtime) because the
    /// guard is a `std::sync::Mutex` and must not be held across an
    /// `await`.
    fn capture_failed_append_enqueue(
        jobs: Arc<RecordingJobsRepository>,
    ) -> (AppResult<EnqueueOutcome>, Vec<(tracing::Level, String)>) {
        install_global_passthrough_subscriber();
        let _serial = TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = CapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let events = Arc::new(MockEventStore::new());
        events.fail_all_appends(DomainError::Invariant("event store append down".into()));
        let use_case = TaskUseCase::new(
            jobs as _,
            crate::event_store_publisher::wrap_for_test(events),
            rbac_with_task_invoke(),
        );
        let actor = caller_with_task_admin_role();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async {
            use_case
                .enqueue(&actor, "noop", &serde_json::json!({}), None)
                .await
        });

        let records = captured.lock().unwrap().clone();
        (result, records)
    }

    fn error_records(records: &[(tracing::Level, String)]) -> Vec<String> {
        records
            .iter()
            .filter(|(lvl, _)| *lvl == tracing::Level::ERROR)
            .map(|(_, msg)| msg.clone())
            .collect()
    }

    /// Branch 1 — the delete rolled the row back. Nothing ran and nothing
    /// is owed an audit event, so the compensation emits NO error-level
    /// record: the only operator-visible line is the append failure
    /// itself. The `warn!` assertion is the counter-assertion that the
    /// capture is live — without it "no error record" would also pass on a
    /// harness that captured nothing at all.
    #[test]
    fn enqueue_append_failure_rolled_back_emits_no_orphan_error() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id));
        let (result, records) = capture_failed_append_enqueue(Arc::clone(&jobs));

        assert!(
            result.is_err(),
            "the append failure must surface; got {result:?}"
        );
        let delete_calls = jobs.delete_calls();
        assert_eq!(delete_calls.len(), 1);
        assert_eq!(delete_calls[0].job_id, job_id);

        assert!(
            records.iter().any(|(lvl, msg)| *lvl == tracing::Level::WARN
                && msg.contains("TaskInvoked append failed")),
            "the append-failure warn must be captured, else the no-error assertion below \
             is vacuous; records: {records:?}"
        );
        assert!(
            error_records(&records).is_empty(),
            "a rolled-back compensation leaves nothing for an operator to do and must not \
             log an error; records: {records:?}"
        );
    }

    /// Branch 2 — the delete matched no row. The row was claimed inside
    /// the append window, so a task is executing with no `TaskInvoked`.
    /// The log must say that, and must NOT read as the infrastructure
    /// failure of branch 3: an operator who reads "compensating delete
    /// failed" retries or purges a `pending` row, which is the wrong
    /// action on a row that is already running.
    #[test]
    fn enqueue_append_failure_no_longer_pending_logs_the_claimed_row() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(RecordingJobsRepository::new(job_id).with_delete_no_longer_pending());
        let (result, records) = capture_failed_append_enqueue(Arc::clone(&jobs));

        assert!(
            result.is_err(),
            "the append failure must surface; got {result:?}"
        );
        assert_eq!(jobs.delete_calls().len(), 1);

        let errors = error_records(&records);
        assert_eq!(
            errors.len(),
            1,
            "exactly one operator-visible error for the un-audited execution; records: \
             {records:?}"
        );
        let msg = &errors[0];
        assert!(
            msg.contains("matched no pending row"),
            "the log must name what the statement saw; got {msg}"
        );
        assert!(
            msg.contains("TaskInvoked"),
            "the log must say the execution has no audit event; got {msg}"
        );
        assert!(
            msg.contains(&job_id.to_string()),
            "the log must carry the job id an operator has to inspect; got {msg}"
        );
        assert!(
            !msg.contains("delete of jobs row failed"),
            "this branch must not read as branch 3's infrastructure failure — the row is \
             running, not pending, and purging it undoes nothing; got {msg}"
        );
    }

    /// Branch 3 — the delete itself errored. The row is still `pending`
    /// and unclaimed, and the log keeps the original wording plus the
    /// underlying error, which is what distinguishes it from branch 2.
    #[test]
    fn enqueue_append_failure_delete_error_logs_the_infrastructure_failure() {
        let job_id = Uuid::new_v4();
        let jobs = Arc::new(
            RecordingJobsRepository::new(job_id)
                .with_delete_error(DomainError::Invariant("jobs delete down".into())),
        );
        let (result, records) = capture_failed_append_enqueue(Arc::clone(&jobs));

        assert!(
            result.is_err(),
            "the append failure must surface; got {result:?}"
        );
        assert_eq!(jobs.delete_calls().len(), 1);

        let errors = error_records(&records);
        assert_eq!(
            errors.len(),
            1,
            "exactly one operator-visible error for the failed compensation; records: \
             {records:?}"
        );
        let msg = &errors[0];
        assert!(
            msg.contains("delete of jobs row failed"),
            "branch 3 keeps the failed-compensation wording; got {msg}"
        );
        assert!(
            msg.contains("jobs delete down"),
            "the underlying error must reach the operator; got {msg}"
        );
        assert!(
            !msg.contains("matched no pending row"),
            "branch 3 must not claim the row was claimed — nothing is executing; got {msg}"
        );
    }

    // -- The destructive authority is asked at the invocation's scope ---

    /// An evaluator granting `AdminTaskInvoke` globally plus
    /// `DestroyContent` scoped to exactly one repository — the grant
    /// shape this change makes able to authorize something, and the one
    /// the apply linter accepts without a downgrade.
    fn rbac_with_destroy_content_on(repository_id: Uuid) -> Arc<ArcSwap<RbacEvaluator>> {
        let mut scoped = claim_grant(&["destructive"], Permission::DestroyContent);
        scoped.repository_id = Some(repository_id);
        let evaluator = RbacEvaluator::new(vec![
            claim_grant(&["task-admin"], Permission::AdminTaskInvoke),
            scoped,
        ]);
        Arc::new(ArcSwap::from_pointee(evaluator))
    }

    fn scope_use_case(rbac: Arc<ArcSwap<RbacEvaluator>>) -> TaskUseCase {
        let jobs: Arc<dyn JobsRepository> = Arc::new(PanicJobsRepository);
        let events: Arc<EventStorePublisher> =
            crate::event_store_publisher::wrap_for_test(Arc::new(PanicEventStore));
        TaskUseCase::new(jobs, events, rbac)
    }

    fn scoped_execute(repository_id: Uuid) -> serde_json::Value {
        serde_json::json!({
            "mode": "execute",
            "repository_id": repository_id.to_string(),
        })
    }

    /// The whole point: a `destroy_content` grant scoped to one
    /// repository authorizes an execute confined to that repository.
    /// Before the gate asked at the invocation's scope this grant could
    /// authorize nothing at all.
    #[test]
    fn a_repository_scoped_grant_authorizes_a_run_confined_to_that_repository() {
        let repository = Uuid::new_v4();
        let use_case = scope_use_case(rbac_with_destroy_content_on(repository));
        assert!(use_case
            .authorize_kind(
                &caller_with_destructive_grants(),
                "retention-evaluate",
                &scoped_execute(repository),
            )
            .is_ok());
    }

    /// A grant for repository A does not authorize a run confined to
    /// repository B. The scope is compared, not merely carried.
    #[test]
    fn a_grant_for_another_repository_refuses_a_scoped_execute() {
        let granted = Uuid::new_v4();
        let asked_about = Uuid::new_v4();
        let use_case = scope_use_case(rbac_with_destroy_content_on(granted));
        let err = use_case
            .authorize_kind(
                &caller_with_destructive_grants(),
                "retention-evaluate",
                &scoped_execute(asked_about),
            )
            .expect_err("a grant on a different repository authorizes nothing here");
        let AppError::Domain(DomainError::Forbidden(message)) = err else {
            panic!("expected Forbidden, got {err:?}");
        };
        assert!(
            message.contains(&asked_about.to_string()),
            "the refusal must name the repository that was asked about so an operator can \
             tell it from the one they hold: {message}"
        );
    }

    /// The asymmetry, which is the guarantee rather than an accident: an
    /// instance-wide execute keeps asking at `None`, and a
    /// repository-scoped grant does not match a `None` question. A
    /// narrow grant must never authorize the broad action.
    #[test]
    fn a_repository_scoped_grant_refuses_the_instance_wide_execute() {
        let use_case = scope_use_case(rbac_with_destroy_content_on(Uuid::new_v4()));
        for params in [
            serde_json::json!({ "mode": "execute" }),
            // The shipped CronJob's body — an absent mode is execute,
            // and an absent repository is the instance.
            serde_json::json!({}),
            serde_json::json!({ "mode": "execute", "repository_id": null }),
        ] {
            let err = use_case
                .authorize_kind(
                    &caller_with_destructive_grants(),
                    "retention-evaluate",
                    &params,
                )
                .expect_err("params {params} must stay refused to a scoped grant");
            assert!(
                matches!(err, AppError::Domain(DomainError::Forbidden(_))),
                "params {params}: expected Forbidden, got {err:?}",
            );
        }
    }

    /// The other half of the scope rule: a repository-less grant covers
    /// every repository, so nothing an operator holds today stops
    /// working when they start naming one.
    #[test]
    fn a_repository_less_grant_covers_a_scoped_run_too() {
        let use_case = scope_use_case(rbac_with_task_invoke_and_destructive());
        let actor = caller_with_destructive_grants();
        assert!(use_case
            .authorize_kind(
                &actor,
                "retention-evaluate",
                &scoped_execute(Uuid::new_v4())
            )
            .is_ok());
        assert!(use_case
            .authorize_kind(&actor, "retention-evaluate", &serde_json::json!({}))
            .is_ok());
    }

    /// A scoped dry run needs no destructive authority at all — the
    /// mode split is untouched by the scope. This is also why the scope
    /// cannot ride inside the authority answer: here there is no
    /// authority and still a scope.
    #[test]
    fn a_scoped_dry_run_still_needs_no_destructive_authority() {
        let use_case = scope_use_case(rbac_with_task_invoke());
        assert!(use_case
            .authorize_kind(
                &caller_with_task_admin_role(),
                "retention-evaluate",
                &serde_json::json!({
                    "mode": "dry_run",
                    "repository_id": Uuid::new_v4().to_string(),
                }),
            )
            .is_ok());
    }

    /// A sweep that cannot be confined is never asked about a
    /// repository, whatever its params say. `retention-purge` and
    /// `eventstore-archive` take permissive pass-through bodies, so if
    /// the gate read the key for them a repository-scoped grant would
    /// authorize an instance-wide purge.
    #[test]
    fn a_scope_in_an_unconfinable_kinds_params_does_not_narrow_the_gate() {
        let repository = Uuid::new_v4();
        let use_case = scope_use_case(rbac_with_destroy_content_on(repository));
        let actor = caller_with_destructive_grants();
        for kind in ["retention-purge", "eventstore-archive"] {
            let err = use_case
                .authorize_kind(
                    &actor,
                    kind,
                    &serde_json::json!({ "repository_id": repository.to_string() }),
                )
                .expect_err("an unconfinable sweep still needs a repository-less grant");
            assert!(
                matches!(err, AppError::Domain(DomainError::Forbidden(_))),
                "kind {kind:?}: expected Forbidden, got {err:?}",
            );
        }
    }

    /// An unreadable scope is refused before any grant is consulted,
    /// and as a `Validation` rather than a `Forbidden`: the request is
    /// malformed, and the one answer it must never get is the
    /// instance-wide run.
    #[test]
    fn an_unreadable_scope_is_refused_rather_than_widened() {
        let use_case = scope_use_case(rbac_with_task_invoke_and_destructive());
        for params in [
            serde_json::json!({ "mode": "execute", "repository_id": "not-a-uuid" }),
            serde_json::json!({ "mode": "dry_run", "repository_id": 7 }),
        ] {
            let err = use_case
                .authorize_kind(
                    &caller_with_destructive_grants(),
                    "retention-evaluate",
                    &params,
                )
                .expect_err("an unreadable scope cannot be authorized");
            assert!(
                matches!(err, AppError::Domain(DomainError::Validation(_))),
                "params {params}: expected Validation, got {err:?}",
            );
        }
    }

    /// Factor 1 is deliberately still asked at `None`. A caller holding
    /// only a repository-scoped `AdminTaskInvoke` could not invoke any
    /// task before this change and still cannot: narrowing the coarse
    /// gate would be a widening nobody asked for.
    #[test]
    fn the_coarse_gate_is_not_scoped_by_the_invocation() {
        let repository = Uuid::new_v4();
        let mut scoped_invoke = claim_grant(&["task-admin"], Permission::AdminTaskInvoke);
        scoped_invoke.repository_id = Some(repository);
        let rbac = Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(vec![
            scoped_invoke,
            claim_grant(&["destructive"], Permission::DestroyContent),
        ])));
        let use_case = scope_use_case(rbac);
        let err = use_case
            .authorize_kind(
                &caller_with_destructive_grants(),
                "retention-evaluate",
                &scoped_execute(repository),
            )
            .expect_err("a repository-scoped AdminTaskInvoke grant admits no task invoke");
        let AppError::Domain(DomainError::Forbidden(message)) = err else {
            panic!("expected Forbidden, got {err:?}");
        };
        assert!(
            message.contains("AdminTaskInvoke"),
            "the coarse gate is the one that refused: {message}"
        );
    }
}
