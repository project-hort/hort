//! Top-level `NotificationDispatcher`.
//!
//! Spawns one [`subscription_task::run`](crate::dispatcher::subscription_task::run)
//! task per active subscription. Refreshes the task set every 30s OR
//! on a [`SubscriptionChangeListener`] event. Per-task cancellation
//! tokens are children of the dispatcher's cancellation token so a
//! single `cancel.cancel()` propagates to every task on shutdown.
//!
//! See `docs/architecture/explanation/event-notifications.md`.
//!
//! # Wiring
//!
//! - The publisher's broadcast sender is the source of every live
//!   event delivered to a task. `EventStorePublisher::subscribe()`
//!   returns `None` when notifications are disabled — in that case the
//!   dispatcher should not be started. The defensive code path here
//!   spawns a task with a closed receiver so the task exits cleanly
//!   without dispatching anything.
//! - Subscription reconciliation runs against
//!   [`SubscriptionRepository::list_active`]; vanished subscriptions
//!   have their per-task cancellation token fired, and new ones get a
//!   spawn.
//! - Owner-principal synthesis runs on **every** reconcile pass, for a
//!   subscription that already has a task as much as for a new one. The
//!   dispatcher loads the owner's `User` row via
//!   [`UserRepository::find_by_id`], synthesises a [`CallerPrincipal`]
//!   from `subscription.snapshot_claims` with the stale-`"admin"` strip
//!   plus the live-`is_admin` re-derivation (ADR 0012), and publishes it
//!   into the task's [`SubscriptionTaskDeps::owner_principal`] `ArcSwap`,
//!   which the task re-reads per delivered event. The principal and the
//!   `RbacEvaluator` are the two inputs the delivery filter's
//!   `authorize` call takes, so each is bounded by one refresh cadence
//!   — the reconcile interval here, `HORT_RBAC_REFRESH_SECS` for the
//!   evaluator — and neither is fixed for the task's lifetime.
//!   Revoking `User.is_admin` therefore stops a running task from
//!   delivering privileged-category events without a cancel+respawn.
//! - The freshly listed row's **delivery-shaping fields** — its target
//!   and its filter — are published on the same pass into the same
//!   running task, as a
//!   [`DeliveryShape`](crate::dispatcher::subscription_task::DeliveryShape)
//!   in the task's [`SubscriptionTaskDeps::delivery_shape`] `ArcSwap`.
//!   `PATCH /api/v1/subscriptions/:id` persists the row and notifies
//!   this loop, so a rotated webhook URL and a narrowed filter take
//!   effect for the next delivered event — within one reconcile
//!   interval, with no restart. The projection is narrow on purpose:
//!   republishing `last_delivered_position` would rewind a running
//!   task's cursor by up to the progress debounce floor and
//!   re-deliver that window on every pass.
//! - A subscription whose principal stops resolving — owner row gone,
//!   deactivated, or unreadable — has its task **cancelled**, not left
//!   running on the authority it was spawned with. That is the same
//!   disposition a vanished or disabled row gets.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use chrono::Utc;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::subscription::{Subscription, SubscriptionId, SubscriptionState};
use hort_domain::events::PersistedEvent;
use hort_domain::ports::event_notifier::EventNotifier;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::subscription_change_listener::SubscriptionChangeListener;
use hort_domain::ports::subscription_repository::SubscriptionRepository;
use hort_domain::ports::user_repository::UserRepository;

use crate::dispatcher::failure_budget::FailureBudget;
use crate::dispatcher::subscription_task::{
    self, DeliveryShape, ProgressDebouncer, SubscriptionTaskDeps, PROGRESS_DEBOUNCE,
};
use crate::event_store_publisher::EventStorePublisher;
use crate::metrics::{
    emit_dispatcher_principal_resolved, set_subscription_state_gauge, DispatcherPrincipalSource,
};
use crate::rbac::{add_admin_claim_if_admin, RbacEvaluator};
use crate::use_cases::event_visibility::EventVisibilityUseCase;
use crate::use_cases::subscription_use_case::SubscriptionUseCase;

/// Reconcile interval.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// Initial backoff applied after a [`SubscriptionChangeListener::recv`]
/// failure. Doubles on each consecutive failure up to
/// [`LISTEN_BACKOFF_CAP`]; resets to the floor on the next successful
/// `recv`.
const LISTEN_BACKOFF_FLOOR: Duration = Duration::from_millis(200);

/// Cap on the listener-failure backoff. Mirrors [`RECONCILE_INTERVAL`]
/// — beyond that point the periodic reconcile catches the missed
/// change anyway, so longer waits are pointless.
const LISTEN_BACKOFF_CAP: Duration = Duration::from_secs(30);

/// Compute the next listener backoff value, doubling and clamped at
/// [`LISTEN_BACKOFF_CAP`]. Pure so the cap branch is unit-testable
/// without relying on wall-clock multiplication semantics. Mirrors
/// [`hort_adapters_postgres::api_token_revocation_listener::next_backoff`]'s
/// shape — same precedent the project already uses for LISTEN-loop
/// flap suppression.
fn next_backoff(current: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled > LISTEN_BACKOFF_CAP {
        LISTEN_BACKOFF_CAP
    } else {
        doubled
    }
}

/// Top-level dispatcher. Owns the shared dependencies and the active
/// per-subscription task map.
pub struct NotificationDispatcher {
    publisher: Arc<EventStorePublisher>,
    use_case: Arc<SubscriptionUseCase>,
    rbac: Arc<ArcSwap<RbacEvaluator>>,
    user_repo: Arc<dyn UserRepository>,
    subscription_repo: Arc<dyn SubscriptionRepository>,
    repository_repo: Arc<dyn RepositoryRepository>,
    /// The repository-visibility primitive, shared with the
    /// `GET /api/v1/events` read gate. Cloned into every spawned task's
    /// [`SubscriptionTaskDeps`] so each catch-up page resolves its
    /// aggregates in one round trip.
    event_visibility: Arc<EventVisibilityUseCase>,
    change_listener: Arc<dyn SubscriptionChangeListener>,
    notifiers: Vec<Arc<dyn EventNotifier>>,
}

impl NotificationDispatcher {
    /// Construct a dispatcher. Composition root wires this at startup
    /// when `HORT_NOTIFICATIONS_ENABLED=true`; with the flag off, do NOT
    /// construct one.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        publisher: Arc<EventStorePublisher>,
        use_case: Arc<SubscriptionUseCase>,
        rbac: Arc<ArcSwap<RbacEvaluator>>,
        user_repo: Arc<dyn UserRepository>,
        subscription_repo: Arc<dyn SubscriptionRepository>,
        repository_repo: Arc<dyn RepositoryRepository>,
        event_visibility: Arc<EventVisibilityUseCase>,
        change_listener: Arc<dyn SubscriptionChangeListener>,
        notifiers: Vec<Arc<dyn EventNotifier>>,
    ) -> Self {
        Self {
            publisher,
            use_case,
            rbac,
            user_repo,
            subscription_repo,
            repository_repo,
            event_visibility,
            change_listener,
            notifiers,
        }
    }

    /// Run the dispatcher loop until `cancel` is triggered.
    ///
    /// Returns when the cancellation token fires. All per-subscription
    /// tasks are cancelled on shutdown (via child cancellation tokens).
    pub async fn run(self, cancel: CancellationToken) {
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
        // The first `tick` fires immediately — that's the initial
        // reconcile pass.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Exponential backoff state for the `change_listener.recv()`
        // error branch. Starts at the floor;
        // doubles via `next_backoff` after each consecutive failure;
        // resets to the floor on a successful `recv`. The cap matches
        // the reconcile interval — beyond that the periodic tick
        // catches missed work anyway.
        let mut listen_backoff = LISTEN_BACKOFF_FLOOR;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::info!("dispatcher shutdown; cancelling all subscription tasks");
                    for (_, handle) in tasks.drain() {
                        handle.cancel.cancel();
                    }
                    return;
                }
                _ = interval.tick() => {
                    self.reconcile(&mut tasks, &cancel).await;
                }
                change = self.change_listener.recv() => {
                    match change {
                        Ok(event) => {
                            tracing::debug!(
                                subscription_id = ?event.subscription_id,
                                "subscription_changes received; reconciling"
                            );
                            listen_backoff = LISTEN_BACKOFF_FLOOR;
                            self.reconcile(&mut tasks, &cancel).await;
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                backoff_ms = %listen_backoff.as_millis(),
                                "change listener recv error; will retry after backoff (next reconcile tick still fires)"
                            );
                            // Avoid a hot error loop starving the
                            // cancel branch. The flat 200ms previously
                            // here thrashed at 5 Hz under a sustained
                            // outage; exponential backoff capped at
                            // the reconcile period suppresses the
                            // flap without delaying genuine recovery
                            // (the next reconcile tick catches up
                            // whatever the listener missed).
                            //
                            // Make the sleep cancellable so a shutdown
                            // during a long backoff returns promptly
                            // — biased to cancel so it always wins on
                            // race.
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {
                                    tracing::info!("dispatcher shutdown during listen backoff");
                                    for (_, handle) in tasks.drain() {
                                        handle.cancel.cancel();
                                    }
                                    return;
                                }
                                _ = tokio::time::sleep(listen_backoff) => {}
                            }
                            listen_backoff = next_backoff(listen_backoff);
                        }
                    }
                }
            }
        }
    }

    /// Reconcile the per-subscription task map against the current
    /// `list_active` result. Spawn missing tasks, cancel vanished
    /// ones, leave the rest alone. Best-effort: a `list_active` error
    /// is logged and the current task set is kept; subsequent
    /// reconciles will retry.
    async fn reconcile(
        &self,
        tasks: &mut HashMap<SubscriptionId, TaskHandle>,
        parent_cancel: &CancellationToken,
    ) {
        let active = match self.subscription_repo.list_active().await {
            Ok(subs) => subs,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "list_active failed; keeping existing task set"
                );
                return;
            }
        };
        let active_ids: HashSet<SubscriptionId> = active.iter().map(|s| s.id).collect();

        // Cancel vanished.
        let vanished: Vec<SubscriptionId> = tasks
            .keys()
            .filter(|id| !active_ids.contains(id))
            .copied()
            .collect();
        for id in vanished {
            if let Some(handle) = tasks.remove(&id) {
                tracing::info!(
                    subscription_id = %id.0,
                    "subscription vanished; cancelling task"
                );
                handle.cancel.cancel();
            }
        }

        // Refresh the state gauge — even if list_active returned an
        // empty vec we still want to surface zero.
        emit_state_gauge(&active);

        // Re-resolve every active subscription's owner principal, then
        // spawn or republish. The principal is one of the two inputs
        // the per-event delivery filter authorizes with, and the other
        // (the `RbacEvaluator`) is republished on its own refresh
        // cadence — so resolving this one only at spawn would decide
        // `Permission::Admin` from a `User.is_admin` bit of unbounded
        // age. One owner read per active subscription per pass is the
        // cost of the two inputs ageing at the same rate.
        //
        // The same pass republishes the row's own delivery-shaping
        // fields. `active` already holds a freshly read `Subscription`
        // for every active id — this pass listed it — so publishing the
        // target and filter costs nothing beyond the store of one
        // `Arc`, and it is what stops a PATCHed row being visible
        // through the API while delivery still follows the row the task
        // was spawned with.
        for sub in active {
            let Some(principal) = self.synthesise_principal(&sub).await else {
                // No resolvable principal means no authority to deliver
                // under. A running task is torn down rather than left
                // on the authority it was spawned with — the same
                // disposition a vanished row gets above.
                //
                // This is uniform on purpose: a deactivated owner, a
                // missing row and a *failed read* all land here, even
                // though only the first two are statements about
                // authority. Teardown is the one disposition that
                // neither loses events nor widens authority, and both
                // alternatives give up one of those:
                //
                // - Leaving the task on its existing principal would
                //   extend the owner's last-known authority for as long
                //   as the read keeps failing. That is unbounded, and it
                //   is the opposite of the one-interval bound this
                //   per-pass refresh exists to establish.
                // - Leaving the task running with the `"admin"` claim
                //   stripped would drop every privileged-category event
                //   for the duration, silently and permanently: a
                //   filtered event is `Disposition::Consumed`, which
                //   advances the persisted position past it.
                //
                // A torn-down task resumes from the persisted
                // `last_delivered_position`, so the cost is re-delivery
                // bounded by `PROGRESS_DEBOUNCE` — duplicates the
                // at-least-once contract already permits, in exchange
                // for losing nothing and granting nothing.
                if let Some(handle) = tasks.remove(&sub.id) {
                    tracing::info!(
                        subscription_id = %sub.id.0,
                        owner_user_id = %sub.owner_user_id,
                        "owner principal no longer resolves; cancelling task"
                    );
                    handle.cancel.cancel();
                }
                continue;
            };
            if let Some(handle) = tasks.get(&sub.id) {
                // Already running: publish the refreshed principal and
                // the freshly listed row's delivery-shaping fields in
                // place. The task reads both on its next event; no
                // cancel, no respawn, no cursor movement.
                //
                // Written unconditionally rather than on a diff: the
                // store of one `Arc` is cheaper than the `PartialEq`
                // walk over a filter's category and event-type vectors
                // that would decide whether to skip it, and the two have
                // the same effect.
                handle.owner_principal.store(Arc::new(principal));
                handle
                    .delivery_shape
                    .store(Arc::new(DeliveryShape::from(&sub)));
                continue;
            }
            let task_cancel = parent_cancel.child_token();
            let owner_principal = Arc::new(ArcSwap::from_pointee(principal));
            let delivery_shape = Arc::new(ArcSwap::from_pointee(DeliveryShape::from(&sub)));
            let deps = SubscriptionTaskDeps {
                event_store: self.publisher.clone(),
                use_case: self.use_case.clone(),
                rbac: self.rbac.clone(),
                repositories: self.repository_repo.clone(),
                event_visibility: self.event_visibility.clone(),
                owner_principal: owner_principal.clone(),
                delivery_shape: delivery_shape.clone(),
                notifiers: self.notifiers.clone(),
                budget: Arc::new(Mutex::new(FailureBudget::new())),
                progress: Arc::new(Mutex::new(ProgressDebouncer::new(
                    Instant::now(),
                    PROGRESS_DEBOUNCE,
                ))),
            };
            let receiver = self.publisher.subscribe().unwrap_or_else(degraded_receiver);
            let sub_id = sub.id;
            let task_cancel_for_task = task_cancel.clone();
            let handle = tokio::spawn(async move {
                subscription_task::run(sub, deps, receiver, task_cancel_for_task).await;
            });
            tasks.insert(
                sub_id,
                TaskHandle {
                    join: handle,
                    cancel: task_cancel,
                    owner_principal,
                    delivery_shape,
                },
            );
        }
    }

    /// Build the per-task `CallerPrincipal` from the owner's User row
    /// and the subscription's `snapshot_claims` authority floor.
    ///
    /// Called on every reconcile pass for every active subscription,
    /// whether or not it already has a task: the result is the
    /// authority the per-event delivery filter decides under, so its
    /// freshness is bounded by this call's cadence.
    ///
    /// Returns `None` if the owner is unknown, the lookup fails, or the
    /// owner is deactivated. The caller's disposition for `None` is the
    /// same in all three cases and in both situations — no spawn for a
    /// subscription without a task, cancellation for one with a task.
    /// A transient lookup failure therefore costs a running task its
    /// delivery loop until a later pass resolves the owner again, which
    /// is the fail-closed direction: the alternative is delivering on
    /// authority nothing could confirm.
    ///
    /// # Claim resolution
    ///
    /// The creator's resolved `principal.claims` are snapshotted onto
    /// the subscription at create / update time (`SubscriptionUseCase`);
    /// the dispatcher's job is purely **"apply the snapshot"**.
    /// Resolution happens once, at create / update, against
    /// `claim_mappings`; it is NOT re-resolved per event here. The
    /// dispatcher therefore holds no `Vec<ClaimMapping>` and does not
    /// consult `claim_mappings` — the snapshot is the source of truth
    /// at this layer (ADR 0012).
    ///
    /// The synthesised claim set is `sub.snapshot_claims` with the
    /// synthetic `"admin"` claim **re-derived from the live
    /// `user.is_admin` bit**, never trusted from the snapshot: any
    /// stale `"admin"` carried in `snapshot_claims` (e.g. a
    /// PATCH-via-PAT `["admin"]` replacement performed by a then-admin
    /// actor whose admin was later revoked) is stripped, then
    /// re-added iff the owner is *currently* admin
    /// ([`add_admin_claim_if_admin`]). This keeps the `User.is_admin`
    /// bit and the `"admin"` claim in sync by construction:
    /// combined with the dispatch-time privileged-category
    /// gate in [`crate::use_cases::subscription_filter::matches`] step
    /// 4, a snapshot elevated to `["admin"]`
    /// cannot retroactively unlock a privileged category against an
    /// owner who is not currently admin.
    async fn synthesise_principal(&self, sub: &Subscription) -> Option<CallerPrincipal> {
        match self.user_repo.find_by_id(sub.owner_user_id).await {
            Ok(user) => {
                if !user.is_active {
                    tracing::info!(
                        subscription_id = %sub.id.0,
                        owner_user_id = %sub.owner_user_id,
                        "owner deactivated; no delivery authority for this subscription"
                    );
                    return None;
                }
                // Apply the per-subscription
                // `snapshot_claims` authority floor resolved at
                // create/update time. The synthetic `"admin"` claim is
                // re-derived from the live `user.is_admin` bit (any
                // stale snapshot `"admin"` stripped first) — see fn doc.
                let snapshot_was_present = !sub.snapshot_claims.is_empty();
                let mut claims: Vec<String> = sub
                    .snapshot_claims
                    .iter()
                    .filter(|c| c.as_str() != "admin")
                    .cloned()
                    .collect();
                add_admin_claim_if_admin(&mut claims, user.is_admin);

                // Classify how the principal was resolved
                // (3-series counter; no per-subscription labels).
                let source = if snapshot_was_present {
                    DispatcherPrincipalSource::SnapshotPresent
                } else if user.is_admin {
                    DispatcherPrincipalSource::SnapshotEmptyAdmin
                } else {
                    DispatcherPrincipalSource::SnapshotEmptyNoAdmin
                };
                emit_dispatcher_principal_resolved(source);

                Some(CallerPrincipal {
                    user_id: user.id,
                    external_id: user
                        .external_id
                        .clone()
                        .unwrap_or_else(|| user.id.to_string()),
                    username: user.username.clone(),
                    email: user.email.clone(),
                    claims,
                    token_kind: None,
                    issued_at: Utc::now(),
                    token_cap: None,
                })
            }
            Err(e) => {
                tracing::warn!(
                    subscription_id = %sub.id.0,
                    owner_user_id = %sub.owner_user_id,
                    error = %e,
                    "owner user lookup failed; no delivery authority for this subscription"
                );
                None
            }
        }
    }
}

/// Per-task management handle.
struct TaskHandle {
    /// JoinHandle kept around for shutdown ordering; we do not await
    /// it here (the dispatcher's `cancel.cancel()` is the signal; the
    /// task body returns shortly thereafter).
    #[allow(dead_code)]
    join: JoinHandle<()>,
    cancel: CancellationToken,
    /// The same `ArcSwap` the running task holds in its
    /// [`SubscriptionTaskDeps`]. Kept here so a reconcile pass can
    /// publish a freshly synthesised principal into a task it is not
    /// otherwise touching — that write is the whole mechanism by which
    /// a revoked `User.is_admin` reaches a running delivery walk.
    owner_principal: Arc<ArcSwap<CallerPrincipal>>,
    /// The same `ArcSwap` the running task holds for the live row's
    /// delivery-shaping fields, published by the same pass and for the
    /// same reason: it is how a PATCHed target and a narrowed filter
    /// reach a running delivery walk. Deliberately a
    /// [`DeliveryShape`] and not the whole [`Subscription`] — see that
    /// type for why republishing `last_delivered_position` would rewind
    /// the task's cursor.
    delivery_shape: Arc<ArcSwap<DeliveryShape>>,
}

/// Build a degraded-state broadcast receiver — a closed channel that
/// immediately yields `Err(Closed)`. Used when the publisher has no
/// broadcast sender (notifications disabled at composition root); the
/// task body sees Closed and exits cleanly.
fn degraded_receiver() -> broadcast::Receiver<Arc<PersistedEvent>> {
    let (tx, rx) = broadcast::channel(1);
    drop(tx);
    rx
}

/// Refresh `hort_subscription_total{state}` from the current
/// `list_active` snapshot. NOTE: `list_active` only returns active
/// rows — paused / disabled counts are zero from this perspective.
/// Operators that want a full breakdown either query SQL directly or
/// wait for the future per-state list method.
fn emit_state_gauge(active: &[Subscription]) {
    // For v1, list_active by definition only returns Active rows; the
    // gauge surfaces that explicit count. Paused / Disabled subscriptions
    // are not visible to this reconcile, so we don't fabricate zeros for
    // them — emitting only the active count keeps the gauge truthful.
    let active_count = active
        .iter()
        .filter(|s| matches!(s.state, SubscriptionState::Active))
        .count() as u64;
    set_subscription_state_gauge("active", active_count);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hort_domain::ports::subscription_repository::retained_delivered_position;

    use std::collections::HashMap;

    use chrono::Utc;
    use hort_domain::entities::subscription::{
        DisableReason, EventTypeFilter, EventTypeKind, RepositoryScope, SubscriptionFailure,
        SubscriptionFilter, SubscriptionState, SubscriptionTarget,
    };
    use hort_domain::entities::user::{AuthProvider, User};
    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::events::{
        Actor, ApiActor, DomainEvent, FilterSummary, PersistedEvent, RepositoryScopeKind,
        StreamCategory, StreamId, SubscriptionCreated, TargetKindWire,
    };
    use hort_domain::ports::event_notifier::{EventNotifier, NotifyFailureReason, NotifyOutcome};
    use hort_domain::ports::subscription_change_listener::SubscriptionChangeEvent;
    use hort_domain::ports::webhook_target_guard::WebhookTargetGuard;
    use hort_domain::ports::BoxFuture;
    use hort_domain::types::{Page, PageRequest};
    use url::Url;
    use uuid::Uuid;

    use crate::dispatcher::subscription_task::STORE_POLL_INTERVAL;
    use crate::use_cases::subscription_use_case::{
        SubscriptionUseCase, SubscriptionUseCaseConfig, UpdateSubscriptionRequest,
    };
    use crate::use_cases::test_support::{
        MockArtifactGroupRepository, MockArtifactRepository, MockEventRepositoryResolver,
        MockEventStore, MockRepositoryRepository, MockUserRepository,
    };

    // -- Local recording notifier (test-only) --------------------------

    struct RecordingNotifier {
        outcome: NotifyOutcome,
        /// `true` ⇒ `supports` only webhook targets, so a NATS JetStream
        /// subscription has no notifier in a registry holding this alone.
        webhook_only: bool,
        /// One entry per delivered event: the target it was addressed to
        /// and its global position. The target is recorded because it is
        /// the field a PATCH changes under a running task — asserting on
        /// positions alone cannot tell a delivery to the rotated-away
        /// receiver from one to the new receiver.
        delivered: Mutex<Vec<(SubscriptionTarget, u64)>>,
    }
    impl RecordingNotifier {
        fn new(outcome: NotifyOutcome) -> Self {
            Self {
                outcome,
                webhook_only: false,
                delivered: Mutex::new(Vec::new()),
            }
        }
        /// A notifier for webhook targets only — the registry of a server
        /// with no NATS notifier.
        fn webhook_only(outcome: NotifyOutcome) -> Self {
            Self {
                webhook_only: true,
                ..Self::new(outcome)
            }
        }
        /// Global positions handed to `notify`, in delivery order.
        fn delivered(&self) -> Vec<u64> {
            self.delivered
                .lock()
                .unwrap()
                .iter()
                .map(|(_, position)| *position)
                .collect()
        }
        /// The target each delivery was addressed to, in delivery order.
        fn delivered_targets(&self) -> Vec<SubscriptionTarget> {
            self.delivered
                .lock()
                .unwrap()
                .iter()
                .map(|(target, _)| target.clone())
                .collect()
        }
    }
    impl EventNotifier for RecordingNotifier {
        fn notify<'a>(
            &'a self,
            t: &'a SubscriptionTarget,
            _subscription_id: SubscriptionId,
            e: &'a [PersistedEvent],
        ) -> BoxFuture<'a, NotifyOutcome> {
            self.delivered
                .lock()
                .unwrap()
                .extend(e.iter().map(|ev| (t.clone(), ev.global_position)));
            let outcome = self.outcome.clone();
            Box::pin(async move { outcome })
        }
        fn supports(&self, t: &SubscriptionTarget) -> bool {
            !self.webhook_only || matches!(t, SubscriptionTarget::Webhook { .. })
        }
    }

    // -- Mock SubscriptionChangeListener --------------------------------

    /// Listener that never sends — every `recv()` is a pending future
    /// (the dispatcher only consults the listener when its other
    /// branches are quiet).
    struct NeverChangeListener;
    impl SubscriptionChangeListener for NeverChangeListener {
        fn recv(&self) -> BoxFuture<'_, DomainResult<SubscriptionChangeEvent>> {
            Box::pin(std::future::pending())
        }
    }

    /// Listener that errors on every recv — the dispatcher logs and
    /// falls back on the reconcile tick.
    struct FailingChangeListener;
    impl SubscriptionChangeListener for FailingChangeListener {
        fn recv(&self) -> BoxFuture<'_, DomainResult<SubscriptionChangeEvent>> {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "test: listener disconnected".to_string(),
                ))
            })
        }
    }

    // -- Mock SubscriptionRepository -------------------------------------

    /// One recorded `update_last_delivered` call: the subscription, the
    /// position it was asked to store (`None` = "do not move it") and
    /// the failure it carried. Same alias `subscription_task`'s own mock
    /// uses for the same tuple.
    type ProgressCall = (SubscriptionId, Option<u64>, Option<SubscriptionFailure>);

    struct MockSubRepo {
        active: Mutex<Vec<Subscription>>,
        list_active_should_fail: Mutex<bool>,
        progress_calls: Mutex<Vec<ProgressCall>>,
    }

    impl MockSubRepo {
        fn new() -> Self {
            Self {
                active: Mutex::new(Vec::new()),
                list_active_should_fail: Mutex::new(false),
                progress_calls: Mutex::new(Vec::new()),
            }
        }
        fn set_active(&self, subs: Vec<Subscription>) {
            *self.active.lock().unwrap() = subs;
        }
        fn fail_list_active(&self) {
            *self.list_active_should_fail.lock().unwrap() = true;
        }
        /// Every position write the dispatcher asked for, in order: the
        /// subscription, the position (`None` = "do not move it") and
        /// the failure it carried. Recorded rather than mirrored into
        /// the row, so a test can assert that **no** write was asked for
        /// — which is a statement about the progress debouncer, where
        /// "the row still says what it said" would be true of this mock
        /// whatever the debouncer did.
        fn progress_calls(&self) -> Vec<ProgressCall> {
            self.progress_calls.lock().unwrap().clone()
        }
    }

    impl SubscriptionRepository for MockSubRepo {
        fn create(&self, sub: &Subscription) -> BoxFuture<'_, DomainResult<()>> {
            let sub = sub.clone();
            Box::pin(async move {
                self.active.lock().unwrap().push(sub);
                Ok(())
            })
        }
        fn find_by_id(&self, id: SubscriptionId) -> BoxFuture<'_, DomainResult<Subscription>> {
            let result = self
                .active
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "Subscription",
                    id: id.0.to_string(),
                });
            Box::pin(async move { result })
        }
        fn find_by_name(
            &self,
            _owner: Uuid,
            _name: &str,
        ) -> BoxFuture<'_, DomainResult<Option<Subscription>>> {
            Box::pin(async { Ok(None) })
        }
        fn list_for_owner(
            &self,
            _owner: Uuid,
            _page: PageRequest,
        ) -> BoxFuture<'_, DomainResult<Page<Subscription>>> {
            Box::pin(async {
                Ok(Page {
                    items: Vec::new(),
                    total: 0,
                })
            })
        }
        fn list_active(&self) -> BoxFuture<'_, DomainResult<Vec<Subscription>>> {
            let fail = *self.list_active_should_fail.lock().unwrap();
            let active = self.active.lock().unwrap().clone();
            Box::pin(async move {
                if fail {
                    Err(DomainError::Invariant("forced failure".to_string()))
                } else {
                    Ok(active)
                }
            })
        }
        fn update(&self, sub: &Subscription) -> BoxFuture<'_, DomainResult<()>> {
            let mut sub = sub.clone();
            Box::pin(async move {
                let mut rows = self.active.lock().unwrap();
                if let Some(row) = rows.iter_mut().find(|s| s.id == sub.id) {
                    sub.last_delivered_position =
                        retained_delivered_position(Some(row), sub.last_delivered_position);
                    *row = sub;
                }
                Ok(())
            })
        }
        fn delete(&self, id: SubscriptionId) -> BoxFuture<'_, DomainResult<()>> {
            self.active.lock().unwrap().retain(|s| s.id != id);
            Box::pin(async { Ok(()) })
        }
        fn update_last_delivered(
            &self,
            id: SubscriptionId,
            position: Option<u64>,
            last_failure: Option<&SubscriptionFailure>,
        ) -> BoxFuture<'_, DomainResult<()>> {
            self.progress_calls
                .lock()
                .unwrap()
                .push((id, position, last_failure.cloned()));
            Box::pin(async { Ok(()) })
        }
    }

    // -- Fixtures --------------------------------------------------------

    struct PermissiveGuard;
    impl WebhookTargetGuard for PermissiveGuard {
        fn check<'a>(
            &'a self,
            _url: &'a Url,
        ) -> BoxFuture<'a, Result<(), hort_domain::entities::subscription::SsrfBlockReason>>
        {
            Box::pin(async { Ok(()) })
        }
    }

    fn empty_eval() -> RbacEvaluator {
        RbacEvaluator::new(Vec::new())
    }

    fn admin_user(id: Uuid) -> User {
        User {
            id,
            username: format!("user-{id}"),
            email: "admin@example.com".into(),
            auth_provider: AuthProvider::Local,
            external_id: Some(format!("test:{id}")),
            display_name: None,
            is_active: true,
            is_admin: true,
            is_service_account: false,
            last_login_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn inactive_user(id: Uuid) -> User {
        let mut u = admin_user(id);
        u.is_active = false;
        u
    }

    /// Active, non-admin user — an ordinary authenticated user who can
    /// create subscriptions.
    fn non_admin_user(id: Uuid) -> User {
        let mut u = admin_user(id);
        u.is_admin = false;
        u
    }

    /// Webhook target at `url`, with the env-var secret locator every
    /// fixture here shares. A target PATCH is a change of this URL.
    fn webhook(url: &str) -> SubscriptionTarget {
        SubscriptionTarget::Webhook {
            url: url.parse::<Url>().unwrap(),
            secret_ref: hort_domain::ports::secret_port::SecretRef {
                source: hort_domain::ports::secret_port::SecretSource::EnvVar,
                location: "HORT_WEBHOOK_SECRET".into(),
            },
        }
    }

    /// The owner acting on their own subscription, carrying the `"admin"`
    /// claim the privileged-category gate requires at update time. This
    /// is the principal a `PATCH /api/v1/subscriptions/:id` arrives with.
    fn admin_owner_principal(owner_user_id: Uuid) -> CallerPrincipal {
        CallerPrincipal {
            user_id: owner_user_id,
            external_id: format!("test:{owner_user_id}"),
            username: format!("user-{owner_user_id}"),
            email: "admin@example.com".into(),
            claims: vec!["admin".into()],
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn sub_with_snapshot(owner_user_id: Uuid, snapshot_claims: Vec<String>) -> Subscription {
        let mut s = make_sub(owner_user_id);
        s.snapshot_claims = snapshot_claims;
        s
    }

    fn make_sub(owner_user_id: Uuid) -> Subscription {
        Subscription {
            id: SubscriptionId(Uuid::new_v4()),
            owner_user_id,
            created_by_token_id: None,
            name: format!("sub-{}", Uuid::new_v4()),
            description: None,
            target: webhook("https://hooks.example.com/x"),
            filter: SubscriptionFilter {
                categories: vec![StreamCategory::Artifact],
                event_types: EventTypeFilter::All,
                repositories: RepositoryScope::All,
                named_predicates: vec![],
            },
            state: SubscriptionState::Active,
            // Per-subscription authority floor; the
            // dispatcher synthesises the owner principal from this set.
            snapshot_claims: Vec::new(),
            last_delivered_position: None,
            last_failure: None,
            created_at: Utc::now(),
        }
    }

    /// Subscription selecting the privileged `User` category under admin
    /// scope. Delivery of a `User`-category event with no repository
    /// association turns on `Permission::Admin` for the owner principal
    /// and on nothing else, which is exactly the decision the per-event
    /// principal reload is there to keep current.
    fn privileged_sub(owner_user_id: Uuid) -> Subscription {
        let mut s = make_sub(owner_user_id);
        s.filter.categories = vec![StreamCategory::User];
        s
    }

    /// `SubscriptionCreated` on the owner's user stream: privileged
    /// category (`User` is in the `requires_admin` set) and no
    /// repository association, so the delivery filter decides it on the
    /// owner's live admin authority alone.
    fn privileged_event(owner_user_id: Uuid, global_position: u64) -> PersistedEvent {
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: StreamId::user(owner_user_id),
            stream_position: global_position,
            global_position,
            event: DomainEvent::SubscriptionCreated(SubscriptionCreated {
                subscription_id: Uuid::new_v4(),
                owner_user_id,
                target_kind: TargetKindWire::Webhook,
                filter_summary: FilterSummary {
                    categories: vec!["user".into()],
                    event_type_count: 0,
                    repository_scope_kind: RepositoryScopeKind::All,
                    predicate_hash: [0; 32],
                },
                snapshot_claims_count: 0,
                at: Utc::now(),
            }),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(ApiActor {
                user_id: owner_user_id,
            }),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    fn make_dispatcher(
        sub_repo: Arc<MockSubRepo>,
        user_repo: Arc<MockUserRepository>,
        change_listener: Arc<dyn SubscriptionChangeListener>,
    ) -> NotificationDispatcher {
        make_dispatcher_with(
            sub_repo,
            user_repo,
            change_listener,
            Arc::new(MockEventStore::new()),
            vec![Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered))],
        )
    }

    /// [`make_dispatcher`] with the event store and the notifier set
    /// supplied by the caller — what the delivery-behaviour tests need in
    /// order to seed events and read back what reached the target.
    fn make_dispatcher_with(
        sub_repo: Arc<MockSubRepo>,
        user_repo: Arc<MockUserRepository>,
        change_listener: Arc<dyn SubscriptionChangeListener>,
        mock_es: Arc<MockEventStore>,
        notifiers: Vec<Arc<dyn EventNotifier>>,
    ) -> NotificationDispatcher {
        let (sender, _rx) = broadcast::channel::<Arc<PersistedEvent>>(16);
        let publisher = Arc::new(EventStorePublisher::new(mock_es, sender));
        let rbac = Arc::new(ArcSwap::from_pointee(empty_eval()));
        let repos: Arc<dyn RepositoryRepository> = Arc::new(MockRepositoryRepository::new());
        let guard: Arc<dyn WebhookTargetGuard> = Arc::new(PermissiveGuard);
        let use_case = Arc::new(SubscriptionUseCase::new(
            sub_repo.clone(),
            user_repo.clone(),
            publisher.clone(),
            rbac.clone(),
            repos.clone(),
            guard,
            SubscriptionUseCaseConfig::default(),
        ));
        NotificationDispatcher::new(
            publisher,
            use_case,
            rbac,
            user_repo,
            sub_repo,
            repos,
            Arc::new(EventVisibilityUseCase::new(Arc::new(
                MockEventRepositoryResolver::new(
                    Arc::new(MockArtifactRepository::new()),
                    Arc::new(MockArtifactGroupRepository::new()),
                ),
            ))),
            change_listener,
            notifiers,
        )
    }

    // -- reconcile() tests -----------------------------------------------

    #[tokio::test]
    async fn reconcile_spawns_task_for_new_active_subscription() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        sub_repo.set_active(vec![make_sub(owner)]);
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert_eq!(tasks.len(), 1);
        // Clean up.
        parent.cancel();
    }

    #[tokio::test]
    async fn reconcile_cancels_task_for_vanished_subscription() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let s = make_sub(owner);
        sub_repo.set_active(vec![s.clone()]);
        let dispatcher =
            make_dispatcher(sub_repo.clone(), user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert_eq!(tasks.len(), 1);
        // Now remove the subscription and reconcile again.
        sub_repo.set_active(vec![]);
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert!(tasks.is_empty(), "vanished subscription must drop its task");
        parent.cancel();
    }

    /// An id set with nothing added or removed costs the running task
    /// neither a cancel nor a respawn — and the pass still writes the
    /// row it just listed into that task.
    ///
    /// The second half is the half that changed. "Leaves existing tasks
    /// untouched" used to be the whole claim, and it was the skip that
    /// let a PATCHed target and a narrowed filter sit unused in the
    /// database while delivery followed the row the task was spawned
    /// with. An unchanged *id* set says nothing about the rows behind
    /// those ids, which is why this test edits the row between the two
    /// passes: asserting the shape against a row that never changed
    /// would be satisfied by the spawn-time write alone.
    #[tokio::test]
    async fn reconcile_keeps_the_running_task_and_republishes_its_row_when_the_ids_are_unchanged() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let s = make_sub(owner);
        sub_repo.set_active(vec![s.clone()]);
        let dispatcher =
            make_dispatcher(sub_repo.clone(), user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        let original_count = tasks.len();
        let spawned_task_id = tasks.get(&s.id).expect("task spawned").join.id();

        // Same id, different row.
        let mut edited = s.clone();
        edited.target = webhook("https://elsewhere.example.com/hook");
        sub_repo.set_active(vec![edited.clone()]);
        dispatcher.reconcile(&mut tasks, &parent).await;

        assert_eq!(tasks.len(), original_count);
        let handle = tasks.get(&s.id).expect("the task must survive the pass");
        assert_eq!(handle.join.id(), spawned_task_id, "no respawn");
        assert!(
            !handle.cancel.is_cancelled(),
            "the task must not have been cancelled"
        );
        assert_eq!(
            *handle.delivery_shape.load_full(),
            DeliveryShape::from(&edited),
            "the pass must publish the row it just listed into the \
             surviving task, not leave the spawn-time one in place"
        );
        parent.cancel();
    }

    /// A target PATCHed on an **active** subscription takes effect for
    /// the next delivered event, within one reconcile pass, on the task
    /// that is already running.
    ///
    /// This is the compromised-webhook rotation: the old receiver must
    /// stop receiving, and it must stop without the process restarting.
    /// Reaching the new target through a cancel-and-respawn would prove
    /// nothing — that path worked before the row became swappable, and
    /// it is also what the operator cannot trigger.
    #[tokio::test(start_paused = true)]
    async fn a_patched_target_takes_effect_on_a_running_task_without_a_respawn() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let rotated_away = webhook("https://compromised.example.com/hook");
        let rotated_to = webhook("https://fresh.example.com/hook");
        let mut sub = privileged_sub(owner);
        sub.target = rotated_away.clone();
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(StreamCategory::User, vec![privileged_event(owner, 1)]);
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo,
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        // Pass 1 spawns against the compromised target; the startup
        // catch-up delivers position 1 to it.
        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(notifier.delivered(), vec![1]);
        let spawned_task_id = tasks.get(&sub.id).expect("task spawned").join.id();

        // The PATCH: a new target through the use case, which persists
        // the row and validates the URL on the way in (so the task does
        // not have to).
        dispatcher
            .use_case
            .update(
                &admin_owner_principal(owner),
                sub.id,
                UpdateSubscriptionRequest {
                    name: None,
                    description: None,
                    target: Some(rotated_to.clone()),
                    filter: None,
                    state: None,
                },
            )
            .await
            .expect("the owner may retarget their own subscription");

        // One reconcile pass is the whole mechanism.
        dispatcher.reconcile(&mut tasks, &parent).await;
        let handle = tasks.get(&sub.id).expect("the task must survive the pass");
        assert_eq!(
            handle.join.id(),
            spawned_task_id,
            "the same task must still be running — a respawn would \
             prove nothing about the live row"
        );
        assert!(
            !handle.cancel.is_cancelled(),
            "the task must not have been cancelled"
        );
        assert_eq!(
            handle.delivery_shape.load().target,
            rotated_to,
            "the republished shape must carry the new target"
        );

        // A second event lands. The running task's next store poll
        // delivers it to the new receiver.
        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 2).await;
        assert_eq!(
            notifier.delivered(),
            vec![1, 2],
            "the event after the PATCH must still be delivered"
        );
        assert_eq!(
            notifier.delivered_targets(),
            vec![rotated_away, rotated_to],
            "the delivery after the PATCH must address the new target — a \
             rotation away from a compromised URL that keeps feeding the old \
             receiver is the defect"
        );

        parent.cancel();
    }

    /// A filter narrowed on an **active** subscription stops delivering
    /// what it excluded, on the already-running task and within one
    /// reconcile pass. This is the security-relevant direction.
    ///
    /// The narrowing is on `event_types`, which leaves the category and
    /// the authority path alone: the task still *reads* the event (same
    /// category, same cursor) and the per-event filter walk is what
    /// rejects it. A category narrowing would also stop the delivery,
    /// but through the merged read rather than through the published
    /// filter, so it would not pin this.
    #[tokio::test(start_paused = true)]
    async fn a_narrowed_filter_stops_delivery_to_a_running_task_without_a_respawn() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let sub = privileged_sub(owner);
        assert!(
            matches!(sub.filter.event_types, EventTypeFilter::All),
            "the fixture must start wide, so the narrowing is the change"
        );
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(StreamCategory::User, vec![privileged_event(owner, 1)]);
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo,
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        // Pass 1 spawns under the wide filter; position 1 is a
        // `SubscriptionCreated`, which `EventTypeFilter::All` matches.
        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(notifier.delivered(), vec![1]);
        let spawned_task_id = tasks.get(&sub.id).expect("task spawned").join.id();

        // The PATCH: drop `SubscriptionCreated` from the event-type list.
        let narrowed = SubscriptionFilter {
            event_types: EventTypeFilter::Some(vec![EventTypeKind::SubscriptionDeleted]),
            ..sub.filter.clone()
        };
        dispatcher
            .use_case
            .update(
                &admin_owner_principal(owner),
                sub.id,
                UpdateSubscriptionRequest {
                    name: None,
                    description: None,
                    target: None,
                    filter: Some(narrowed.clone()),
                    state: None,
                },
            )
            .await
            .expect("the owner may narrow their own subscription's filter");

        dispatcher.reconcile(&mut tasks, &parent).await;
        let handle = tasks.get(&sub.id).expect("the task must survive the pass");
        assert_eq!(
            handle.join.id(),
            spawned_task_id,
            "the same task must still be running"
        );
        assert!(
            !handle.cancel.is_cancelled(),
            "a narrowed filter is not a reason to tear the task down"
        );
        assert_eq!(
            handle.delivery_shape.load().filter,
            narrowed,
            "the republished shape must carry the narrowed filter"
        );

        // A second `SubscriptionCreated` lands — read by the same walk,
        // and now outside the filter.
        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 2).await;
        assert_eq!(
            notifier.delivered(),
            vec![1],
            "an event type the PATCH removed must stop being delivered to \
             the already-running task"
        );

        parent.cancel();
    }

    /// A failed delivery on a running task records the failure and
    /// leaves the position where it was.
    ///
    /// This is the one path on which the dispatcher's own
    /// `ProgressDebouncer` wiring writes at all — a failure is an audit
    /// signal and is not debounced — which is what makes the
    /// "no write was asked for" assertion in the cursor test below a
    /// measurement of the debounce rather than a restatement of the
    /// fixture. The position written is the one *before* the failed
    /// event, so the next pass re-reads it.
    #[tokio::test(start_paused = true)]
    async fn a_failed_delivery_records_the_failure_without_moving_the_position() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let mut sub = privileged_sub(owner);
        sub.last_delivered_position = Some(1);
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Failed {
            reason: NotifyFailureReason::Dns,
        }));
        let dispatcher = make_dispatcher_with(
            sub_repo.clone(),
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es,
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            notifier.delivered(),
            vec![2],
            "the pass resumes above the seeded position and attempts 2"
        );

        let progress = sub_repo.progress_calls();
        assert_eq!(progress.len(), 1, "a failure persists immediately");
        assert_eq!(progress[0].0, sub.id);
        assert_eq!(
            progress[0].1,
            Some(1),
            "the position written alongside a failure is the one before \
             the event nobody received"
        );
        assert_eq!(
            progress[0]
                .2
                .as_ref()
                .expect("the failure itself is recorded")
                .reason,
            NotifyFailureReason::Dns
        );

        parent.cancel();
    }

    /// A subscription whose target no notifier supports blocks **its own**
    /// stream and nobody else's, and the failure budget ends the block.
    ///
    /// Two subscriptions in one dispatcher read the same category: one
    /// targets a webhook, which the registry supports, and one targets
    /// NATS JetStream, which it does not. The healthy one keeps delivering
    /// every event — including one appended while the other is blocked
    /// and one appended after it has been disabled — while the NATS one
    /// halts at its first event pass after pass, records a failure each
    /// time without moving its position, and is disabled with
    /// `SubscriptionDisabled` on its owner's audit stream when the budget
    /// runs out. After that its task has exited and no further failure
    /// is recorded for it.
    #[tokio::test(start_paused = true)]
    async fn a_target_without_a_notifier_blocks_only_its_own_subscription_until_disabled() {
        let healthy_owner = Uuid::new_v4();
        let blocked_owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(healthy_owner));
        user_repo.insert(admin_user(blocked_owner));
        let healthy = privileged_sub(healthy_owner);
        let mut blocked = privileged_sub(blocked_owner);
        blocked.target = SubscriptionTarget::NatsJetStream {
            subject: "hort.events".into(),
        };
        sub_repo.set_active(vec![healthy.clone(), blocked.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(
            StreamCategory::User,
            vec![
                privileged_event(healthy_owner, 1),
                privileged_event(blocked_owner, 2),
            ],
        );
        let notifier = Arc::new(RecordingNotifier::webhook_only(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo.clone(),
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        let blocked_failures = || -> Vec<(Option<u64>, SubscriptionFailure)> {
            sub_repo
                .progress_calls()
                .into_iter()
                .filter(|(id, _, _)| *id == blocked.id)
                .map(|(_, position, failure)| {
                    (
                        position,
                        failure.expect("every write for the blocked one is a failure"),
                    )
                })
                .collect()
        };

        dispatcher.reconcile(&mut tasks, &parent).await;
        assert_eq!(tasks.len(), 2, "one task per subscription");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            notifier.delivered(),
            vec![1, 2],
            "the healthy subscription delivers the whole page"
        );
        assert_eq!(
            blocked_failures().len(),
            1,
            "the blocked one failed its first pass"
        );

        // A third event lands while the other subscription is blocked.
        mock_es.set_category(
            StreamCategory::User,
            vec![
                privileged_event(healthy_owner, 1),
                privileged_event(blocked_owner, 2),
                privileged_event(healthy_owner, 3),
            ],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 3).await;
        assert_eq!(
            notifier.delivered(),
            vec![1, 2, 3],
            "the healthy subscription keeps advancing while the other is blocked"
        );
        let so_far = blocked_failures();
        assert!(
            so_far.len() >= 3,
            "the blocked subscription retries on every pass, got {}",
            so_far.len()
        );
        assert!(
            so_far.iter().all(|(position, _)| position.is_none()),
            "a held event moves no position: the blocked one never got past event 1"
        );
        assert!(
            !tasks[&blocked.id].join.is_finished(),
            "below the budget the blocked task is still retrying"
        );

        // Run the clock out past the budget: 100 failures at one pass per
        // poll interval.
        tokio::time::sleep(STORE_POLL_INTERVAL * 110).await;
        let failures = blocked_failures();
        assert_eq!(
            failures.len(),
            100,
            "the budget bounds the head-of-line block at exactly 100 failures"
        );
        assert_eq!(
            failures
                .iter()
                .map(|(_, f)| f.consecutive_failures)
                .collect::<Vec<_>>(),
            (1..=100).collect::<Vec<u32>>(),
            "each retry counted against the budget"
        );
        assert!(
            failures.iter().all(|(_, f)| f.reason
                == NotifyFailureReason::Other(
                    "no notifier for target kind nats_jetstream is available on this server".into()
                )),
            "every failure names the absent transport"
        );
        let blocked_row = sub_repo
            .active
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.id == blocked.id)
            .cloned()
            .unwrap();
        assert!(
            matches!(
                blocked_row.state,
                SubscriptionState::Disabled {
                    reason: DisableReason::DeliveryFailureBudgetExhausted,
                    ..
                }
            ),
            "the blocked subscription ends visibly disabled, got {:?}",
            blocked_row.state
        );
        let disabled_on_audit: Vec<Uuid> = mock_es
            .appended_batches()
            .into_iter()
            .filter(|b| b.stream_id == StreamId::user(blocked_owner))
            .flat_map(|b| b.events)
            .filter_map(|e| match e.event {
                DomainEvent::SubscriptionDisabled(d) => Some(d.subscription_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            disabled_on_audit,
            vec![blocked.id.0],
            "SubscriptionDisabled for the blocked subscription is on its owner's audit stream"
        );
        assert!(
            tasks[&blocked.id].join.is_finished(),
            "the disabled subscription's task has exited"
        );
        let healthy_row = sub_repo
            .active
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.id == healthy.id)
            .cloned()
            .unwrap();
        assert!(
            matches!(healthy_row.state, SubscriptionState::Active),
            "the healthy subscription is untouched by the other's budget"
        );
        assert!(
            !mock_es
                .appended_batches()
                .iter()
                .any(|b| b.stream_id == StreamId::user(healthy_owner)),
            "nothing was written to the healthy owner's audit stream"
        );

        // After the disable: the healthy one still delivers, the disabled
        // one stops retrying.
        mock_es.set_category(
            StreamCategory::User,
            vec![
                privileged_event(healthy_owner, 1),
                privileged_event(blocked_owner, 2),
                privileged_event(healthy_owner, 3),
                privileged_event(healthy_owner, 4),
            ],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 10).await;
        assert_eq!(notifier.delivered(), vec![1, 2, 3, 4]);
        assert_eq!(
            blocked_failures().len(),
            100,
            "a disabled subscription records no further failure — it is not retrying"
        );
        assert!(
            notifier
                .delivered_targets()
                .iter()
                .all(|t| matches!(t, SubscriptionTarget::Webhook { .. })),
            "nothing addressed to the NATS target ever reached a notifier"
        );

        parent.cancel();
    }

    /// A republish must not move the task's cursor.
    ///
    /// The task owns its progress, and the persisted
    /// `last_delivered_position` is debounced up to `PROGRESS_DEBOUNCE`
    /// behind it — here it is still `None` while the task has already
    /// delivered position 1. A published value that carried the cursor
    /// would therefore re-seed the walk at `None` on every reconcile
    /// tick and re-deliver position 1 each time, for as long as the
    /// debounce held the write back. `DeliveryShape` cannot carry it,
    /// and this test is what says so from the outside.
    #[tokio::test(start_paused = true)]
    async fn republishing_the_row_does_not_rewind_a_running_tasks_cursor() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let sub = privileged_sub(owner);
        assert_eq!(
            sub.last_delivered_position, None,
            "the row starts with no persisted position"
        );
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(StreamCategory::User, vec![privileged_event(owner, 1)]);
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo.clone(),
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(notifier.delivered(), vec![1], "position 1 is delivered");

        // The debouncer holds the write back, so the task is ahead of
        // the row — the state a republish has to survive. Asserted on
        // what the dispatcher *asked* the store for, not on the row:
        // the row is `None` whatever happens, the absence of a write is
        // the debouncer.
        assert!(
            sub_repo.progress_calls().is_empty(),
            "the 5-minute success debounce must not have asked for a position \
             write yet, so the row a republish carries is still the `None` it \
             started as while the task's own cursor sits at 1"
        );

        // Republish that behind-the-task row into the running task.
        dispatcher.reconcile(&mut tasks, &parent).await;

        // Position 2 lands; the pass that picks it up must start above 1.
        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 2).await;
        assert_eq!(
            notifier.delivered(),
            vec![1, 2],
            "the republish must not rewind the cursor — a second delivery of \
             position 1 here is the re-delivery loop a published \
             `last_delivered_position` would create"
        );

        parent.cancel();
    }

    #[tokio::test]
    async fn reconcile_logs_and_continues_when_list_active_errors() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let s = make_sub(owner);
        sub_repo.set_active(vec![s.clone()]);
        let dispatcher =
            make_dispatcher(sub_repo.clone(), user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert_eq!(tasks.len(), 1);
        // Now make list_active fail; reconcile should be a no-op.
        sub_repo.fail_list_active();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert_eq!(tasks.len(), 1, "task set unchanged on list_active error");
        parent.cancel();
    }

    #[tokio::test]
    async fn reconcile_skips_task_spawn_when_owner_is_deactivated() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(inactive_user(owner));
        sub_repo.set_active(vec![make_sub(owner)]);
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert!(tasks.is_empty(), "deactivated owner → no spawn");
        parent.cancel();
    }

    #[tokio::test]
    async fn reconcile_skips_task_spawn_when_owner_user_lookup_fails() {
        // Subscription owner_user_id has no row → synthesise_principal
        // returns None → no task spawned.
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new()); // empty
        sub_repo.set_active(vec![make_sub(owner)]);
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert!(tasks.is_empty(), "missing user row → no spawn");
        parent.cancel();
    }

    // -- live owner authority on a running task --------------------------

    /// The property the per-event principal reload exists for: revoking
    /// the owner's `is_admin` bit stops a **running** task from
    /// delivering privileged-category events, and one reconcile pass is
    /// all it takes. The task is neither cancelled nor respawned — the
    /// pass re-synthesises the principal and stores it into the same
    /// `ArcSwap` the task loads per event, so the delivery that follows
    /// is decided under the revoked authority on the original task's
    /// original cursor.
    ///
    /// Reaching this outcome through a cancel-and-respawn would prove
    /// nothing: that path worked before the principal became swappable.
    #[tokio::test(start_paused = true)]
    async fn revoking_admin_stops_privileged_delivery_to_a_running_task_without_a_respawn() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let sub = privileged_sub(owner);
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(StreamCategory::User, vec![privileged_event(owner, 1)]);
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo,
            user_repo.clone(),
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        // Pass 1 spawns under admin authority; the startup catch-up
        // delivers the privileged event.
        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            notifier.delivered(),
            vec![1],
            "an admin owner receives a privileged-category event"
        );
        let spawned_task_id = tasks.get(&sub.id).expect("task spawned").join.id();

        // Revoke admin on the live row, then one reconcile pass.
        user_repo.insert(non_admin_user(owner));
        dispatcher.reconcile(&mut tasks, &parent).await;
        let handle = tasks.get(&sub.id).expect("the task must survive the pass");
        assert_eq!(
            handle.join.id(),
            spawned_task_id,
            "the same task must still be running — a respawn would \
             prove nothing about live authority"
        );
        assert!(
            !handle.cancel.is_cancelled(),
            "the task must not have been cancelled"
        );
        assert!(
            !handle
                .owner_principal
                .load()
                .claims
                .iter()
                .any(|c| c == "admin"),
            "the republished principal must have lost the admin claim"
        );

        // A second privileged event lands. The running task's next store
        // poll reads it and the filter denies it on the refreshed
        // principal.
        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 2).await;
        assert_eq!(
            notifier.delivered(),
            vec![1],
            "a revoked admin bit must stop privileged delivery to the \
             already-running task"
        );

        parent.cancel();
    }

    /// The companion to the test above, and the control that gives it
    /// its meaning: with the owner still admin, the same reconcile pass
    /// republishes an unchanged principal and delivery continues. So the
    /// denial above is the revocation, not the republish.
    #[tokio::test(start_paused = true)]
    async fn republishing_an_unchanged_principal_leaves_privileged_delivery_intact() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let sub = privileged_sub(owner);
        sub_repo.set_active(vec![sub.clone()]);
        let mock_es = Arc::new(MockEventStore::new());
        mock_es.set_category(StreamCategory::User, vec![privileged_event(owner, 1)]);
        let notifier = Arc::new(RecordingNotifier::new(NotifyOutcome::Delivered));
        let dispatcher = make_dispatcher_with(
            sub_repo,
            user_repo,
            Arc::new(NeverChangeListener),
            mock_es.clone(),
            vec![notifier.clone()],
        );
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        dispatcher.reconcile(&mut tasks, &parent).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(notifier.delivered(), vec![1]);
        let spawned_task_id = tasks.get(&sub.id).expect("task spawned").join.id();

        // The owner's row is untouched; the pass re-reads it and stores
        // the same authority back.
        dispatcher.reconcile(&mut tasks, &parent).await;
        let handle = tasks.get(&sub.id).expect("the task must survive");
        assert_eq!(handle.join.id(), spawned_task_id, "no respawn");
        assert!(
            handle
                .owner_principal
                .load()
                .claims
                .iter()
                .any(|c| c == "admin"),
            "an owner who is still admin keeps the admin claim"
        );

        mock_es.set_category(
            StreamCategory::User,
            vec![privileged_event(owner, 1), privileged_event(owner, 2)],
        );
        tokio::time::sleep(STORE_POLL_INTERVAL * 2).await;
        assert_eq!(
            notifier.delivered(),
            vec![1, 2],
            "an unchanged principal must not interrupt delivery"
        );

        parent.cancel();
    }

    /// Deactivating an owner tears its running tasks down at the next
    /// pass. Before the principal was re-resolved per pass this only
    /// prevented new spawns, so an already-running task kept delivering
    /// on a deactivated owner's authority indefinitely.
    #[tokio::test]
    async fn reconcile_tears_down_a_running_task_when_the_owner_is_deactivated() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        let sub = make_sub(owner);
        sub_repo.set_active(vec![sub.clone()]);
        let dispatcher =
            make_dispatcher(sub_repo, user_repo.clone(), Arc::new(NeverChangeListener));
        let mut tasks: HashMap<SubscriptionId, TaskHandle> = HashMap::new();
        let parent = CancellationToken::new();

        dispatcher.reconcile(&mut tasks, &parent).await;
        let task_cancel = tasks.get(&sub.id).expect("task spawned").cancel.clone();
        assert!(!task_cancel.is_cancelled());

        user_repo.insert(inactive_user(owner));
        dispatcher.reconcile(&mut tasks, &parent).await;
        assert!(
            tasks.is_empty(),
            "a deactivated owner's running task must be torn down"
        );
        assert!(
            task_cancel.is_cancelled(),
            "the torn-down task's cancellation token must be fired"
        );

        parent.cancel();
    }

    // -- run() tests -----------------------------------------------------

    #[tokio::test]
    async fn run_exits_cleanly_on_cancellation() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        sub_repo.set_active(vec![make_sub(owner)]);
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let handle = tokio::spawn(async move {
            dispatcher.run(cancel_clone).await;
        });
        // Let the first reconcile fire.
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("run should exit on cancel")
            .expect("dispatcher should not panic");
    }

    #[tokio::test]
    async fn run_falls_back_to_reconcile_when_change_listener_errors() {
        // The failing listener returns Err immediately; the dispatcher
        // logs and continues. We let the scheduler iterate a few times
        // then cancel; the test passes if no panic / hang.
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner));
        sub_repo.set_active(vec![make_sub(owner)]);
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(FailingChangeListener));
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let handle = tokio::spawn(async move {
            dispatcher.run(cancel_clone).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("run should exit")
            .expect("dispatcher should not panic");
    }

    #[test]
    fn emit_state_gauge_counts_only_active() {
        // Pure unit test for the helper.
        let mut s_active = make_sub(Uuid::new_v4());
        s_active.state = SubscriptionState::Active;
        let mut s_paused = make_sub(Uuid::new_v4());
        s_paused.state = SubscriptionState::Paused;
        let list = vec![s_active, s_paused];
        // The helper sets a metrics gauge — we just ensure it doesn't
        // panic; the value emission is covered by metrics tests.
        emit_state_gauge(&list);
    }

    #[test]
    fn degraded_receiver_yields_closed_immediately() {
        let mut rx = degraded_receiver();
        // try_recv should be Closed (sender was dropped).
        let r = rx.try_recv();
        assert!(matches!(r, Err(broadcast::error::TryRecvError::Closed)));
    }

    /// LISTEN-error backoff is exponential, capped at the reconcile
    /// interval (not a flat 200ms retry).
    /// Mirrors the `next_backoff_doubles_until_cap` test in
    /// `hort_adapters_postgres::api_token_revocation_listener`.
    #[test]
    fn next_backoff_doubles_until_cap() {
        // Floor (200ms) → 400ms.
        assert_eq!(
            next_backoff(LISTEN_BACKOFF_FLOOR),
            Duration::from_millis(400)
        );
        // 400ms → 800ms.
        assert_eq!(
            next_backoff(Duration::from_millis(400)),
            Duration::from_millis(800)
        );
        // Just below the cap doubles into the cap.
        assert_eq!(
            next_backoff(Duration::from_secs(16)),
            Duration::from_secs(30),
            "32s doubled would exceed cap; clamps"
        );
        // Cap is idempotent — already at cap, stays at cap.
        assert_eq!(next_backoff(LISTEN_BACKOFF_CAP), LISTEN_BACKOFF_CAP);
    }

    // -- synthesise_principal reads snapshot_claims -----------------------

    /// A non-admin
    /// subscription with `snapshot_claims = ["developer",
    /// "team-alpha"]` synthesises a principal carrying exactly those
    /// claims (no synthetic `"admin"` — owner is not admin). The
    /// dispatcher applies the snapshot; it does not resolve.
    #[tokio::test]
    async fn synthesise_principal_reads_snapshot_claims_for_non_admin_owner() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(non_admin_user(owner));
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));

        let sub = sub_with_snapshot(
            owner,
            vec!["developer".to_string(), "team-alpha".to_string()],
        );
        let principal = dispatcher
            .synthesise_principal(&sub)
            .await
            .expect("active non-admin owner → principal");

        assert_eq!(
            principal.claims,
            vec!["developer".to_string(), "team-alpha".to_string()],
            "snapshot_claims flow verbatim into the synthesised principal"
        );
        assert!(
            !principal.claims.iter().any(|c| c == "admin"),
            "non-admin owner gets no synthetic admin claim"
        );
        assert!(
            principal.token_kind.is_none(),
            "dispatcher principals are not native-token-kind discriminated"
        );
    }

    /// `snapshot_claims = []` + `user.is_admin = true` →
    /// `principal.claims = ["admin"]` (synthetic admin claim derived
    /// from the live bit). Admin-owned subscriptions still authorise.
    #[tokio::test]
    async fn synthesise_principal_empty_snapshot_admin_owner_gets_admin_claim() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(admin_user(owner)); // is_admin = true
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));

        let sub = sub_with_snapshot(owner, Vec::new());
        let principal = dispatcher
            .synthesise_principal(&sub)
            .await
            .expect("active admin owner → principal");

        assert_eq!(
            principal.claims,
            vec!["admin".to_string()],
            "empty snapshot + live is_admin=true → synthetic [\"admin\"]"
        );
        assert!(principal.token_kind.is_none());
    }

    /// Owner `is_admin = false`, but `snapshot_claims = ["admin"]` — the
    /// PATCH-via-PAT elevation persisted by a then-admin actor whose
    /// admin was later revoked. The synthesised principal MUST NOT
    /// carry `"admin"`: the stale snapshot string is neutralised and
    /// the `"admin"` claim is re-derived solely from the live
    /// `user.is_admin` bit (here `false`). With no `"admin"` claim the
    /// dispatch-time privileged-category gate (subscription_filter
    /// step 4) blocks every `ADMIN_CATEGORIES` event — snapshot
    /// elevation cannot retroactively unlock a privileged category
    /// against a non-admin owner.
    #[tokio::test]
    async fn f37_stale_snapshot_admin_does_not_elevate_non_admin_owner() {
        let owner = Uuid::new_v4();
        let sub_repo = Arc::new(MockSubRepo::new());
        let user_repo = Arc::new(MockUserRepository::new());
        user_repo.insert(non_admin_user(owner)); // is_admin = false NOW
        let dispatcher = make_dispatcher(sub_repo, user_repo, Arc::new(NeverChangeListener));

        // PATCH-via-PAT poisoned the snapshot to ["admin"].
        let sub = sub_with_snapshot(owner, vec!["admin".to_string()]);
        let principal = dispatcher
            .synthesise_principal(&sub)
            .await
            .expect("active owner → principal");

        assert!(
            !principal.claims.iter().any(|c| c == "admin"),
            "stale snapshot \"admin\" MUST be stripped for a \
             non-admin owner — snapshot elevation cannot unlock \
             privileged categories against a non-admin owner"
        );
        assert!(
            principal.claims.is_empty(),
            "the only snapshot claim was the stale \"admin\"; with it \
             stripped and the live is_admin=false the claim set is empty"
        );
    }
}
