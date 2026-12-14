//! Staging-orphan sweep: reclaim stateful-upload staging bytes whose
//! session has ended.
//!
//! # Where it runs
//!
//! In the **server** process, on the replica that receives the
//! `POST /api/v1/admin/tasks/staging-sweep` invocation
//! ([`hort_domain::events::IN_PROCESS_TASK_KINDS`];
//! [`crate::use_cases::task_use_case::TaskUseCase::run_in_process`]).
//! Staging bytes live on the writing replica's own staging directory — a
//! per-pod volume — so a sweep anywhere else enumerates a directory
//! nobody writes. The sweep is handed the very staging port instance the
//! upload handlers write through, so what it lists is what they wrote.
//!
//! One invocation sweeps the one replica it lands on. With several
//! replicas behind a Service, each tick reaches one of them, and every
//! replica is reached over successive ticks rather than on every tick.
//! An orphan is not urgent — it costs disk, not correctness — so it is
//! reclaimed a few ticks later than it would be by a sweep that reached
//! every replica at once.
//!
//! # When an entry is deleted
//!
//! Only when all three of these hold, each established independently:
//!
//! 1. **Its owner is known.** The entry records the [`StagingOwner`] that
//!    wrote it, and a [`StagingOwnerLiveness`] is registered for that
//!    owner. An entry with no owner, or an owner nobody answers for, is
//!    left alone: a sweep that cannot establish whose bytes these are has
//!    no basis for calling them orphaned.
//! 2. **It is old.** Its last write is at least the staging window ago.
//!    The window is never shorter than any owner's
//!    [`session lifetime`](StagingOwnerLiveness::session_lifetime) — the
//!    constructor refuses that configuration — so bytes a live session
//!    is still writing are never old enough. An entry whose age cannot be
//!    read is left alone.
//! 3. **Its owner says the session has ended.** The owner answers from
//!    the key and the store its own session writes use; the sweep holds
//!    no copy of either. A lookup that fails is "cannot say", and the
//!    entry is left alone.
//!
//! # What this is NOT
//!
//! It does NOT expire upload sessions — the owner's session store does
//! that natively (a TTL). It only reclaims the bytes a session left
//! behind once the owner says the session is gone.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::json;
use tokio::sync::Mutex;

use hort_domain::ports::jobs_repository::InProcessRunOutcome;
use hort_domain::ports::stateful_upload_staging::{
    SessionLiveness, StagedUpload, StagingListing, StagingOwner, StagingOwnerLiveness,
    StatefulUploadStagingPort,
};
use hort_domain::ports::BoxFuture;

use crate::use_cases::task_use_case::InProcessTask;

/// The task kind this sweep executes.
pub const STAGING_SWEEP_TASK_KIND: &str = "staging-sweep";

/// Hard cap on entries considered per tick. The adapter MUST honour it
/// (see `StatefulUploadStagingPort::list`). A real pile-up of orphans
/// (post-incident) drains over several ticks; a tick never tries to
/// drain everything at once.
pub const MAX_PER_TICK: usize = 1000;

/// Counter name. `format` is the only label and carries the owner's name
/// (`oci` for OCI blob uploads — the value this series has always had);
/// every increment is one entry deleted. Bounded by the set of
/// registered owners.
const METRIC_NAME: &str = "hort_stateful_upload_staging_orphans_cleaned_total";

/// A sweep configuration that would let it delete what it must not, or
/// could never delete anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingSweepConfigError {
    /// No owner answers for any staging entry, so the sweep could never
    /// establish an owner and would report clean ticks forever.
    NoOwners,
    /// Two liveness implementations claim the same owner; which one the
    /// sweep asks would be an accident of registration order.
    DuplicateOwner(StagingOwner),
    /// The staging window is shorter than an owner's session lifetime, so
    /// the bytes of a session the owner still considers live could be old
    /// enough to reclaim.
    WindowShorterThanSessionLifetime {
        owner: StagingOwner,
        window: Duration,
        session_lifetime: Duration,
    },
}

impl fmt::Display for StagingSweepConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOwners => f.write_str(
                "the staging sweep has no staging owner to ask about session liveness; it \
                 could never establish whose bytes an entry holds",
            ),
            Self::DuplicateOwner(owner) => {
                write!(
                    f,
                    "staging owner {owner:?} has two liveness implementations"
                )
            }
            Self::WindowShorterThanSessionLifetime {
                owner,
                window,
                session_lifetime,
            } => write!(
                f,
                "the staging window ({}s) is shorter than the {owner} upload-session lifetime \
                 ({}s); it would treat the bytes of a session that is still live as old enough \
                 to reclaim. Raise the staging window to at least the session lifetime",
                window.as_secs(),
                session_lifetime.as_secs(),
            ),
        }
    }
}

impl std::error::Error for StagingSweepConfigError {}

/// What one tick saw and did, entry by entry. Every listed entry lands in
/// exactly one disposition.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Tally {
    candidates: usize,
    deleted: usize,
    live: usize,
    young: usize,
    unowned: usize,
    unknown_owner: usize,
    undated: usize,
    lookup_failed: usize,
    delete_failed: usize,
}

/// The staging-orphan sweep. See the module docs.
pub struct StagingSweepUseCase {
    staging: Arc<dyn StatefulUploadStagingPort>,
    owners: HashMap<&'static str, Arc<dyn StagingOwnerLiveness>>,
    window: Duration,
    /// Serialises ticks on this replica, so two overlapping invocations
    /// cannot both count the same deletion.
    single_flight: Mutex<()>,
}

impl StagingSweepUseCase {
    /// Construct the sweep.
    ///
    /// `window` is the staging reclamation window; `None` takes the
    /// longest session lifetime among `owners`, the shortest window that
    /// is still safe for all of them.
    ///
    /// # Errors
    ///
    /// Every [`StagingSweepConfigError`]: no owners, a duplicate owner,
    /// or a `window` shorter than some owner's session lifetime. Called
    /// at boot, so an inverted configuration stops the process instead of
    /// deleting live bytes.
    pub fn new(
        staging: Arc<dyn StatefulUploadStagingPort>,
        owners: Vec<Arc<dyn StagingOwnerLiveness>>,
        window: Option<Duration>,
    ) -> Result<Self, StagingSweepConfigError> {
        let mut by_name: HashMap<&'static str, Arc<dyn StagingOwnerLiveness>> = HashMap::new();
        for owner in owners {
            let name = owner.owner();
            if by_name.insert(name.as_str(), owner).is_some() {
                return Err(StagingSweepConfigError::DuplicateOwner(name));
            }
        }
        let longest = by_name
            .values()
            .map(|owner| owner.session_lifetime())
            .max()
            .ok_or(StagingSweepConfigError::NoOwners)?;
        let window = window.unwrap_or(longest);
        for owner in by_name.values() {
            let session_lifetime = owner.session_lifetime();
            if window < session_lifetime {
                return Err(StagingSweepConfigError::WindowShorterThanSessionLifetime {
                    owner: owner.owner(),
                    window,
                    session_lifetime,
                });
            }
        }
        Ok(Self {
            staging,
            owners: by_name,
            window,
            single_flight: Mutex::new(()),
        })
    }

    /// The staging window in force — an entry younger than this is never
    /// deleted.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    }

    /// The registered owner names, sorted.
    fn owner_names(&self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = self.owners.keys().copied().collect();
        names.sort_unstable();
        names
    }

    /// Run one tick.
    pub async fn sweep_once(&self) -> InProcessRunOutcome {
        let _tick = self.single_flight.lock().await;

        let entries = match self.staging.list(MAX_PER_TICK).await {
            Ok(StagingListing::Present(entries)) => entries,
            Ok(StagingListing::Absent) => {
                // Blind, and it must say so: a missing staging area and an
                // empty one both enumerate nothing, and reporting this as a
                // clean tick is exactly how a sweep that cannot work looks
                // like one that has nothing to do.
                let reason = "staging sweep is blind: the staging area this replica writes to \
                              does not exist, so nothing staged here can be seen. It is created \
                              at boot; a missing one was removed after boot or is not the \
                              directory the upload handlers write to";
                tracing::error!("{reason}");
                return InProcessRunOutcome::Failed {
                    reason: reason.to_owned(),
                };
            }
            Err(err) => {
                tracing::error!(error = %err, "staging sweep failed to list staging entries");
                return InProcessRunOutcome::Failed {
                    reason: format!("list staging entries failed: {err}"),
                };
            }
        };

        let now = Utc::now();
        let mut tally = Tally {
            candidates: entries.len(),
            ..Tally::default()
        };
        let mut deleted_by_owner: BTreeMap<&'static str, usize> = BTreeMap::new();
        for entry in &entries {
            if let Some(owner) = self.consider(entry, now, &mut tally).await {
                *deleted_by_owner.entry(owner.as_str()).or_default() += 1;
            }
        }

        if tally.unowned + tally.unknown_owner > 0 {
            tracing::warn!(
                unowned = tally.unowned,
                unknown_owner = tally.unknown_owner,
                registered_owners = ?self.owner_names(),
                "staging entries with no owner, or an owner no liveness rule is registered for, \
                 are never reclaimed by the sweep; remove them by hand once no upload can be \
                 using them",
            );
        }

        InProcessRunOutcome::Completed {
            result_summary: json!({
                "candidate_count": tally.candidates,
                "orphan_count": tally.deleted,
                "deleted_by_owner": deleted_by_owner,
                "live_count": tally.live,
                "young_count": tally.young,
                "unowned_count": tally.unowned,
                "unknown_owner_count": tally.unknown_owner,
                "undated_count": tally.undated,
                "lookup_failed_count": tally.lookup_failed,
                "delete_failed_count": tally.delete_failed,
                "max_per_tick": MAX_PER_TICK,
                "window_secs": self.window.as_secs(),
                "owners": self.owner_names(),
            }),
        }
    }

    /// Decide one entry, deleting it when all three conditions hold.
    /// Returns the owner when the entry was deleted.
    async fn consider(
        &self,
        entry: &StagedUpload,
        now: chrono::DateTime<Utc>,
        tally: &mut Tally,
    ) -> Option<StagingOwner> {
        let session_id = entry.session_id;
        // 1. Whose is it?
        let Some(name) = entry.owner.as_deref() else {
            tally.unowned += 1;
            return None;
        };
        let Some(owner) = self.owners.get(name) else {
            tally.unknown_owner += 1;
            return None;
        };
        let owner_name = owner.owner();

        // 2. Is it old?
        let Some(written) = entry.last_written_at else {
            tally.undated += 1;
            return None;
        };
        // A last write in the future (clock step) is young, not old.
        let old_enough = (now - written).to_std().is_ok_and(|age| age >= self.window);
        if !old_enough {
            tally.young += 1;
            return None;
        }

        // 3. Has the owner's session ended?
        match owner.session_liveness(session_id).await {
            Ok(SessionLiveness::Live) => {
                tally.live += 1;
                return None;
            }
            Ok(SessionLiveness::Ended) => {}
            Err(err) => {
                tracing::warn!(
                    %session_id,
                    owner = %owner_name,
                    error = %err,
                    "staging sweep could not establish session liveness; leaving staging intact",
                );
                tally.lookup_failed += 1;
                return None;
            }
        }

        if let Err(err) = self.staging.delete(owner_name, session_id).await {
            tracing::warn!(
                %session_id,
                owner = %owner_name,
                error = %err,
                "staging sweep delete failed; will retry on a later tick",
            );
            tally.delete_failed += 1;
            return None;
        }
        metrics::counter!(METRIC_NAME, "format" => owner_name.as_str()).increment(1);
        tracing::debug!(%session_id, owner = %owner_name, "staging sweep reclaimed orphaned staging");
        tally.deleted += 1;
        Some(owner_name)
    }
}

impl InProcessTask for StagingSweepUseCase {
    fn kind(&self) -> &'static str {
        STAGING_SWEEP_TASK_KIND
    }

    fn run<'a>(&'a self, _params: &'a serde_json::Value) -> BoxFuture<'a, InProcessRunOutcome> {
        Box::pin(self.sweep_once())
    }
}

#[cfg(test)]
#[path = "staging_sweep_tests.rs"]
mod tests;
