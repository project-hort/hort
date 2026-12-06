use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use metrics::SharedString;
use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshot};
use metrics_util::{CompositeKey, MetricKind};
use tokio::io::AsyncRead;
use uuid::Uuid;

use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::stateful_upload_staging::StagingAppend;

use super::*;
use crate::use_cases::test_support::tracing_capture::{capture_audit_events, CapturedEvent};

const OCI: StagingOwner = StagingOwner::new("oci");
const LFS: StagingOwner = StagingOwner::new("lfs");
const HOUR: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------- mocks

/// Staging port whose listing is scripted and whose deletes are recorded.
struct ScriptedStaging {
    listing: DomainResult<StagingListing>,
    list_max_args: Mutex<Vec<usize>>,
    deleted: Mutex<Vec<(StagingOwner, Uuid)>>,
    delete_error: Option<DomainError>,
}

impl ScriptedStaging {
    fn listing(listing: DomainResult<StagingListing>) -> Self {
        Self {
            listing,
            list_max_args: Mutex::new(Vec::new()),
            deleted: Mutex::new(Vec::new()),
            delete_error: None,
        }
    }

    fn present(entries: Vec<StagedUpload>) -> Self {
        Self::listing(Ok(StagingListing::Present(entries)))
    }

    fn failing_deletes(mut self) -> Self {
        self.delete_error = Some(DomainError::Invariant("simulated delete failure".into()));
        self
    }

    fn deleted(&self) -> Vec<(StagingOwner, Uuid)> {
        self.deleted.lock().unwrap().clone()
    }
}

impl StatefulUploadStagingPort for ScriptedStaging {
    fn append_at(
        &self,
        _owner: StagingOwner,
        _session_id: Uuid,
        _offset: u64,
        _limit: u64,
        _stream: Box<dyn AsyncRead + Send + Unpin>,
    ) -> BoxFuture<'_, DomainResult<StagingAppend>> {
        unreachable!("the sweep never writes staging bytes")
    }

    fn stream_read(
        &self,
        _owner: StagingOwner,
        _session_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        unreachable!("the sweep never reads staging bytes")
    }

    fn delete(&self, owner: StagingOwner, session_id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        self.deleted.lock().unwrap().push((owner, session_id));
        let result = match &self.delete_error {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        };
        Box::pin(async move { result })
    }

    fn list(&self, max: usize) -> BoxFuture<'_, DomainResult<StagingListing>> {
        self.list_max_args.lock().unwrap().push(max);
        let listing = self.listing.clone();
        Box::pin(async move { listing })
    }
}

/// Owner whose liveness answers are scripted per session; an unscripted
/// session is `Ended`.
struct ScriptedOwner {
    owner: StagingOwner,
    lifetime: Duration,
    answers: HashMap<Uuid, DomainResult<SessionLiveness>>,
    asked: AtomicUsize,
}

impl ScriptedOwner {
    fn new(owner: StagingOwner, lifetime: Duration) -> Self {
        Self {
            owner,
            lifetime,
            answers: HashMap::new(),
            asked: AtomicUsize::new(0),
        }
    }

    fn answer(mut self, session_id: Uuid, answer: DomainResult<SessionLiveness>) -> Self {
        self.answers.insert(session_id, answer);
        self
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::Relaxed)
    }
}

impl StagingOwnerLiveness for ScriptedOwner {
    fn owner(&self) -> StagingOwner {
        self.owner
    }

    fn session_lifetime(&self) -> Duration {
        self.lifetime
    }

    fn session_liveness(&self, session_id: Uuid) -> BoxFuture<'_, DomainResult<SessionLiveness>> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let answer = self
            .answers
            .get(&session_id)
            .cloned()
            .unwrap_or(Ok(SessionLiveness::Ended));
        Box::pin(async move { answer })
    }
}

// -------------------------------------------------------------- helpers

fn entry(owner: Option<&str>, session_id: Uuid, written: Option<DateTime<Utc>>) -> StagedUpload {
    StagedUpload {
        owner: owner.map(str::to_owned),
        session_id,
        last_written_at: written,
    }
}

fn ago(secs: i64) -> Option<DateTime<Utc>> {
    Some(Utc::now() - chrono::Duration::seconds(secs))
}

fn sweep(staging: &Arc<ScriptedStaging>, owners: Vec<Arc<ScriptedOwner>>) -> StagingSweepUseCase {
    StagingSweepUseCase::new(
        staging.clone() as Arc<dyn StatefulUploadStagingPort>,
        owners
            .into_iter()
            .map(|o| o as Arc<dyn StagingOwnerLiveness>)
            .collect(),
        None,
    )
    .expect("a valid configuration")
}

fn summary(outcome: &InProcessRunOutcome) -> &serde_json::Value {
    match outcome {
        InProcessRunOutcome::Completed { result_summary } => result_summary,
        InProcessRunOutcome::Failed { reason } => {
            panic!("expected Completed, got Failed: {reason}")
        }
    }
}

fn failure(outcome: &InProcessRunOutcome) -> &str {
    match outcome {
        InProcessRunOutcome::Failed { reason } => reason,
        InProcessRunOutcome::Completed { result_summary } => {
            panic!("expected Failed, got Completed: {result_summary}")
        }
    }
}

type MetricEntry = (
    CompositeKey,
    Option<metrics::Unit>,
    Option<SharedString>,
    DebugValue,
);

fn counter(entries: &[MetricEntry], format: &str) -> Option<u64> {
    entries.iter().find_map(|(ck, _, _, dv)| {
        let matches = ck.kind() == MetricKind::Counter
            && ck.key().name() == METRIC_NAME
            && ck
                .key()
                .labels()
                .any(|l| l.key() == "format" && l.value() == format);
        match (matches, dv) {
            (true, DebugValue::Counter(n)) => Some(*n),
            _ => None,
        }
    })
}

/// Run one tick under a local metrics recorder.
fn tick_with_metrics(sweep: &StagingSweepUseCase) -> (Snapshot, InProcessRunOutcome) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let outcome = metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(sweep.run(&serde_json::Value::Null))
    });
    (snapshotter.snapshot(), outcome)
}

/// Run one tick and return it with every event it logged at `warn`.
fn tick_logging_warnings(sweep: &StagingSweepUseCase) -> (InProcessRunOutcome, Vec<CapturedEvent>) {
    let (outcome, events) = capture_audit_events(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(sweep.sweep_once())
    });
    (outcome, warnings(events))
}

fn warnings(events: Vec<CapturedEvent>) -> Vec<CapturedEvent> {
    events
        .into_iter()
        .filter(|e| e.level == tracing::Level::WARN)
        .collect()
}

/// The value of `field` on the one warning carrying it.
fn warned<'a>(warnings: &'a [CapturedEvent], field: &str) -> &'a str {
    let carrying: Vec<&str> = warnings
        .iter()
        .filter_map(|e| e.fields.get(field).map(String::as_str))
        .collect();
    assert_eq!(
        carrying.len(),
        1,
        "one warning carries {field}: {warnings:?}"
    );
    carrying[0]
}

// --------------------------------------------------------- construction

#[test]
fn construction_refuses_no_owners() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let err = StagingSweepUseCase::new(staging, vec![], Some(HOUR))
        .err()
        .expect("no owners must be refused");
    assert_eq!(err, StagingSweepConfigError::NoOwners);
    assert!(err.to_string().contains("no staging owner"), "{err}");
}

#[test]
fn construction_refuses_a_duplicate_owner() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let err = StagingSweepUseCase::new(
        staging,
        vec![
            Arc::new(ScriptedOwner::new(OCI, HOUR)) as Arc<dyn StagingOwnerLiveness>,
            Arc::new(ScriptedOwner::new(OCI, HOUR)),
        ],
        None,
    )
    .err()
    .expect("a duplicate owner must be refused");
    assert_eq!(err, StagingSweepConfigError::DuplicateOwner(OCI));
    assert!(err.to_string().contains("\"oci\""), "{err}");
}

/// The window ordering, asserted rather than assumed: a staging window
/// shorter than any owner's session lifetime is refused, naming the
/// owner and both durations.
#[test]
fn construction_refuses_a_window_shorter_than_a_session_lifetime() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let err = StagingSweepUseCase::new(
        staging,
        vec![
            Arc::new(ScriptedOwner::new(OCI, HOUR)) as Arc<dyn StagingOwnerLiveness>,
            Arc::new(ScriptedOwner::new(LFS, 2 * HOUR)),
        ],
        Some(HOUR + Duration::from_secs(1)),
    )
    .err()
    .expect("an inverted window must be refused");
    assert_eq!(
        err,
        StagingSweepConfigError::WindowShorterThanSessionLifetime {
            owner: LFS,
            window: HOUR + Duration::from_secs(1),
            session_lifetime: 2 * HOUR,
        }
    );
    let msg = err.to_string();
    assert!(
        msg.contains("3601s") && msg.contains("7200s") && msg.contains("lfs"),
        "{msg}"
    );
}

#[test]
fn construction_accepts_a_window_equal_to_the_longest_lifetime_and_defaults_to_it() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let owners = || {
        vec![
            Arc::new(ScriptedOwner::new(OCI, HOUR)) as Arc<dyn StagingOwnerLiveness>,
            Arc::new(ScriptedOwner::new(LFS, 2 * HOUR)),
        ]
    };
    let explicit = StagingSweepUseCase::new(staging.clone(), owners(), Some(2 * HOUR)).unwrap();
    assert_eq!(explicit.window(), 2 * HOUR);
    let derived = StagingSweepUseCase::new(staging, owners(), None).unwrap();
    assert_eq!(
        derived.window(),
        2 * HOUR,
        "unset takes the longest lifetime"
    );
}

#[test]
fn kind_is_staging_sweep() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    assert_eq!(InProcessTask::kind(&s), STAGING_SWEEP_TASK_KIND);
    assert_eq!(STAGING_SWEEP_TASK_KIND, "staging-sweep");
}

// --------------------------------------------------------- blind / fail

/// A staging area that does not exist is a blind sweep, reported as a
/// failure — never as a clean tick.
#[tokio::test]
async fn an_absent_staging_area_is_reported_blind_not_completed() {
    let staging = Arc::new(ScriptedStaging::listing(Ok(StagingListing::Absent)));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    let outcome = s.sweep_once().await;
    assert!(failure(&outcome).contains("blind"), "{outcome:?}");
}

/// An empty, present staging area is a clean tick — distinguishable from
/// the blind one above by outcome, and it says what it looked at.
#[tokio::test]
async fn an_empty_staging_area_is_a_completed_tick_naming_its_owners() {
    let staging = Arc::new(ScriptedStaging::present(vec![]));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    let outcome = s.sweep_once().await;
    let summary = summary(&outcome);
    assert_eq!(summary["candidate_count"], 0);
    assert_eq!(summary["orphan_count"], 0);
    assert_eq!(summary["max_per_tick"], MAX_PER_TICK);
    assert_eq!(summary["window_secs"], 3600);
    assert_eq!(summary["owners"], serde_json::json!(["oci"]));
    assert_eq!(
        *staging.list_max_args.lock().unwrap(),
        vec![MAX_PER_TICK],
        "one listing per tick, bounded by MAX_PER_TICK"
    );
}

#[tokio::test]
async fn a_listing_error_fails_the_tick() {
    let staging = Arc::new(ScriptedStaging::listing(Err(DomainError::Invariant(
        "disk on fire".into(),
    ))));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    let outcome = s.sweep_once().await;
    assert!(failure(&outcome).contains("disk on fire"), "{outcome:?}");
}

// ---------------------------------------------------------- dispositions

/// The deletion path: owner known, old, owner says the session ended →
/// deleted under that owner, counted, and the metric carries the owner.
#[test]
fn an_old_entry_whose_owner_says_ended_is_deleted_and_counted() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        ago(7200),
    )]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR).answer(id, Ok(SessionLiveness::Ended)));
    let s = sweep(&staging, vec![owner.clone()]);

    let (snap, outcome) = tick_with_metrics(&s);

    assert_eq!(staging.deleted(), vec![(OCI, id)]);
    let summary = summary(&outcome);
    assert_eq!(summary["candidate_count"], 1);
    assert_eq!(summary["orphan_count"], 1);
    assert_eq!(summary["deleted_by_owner"], serde_json::json!({"oci": 1}));
    assert_eq!(owner.asked(), 1);
    assert_eq!(counter(&snap.into_vec(), "oci"), Some(1));
}

/// An entry exactly at the window is old enough (the boundary is `>=`).
#[tokio::test]
async fn an_entry_exactly_at_the_window_is_old_enough() {
    let id = Uuid::new_v4();
    let written = Utc::now() - chrono::Duration::seconds(3600);
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        Some(written),
    )]));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    let outcome = s.sweep_once().await;
    assert_eq!(summary(&outcome)["orphan_count"], 1);
}

/// The defect's exact shape, inverted: an old entry whose owner says the
/// session is live is never deleted.
#[tokio::test]
async fn an_old_entry_whose_owner_says_live_is_kept() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        ago(7200),
    )]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR).answer(id, Ok(SessionLiveness::Live)));
    let s = sweep(&staging, vec![owner.clone()]);

    let outcome = s.sweep_once().await;

    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["live_count"], 1);
    assert_eq!(summary(&outcome)["orphan_count"], 0);
    assert_eq!(owner.asked(), 1);
}

/// The age filter on its own: a young entry is kept even when its owner
/// would say the session ended — and the owner is not even asked.
#[tokio::test]
async fn a_young_entry_is_kept_without_asking_its_owner() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        ago(60),
    )]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR).answer(id, Ok(SessionLiveness::Ended)));
    let s = sweep(&staging, vec![owner.clone()]);

    let outcome = s.sweep_once().await;

    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["young_count"], 1);
    assert_eq!(owner.asked(), 0);
}

/// A last write in the future (a clock step) reads as young, never as
/// old.
#[tokio::test]
async fn an_entry_written_in_the_future_is_young() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        ago(-600),
    )]));
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);
    let outcome = s.sweep_once().await;
    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["young_count"], 1);
}

/// Fail-closed on ownership: an entry that records no owner is kept,
/// and the operator is told it needs removing by hand.
#[test]
fn an_entry_with_no_owner_is_kept() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(None, id, ago(86_400))]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR));
    let s = sweep(&staging, vec![owner.clone()]);

    let (outcome, warnings) = tick_logging_warnings(&s);

    assert_eq!(warned(&warnings, "unowned"), "1");
    assert_eq!(warned(&warnings, "unknown_owner"), "0");

    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["unowned_count"], 1);
    assert_eq!(
        owner.asked(),
        0,
        "no owner is asked about bytes it may not own"
    );
}

/// Fail-closed on ownership: an owner nobody answers for is kept, even
/// when a different owner would have called the same session ended.
#[test]
fn an_entry_whose_owner_has_no_liveness_rule_is_kept() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("maven"),
        id,
        ago(86_400),
    )]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR).answer(id, Ok(SessionLiveness::Ended)));
    let s = sweep(&staging, vec![owner.clone()]);

    let (outcome, warnings) = tick_logging_warnings(&s);

    assert_eq!(warned(&warnings, "unknown_owner"), "1");
    assert_eq!(warned(&warnings, "registered_owners"), r#"["oci"]"#);
    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["unknown_owner_count"], 1);
    assert_eq!(owner.asked(), 0);
}

/// An entry whose age cannot be read is kept.
#[tokio::test]
async fn an_entry_with_no_age_is_kept() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(Some("oci"), id, None)]));
    let owner = Arc::new(ScriptedOwner::new(OCI, HOUR));
    let s = sweep(&staging, vec![owner.clone()]);

    let outcome = s.sweep_once().await;

    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["undated_count"], 1);
    assert_eq!(owner.asked(), 0);
}

/// "Cannot say" is not "ended": a liveness lookup error keeps the entry.
#[test]
fn a_liveness_lookup_error_keeps_the_entry() {
    let id = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![entry(
        Some("oci"),
        id,
        ago(7200),
    )]));
    let owner = Arc::new(
        ScriptedOwner::new(OCI, HOUR)
            .answer(id, Err(DomainError::Invariant("store unreachable".into()))),
    );
    let s = sweep(&staging, vec![owner]);

    let (outcome, warnings) = tick_logging_warnings(&s);

    assert!(staging.deleted().is_empty());
    assert_eq!(summary(&outcome)["lookup_failed_count"], 1);
    assert_eq!(warned(&warnings, "session_id"), id.to_string());
    assert_eq!(warned(&warnings, "owner"), "oci");
    assert!(warned(&warnings, "error").contains("store unreachable"));
}

/// A failed delete is counted, not reported as a reclaimed orphan, and
/// does not fail the tick.
#[test]
fn a_failed_delete_is_counted_and_not_reported_as_reclaimed() {
    let id = Uuid::new_v4();
    let staging = Arc::new(
        ScriptedStaging::present(vec![entry(Some("oci"), id, ago(7200))]).failing_deletes(),
    );
    let s = sweep(&staging, vec![Arc::new(ScriptedOwner::new(OCI, HOUR))]);

    let ((snap, outcome), events) = capture_audit_events(|| tick_with_metrics(&s));
    let warnings = warnings(events);

    assert_eq!(
        staging.deleted(),
        vec![(OCI, id)],
        "the delete was attempted"
    );
    assert_eq!(warned(&warnings, "session_id"), id.to_string());
    assert!(warned(&warnings, "error").contains("simulated delete failure"));
    assert_eq!(summary(&outcome)["delete_failed_count"], 1);
    assert_eq!(summary(&outcome)["orphan_count"], 0);
    assert_eq!(counter(&snap.into_vec(), "oci"), None);
}

/// A mixed listing lands every entry in exactly one disposition, each
/// owner's rule is asked only about its own entries, and deletion is
/// addressed to the owner that wrote the bytes.
#[tokio::test]
async fn a_mixed_listing_routes_each_entry_to_its_own_owner() {
    let oci_ended = Uuid::new_v4();
    let oci_live = Uuid::new_v4();
    let lfs_ended = Uuid::new_v4();
    let legacy = Uuid::new_v4();
    let staging = Arc::new(ScriptedStaging::present(vec![
        entry(Some("oci"), oci_ended, ago(7200)),
        entry(Some("oci"), oci_live, ago(7200)),
        entry(Some("lfs"), lfs_ended, ago(7200)),
        entry(None, legacy, ago(7200)),
    ]));
    let oci = Arc::new(ScriptedOwner::new(OCI, HOUR).answer(oci_live, Ok(SessionLiveness::Live)));
    let lfs = Arc::new(ScriptedOwner::new(LFS, HOUR));
    let s = sweep(&staging, vec![oci.clone(), lfs.clone()]);

    let outcome = s.sweep_once().await;

    let mut deleted = staging.deleted();
    deleted.sort_by_key(|(owner, _)| owner.as_str());
    assert_eq!(deleted, vec![(LFS, lfs_ended), (OCI, oci_ended)]);
    assert_eq!(oci.asked(), 2);
    assert_eq!(lfs.asked(), 1);
    let summary = summary(&outcome);
    assert_eq!(summary["candidate_count"], 4);
    assert_eq!(summary["orphan_count"], 2);
    assert_eq!(summary["live_count"], 1);
    assert_eq!(summary["unowned_count"], 1);
    assert_eq!(
        summary["deleted_by_owner"],
        serde_json::json!({"lfs": 1, "oci": 1})
    );
    assert_eq!(summary["owners"], serde_json::json!(["lfs", "oci"]));
}
