//! `policy-reevaluation` TaskHandler (ADR 0041 Item 3).
//!
//! Wraps [`PolicyUseCase`] for worker dispatch. A gate-affecting
//! scan-policy mutation (`update_policy` gate fields, `add_exclusion`,
//! `remove_exclusion`, `reactivate_policy`) enqueues ONE row of this kind
//! carrying `{ policy_id, trigger }` in `params`; the worker claims the
//! row and dispatches here, off the policy-mutation request path. An
//! operator enqueues the same row through
//! `POST /api/v1/admin/tasks/policy-reevaluation`, with the trigger
//! [`ReEvaluationTrigger::OperatorRequestedPass`] stamped by the route.
//!
//! **Who the pass appends under is read off the row, not the context.**
//! The dispatcher hands every handler a context whose `actor` is the
//! timer, whatever enqueued the row — right for a scheduled sweep, wrong
//! for a pass an operator asked for, whose every `ArtifactReEvaluated`
//! would then name no one. The row's `actor_id` is the requester the
//! enqueue recorded, so [`pass_actor`] turns it into the envelope's
//! `Actor::Api`; a row with no requester — every mutation-driven pass,
//! whose trail runs through the policy event its trigger names — appends
//! under the system actor, as it always has. The dispatcher's context
//! actor is left alone: it is what every other handler appends under.
//!
//! The handler is a thin adapter — params parsing + delegation. The
//! population walk + both-direction transitions live in
//! [`PolicyUseCase::run_policy_re_evaluation_pass`], which re-derives each
//! in-scope artifact's verdict from its **stored findings** under the
//! bumped policy and transitions in both directions (loosen → release /
//! re-quarantine; tighten → re-hold). It reads stored evidence only — no
//! scanner is invoked.
//!
//! **Idempotency / concurrency model (ADR 0041, explicit).** This is
//! **not** an ADR 0028 destructive task; it carries no per-UTC-day
//! idempotency key and needs no seal-pool single-flight. The pass is
//! naturally **verdict-idempotent** — a re-run over the same stored
//! evidence + policy reaches the same verdict, so a duplicate enqueue at
//! worst re-runs an all-no-ops pass, and a retry re-judges only what the
//! failed execution left. Each commit carries the version its own pairing
//! read, so an append that reached the stream after the pairing makes it
//! conflict; the pass then re-reads the row once and judges it again
//! unless it has left the population. That check does not reach a
//! transition committed between the page read and the pairing — it is
//! inside the version the pairing reads — so it does not by itself make two
//! passes racing over one population safe.
//!
//! **The `jobs` row is where a pass says whether it was complete.** The
//! pass returns a [`ReEvaluationPass`] and this handler maps it:
//!
//! | pass | outcome |
//! |---|---|
//! | policy missing or archived | `Completed` — nothing to walk, nothing owed |
//! | pre-flight read failed | `Failed { retry: true }` — nothing was walked |
//! | a direction stopped on a failed page read, or any row `skipped` | `Failed { retry: true }` — the transitions applied stand; the re-run is idempotent |
//! | otherwise | `Completed`, with every count in `result_summary` |
//!
//! A `superseded` or `undecidable` row does not fail the job: the first is
//! a row the pass re-read after a lost version race and found outside its
//! population (another writer judged it), the second has nothing to
//! re-derive from. A
//! `skipped` row is owed a verdict, and some skips are permanent (a stream
//! at the event cap), so a policy whose population cannot be fully judged
//! ends terminally `failed` once the dispatcher's attempt budget is spent —
//! the reason names the count and the first artifact ids. A malformed
//! `params` envelope (an enqueuer defect) is a non-retryable `Failed`.
//!
//! Worker registration in the dispatch table lives in the `hort-worker`
//! composition root, not here.

use std::sync::Arc;

use serde::Deserialize;

use uuid::Uuid;

use hort_domain::error::DomainResult;
use hort_domain::events::{system_actor, Actor, ApiActor, ReEvaluationTrigger};
use hort_domain::ports::task_handler::{TaskContext, TaskHandler, TaskOutcome};
use hort_domain::ports::BoxFuture;

use crate::use_cases::policy_use_case::{
    PolicyUseCase, ReEvaluationPass, WalkEnd, WalkedPass, SKIPPED_IDS_SHOWN,
};

/// Shape of the `params` JSON the enqueue path writes onto the job row
/// (`PolicyUseCase::enqueue_re_evaluation`).
///
/// `policy_id` is the policy whose population is re-evaluated; `trigger`
/// is the [`ReEvaluationTrigger`] discriminator naming the driving
/// change (for the `ArtifactReEvaluated` audit attribution, invariant
/// #3). Both are required — a missing/garbled field is an enqueuer bug,
/// surfaced as a non-retryable `Failed`.
#[derive(Debug, Deserialize)]
struct PolicyReEvaluationParams {
    policy_id: Uuid,
    trigger: ReEvaluationTrigger,
}

/// `TaskHandler` impl for `kind = "policy-reevaluation"`. Constructed at
/// worker composition time with the use case.
pub struct PolicyReEvaluationHandler {
    use_case: Arc<PolicyUseCase>,
}

impl PolicyReEvaluationHandler {
    pub fn new(use_case: Arc<PolicyUseCase>) -> Self {
        Self { use_case }
    }
}

impl TaskHandler for PolicyReEvaluationHandler {
    fn kind(&self) -> &'static str {
        "policy-reevaluation"
    }

    #[tracing::instrument(skip(self, params, ctx))]
    fn run<'a>(
        &'a self,
        params: &'a serde_json::Value,
        ctx: TaskContext,
    ) -> BoxFuture<'a, DomainResult<TaskOutcome>> {
        Box::pin(async move {
            // Parse params. Invalid JSON → non-retryable Failed (the
            // enqueue path wrote a fixed shape; a malformed envelope is an
            // enqueuer defect, not a transient flake — retrying re-parses
            // the same bad bytes).
            let parsed: PolicyReEvaluationParams = match serde_json::from_value(params.clone()) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!("policy-reevaluation params JSON invalid: {err}"),
                        false,
                    ));
                }
            };

            let pass = self
                .use_case
                .run_policy_re_evaluation_pass(
                    parsed.policy_id,
                    parsed.trigger,
                    pass_actor(ctx.job_row.actor_id),
                )
                .await;
            Ok(outcome_of(parsed.policy_id, parsed.trigger, pass))
        })
    }
}

/// The actor every event of a pass is appended under: the operator who
/// asked for it when the row names one, the system actor when it does not.
///
/// `ApiActor` is a user id and nothing else, so the row's `actor_id` is the
/// whole of it — no lookup, and nothing that could fail between the row
/// and the envelope.
pub(crate) fn pass_actor(requested_by: Option<Uuid>) -> Actor {
    match requested_by {
        Some(user_id) => Actor::Api(ApiActor { user_id }),
        None => system_actor(),
    }
}

/// Map what a pass did to the `jobs` row's outcome — see the module docs'
/// table. Every arm is named, with no wildcard, so a new way for a pass to
/// end, or for a walk to stop, is a compile error here rather than a case
/// folded silently into an existing one.
pub(crate) fn outcome_of(
    policy_id: Uuid,
    trigger: ReEvaluationTrigger,
    pass: ReEvaluationPass,
) -> TaskOutcome {
    let walked = match pass {
        ReEvaluationPass::PolicyAbsent => {
            return TaskOutcome::Completed {
                result_summary: WalkedPass::default().result_summary(policy_id, trigger, true),
            };
        }
        ReEvaluationPass::PreflightAborted { read, error } => {
            return TaskOutcome::fail(
                format!(
                    "policy re-evaluation pass for policy {policy_id} walked nothing: the {} \
                     could not be read ({error}); the whole population is still owed its pass",
                    read.as_str(),
                ),
                true,
            );
        }
        ReEvaluationPass::Walked(walked) => walked,
    };

    // The reason is written for the operator who reads it off the row, and
    // `TaskOutcome::fail` cuts it from the end at `REASON_MAX_BYTES`. So the
    // bounded facts come first — the counts, the owed ids, which walk
    // stopped — and the raw page-read error text, which is unbounded, comes
    // last, where a cut costs the least.
    let mut facts = Vec::new();
    let mut errors = Vec::new();
    for (direction, walk) in [
        ("loosen", &walked.loosen_walk),
        ("tighten", &walked.tighten_walk),
    ] {
        match walk {
            WalkEnd::Exhausted => {}
            WalkEnd::PageReadFailed {
                walked: rows,
                error,
            } => {
                facts.push(format!(
                    "the {direction} walk stopped after {rows} rows on a failed page read"
                ));
                errors.push(format!("{direction}: {error}"));
            }
        }
    }
    let not_judged = walked.not_judged();
    if not_judged.skipped > 0 {
        let shown = walked
            .skipped_ids
            .iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let more = if not_judged.skipped > SKIPPED_IDS_SHOWN as u64 {
            format!(" (first {SKIPPED_IDS_SHOWN} shown)")
        } else {
            String::new()
        };
        let owed = match not_judged.skipped {
            1 => "1 artifact could not be judged and is still owed a verdict".to_string(),
            n => format!("{n} artifacts could not be judged and are still owed a verdict"),
        };
        facts.insert(0, format!("{owed}: {shown}{more}"));
    }
    if facts.is_empty() {
        return TaskOutcome::Completed {
            result_summary: walked.result_summary(policy_id, trigger, false),
        };
    }
    let mut reason = format!(
        "policy re-evaluation pass for policy {policy_id} is incomplete. Counts: \
         population={} released={} re_held={} unchanged={} not_judged={} (skipped={} \
         superseded={} undecidable={}); transitions already applied stand. {}.",
        walked.population(),
        walked.released(),
        walked.re_held(),
        walked.unchanged(),
        not_judged.total(),
        not_judged.skipped,
        not_judged.superseded,
        not_judged.undecidable,
        facts.join("; "),
    );
    if !errors.is_empty() {
        reason.push_str(&format!(" Page-read errors: {}", errors.join("; ")));
    }
    TaskOutcome::fail(reason, true)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::policy_use_case::PreflightRead;
    use serde_json::json;
    use std::collections::HashMap;

    use chrono::{DateTime, Utc};

    use hort_domain::events::system_actor;
    use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};

    fn test_job_row() -> JobRow {
        let now = DateTime::<Utc>::from_timestamp(0, 0).unwrap();
        JobRow {
            id: Uuid::nil(),
            kind: "policy-reevaluation".to_string(),
            status: JobStatus::Running,
            params: Some(serde_json::Value::Null),
            actor_id: None,
            priority: 0,
            trigger_source: "test".to_string(),
            attempts: 1,
            created_at: now,
            updated_at: now,
            completed_at: None,
            last_error: None,
            result_summary: None,
            kind_fields: KindFields::Other,
        }
    }

    fn make_context() -> TaskContext {
        TaskContext {
            task_job_id: Uuid::nil(),
            actor: system_actor(),
            correlation_id: Uuid::nil(),
            job_row: test_job_row(),
        }
    }

    /// Build a `PolicyReEvaluationHandler` over a `PolicyUseCase` wired
    /// with default empty mocks (mirrors `seed_import.rs`'s
    /// `make_use_case_empty`). Every mock is empty, so the wrapped pass
    /// walks an empty population: `find_by_id` returns `None`
    /// (policy-missing → no-op) for the default-context tests, which is
    /// sufficient to exercise the handler's params-parse + delegation +
    /// outcome-mapping branches without re-testing the pass body (covered
    /// in `policy_use_case.rs`).
    fn handler() -> PolicyReEvaluationHandler {
        use crate::use_cases::repository_access::RbacAccess;
        use crate::use_cases::repository_access::RepositoryAccessUseCase;
        use crate::use_cases::test_support::{
            MockArtifactLifecycle, MockArtifactRepository, MockCurationRuleRepository,
            MockEventStore, MockJobsRepository, MockPolicyProjectionRepository,
            MockRepositoryRepository, MockStoragePort,
        };

        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = Arc::new(MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        ));
        let projections = Arc::new(MockPolicyProjectionRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repository_access = Arc::new(RepositoryAccessUseCase::new(
            repos,
            RbacAccess::Disabled,
            true,
        ));
        let jobs = Arc::new(MockJobsRepository::default());

        let use_case = PolicyUseCase::new(
            crate::event_store_publisher::wrap_for_test(events),
            projections,
            artifacts,
            lifecycle,
            storage,
            repository_access,
            curation_rules,
            jobs,
            HashMap::new(),
            crate::use_cases::test_support::anchor_resolver_without_evidence(),
        );
        PolicyReEvaluationHandler::new(Arc::new(use_case))
    }

    /// A row naming a requester appends under that requester; a row naming
    /// none appends under the system actor — never the timer the
    /// dispatcher's context carries.
    #[test]
    fn pass_actor_is_the_requester_when_the_row_names_one() {
        let operator = Uuid::new_v4();
        assert_eq!(
            pass_actor(Some(operator)),
            Actor::Api(ApiActor { user_id: operator })
        );
        assert_eq!(pass_actor(None), system_actor());
        assert_ne!(pass_actor(None), hort_domain::events::timer_actor());
    }

    #[test]
    fn kind_returns_policy_reevaluation() {
        assert_eq!(handler().kind(), "policy-reevaluation");
    }

    /// The domain source whose entry for the kind documents the run-summary
    /// shape — read, not copied, so the test compares the handler's summary
    /// with what the entry actually says.
    fn authorization_events_source() -> String {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../hort-domain/src/events/authorization_events.rs"
        );
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
    }

    /// The `{ … }` key list after "Run summary" in the comment block that
    /// documents `"policy-reevaluation"` in `ADMIN_INVOKABLE_TASK_KINDS`:
    /// the contiguous `//` lines directly above the kind's string literal.
    fn documented_summary_keys(source: &str) -> Vec<String> {
        let lines: Vec<&str> = source.lines().collect();
        let entries: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.trim() == "\"policy-reevaluation\",")
            .map(|(i, _)| i)
            .collect();
        let entry = *entries
            .first()
            .expect("the kind's entry is a `\"policy-reevaluation\",` line");
        let mut comment = Vec::new();
        for l in lines[..entry].iter().rev() {
            match l.trim().strip_prefix("//") {
                Some(text) => comment.push(text.trim()),
                None => break,
            }
        }
        comment.reverse();
        let comment = comment.join(" ");
        let after = &comment[comment
            .find("Run summary")
            .unwrap_or_else(|| panic!("the entry states no run summary: {comment}"))..];
        let open = after.find('{').expect("the run summary opens a key list") + 1;
        let close = open + after[open..].find('}').expect("the key list is closed");
        let mut keys: Vec<String> = after[open..close]
            .split(',')
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        keys.sort();
        keys
    }

    fn summary_keys(summary: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = summary
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    fn documented_keys() -> Vec<String> {
        documented_summary_keys(&authorization_events_source())
    }

    /// The parse reads the entry the kind's literal follows and nothing
    /// else: a neighbouring entry's summary is not picked up, and a changed
    /// key list reads back changed.
    #[test]
    fn the_documented_summary_parse_reads_the_kinds_own_entry() {
        let source = "\
    // Another kind. Run summary: `{ deleted_rows }`.
    \"other-kind\",
    // The kind under test, its summary
    // wrapped across lines. Run summary (the
    // pass's shape): `{ a, b_c,
    // d }` — prose after.
    \"policy-reevaluation\",
";
        assert_eq!(documented_summary_keys(source), ["a", "b_c", "d"]);
        // And over the real source it names the kind's own keys, not a
        // neighbour's.
        let real = documented_keys();
        assert!(real.contains(&"skipped".to_string()), "{real:?}");
        assert!(!real.contains(&"deleted_rows".to_string()), "{real:?}");
    }

    /// Well-formed params (the exact shape `enqueue_re_evaluation` writes)
    /// → the pass runs against a policy the empty mocks do not hold, and
    /// the handler returns `Completed` with the documented summary shape:
    /// the policy and trigger echoed, `policy_absent`, and every count.
    #[tokio::test]
    async fn run_with_valid_params_completes() {
        let policy_id = Uuid::new_v4();
        let params = json!({
            "policy_id": policy_id,
            "trigger": ReEvaluationTrigger::PolicyUpdated { policy_id },
        });
        let outcome = handler().run(&params, make_context()).await.expect("Ok");
        match outcome {
            TaskOutcome::Completed { result_summary } => {
                assert_eq!(result_summary["policy_id"], json!(policy_id));
                assert_eq!(
                    result_summary["trigger"],
                    json!(ReEvaluationTrigger::PolicyUpdated { policy_id }),
                );
                assert_eq!(result_summary["policy_absent"], json!(true));
                assert_eq!(result_summary["population"], json!(0));
                assert_eq!(summary_keys(&result_summary), documented_keys());
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    fn trigger() -> ReEvaluationTrigger {
        ReEvaluationTrigger::PolicyUpdated {
            policy_id: Uuid::nil(),
        }
    }

    /// A walked pass that completes writes the same documented shape.
    #[test]
    fn a_complete_walk_writes_the_documented_shape() {
        let mut pass = WalkedPass::default();
        pass.loosen.population = 2;
        pass.loosen.reset_released = 1;
        pass.loosen.not_judged.superseded = 1;
        match outcome_of(Uuid::nil(), trigger(), ReEvaluationPass::Walked(pass)) {
            TaskOutcome::Completed { result_summary } => {
                assert_eq!(summary_keys(&result_summary), documented_keys());
                assert_eq!(result_summary["policy_absent"], json!(false));
                assert_eq!(result_summary["released"], json!(1));
                assert_eq!(result_summary["superseded"], json!(1));
                assert_eq!(result_summary["not_judged"], json!(1));
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    fn reason_of(outcome: TaskOutcome) -> String {
        match outcome {
            TaskOutcome::Failed { reason, retry } => {
                assert!(retry, "{reason}");
                reason
            }
            other => panic!("expected a retryable Failed, got {other:?}"),
        }
    }

    /// Each pre-flight read is named, and nothing walked is said so.
    #[test]
    fn a_pre_flight_abort_fails_retryably_naming_the_read() {
        for read in [PreflightRead::Policy, PreflightRead::Exclusions] {
            let reason = reason_of(outcome_of(
                Uuid::nil(),
                trigger(),
                ReEvaluationPass::PreflightAborted {
                    read,
                    error: "store down".into(),
                },
            ));
            assert!(reason.contains(read.as_str()), "{reason}");
            assert!(reason.contains("store down"), "{reason}");
            assert!(reason.contains("walked nothing"), "{reason}");
        }
    }

    /// Both directions' stops are separate facts on one row, beside the
    /// owed rows; past [`SKIPPED_IDS_SHOWN`] the ids are cut and the count
    /// stays exact.
    #[test]
    fn every_unreached_fact_is_named_and_the_id_list_is_capped() {
        let mut pass = WalkedPass {
            loosen_walk: WalkEnd::PageReadFailed {
                walked: 1_000,
                error: "loosen read".into(),
            },
            tighten_walk: WalkEnd::PageReadFailed {
                walked: 7,
                error: "tighten read".into(),
            },
            ..WalkedPass::default()
        };
        pass.loosen.population = 1_000;
        pass.loosen.not_judged.skipped = 1_000;
        pass.tighten.population = 7;
        pass.tighten.unchanged = 7;
        pass.skipped_ids = (0..SKIPPED_IDS_SHOWN).map(|_| Uuid::new_v4()).collect();
        let reason = reason_of(outcome_of(
            Uuid::nil(),
            trigger(),
            ReEvaluationPass::Walked(pass.clone()),
        ));
        assert!(
            reason.contains("the loosen walk stopped after 1000 rows on a failed page read"),
            "{reason}"
        );
        assert!(
            reason.contains("the tighten walk stopped after 7 rows on a failed page read"),
            "{reason}"
        );
        assert!(
            reason.ends_with("Page-read errors: loosen: loosen read; tighten: tighten read"),
            "{reason}"
        );
        assert!(
            reason.contains("1000 artifacts could not be judged and are still owed"),
            "{reason}"
        );
        assert!(reason.contains("(first 10 shown)"), "{reason}");
        for id in &pass.skipped_ids {
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
        assert!(reason.contains("population=1007"), "{reason}");
        assert!(reason.len() <= hort_domain::ports::task_handler::REASON_MAX_BYTES);
    }

    /// At or under the cap the full list is the list, with no "shown" note.
    #[test]
    fn an_uncut_id_list_carries_no_cut_note() {
        let mut pass = WalkedPass::default();
        pass.tighten.population = 1;
        pass.tighten.not_judged.skipped = 1;
        pass.skipped_ids = vec![Uuid::new_v4()];
        let reason = reason_of(outcome_of(
            Uuid::nil(),
            trigger(),
            ReEvaluationPass::Walked(pass),
        ));
        assert!(
            reason.contains("1 artifact could not be judged and is still owed a verdict"),
            "{reason}"
        );
        assert!(!reason.contains("shown"), "{reason}");
        assert!(!reason.contains("walk stopped"), "{reason}");
        assert!(!reason.contains("Page-read errors"), "{reason}");
    }

    /// The cut note appears exactly when the count exceeds the ids shown:
    /// at [`SKIPPED_IDS_SHOWN`] the list is the whole list, one past it the
    /// list is cut.
    #[test]
    fn the_cut_note_starts_one_past_the_ids_shown() {
        for (skipped, cut) in [
            (SKIPPED_IDS_SHOWN as u64, false),
            (SKIPPED_IDS_SHOWN as u64 + 1, true),
        ] {
            let mut pass = WalkedPass::default();
            pass.tighten.population = skipped;
            pass.tighten.not_judged.skipped = skipped;
            pass.skipped_ids = (0..SKIPPED_IDS_SHOWN).map(|_| Uuid::new_v4()).collect();
            let reason = reason_of(outcome_of(
                Uuid::nil(),
                trigger(),
                ReEvaluationPass::Walked(pass),
            ));
            assert_eq!(
                reason.contains("(first 10 shown)"),
                cut,
                "skipped={skipped}: {reason}"
            );
        }
    }

    /// **The raw page-read error text is last**, so when an unbounded error
    /// pushes the reason past `REASON_MAX_BYTES`, the cut takes error text
    /// and leaves the counts and the owed ids an operator needs.
    #[test]
    fn an_oversized_page_read_error_is_cut_before_the_counts_and_ids() {
        let mut pass = WalkedPass {
            loosen_walk: WalkEnd::PageReadFailed {
                walked: 3,
                error: "x".repeat(2 * hort_domain::ports::task_handler::REASON_MAX_BYTES),
            },
            ..WalkedPass::default()
        };
        pass.loosen.population = 3;
        pass.loosen.not_judged.skipped = 3;
        pass.skipped_ids = (0..3).map(|_| Uuid::new_v4()).collect();
        let reason = reason_of(outcome_of(
            Uuid::nil(),
            trigger(),
            ReEvaluationPass::Walked(pass.clone()),
        ));
        assert_eq!(
            reason.len(),
            hort_domain::ports::task_handler::REASON_MAX_BYTES
        );
        assert!(reason.contains("population=3"), "{reason}");
        assert!(reason.contains("skipped=3"), "{reason}");
        assert!(
            reason.contains("3 artifacts could not be judged"),
            "{reason}"
        );
        for id in &pass.skipped_ids {
            assert!(reason.contains(&id.to_string()), "{reason}");
        }
        assert!(
            reason.contains("the loosen walk stopped after 3 rows"),
            "{reason}"
        );
        let errors_at = reason.find("Page-read errors").expect("errors present");
        assert!(
            errors_at > reason.find("population=3").unwrap(),
            "the error text comes after the counts"
        );
    }

    /// The `ExclusionAdded` / `ExclusionRemoved` trigger variants the
    /// enqueue path writes also round-trip through the params.
    #[tokio::test]
    async fn run_round_trips_exclusion_triggers() {
        let policy_id = Uuid::new_v4();
        let exclusion_id = Uuid::new_v4();
        for trigger in [
            ReEvaluationTrigger::ExclusionAdded { exclusion_id },
            ReEvaluationTrigger::ExclusionRemoved { exclusion_id },
        ] {
            let params = json!({ "policy_id": policy_id, "trigger": trigger });
            let outcome = handler().run(&params, make_context()).await.expect("Ok");
            assert!(matches!(outcome, TaskOutcome::Completed { .. }));
        }
    }

    /// Malformed params (missing `trigger`) → non-retryable `Failed`. An
    /// enqueuer that wrote the wrong shape is a defect; retrying re-parses
    /// the same bad bytes, so `retry = false`.
    #[tokio::test]
    async fn run_with_missing_trigger_fails_non_retryable() {
        let params = json!({ "policy_id": Uuid::new_v4() });
        let outcome = handler()
            .run(&params, make_context())
            .await
            .expect("Ok — bad params surface as Failed, not an Err");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(!retry, "malformed params must NOT retry");
                assert!(
                    reason.contains("params JSON invalid"),
                    "reason should mention params: {reason}",
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }
}
