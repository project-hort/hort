# 526 — The re-evaluation pass walks its whole population and says what it could not do

**Issue:** #485 (the first of two items; the operator instrument is item 527)
**Governing decisions:** **ADR 0041**, §"Blast-radius and operational safety".
Both halves of this item are that section's own requirements, written when the
decision was taken and shipped only in part:

> "The pass runs **async (a worker task), off the policy-mutation request path,
> and fully paginated over the whole in-scope population — no fixed cap.** (The
> existing post-exclusion pass's 10 000-row truncate-and-warn is fail-open in
> the tighten direction and is replaced.) It is **idempotent** (re-running
> yields the same verdict), emits one transition per changed artifact, and
> surfaces a **completeness** signal so a partial pass is observable, never
> silent."

ADR 0028 is adjacent but imposes nothing new here: `policy-reevaluation` is a
non-destructive kind, so it carries no DB-side idempotency key, and the
`TaskOutcome::Failed { retry }` budget this item starts using is the
dispatcher's, not a new one.

**No ADR amendment is owed and none may be written here.** The three-value
result taxonomy this item extends lives in `docs/metrics-catalog.md` and in
`hort_app::metrics::PolicyReEvaluationResult`, not in an ADR; the catalog
states its own rule ("Adding a variant to either enum requires updating this
catalog in the same change"). The catalog's *description* of the
population/counter correlation as the completeness signal becomes false when
this item lands and is corrected by it — a shipped-state sentence in `docs/`,
not a decision.

**Read first** (line numbers against `develop` at `68267695`; re-verify, the
file moves under every policy change):

- `crates/hort-app/src/use_cases/policy_use_case.rs:1541-1736` — the whole
  pass. `:1586-1620` is the capped loosen read this item replaces;
  `:1624-1690` is the tighten walk whose cursor discipline it copies;
  `:1707-1714` the metric fold; `:1545` the `()` return that is the second
  half of the defect.
- `crates/hort-app/src/use_cases/policy_use_case.rs:2906-2934` —
  `LoosenTallies` and `LoosenCommit`, including the `Skipped` variant whose
  doc comment names today's signal: *"Counted in no bucket — the population /
  counter gap is the 'follow-up pass warranted' signal."*
- `crates/hort-app/src/use_cases/policy_use_case.rs:2996-3001` —
  `TightenTallies`, which has no skip bucket at all.
- `crates/hort-app/src/task_handlers/policy_reevaluation.rs:80-117` — the
  handler. Its comment states the premise this item removes: *"The pass is
  best-effort and total (it logs + skips per-artifact failures and never
  errors), so a completed invocation is always `Completed`."*
- `crates/hort-domain/src/ports/task_handler.rs:65-84` — `TaskOutcome`. The
  `Failed` doc already specifies the behaviour this item relies on: `retry =
  true` is honoured *"while the `jobs` row has attempt budget left"* and the
  row then *"ends as a persistent, operator-visible `failed` row"*, and
  `reason` *"should be written to be the text an operator reads off that
  row."*
- `crates/hort-domain/src/ports/artifact_repository.rs:366-389` — the
  `list_rejected_for_policy` contract, cap rationale included.
- `crates/hort-adapters-postgres/src/artifact_repo.rs:1204-1285` — its SQL
  (no `ORDER BY`, `LIMIT $2` at `LIMIT_LIST_MAX_ITEMS + 1`), and `:1287-1380`
  — `list_active_for_policy`, the paginated shape to mirror (`ORDER BY a.id`,
  `OFFSET $2 LIMIT $3`, plus a `COUNT` for `Page::total`).
- `crates/hort-domain/src/events/authorization_events.rs:583-597` — the
  kind's own entry in `ADMIN_INVOKABLE_TASK_KINDS`, which already documents
  it as non-destructive **and states its run-summary shape**: `{
  loosen_population, reset_released, reset_quarantined, still_rejected,
  held_cross_axis, tighten_population, re_held, tighten_unchanged }`. That
  list has no skip count in it and is part of what this item corrects.
- `crates/hort-app/src/metrics.rs:4011-4040` — `PolicyReEvaluationResult`.
- `docs/metrics-catalog.md:3822-3824`, `:3836-3874` — the catalog rows and the
  two semantics paragraphs that change.

## The domain view

A re-evaluation pass is the only thing in the system that re-opens a decision
already taken about a population. It exists because a policy change moves the
gate under artifacts that were judged under the old one, and ADR 0041's whole
argument is that leaving them unjudged is fail-open in the tighten direction.

A pass that silently covers part of its population is therefore not a partial
success — it is a statement about artifacts it never looked at, and the
statement is false. The same holds one level up: a `jobs` row that says
`completed` for such a pass tells the one durable consumer (the queue) that
the obligation is discharged, and the queue is the only component that could
have re-driven it.

Two things follow, and they are the two requirements below: the walk must
reach every row, and what the walk could not do must be readable where the
obligation is recorded.

## What is already right — verify, do not rebuild

1. **The tighten direction is already fully paginated with no cap**, and its
   cursor already handles the hard part: a re-held artifact *leaves* the
   active population, so advancing by the page size would skip the rows that
   shifted under the offset. It advances by `stayed` instead and `continue`s
   without advancing when a whole page left the set. R1 copies this, it does
   not reinvent it.
2. **The pass is idempotent at the artifact level.** A released artifact is no
   longer in the loosen population; a re-held one is no longer in the active
   population; an unchanged verdict appends no event. A re-run after a
   retryable failure therefore converges and does not re-emit transitions —
   which is what makes R2's retry safe rather than merely bounded.
3. **`LoosenCommit::Skipped` exists, but it is the commit-stage skip only** —
   one of twelve exits that reach no tally. See the 2026-12-10 amendment: an
   implementation that counts that variant alone still reports `Completed`
   for a pass that never judged artifacts, which is the defect this item
   exists to remove.
4. **The kind is already in `jobs_kind_check`**
   (`migrations/041_jobs_kind_api_token_retention_sweep.sql:117`) and already
   enqueued. **No migration belongs in this item.**

## R1 — the loosen direction walks the whole population, ordered and resumable

`ArtifactRepository::list_rejected_for_policy` changes shape from a capped
`LimitedList` read to a paged one, mirroring its sibling exactly:

```rust
fn list_rejected_for_policy(
    &self,
    policy_id: Uuid,
    page: PageRequest,
) -> BoxFuture<'_, DomainResult<Page<Artifact>>>;
```

Change the signature rather than adding a second method. The method has
exactly one production caller (`policy_use_case.rs:1588`); the compiler then
reaches every implementer, and the census is **ten impls plus the port's own
declaration, not six** — the Postgres adapter, `test_support.rs:1117`,
`task_handlers/{oci_membership_edge_backfill,wheel_metadata_backfill,advisory_watch_tick,prefetch_tick}.rs`,
`use_cases/discovery_use_case.rs:2380`, `use_cases/artifact_use_case.rs:2557`
and `:5364`, `use_cases/self_service_prefetch_use_case.rs:2992`, and
`hort-domain/src/ports/artifact_repository.rs:795` — plus two test call sites
that break with it (`artifact_use_case.rs:2686`, `test_support.rs:12081`).
No capped variant survives for a future caller to pick up by mistake.
`LimitedList` and `LIMIT_LIST_MAX_ITEMS` stay; they have other users.

The adapter keeps its policy-resolution SQL verbatim (repo-scoped shadows
global — that rule must not be re-typed) and gains `ORDER BY a.id`,
`OFFSET`/`LIMIT`, and the `COUNT` that fills `Page::total`, exactly as
`list_active_for_policy` does. `deleted_at IS NULL` stays (ADR 0030's
`live_reads_exclude_deleted` guard holds it).

The walk in the pass mirrors the tighten loop, with the arithmetic re-derived
for this direction rather than copied blindly: the rows that **leave** the
rejected set are the ones that transitioned —
`LoosenTallies::reset_released` **and** `reset_quarantined`, since a
re-quarantined artifact is no longer `Rejected` either. `still_rejected`,
`held_cross_axis` and skips **stay**. So

```text
stayed = fetched - (reset_released_this_page + reset_quarantined_this_page)
```

with the same three loop exits: under-fetch ends the walk, `stayed == 0`
re-reads the same offset without advancing, otherwise `offset += stayed`.
Getting `reset_quarantined` into that subtraction is the one thing a
copy-paste of the tighten loop gets wrong; a test must fail if it is dropped.

The truncation `warn!` and the `LimitedList::truncated` read go away with the
cap. Nothing replaces them: there is no truncation left to report.

## R2 — an incomplete pass is readable off the `jobs` row

`run_policy_re_evaluation_pass` returns a summary instead of `()`:

- the counts it already computes — `population`, `released`, `re_held`,
  `unchanged`;
- `skipped`, newly tallied in **both** directions (`LoosenCommit::Skipped`
  today counts in no bucket, and `TightenTallies` has no bucket to count in);
- what it could not reach: the policy/exclusion pre-flight abort, a loosen
  page read failure, a tighten page read failure. Three distinct facts, not
  one boolean — an operator reading the row needs to know whether *nothing*
  was walked or whether one direction stopped mid-walk.

Name them exhaustively and without a wildcard: a future direction or abort
cause must be a compile error here, not a silent fourth case folded into an
existing one.

The handler maps the summary:

| summary | outcome |
|---|---|
| policy missing or archived | `Completed` — a legitimate no-op, nothing to re-drive (a concurrent archive raced the enqueue) |
| pre-flight abort (projection or exclusion load failed) | `Failed { retry: true }` — nothing was walked |
| a direction aborted mid-walk, or `skipped > 0` | `Failed { retry: true }` — the transitions already applied stand; the re-run is idempotent |
| otherwise | `Completed { result_summary }` carrying every count |

The `result_summary` shape is already written down in the domain's own entry
for the kind (`authorization_events.rs:583-597`) and has no skip count in it.
Extend both together — the summary the handler writes and the sentence that
documents it — or the next reader has two answers to one question.

`Failed` carries no `result_summary`, so the counts go in `reason`, written as
the sentence an operator reads off the row — the port's doc asks for exactly
that. A per-artifact obstruction that is **permanent** (a stream at the append
cap, a row the entity refuses) therefore ends the job terminally `failed`
after the attempt budget, naming the count. That is the honest answer and the
one this item wants: a `completed` row for a pass that never judged those
artifacts is the defect.

The result metric gains a `skipped` label value so the gap no longer has to be
inferred from a counter and a gauge set once per pass — a correlation the
catalog itself admits cannot separate two passes in one window. Update
`docs/metrics-catalog.md` in the same change: the new label value in the
`result ∈ {…}` row, the taxonomy paragraph (four values, not three), and the
two sentences that describe truncation and the correlation as the completeness
signal — both are false once R1 and R2 land.

## Amendment 2026-12-10 (specification review) — three corrections and one reversal

The review of this item was **BLOCKING** on the first of these. All four
change what an implementer builds.

### 1. A skip is every exit that reaches no tally — twelve sites, four kinds

R2 as first written located the per-artifact skip in `LoosenCommit::Skipped`.
That variant is the **commit-stage** skip only. The review enumerated the
exits that touch no tally, and an implementation counting only that variant
passes every test this item listed while still reporting `Completed` for a
pass that never judged artifacts.

Loosen (`re_evaluate_one_rejected`): pairing read failure `:2118`,
repository-format read failure `:2142`, `derive_rejected_outcome` error
`:2167` (over-cap stream only), `RejectedDerivation::NoScanCompleted` `:2201`,
curation-clearance read failure `:2251` and `:2305`, `LoosenCommit::Skipped`
(cap refusal `:2438`, entity refusal `:2510`, lost race `:2591`, other commit
error `:2601`), and the "cannot happen" `Reached(None | Rejected |
ScanIndeterminate)` arm `:2962`.

Tighten (`re_evaluate_one_active`): pairing `:1787`, over-cap evidence
`:1805`, format read `:1828`, entity refusal `:1966`, `commit_tighten`
returning `false` `:2011` (cap) and `:2061`. **This direction has no skip type
at all** — the function returns `()` and `commit_tighten` returns `bool`.

**Every walked row gets exactly one label, and the four kinds are decided by
what is owed, not by which line returned:**

| kind | exits | who is owed something |
|---|---|---|
| `skipped` | every transient read / commit failure, the cap refusals, the over-cap evidence reads | the pass: a re-run may judge the row, or an operator must shorten the stream first |
| `superseded` | **only a row the pass re-read and found outside its population** — see the 2026-12-10 (second) amendment, which withdrew the lost append race from this bucket | nobody: the row left the population during the walk |
| `undecidable` | `NoScanCompleted` `:2201` (`rejected_reevaluation.rs:32-34` calls it a terminal, non-error result) | nobody: the artifact has no scan evidence to re-derive |
| the three outcome buckets | as today | — |

`Reached(None | Rejected | ScanIndeterminate)` is unreachable by the entity's
contract; count it as `skipped` and keep the `error!`, because an impossible
answer is not a judged row.

**The metric gains exactly one label value, `not_judged`**, covering all three
non-outcome kinds together, so that `population = released + re_held +
unchanged + not_judged` holds exactly and the correlation the catalog
describes becomes an identity rather than a hint. The four counts are reported
**separately** in `result_summary` and on the pass-completion `info!` line —
that is where this issue's second acceptance bullet asks for them ("readable
from the job result, not only from the correlation of two metrics"), and it
costs no metric cardinality.

**The job fails only on `skipped > 0`**, plus the pre-flight aborts and a
direction that aborted mid-walk. A `superseded` or `undecidable` row is not an
incomplete pass and must not turn one red: the first means the work was done
by someone else, the second that there is nothing to do. This is what keeps a
busy registry from failing a healthy pass, and what keeps one artifact with no
scan from making every future pass for its policy red.

**One `skipped` cause is permanent** (a stream at the cap, an over-cap
evidence read): every attempt will skip it, so the job ends terminally
`failed` after the budget, every time that policy runs a pass. That is the
honest signal — the population genuinely cannot be fully judged until an
operator acts — and the reason the failure text must name the count and the
artifact ids it could not judge, capped to a readable number.

### 2. Reversal: keyset pagination, both directions

The first form specified OFFSET pagination mirroring the tighten walk, and
rejected keyset on the grounds that it would leave two cursor shapes in one
function or widen the port vocabulary, calling it "strictly cheaper" — which
**priced the wrong property**. The review's C1 is right and the rejection was
wrong:

> the `stayed` arithmetic compensates only for the walk's **own** removals.
> Artifact ids are random (`Uuid::new_v4()`; there is no `now_v7` in the
> workspace), so any other writer changes ranks anywhere relative to the
> cursor. A row removed below `offset` — a soft delete, an admin release,
> another pass, a repo-scoped policy created mid-walk — shifts the rest left
> and one unvisited row is stepped over, **with no skip tallied**, so the pass
> reports itself complete.

A walk that can silently miss a row cannot satisfy this item's own title, and
"fortsetzbar" in the issue's acceptance is precisely what a keyset cursor is
and an offset is not. So:

- **Both directions walk by keyset**: `WHERE … AND a.id > $last ORDER BY a.id
  LIMIT $n`, with `$last` the last id of the previous page and `NULL`-free
  (start from the smallest). A page that under-fetches ends the walk.
- The `stayed` arithmetic **disappears entirely**, and with it the
  departure-counting reasoning this item previously spent half a requirement
  on. A row that leaves the population is simply never seen again, which is
  correct — the pass owes it nothing once it has judged it.
- **`Page::total` and its `COUNT` go away.** The review established that
  `page.total` has no reader in `policy_use_case.rs`; a full count per page,
  read by nothing, is not worth keeping across a signature change.
- Both port methods take `after_id: Option<Uuid>` and a limit, and return the
  rows. Neither keeps `PageRequest`/`Page`, whose `offset` is the thing being
  removed; name the new shape once and use it for both.

**This widens the issue's acceptance bullet, which named the loosen direction
only.** The tighten direction is included because the defect is worse there —
a stepped-over row is an artifact that should have been re-held and silently
was not, the fail-open direction this whole ADR exists to close — and because
leaving one direction on an offset cursor inside the same function is the
inconsistency the original rejection was trying to avoid, now with the
correctness argument pointing the other way. `list_active_for_policy` has one
production caller, exactly like its sibling, so the change is contained.

### 3. The retry's cost and semantics, stated

From `task_dispatcher.rs:1549-1611` and `retry_backoff.rs`: a retryable
failure is rescheduled while `attempts < attempt_cap` (default 6,
`HORT_SCANNER_MAX_ATTEMPTS`), waiting 1/5/30/60/60 minutes — 156 minutes —
and then `mark_failed`. Bounded, as this item said. What it must also say:

- Each execution re-walks both directions in full and re-emits the folded
  counters, so the catalog's "one increment per in-scope artifact" is per
  **execution**, not per pass. Say so in the catalog edit.
- `result_summary` describes the **final** execution. Attempt 1 may release
  500 and skip 1; attempt 2 finds nothing left and reports `released: 0`.
- A pre-flight abort returns before the fold, which leaves the population
  gauge holding the **previous** pass's value. Set the gauge to 0 on a
  pre-flight abort; a stale gauge is a false completeness signal.
- Each failure appends a `TaskFailed` to the authorization stream
  (`task_dispatcher.rs:1570`, `:1607`). This kind produces none today, and
  this item makes it produce them.
- The terminal `failed` row is retained for seven days
  (`task_dispatcher.rs:1617`) — so for a kind nothing schedules, the row is
  the signal for exactly that long.

### 4. Two things to establish, not assume

- **Can the two directions disagree about one artifact?** The tighten body
  resolves the enforcement posture where the loosen body pins it
  (`policy_use_case.rs:1859-1865`). If the resolved posture can be stricter, a
  pass releases and then re-holds the same row on every run. The review did
  not verify this. Establish it and pin the answer with a test; a fixture that
  happens not to hit it is not an answer.
- **Idempotence is a fixed-clock statement.** `now` is taken per execution
  (`:1583`) and feeds exclusion expiry and the window decision, so a retry an
  hour later may legitimately transition what the first run left. Acceptance
  test 10 must fix the clock, and say that it does.

### 5. Stale prose this item must also correct

All six assert the three-value taxonomy or the loosen cap as current fact:
`metrics-catalog.md:4076` ("3 result values → 3 series"), `metrics.rs:4008`
("Closed taxonomy of three"), the pass doc `policy_use_case.rs:1518-1520` and
the port doc `artifact_repository.rs:407-411` (both justify the cap as
fail-safe), the handler module doc `policy_reevaluation.rs:25-30`, and
`docs/architecture/how-to/curator-workflow.md:830-841` (the three-value
breakdown and the gauge as the completeness signal).

**And the run-summary shape is not one shape with a key missing.** The domain
entry documents eight per-bucket keys (`authorization_events.rs:593-596`), the
handler writes two (`policy_reevaluation.rs:110-115`), and the eight exist
only on the `info!` line. Name **one** shape, write it, and make the domain
entry and `run_with_valid_params_completes` (`policy_reevaluation.rs:221-238`)
agree with it.

**A `CHANGELOG.md` entry is owed** after all: a pass that now ends `failed`,
and a policy whose population cannot be fully judged, are both observable to
whoever runs hort.

### 6. Guard census

`live_reads_exclude_deleted.rs:404-408` pins `artifact_repo.rs` at
`(29, 29, 26, 3)`. Dropping the `COUNT` means the keyset rewrite replaces
statements rather than adding one, so the census may not move — **re-run the
guard and update the tuple only if it does**, and keep `a.deleted_at IS NULL`
spelled in each statement's own literal, since the guard's doc names this very
file as the fragment-interpolation case it does not chase. The repo-scoped-
shadows-global predicate is already typed twice in the file (`:1243-1270`,
`:1322-1348`); the rewrite shares it rather than adding a third copy.

### 7. Recorded elsewhere, not here

The review also showed that the domain entry's sentence *"concurrent passes
are safe (a stale transition fails its version check and is skipped)"*
(`authorization_events.rs:590-592`) is false by the same stale-row mechanism
as issue #491: a transition committed between the page read and a row's
pairing is inside the version the pairing reads, so the append does not
conflict and the pass can append a second `ArtifactReEvaluated` +
`ArtifactReleased` pair, applying the score delta twice. Recorded on #491.
This item's only connection is that it stretches a job's life to 156 minutes,
which makes an overlap likelier; it does not create the hazard and does not
close it.

## Amendment 2026-12-10 (implementation review) — a lost race is not evidence that anyone judged the row

The implementation review was **BLOCKING** on this, and the mistake is in the
first amendment's own table: it put the lost append `Conflict` under
`superseded`, whose whole meaning is *"another writer judged the row"*. A
`Conflict` does not show that. It shows only that **some** append reached the
artifact's stream after the pairing read — the adapter has no other source of
`Conflict` on that path — and says nothing about what was appended.

The review executed it in the tighten direction, which is where it costs the
most: a `PromotionRequested` published between the pairing and the commit made
a `Released` artifact with a Critical finding against a High threshold complete
its pass as `superseded`, status still `released`, `jobs` row `completed`. The
artifact that fails the tightened policy keeps serving behind a green row —
the exact fail-open ADR 0041's tighten direction exists to close. A second
pass re-held it, which is what the honest label would have caused through the
retry.

Writers that append to an active artifact's stream without judging it under
the bumped policy, from the review's census: `PromotionRequested`
(`promotion_use_case.rs:92-128`), the timer release (which decides from the
verdict recorded beside the latest scan — the **pre-change** policy's),
`ProvenanceVerified` from the cascade, and `CasIntegrityMismatch` from the
scrub.

**The fix: re-pair once, then judge the re-read row.** On a `Conflict` at
commit, in **both** directions:

1. re-pair the artifact — a fresh row and a fresh stream version;
2. if the re-read row has **left this direction's population** (loosen: no
   longer `Rejected`; tighten: no longer `Released`/`Quarantined`), label it
   `superseded`. That is now a *measured* statement rather than an inference
   from the conflict;
3. otherwise re-derive the verdict and commit once more. A second `Conflict`
   is `skipped` — still owed, and the job fails retryably.

One re-pair, never a loop. This is the review's second option and it is better
than relabelling the exit `skipped`: it keeps the busy-registry concern that
motivated the original deviation answered, and it gives `superseded` a
**reachable** producer. Today it has none — the two entity-refusal exits the
first amendment assigned to it are unreachable through the adapter (the page
read admits only statuses the entity accepts, and `pair` never refreshes the
row), so under the shipped code the label could only ever be produced by the
mislabelled conflict.

**Both directions, not only the tighten one.** In the loosen direction the
same conflict leaves the row `Rejected` — fail-safe rather than fail-open — but
the classification is wrong for the same reason, and a row the pass did not
judge is a row the pass still owes. The severity differs; the label does not.

**The prose that defines `superseded` becomes true rather than needing
softening** — five places assert "another writer judged the artifact"
(`docs/metrics-catalog.md:3862-3864`, `curator-workflow.md:849-850`,
`metrics.rs:4028-4034`, the handler module doc, and `NotJudged::Superseded`).
Two others give "a status that moved after the page was read" as a cause and
must go, because that path is unreachable.

## Test gaps the review measured, each with a surviving mutation

1. **The two tests that pin the wrong answer** —
   `run_pass_superseded_and_undecidable_rows_complete_the_job` and
   `run_pass_labels_every_walked_row_exactly_once` inject a bare `Conflict`
   with no other writer in the fixture, and **never assert the artifact's
   status**. That omission is why a fail-open passed the suite. Both must
   assert the status, not only the outcome.
2. **The loosen "other commit error" arm has zero test hits**, and relabelling
   it `Superseded` leaves the whole suite green. An event-store outage during
   a loosen commit would complete the job as "judged by someone else". Missed
   because the coverage intersection used *added* lines and that arm's lines
   are unchanged — so intersect the **whole changed function** from now on,
   and treat an unchanged arm inside a rewritten function as new code.
3. **Deviation 3 (the gauge set to 0 for an absent policy) has no test** —
   dropping the call survives.
4. **The id cap is tested only on a hand-built summary.** No pass in the suite
   skips more than four rows, so the `len() < SKIPPED_IDS_SHOWN` guard and the
   boundary at exactly ten are both unpinned. Drive a pass with more than ten
   skipped rows.
5. **The adapter's status filter is asserted over a fixture that cannot
   contradict it.** Test 11 seeds only `rejected`/`released`/`quarantined`, so
   "only `Rejected` rows come back" is untested against the status that would
   break it. Seed a `scan_indeterminate` row and assert its exclusion — this
   one is load-bearing, because the unreachability argument for the
   entity-refusal exits rests on exactly that filter.
6. **`DOCUMENTED_SUMMARY_KEYS` is a hand copy of the domain entry's prose.**
   The tests prove the handler writes the constant, not that the constant is
   what the entry says. The catalog guard added in `fcf81056` shows the
   mechanical form; use it.

## Also from the review

- **Reason ordering.** The raw page-read error strings come first and are
  unbounded, so `TaskOutcome::fail`'s truncation removes the skipped count,
  the ids and the counts — the part an operator needs. Put the counts and the
  ids first and the raw error text last.
- **Log vocabulary.** Rows labelled `superseded` and `undecidable` still log
  "skipping artifact", and `NoScanCompleted` logs at `error!` beside a comment
  calling it not a failure. `skipped` is now the one label that fails a job;
  the log should not call the other two by its name.
- **"pass complete"** is logged for a pass whose walk stopped on a failed page
  read.
- **"1 artifacts could not be judged."**
- **`artifact_repository.rs:406-408`** claims the keyset keeps the walk whole
  "while other writers move rows in and out of the set". Only *out* is true.
- **The two "concurrent passes are safe" sentences** were reported as
  untouched and were in fact reworded to end "counted `superseded`". The claim
  recorded as false on #491 is thereby restated in the new label's terms;
  correct both.
- **A stale test comment** at `policy_use_case.rs:11911-11914` cites a catalog
  gap the catalog no longer defines.
- **Not measured, and worth measuring:** `($2::uuid IS NULL OR a.id > $2)`
  cannot be an index condition under a generic plan. If Postgres settles on
  one, every page scans the primary key from its start. `EXPLAIN` it in the
  sandbox; if it is a sequential scan, split the read into two statements —
  one for the first page, one with a bare `a.id > $2` — so each gets a plan.

## Left alone deliberately

The two walk loops stay written out. The review calls the duplication "by a
narrow margin" and offers a one-loop-over-a-direction-enum alternative; the
decisions are already single-sourced in `KeysetWalk`, what repeats is an
eleven-statement skeleton, and the mutation that makes the tighten walk reuse
the loosen cursor is killed by two tests. Tom's criterion is duplicate
*logic*, and the logic is in one place.

## Acceptance

- A loosen population larger than one page is walked completely, and larger
  than `LIMIT_LIST_MAX_ITEMS` is not truncated.
- Neither direction steps over a row when another writer removes a row the
  walk has already passed. This is the keyset cursor's property and the
  reason for it; a test must remove such a row mid-walk and show every
  remaining row still reached.
- Every walked row carries exactly one of the four labels, and
  `population == released + re_held + unchanged + not_judged` holds for every
  pass, including one that aborted a direction.
- A pass that ran and could not judge an artifact **because the work is still
  owed** fails the `jobs` row with a retryable reason naming the count — not
  `Completed`. A pass whose only unjudged rows were superseded by another
  writer, or have no scan evidence to re-derive, **completes**, with those
  counts in `result_summary`.
- A row whose commit lost a version race is re-paired once and judged again;
  it is `superseded` only when the re-read row has left this direction's
  population, and `skipped` otherwise. **A test must show that an artifact
  failing the tightened policy does not keep serving behind a completed job** —
  assert the artifact's status, not only the outcome.
- A pass that aborted a direction mid-walk fails the row, and the transitions
  it did apply stand.
- A pass against a missing or archived policy completes without retry.
- A complete pass completes with every count in `result_summary`.
- `hort_policy_reevaluation_artifacts_total{result="skipped"}` exists and is
  documented in `docs/metrics-catalog.md`.
- Running the same pass twice leaves the same statuses and appends no event
  the second time.
- The run-summary shape documented at `authorization_events.rs:583-597` and
  the summary the handler actually writes say the same thing.
- No migration. No ADR edit.

## Tests

Unit (mock ports, `hort-app`), each stating the behaviour it pins:

1. Three-page loosen population, every row reached exactly once.
2. A page where every row releases → the next read is at the **same** offset
   and the following rows are reached (strip the `stayed` arithmetic and this
   must fail).
3. A page where every row is **re-quarantined** → same (this is the case a
   copy of the tighten loop gets wrong).
4. A per-artifact skip in the loosen direction → `skipped == 1`, handler
   returns `Failed { retry: true }`, reason contains the count.
5. The same for a tighten-direction skip.
6. A loosen page read failure mid-walk → `Failed { retry: true }`, and the
   artifacts already released stay released.
7. A projection load failure → `Failed { retry: true }`, population 0.
8. Archived policy → `Completed`, no retry.
9. A fully clean pass → `Completed`, `result_summary` carries
   population/released/re_held/unchanged/skipped.
10. Idempotence: the pass twice over the same fixture — identical statuses,
    zero events appended on the second run.

Adapter (DB-backed, `#[serial(hort_pg_db)]`, `isolated_db_from`):

11. `list_rejected_for_policy` over 5 rejected rows with `PageRequest`s of 2
    returns disjoint pages whose union is all 5, ordered by `id`, with
    `total == 5`.
12. The repo-scoped-shadows-global resolution is unchanged by the rewrite.
    **This is a new test, not a re-point**: no file under
    `crates/hort-adapters-postgres` calls `list_rejected_for_policy` today, so
    the SQL this item rewrites has no DB-backed coverage at all. The sibling's
    test (`artifact_repo.rs:3540`) covers `list_active_for_policy` and names
    the rejected method only as the rule it mirrors.
13. A soft-deleted rejected row is not returned.

## Out of scope, with the reason

- **Keyset pagination** (`WHERE id > $last`) would make the shrinking-set
  arithmetic unnecessary rather than mirrored, and is strictly cheaper. It is
  not taken here because it would either leave the two directions on two
  different cursor shapes, or convert `list_active_for_policy` too and change
  the port's `PageRequest`/`Page` vocabulary — a port-level question that is
  not this item's. Mirroring the sibling keeps one shape for one job.
- **A durable enqueue obligation** (outbox row or policy-version marker) is
  #485's explicitly carved-out third direction: it is the only one needing
  schema, and it covers the case *nobody looks* — a pass that never started.
  This item covers only a pass that **ran**. The enqueue-failed counter
  remains that case's only signal, as the catalog says.
- **A dry-run / preview pass** ("how many would a tightening pull?") is
  ADR 0041's own named follow-on and stays one.
