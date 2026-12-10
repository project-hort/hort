# 520 — A re-evaluation that re-enters the window still releases on the timer

**Issue:** #484
**Governing decisions:** ADR 0041 (continuous scan-policy enforcement — its
*Consequences* section states that the loosening case is served without a
rescan, which this item restores; **two of its sentences still need dated
clarification**, see *ADR work* below); ADR 0007 (the release authorities and
the fail-closed posture the fix must not weaken — **it needs a dated
amendment**, same section).

**Read first:**
- `crates/hort-app/src/use_cases/scan_history.rs:298-354` —
  `latest_scan_standing`, the fold this item changes
- `crates/hort-app/src/use_cases/quarantine_use_case.rs:98-118`, `:234-293` —
  `scan_axis_release_authority`, exhaustive over `ScanStanding`
- `crates/hort-app/src/use_cases/quarantine_use_case.rs:2428-2440` — the sweep's
  skip, at the authority gate rather than in candidate selection
- `crates/hort-app/src/use_cases/policy_use_case.rs:2424` (the function),
  `:2471` (the companion event) and `:2558` (its two-event append) —
  `commit_re_evaluation`. **It changed under #487 (`5f600d2c`)**: it now
  returns a three-way `LoosenCommit`, reads `previous_status` / `new_status`
  off the entity rather than from the caller, and both reset arms hand it the
  *derived* provenance clearance instead of a hard-coded `NotRequired`. Read
  it as it stands; the design below was written against the older shape and
  nothing in R1–R3 depends on the part that changed.
- `crates/hort-domain/src/policy/re_evaluation.rs:343-351` —
  `ResetToQuarantined`, the decision that produces this stream shape

## The defect

After a loosen that lands while the observation window is still open the stream
reads `ScanCompleted`, `PolicyEvaluated(Fail)`, `ArtifactRejected(Scanner)`,
`ArtifactReEvaluated`, `ArtifactQuarantined`.

`latest_scan_standing` has arms for `ScanCompleted`, `PolicyEvaluated` and
`ArtifactRejected` and a silent catch-all. Both re-evaluation events fall
through it, `rejected_after` stays set, and the standing is `Superseded`.
`scan_axis_release_authority` returns `None` for `Superseded` under every policy
shape — `enforcement: record` and empty `scan_backends` included — so the sweep
skips the artifact at the authority gate on every tick, forever. It remains a
selected candidate and keeps taking an attempt cursor, so the cost is paid every
tick and the only trace is `skipped_no_scan_authority`.

Nothing recovers it on its own: only a later `ScanCompleted` resets the fold, no
scan is enqueued at re-quarantine, and the loosen walk reads `Rejected` rows
only — the row is now `Quarantined`.

Confirmed twice independently, the second time as an adversarial falsification
that failed to break it, with an executed reproduction of the stream shape.

## This item

Two prescribed repairs fell at the specification gate before a line was written.
Their refutations are recorded here so nobody re-treads them, and because the
test list below is shaped by them.

**Refuted — clear `rejected_after` when the re-evaluation pair appears.** The
fold also carries `verdict`, still `Fail`, so the standing drops to `Holds`,
which yields no authority either.

**Refuted — have the pair set `verdict = Pass` and mint `ScanCleared`.** Wrong
on three counts: the same event pair is committed by the provenance-misrejection
repair, which consulted no policy; `ScanCleared`'s documented premise is a real
non-blocking `PolicyEvaluated{Pass}` after the latest scan, which this stream
does not have; and the loosen pass also un-rejects when a policy moves
`reject → record`, where the re-derived verdict still **blocks** and is merely
no longer enforced, so `Pass` would be false of that re-judgement too.

**The design.** The authority that honestly describes this release is the one
ADR 0041 already names for the un-reject direction: **#5,
`ReleaseAuthorization::PolicyReEvaluation`**. It claims no verdict value, which
is why it survives all three cases. The licensing evidence is already on the
stream; only its interpretation is wrong. No event, no field, no migration.

**R1 — the standing.** `latest_scan_standing` gains a fifth answer, `ReJudged`
(name is a coding judgement). Walking the stream in order the fold additionally
keeps *the condemnations in force* — see the 2026-12-10 amendment below, which
replaced an earlier "the last condemnation" with it — and *what has decided
since the latest scan*: nothing, a rejection, or a re-judgement. That replaces
the `rejected_after` boolean.

| Event | Effect |
|---|---|
| `ScanCompleted` | as today; "decided since" returns to *nothing* |
| `PolicyEvaluated` | as today; first one after the latest scan is its verdict |
| `ArtifactRejected` | records the last condemnation; "decided since" = *rejection* |
| `ArtifactReEvaluated` | "decided since" = *re-judgement* **iff** (a) its `trigger` re-derives a scan verdict, (b) `previous_status == Rejected`, and (c) at least one condemnation is in force and **every** condemnation in force is scan-clearable; otherwise no effect |
| anything else | no effect |

Resolved in this order: no `ScanCompleted` ⇒ `Unobserved`; decided-since =
rejection ⇒ `Superseded`; decided-since = re-judgement ⇒ `ReJudged`; otherwise
the verdict-based answers exactly as today.

Leg (c) is what confines the clearance to the scan axis **without trusting the
producer**, and it is what both refuted repairs lacked. In its first form it did
not achieve that — see the amendment below.

`ReEvaluationTrigger::re_derives_scan_verdict` is a new exhaustive,
wildcard-free method in `hort-domain`: `ExclusionAdded`, `ExclusionRemoved`,
`PolicyUpdated`, `CuratorRequested` ⇒ `true`; `ProvenanceMisrejectionRepair` ⇒
`false`. Exhaustive so a future variant is a compile error here.

**R2 — the ladder.** `ReJudged` yields `PolicyReEvaluation`, answered ahead of
the `record` arm and the waiver, under every policy shape. `observation_stands()`
stays `Clears | Holds`; the waiver's `no_scan_evidence` is `false` for
`ReJudged`.

**R3 — the predicate.** One new allow row,
`(ReleaseReason::Timer, ReleaseAuthorization::PolicyReEvaluation)`, carrying the
same provenance AND-precondition as the other timer rows. Nothing else changes;
from `Rejected` the pairing stays refused by the existing guard.

**The premise to put in the rustdoc**, which every clause of R1 checks: a policy
re-evaluation re-derived the verdict over the stored findings of the artifact's
latest scan, found it no longer holds the artifact, and returned the artifact
from a scan-axis rejection — an `ArtifactReEvaluated` with a verdict-re-deriving
trigger lies later on the stream than the latest `ScanCompleted` and than the
scan-clearable `ArtifactRejected` it reversed, and no `ArtifactRejected` is
later than it.

ADR 0007's fail-closed posture is untouched: a later `ArtifactRejected` still
supersedes, and the cross-axis conjunction still gates.

**ADR work is part of this item.** ADR 0007 needs a dated amendment — the
predicate goes from six `(reason, authority)` pairs to seven over the same six
authorities, plus a subsection in the style of the `ScanRecorded` and
`ScanCleared` ones. ADR 0041 needs two sentences clarified: "the enumerated
predicate gains no arm" (no *authority*, but one *pairing row*) and invariant
#1's "never on a timer" (never on the timer *alone* — expiry is candidacy, the
re-judgement is the authority).

**Reach from `ScanIndeterminate`, one acceptance case.** #480 landed first
(`d4d5f474`): the release sweep now admits a `scan_indeterminate` artifact in
a **scan-waived** scope. `Artifact::release` accepts every pairing from that
source state and the fold ignores the `ScanIndeterminate` event, so the new
`ReJudged` standing gains there exactly the reach every clearing authority
already has — confined to waived scopes by #480's own predicate. This is
parity, not a new hazard, and it needs **one test**, not a design round: a
`ReJudged` artifact at `scan_indeterminate` in a waived scope releases on
`PolicyReEvaluation`, and the same artifact in a **scanning** scope is not
selected at all.

**Not this item:** the unreachable `(PolicyReEvaluation, PolicyReEvaluation)`
row; the corruption-tombstone eligibility hole in `derive_rejected_outcome`; and
the fail-open in the commit path, which has its own issue.

## Amendment 2026-12-10 — leg (c) must read every condemnation in force, not the last one

The implementation review of `02b1c488` **executed** the ordering this item's
first form did not survive, and the defect is in this specification, not only
in the code: leg (c) as written above re-runs the producer's own read, so it
protects against a producer that skipped the eligibility check and is blind to
every ordering the producer is blind to. The sentence "confines the clearance
to the scan axis without trusting the producer" was false of it.

**The stream, as a production path writes it:**

```
ScanCompleted, PolicyEvaluated,
ArtifactRejected(Curator),                      <- never lifted
ArtifactReEvaluated(Quarantined -> Rejected),   <- tighten pass on a stale row
ArtifactRejected(ScanPolicyRetroactive),
ArtifactReEvaluated(Rejected -> Quarantined),   <- in-window loosen
ArtifactQuarantined
```

The second condemnation is appended because the tighten walk pairs a **stale
page row** with a freshly read stream (`ArtifactAtVersion::pair`, whose own doc
says the row is not refreshed), so the entity sees `Quarantined` and admits a
transition the table forbids from `Rejected`; the append carries the fresh
version, so nothing conflicts. **That producer defect is issue #491 and is not
this item's work** — it is open today, independent of this change, and it also
reaches the pass's *direct* release arm, which never consults this fold
(`Artifact::re_evaluate` reads the single-valued `rejection_reason` column).

What **is** this item's work is that the fold must not read such a stream as a
clearance. Reading the most recent `ArtifactRejected` alone, it answers
`ReJudged` and the sweep releases an artifact whose curator block was never
lifted by any authority entitled to lift it.

**The rule.** A condemnation is **in force** from the `ArtifactRejected` that
recorded it until an event lifts it on its own axis. Leg (c) is then:

> at least one condemnation is in force, **and** every condemnation in force is
> scan-clearable (`is_scan_clearable`).

Carried as two facts beside the existing walk state — "any condemnation in
force" and "an unclearable condemnation in force" — both **sticky across
`ScanCompleted`**, for the reason the first form already carried the last
condemnation across it: a rescan of a rejected artifact appends a
`ScanCompleted` and withholds the `ArtifactRejected`
(`already_terminal`), so a condemnation older than the latest scan can still be
the one in force. A rule scoped to "since the latest `ScanCompleted`" would
therefore miss exactly this stream with the two rejections straddling a rescan.

**What clears the in-force set — census required, not guessed.** Enumerate
every production path that takes an artifact out of `Rejected` and decide per
path whether it lifts the condemnations in force, with a test per decision:

- `ArtifactReleased { released_by: Curator }` — the manual waive. It clears the
  set: the entity admitted it, and `is_curator_overridable` is what governed
  which reasons it was entitled to lift.
- the re-judgement under evaluation — clears the set **after** its own decision
  is taken on the state as of just before it, so two consecutive re-judgements
  resolve sanely and a refused one leaves the set standing.
- `ArtifactReEvaluated { trigger: ProvenanceMisrejectionRepair }` — refused by
  leg (a) and, by its own precondition, only valid when no `ArtifactRejected`
  is on the stream at all, so there is nothing in force for it to clear.
- anything the census turns up that lifts a **provenance** or **curation**
  condemnation without an `ArtifactReleased` — if such a path exists it clears
  that condemnation and the fold must say so. If none exists, record that the
  census found none.

With this rule the stream above answers `Superseded` and the artifact stays
held, and ADR 0007's amended sentence ("is never lifted by it, whatever an
`ArtifactReEvaluated` claims") becomes true of the code.

## Three test gaps the review measured, each with a surviving mutation

1. **The F1 stream has no test** (criterion 8 is proven only where the
   non-clearable rejection is the most recent `ArtifactRejected`). Add it at the
   fold and at the sweep.
2. **The resolution order between `ReJudged` and a passing verdict is
   unpinned.** Two mutations survive the whole `hort-app` suite: moving the
   re-judgement arm below the `verdict: Some(Pass)` arm, and reading a
   re-judgement only while the latest verdict is `Fail`. The stream is
   reachable — a clean rescan of a `Rejected` artifact records `ScanCompleted`
   + `PolicyEvaluated(Pass)` and withholds the transition, and the next loosen
   pass un-rejects it. The cost of the wrong order is the audit token
   (`ScanSucceeded` / `ScanCleared` instead of `PolicyReEvaluation`), not the
   release decision. Pin the order this item fixes.
3. **The unchanged-verdict fast path is an untested third consumer.** Mapping a
   `ReJudged` prior standing to `Superseded` at `record_scan_result`'s fast path
   fails nothing. That site passes the prior standing into the same ladder, so a
   re-judged artifact whose window has elapsed is now released **inline** by
   `record_scan_result`, not only by the sweep. The behaviour is the ladder's and
   is wanted; it is untested, and the ADR text and the rustdoc say "the sweep
   completes" as though the sweep were the only path.

## Corrections the review found in the prose, not the behaviour

- Three comments state "the scan's own recorded verdict is still the `Fail` the
  rejection acted on" (in the `ScanStanding::ReJudged` rustdoc and twice in the
  ladder). The fold never reads the verdict when it answers `ReJudged`, and the
  sentence is false for gap 2's stream. Say what the code does.
- Two fast-path comments enumerate
  `ScanSucceeded|ScanCleared|ScanRecorded` as the tokens that reach that call.
  `PolicyReEvaluation` now reaches it too (gap 3).
- ADR 0007's new section claims the fold checks "every clause" of the premise.
  It does not read `new_status` and cannot check "found it no longer holds the
  artifact". Narrow the sentence to the clauses the fold does check.
- The same section and item 5 say the **sweep** completes the re-judgement;
  name the fast path as well.

## Test-fixture duplication to fold back, measured

Three structurally identical blocks in new test code, which is the repository's
own 3+ threshold: `persisted_policy_evaluated` is the third module-local
`PolicyEvaluated` builder (beside `policy_evaluated_event` and `verdict`) while
its two siblings `persisted_scan_completed` and `persisted_artifact_rejected`
already live in `test_support.rs`; `seed_scan_rejected_in_window` is the third
in-module copy of "rejected artifact + findings blob + seeded stream"; and the
same three event builders were added twice under different names
(`rejected_by` / `re_evaluated` / `returned_to_hold` against `rejection_on` /
`re_evaluated_from_rejected` / `back_on_hold`). One home each.

## Acceptance

- A regression test over the **combined** path — rejected, loosened in-window,
  re-quarantined, window elapses, the timer sweep releases — which fails before
  the change.
- For that stream shape the standing is `ReJudged` and the derived authority is
  `PolicyReEvaluation` — not `Holds`, not `ScanCleared`, not `ScanSucceeded`.
  Assert the authority, not only the release.
- A provenance-misrejection repair produces **no** `ReJudged`: that artifact's
  outcome is unchanged from today.
- A curator-rejected artifact carrying an `ArtifactReEvaluated` is **not**
  released. Both refuted repairs would have released it; this is the test that
  catches that class.
- A rescan that appends `ScanCompleted` + `PolicyEvaluated(Fail)` and withholds
  the `ArtifactRejected`, followed by a re-judgement, resolves to `ReJudged`.
- A `reject → record` loosen resolves to `ReJudged` — not to an authority that
  asserts a passing verdict.
- An `ArtifactRejected` after the re-evaluation still supersedes, and the sweep
  does not release.
- A provenance or curation rejection is not cleared by a scan-axis
  re-evaluation — **including when a scan-clearable rejection is appended on
  top of it**, which is the stream the 2026-12-10 amendment exists for. Prove
  it at the fold and at the sweep.
- A qualifying re-judgement after a latest scan whose verdict **passes**
  resolves to `ReJudged`, not to a clearing token.
- The unchanged-verdict fast path's behaviour for a `ReJudged` prior standing
  is pinned by a test, and the prose names it beside the sweep.
- The four existing part tests stay green:
  `superseded_by_a_rejection_after_the_latest_scan`,
  `scan_axis_release_authority_is_exhaustive_and_prefers_evidence`,
  `release_expired_denies_release_when_clean_scan_followed_by_later_reject`,
  `add_exclusion_re_eval_pass_resets_artifact_to_quarantined_when_clean_and_window_in_future`.

## Noted at the same site, not this item's work

ADR 0041 says the un-reject direction reuses release authority #5
(`PolicyReEvaluation`). There is no production constructor for
`ReleaseAuthorization::PolicyReEvaluation`: `re_evaluate` mints its own
`ArtifactReleased`, so the allow row at `artifact.rs:1696` is unreachable.
Check it while in this code; do not widen the item for it.
