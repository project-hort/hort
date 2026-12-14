# 517 — The scan-terminal `rejected` label means a rejection, not a finding

**Issue:** #477
**Branch:** `agent/477-scan-terminal-rejected-truth`

**Self-contained.** Every claim is readable in this checkout. **No figure from
any running instance is used** — the ticket's original staging counters are
struck, because a design review established they cannot distinguish the two
readings anyway.

## Mechanism

`crates/hort-app/src/use_cases/scan_orchestration.rs:1510-1516` derives the
metric's terminal label from two booleans:

```rust
let terminal = match (findings.is_empty(), assessment.is_not_applicable()) {
    (true, true)  => ScanTerminalResult::NotApplicable,
    (true, false) => ScanTerminalResult::Completed,
    (false, _)    => ScanTerminalResult::Rejected,
};
```

**Neither the policy verdict nor the resulting artifact status is an input.**
Any non-empty finding set becomes `result="rejected"`, so
`hort_scan_terminal_total{result="rejected"}` counts *"the scan found
something"*.

**The false claim is documented in three places, which is why this is a
contract correction and not a comment fix:**

- the inline comment at `scan_orchestration.rs:1500-1509`
- the enum documentation at `crates/hort-app/src/metrics.rs:2673-2677`
- the **normative catalog text** at `docs/metrics-catalog.md:3618-3620`

## The prediction — and it is already in the test suite

**A scan with non-empty findings whose artifact is not rejected exists in this
repository today.** `crates/hort-app/src/use_cases/quarantine_use_case.rs:4351-4420`
commits **critical** findings under `enforcement: record` and asserts **no**
`ArtifactRejected`, leaving the artifact `Quarantined`. The non-rejecting path
can also release after the time gate (`:854-1029`), and an explicitly
operator-released artifact stays `Released` even under a blocking verdict
(`:1104-1160`).

The policy verdict is resolved by the consumer, not the orchestrator
(`:1541-1553`, `:1616-1621`), from thresholds, exclusions and
`enforcement` (`crates/hort-domain/src/policy/scan.rs:411-429`).

So the metric labels `rejected` a scan the system deliberately did not reject.
That is checkable here, with no instance.

## Decided: the truth condition narrows; the counting unit is already documented and is NOT what an earlier version of this item claimed

**Correction.** The first version argued that the series ticks "once per
completed scan" and therefore partitions the scan population, citing staging
counters whose arithmetic happened to balance. **That is false**, and the
counters balanced only because that instance had **zero failed scans**:

- the retry-exhausted `ScanRunOutcome::Failed` arm ticks
  `ScanTerminalResult::Indeterminate` while returning
  `ScanRowDisposition::Failed` (`scan_orchestration.rs:1735-1762`) — so a
  **failed** job can enter the counter;
- `CompositionNotProduced` emits **no** terminal tick (`:1664`);
- retry exhaustion on an **already-`Quarantined`** artifact emits **none**
  (`:1727-1737`).

**The real unit is documented in two places and is the artifact-terminal
decision, explicitly not the job.** `metrics.rs:2635-2642`:

> *"Closed taxonomy of 4 — every **artifact-terminal** scan decision the
> orchestrator drives maps to exactly one variant. Distinct from
> `ScanJobsResult` (per-job-attempt state) — this counts artifact-terminal
> decisions and must NOT double-count."*

and `docs/metrics-catalog.md:3573-3579`: *"One increment per **artifact-terminal
scan decision**. … this counts artifact-terminal outcomes, **never job
attempts**."*

**So `result="rejected"` means: the artifact-terminal decision this scan drove
was rejection.** That is what the documented unit asks for, and it is the
reading the current code violates — it reports the *presence of findings*, which
is neither a decision nor an artifact state. The alternative reading, a count of
newly **committed** rejection transitions across the system, belongs to a
different unit (the artifact, not the decision) and therefore to a different
series; see "out of scope" below.

## The counting rule, stated once and applied to all four labels

A review refused to implement twice, the second time because my acceptance list
demanded **transition**-sensitivity for `rejected` while keeping
**decision**-sensitivity for `indeterminate`. That inconsistency was mine, and
this is the rule that removes it.

**One tick per artifact-terminal decision a scan drives — including a
re-decision on an artifact that is already terminal.** Re-reading the catalog
settles it rather than my inventing it: the passage at
`docs/metrics-catalog.md:3600-3607` lists the arms that **do** emit
`indeterminate` and says an already-terminal artifact "hits the idempotent skip
(**no double-tick**)". In a list of emitting arms that means *one tick, not
two* — not *no tick*. So the behaviour is already documented, and
`record_scan_indeterminate` returning `Ok(())` with no event or status change
(`quarantine_use_case.rs:2605-2660`) while the exhausted `Failed` arm still
emits (`scan_orchestration.rs:1751-1759`) is the documented behaviour, not a
contradiction.

| label | ticks when | a re-decision on an already-terminal artifact |
|---|---|---|
| `rejected` | the decision was: reject | **ticks** |
| `indeterminate` | the scanner could not decide | **ticks** (today's behaviour) |
| `completed` | a verdict was recorded, no rejection | ticks |
| `not_applicable` | nothing examinable | ticks |

The unit of account is the **decision**, never the job attempt — which is what
`metrics.rs:2635-2642` means by "must NOT double-count", contrasting this series
with `ScanJobsResult`. A later scan is a different scan, so its decision is a
new decision.

**The three tick-or-no-tick facts stay exactly as they are**: the exhausted
`Failed` arm ticks `indeterminate` (`scan_orchestration.rs:1735-1762`),
`CompositionNotProduced` ticks nothing (`:1664`), and retry exhaustion on an
already-`Quarantined` artifact ticks nothing (`:1727-1737`). This unit changes
**one thing**: where the `rejected` label's value comes from.

**The label value `result="rejected"` is kept, not renamed or removed.**
Removing it breaks the closed taxonomy (`metrics.rs:2642-2689`) and the shipped
dashboard's selector and legend
(`deploy/observability/grafana/dashboards/hort-operational.json:1945-1953`).

**Out of scope: the missing transition counter.** No counter is tied to every
committed `ArtifactRejected` across scan, curation, provenance and
re-evaluation. That is a real gap and it belongs in its own artifact-keyed
series. **`hort_policy_evaluation_total{decision_point="scan_result",result="reject"}`
already exists** and counts a rejecting policy verdict post-commit — so the
ticket's original "no metric counts a real rejection" is false and is struck.

**No new finding-presence metric unless someone asks for one.**
`hort_scan_findings_total` already counts findings by backend and severity
(`metrics.rs:3045-3060`). "A scan with at least one finding" is not covered by
it, but that is a need that must be stated before it is built, and `rejected`
is not overloaded to serve it.

## What the fix changes for callers

**The series' historical meaning changes at deployment** — after the fix,
`rejected` counts fewer scans than before, and a graph spanning the upgrade
shows a step. **The specification owes an operator-facing compatibility note**
for existing queries and historical panels.

No checked-in alert expression selects this series; that does not rule out an
external one, so the note matters.

## Acceptance

1. The `rejected` label is derived from the artifact's rejecting outcome, not
   from `findings.is_empty()`. **No arm's tick-or-no-tick behaviour changes** —
   `indeterminate` still ticks on retry exhaustion, `CompositionNotProduced`
   and already-`Quarantined` retry exhaustion still emit none, and the tick
   still happens only after the consumer succeeds
   (`scan_orchestration.rs:1528-1540`). Pin each of those three by test, since
   they are what an over-broad reading of this change would break.
2. **The decisive test runs two scans that BOTH have non-empty findings:** one
   whose policy records them and leaves the artifact not rejected (ideally
   released after the time gate), and one that commits `ArtifactRejected` with
   status `Rejected`. **Assert the same finding observation in both, and
   `result="rejected"` only for the true rejection.** An empty-finding clean
   scan **cannot** prove this distinction and does not satisfy this point.
3. **A re-scan that again decides rejection DOES tick `rejected`**, with a
   test — this is the clause that made the previous version inconsistent, and
   it is now aligned with `indeterminate` per the rule above.
   **The operator-protected release** (`quarantine_use_case.rs:1104-1187`) is
   the one case where "the decision the orchestrator drove" and "the artifact's
   resulting state" diverge, and this unit does **not** settle it: **preserve
   today's behaviour there and assert it by test**, so the change stays scoped
   to the findings-versus-decision correction and does not silently answer a
   question nobody has asked.
4. The existing test `scan_orchestration_tests.rs:4770-4801` **pins the current
   wrong mapping** and must be updated, not worked around.
5. All three documentation sites are corrected — the inline comment, the enum
   doc, and `docs/metrics-catalog.md` — plus the dashboard panel wording where
   it restates the false meaning. If a new series were ever added, it follows
   the registration/catalog pairing at `metrics.rs:3480-3502`; this unit adds
   none.
6. No new uncovered lines, per touched file, with the authoritative run named
   per file; say which DB-backed tests ran and which self-skipped — **a
   self-skip is not a pass.**
7. No issue, MR or backlog reference in any code comment, test or YAML.
8. `CHANGELOG.md`: the scan-result metric's `rejected` label now counts
   rejections rather than scans with findings, plus one line that dashboards and
   queries spanning the upgrade will show a step.

9. **The dashboard presents this series as a lifecycle event rate**
   (`hort-operational.json:1882,1951`). Correct that wording too — a panel that
   calls a decision counter an event rate restates the same false claim one
   layer out.
