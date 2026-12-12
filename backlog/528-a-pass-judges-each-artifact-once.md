# 528 — A pass judges each artifact once, and names a condemnation it took without the exclusions

**Issue:** #495 (one item; the issue's two halves are R1 and R2 below)
**Governing decisions:** three already stand, and **one ADR 0041 amendment is
Tom's to answer** — invariant #2's sentence (`docs/adr/0041-continuous-scan-policy-enforcement.md:96-99`).
Do not write that ADR edit, nor the matching prose in
`docs/architecture/how-to/curator-workflow.md:830-831`, before the answer
arrives. Nothing else here is blocked on it.

- **The summary fallback is this direction's fail-closed choice** and is not
  up for exchange. `crates/hort-app/src/use_cases/policy_use_case.rs:2036-2065`
  (`Unreadable`, `Truncated`): an empty finding set evaluates clean,
  `reject_from_scan_policy_retroactive` makes that a no-op, and an artifact
  whose recorded counters breach the raised threshold would stay released on
  evidence nobody could read. A `skipped` there inverts the direction. R2 adds
  a name for the condemnation, never a reason to withhold it.
- **One reading of the findings cannot make the two directions disagree** —
  `crates/hort-domain/src/policy/scan.rs:462-463` says it and is correct. R1
  rests on exactly that.
- **ADR 0007's event cap.** A stream past the cap still yields a per-artifact
  `not_judged`; R1 changes nothing about it.

**Read first** (line numbers against `develop` at `0c6699e7c`, which this
branch is based on). They were measured at `9d74c1b2`, and **every** citation
in this item — not only the ones in this list — was re-measured against that
trunk: per file, the first line at which it differs, against the highest line
this item cites in it. Two files moved above a citation and their numbers were
re-derived from the cited *content*, which is byte-identical at the new
numbers: `entities/artifact.rs` by −23 lines and `use_cases/scan_history.rs` by
+6, both from the #496 merge. Five more files differ only beneath every line
cited in them (`artifact_repo.rs` first at `:1402` against `:1284`,
`policy_use_case.rs` at `:14462` against `:13955`, `metrics.rs` at `:4196`
against `:4010`, `quarantine_use_case.rs` at `:9563` against `:783`,
`metrics-catalog.md` at `:5985` against `:3892`), and the rest are
byte-identical:

- `crates/hort-app/src/use_cases/policy_use_case.rs:1589-1760` — the pass.
  Two sequential keyset loops: loosen from `:1658` over
  `list_rejected_for_policy`, tighten from `:1695` over
  `list_active_for_policy`. Each per-row body reads
  `let artifact_id = artifact.id;` then `pass.<dir>.population += 1` then the
  per-row call then `pass.<dir>.record(row)`.
- `crates/hort-adapters-postgres/src/artifact_repo.rs:1268` — the tighten
  population is `quarantine_status IN ('quarantined', 'released')`. **This is
  the whole mechanism**: the loosen walk's own two moving outcomes land in it.
- `policy_use_case.rs:3294-3304` (`LoosenRow`) — `Released` and
  `ReQuarantined` are those two outcomes; `StillRejected`, `HeldCrossAxis` and
  `NotJudged` leave the row where it was.
- `policy_use_case.rs:3309-3316` (`TightenRow`), `:3420-3437`
  (`LoosenTallies`), `:3535-3558` (`TightenTallies`, `record` at `:3548`),
  `:3614-3650` (`SKIPPED_IDS_SHOWN`, `WalkedPass`, `population()`,
  `released()`, `re_held()`), `result_summary` at `:3666`.
- `policy_use_case.rs:1749` — `set_policy_reevaluation_population(pass.population())`,
  and `population()` at `:3638` is `loosen.population + tighten.population`.
- `WalkedPass::result_summary` — the `jobs` row's counts, rendered by
  `crates/hort-app/src/task_handlers/policy_reevaluation.rs:234`.
- `policy_use_case.rs:13955` — `run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk`,
  the test R1 makes honest (see R1's last paragraph).
- `policy_use_case.rs:1543-1549` — `population == released + re_held + unchanged
  + not_judged` is documented as an **identity**, not a hint. R2 is bounded by it.
- `policy_use_case.rs:3390-3399` — `Direction::admits`. A loosen row that has
  moved to `Released`/`Quarantined` no longer satisfies it, so the re-pair
  answers `RePair::Left` for a *moved* row and not only a deleted one.

## R1 — an artifact is judged at most once per pass

The loosen walk remembers the **ids of the artifacts it committed a transition
for** — `LoosenRow::Released` and `LoosenRow::ReQuarantined`, both, because
both targets are in the tighten population (`list_active_for_policy` pages
`IN ('quarantined', 'released')`, `artifact_repo.rs:1249-1284`) — and the
tighten walk skips them. That makes the contradiction **impossible** rather
than unlikely.

**Only a committed transition earns an id.** The other `LoosenRow` labels must
not: `StillRejected` and `HeldCrossAxis` commit nothing, and `NotJudged` is a
refusal, missing evidence, a failed commit or a lost race. The lost-race path
re-pairs and can still commit (`policy_use_case.rs:2375-2402`) — add the id
only when that re-pair returned a committed `Reached`, never on the losing
first attempt.

**`NotJudged::Superseded` is the case to get right, and it is not a skip.**
`Direction::admits` (`:3390-3399`) rejects a loosen row that has *moved* to
`Released`/`Quarantined`, not only a deleted one, so a row another writer
released mid-pass comes back as `Superseded` — and it is then genuinely in the
tighten population. The loosen walk committed no verdict for it, so the tighten
walk must judge it. One artifact therefore can legitimately produce two row
outcomes in one pass (a loosen `not_judged` and a tighten judgement); that is a
concurrent move, not this defect, and the acceptance criterion below is scoped
to say so.

**Where the skip goes: after the page's cursor has advanced, before
`pass.tighten.population += 1`.** The keyset cursor must still see every row the
page returned (`:1699-1710`), but a skipped id produces **no tighten row and no
tighten result metric**: it is already counted once, in `loosen.population` and
in `reset_released`/`reset_quarantined`, and `population()` feeds the
completeness gauge. Consequences to carry through:

- `result_summary` and the pass-end line show that one loosen outcome and no
  `re_held` / tighten `unchanged` for that id;
- `KeysetWalk.walked` stays the number of rows the page handed out, so it can
  exceed `tighten.population` after a page-read failure. Its log wording says
  those rows were *judged* (`:3739`, `:3749`) and must say **encountered**;
- the existing complete-pass fixture expects the released row counted twice
  (`run_pass_complete_pass_carries_every_count_in_the_summary`, `:13813`) and
  changes with this item;
- the gauge is a last-pass snapshot and the `jobs` row decides completion
  (`metrics.rs:4070-4081`, `docs/metrics-catalog.md:3870-3892`) — do not move
  that boundary here.

**Why skipping loses nothing, and the premise it rests on.** Over one reading of
the findings the two directions agree: both filter exclusions and then apply
`Finding::may_condemn_artifact(role)` before building the summary
(`crates/hort-domain/src/policy/re_evaluation.rs:251-319`,
`crates/hort-domain/src/policy/scan.rs:302-369`), and both walk the same
threshold, negligible lane and enforcement fields (`re_evaluation.rs:334-353`,
`scan.rs:396-429`). The one step only the tighten side runs — the license step
— is handed an empty list and **cannot block**: an object policy produces no
violation from nothing and a malformed one yields a non-blocking `Warn`
(`scan.rs:371-393`, `license.rs:59-84`). So an artifact the loosen walk
released from its reading is not one the tighten walk would re-hold from the
same reading, and the only cases where it would are the divergent readings —
which is the defect.

**Name that premise in the implementation, where the skip is written**, and
cite those paths rather than `scan.rs:462-463`, which establishes the agreement
over one *summary* and not over resolved findings. The premise is not
permanent: the day an SBOM input reaches the tighten path, the license step can
block, and then skipping a row the loosen walk released would *lose a
legitimate re-hold* — the same fail-open shape this issue is otherwise closing.
A comment at the skip that says why it is sound is what makes a future reader
stop. The two directions also read the artifact's repository format separately
(`:1933-1964`, `:2429-2447`), so "the same inputs" assumes the format and
handler role did not change between the walks; the id skip is what holds one
judgement if they did.

**And it makes an existing test honest.**
`run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk` (`:13955`)
carries this promise in its name and asserts `tighten.population == 1` — the
released artifact *is* judged by the tighten walk, and the test is green
because the verdicts agree over one reading, not because anything prevents the
second judgement. Its own doc comment names the residual. Adjust it to the new
truth and keep the verdict assertions.

## R2 — a condemnation taken without the exclusion set says so

R1 closes the self-contradiction. It does not close the exclusion-blind
condemnation: an artifact **no loosen walk touched**, whose blob is unreadable
or truncated, is still judged on severity counters no exclusion applies to
(`:2022-2065`, `scan.rs:432-463`). That is fail-closed and stays. What is
missing is that the operator cannot tell it happened, and cannot tell that
re-running will not fix it.

**The new count is a named subset of `re_held`, not a replacement for it.** A
successful fallback re-hold **still counts in `re_held`**: that is the
status-changing outcome, and `population == released + re_held + unchanged +
not_judged` is an identity (`:1543-1549`). So the field is
`summary_fallback_re_held <= re_held`, describing *how the same re-hold was
evidenced* — a different dimension, not a competing outcome. My earlier
reasoning ("one artifact in two counters is the defect") was wrong here and the
refinement review was right to reject it: the defect is one artifact in two
**opposing transitions**, and a total with a named subset is not that.

**The signal is a named count on the pass's own report.** `outcome_of`
completes whenever nothing was skipped and no page read failed
(`task_handlers/policy_reevaluation.rs:194-254`); it does not look at evidence
provenance, so a committed exclusion-blind re-hold is today indistinguishable
from an ordinary one. R2 closes that where the pass already reports:
`summary_fallback_re_held`, its cause, and bounded affected ids, in
`result_summary` and the pass-end line. That is what the specification asks
for — the case is counted and named, so the operator has the reason to
re-trigger the operator-driven pass.

**The residual, stated rather than left implicit: this signal is inspectable,
not pushed.** `result_summary` reaches an operator through the admin task DTO
and its list/get routes (`hort-http-admin-tasks/src/dto.rs:15-39`) and the
pass-end line is logged at `info!` (`:1751-1780`), so an operator who looks
learns the policy, the count, the cause and sample ids. But a policy mutation
enqueues the pass asynchronously and returns before its terminal result
(`:449-500`), nothing pushes a completed job's new subset back to whoever
triggered it, and the four-value result metric does not distinguish a fallback
re-hold from an ordinary one (`metrics.rs:4012-4046`). So for an
automatically triggered pass, an operator who checks neither the job nor the
pass log learns nothing. That gap is exactly what the deferred decision below
would close; this item does not close it and must not be read as doing so.

**Whether such a pass must also end non-green is NOT decided in this item.**
It is the same question as ADR 0041's Invariante #2, which is already before
the project owner, and the implementation cannot settle it, for two measured
reasons:

- **`Failed` and a summary are mutually exclusive today.**
  `TaskOutcome::Failed { reason, retry }` carries no summary
  (`hort-domain/src/ports/task_handler.rs:83`),
  `JobsRepository::mark_failed` takes none (`:1203`), and the adapter's
  `MARK_FAILED_SET` writes `status` and `last_error` only — `result_summary`
  is written by `MARK_COMPLETED_SET` alone
  (`hort-adapters-postgres/src/jobs_repository.rs:686,699`), which the
  outcome type documents as its column contract
  (`task_handler.rs:55-57`). So a pass that failed would lose the four
  tallies too, which is the opposite of what auditing a degraded-evidence
  condemnation needs.
- **Closing it is a change of its own, and the cost is test-pattern churn
  rather than production churn.** It needs a third field on
  `TaskOutcome::Failed` plus the port, the dispatcher and **both** adapter
  call sites. Measured rather than estimated: `mark_failed` has **two**
  production callers — the dispatcher (`hort-app/src/task_dispatcher.rs:1591`)
  and the adapter's own terminal write for a claimed row that failed
  projection, spelled trait-qualified as
  `JobsRepository::mark_failed(self, …)`
  (`hort-adapters-postgres/src/jobs_repository.rs:1953`), which is a
  deliberate second owner pinned by the `jobs_row_has_one_owner` guard.
  `TaskOutcome::Failed` is destructured **once** in production
  (`task_dispatcher.rs:1549`); its other ~75 code occurrences are test
  patterns and constructions. The column is already nullable JSONB
  (`migrations/009_scan_jobs_and_findings.sql:155`), so whenever that
  decision lands it still implies no migration.

So the pass completes and says what it did. The per-artifact `warn!` the arm
already emits stays, and the metric already exists.

The two causes stay distinguishable because `FindingsEvidence` already
distinguishes them, and **neither reason promises that re-running heals the
evidence**:

- **`Unreadable` means the detailed findings are unusable, not merely
  unread.** `last_findings` answers it on three paths: a failed
  `storage.get`, a failed stream read, **and a successful read whose bytes
  fail to decode** as `Vec<Finding>`
  (`use_cases/scan_history.rs:704,721-758`). A rerun by itself heals only a
  **transient** get or read fault; bytes that do not decode will not decode on
  the next pass, and an absent blob stays absent until it is restored. The
  reason says the evidence is unusable, and it does not name a repair it
  cannot deliver — see the sequence below.
- **`Truncated`** is a persisted condition — `findings_blob_retained` says the
  stored blob holds only the most severe findings, and it is answered without a
  CAS fetch at all (`use_cases/scan_history.rs:707-719`). **No pass recovers
  it.** It takes a fresh scan that records a complete, fitting findings set —
  or a curator's decision.

**The repair is a sequence, and the reason must say so, because neither
restored evidence nor a fresh scan moves the artifact on its own.** A clean
re-scan of an artifact that is already `Rejected` refreshes the findings
projection and records a changed `ScanCompleted`, and deliberately performs
**no** state transition: a clean signal must not un-reject a terminal
artifact (ADR 0007 fail-closed, `record_clean_scan` is the guard —
`use_cases/quarantine_use_case.rs:768-783,828-843`). So the operator path is
*first* valid evidence (restored findings, or a fresh complete scan), *then* a
re-evaluation pass to actually move the artifact. A curator waive is the other
route and moves a scan-axis rejection directly, where no non-waivable
corruption axis is in force
(`docs/architecture/how-to/curator-workflow.md:635-640,664-685`). The
`Unreadable` reason need not identify which of its three subpaths occurred.

**Carry the evidence provenance on the committed row**, including through the
re-pair path (`:1870-1889`), so the count and the reason are derived from what
was committed rather than from what the arm logged before deciding — the
per-artifact `warn!` fires before the entity decision and the commit, so it is
not evidence that a re-hold landed.

## Acceptance

- A pass in which the loosen walk releases an artifact and the tighten walk's
  page then contains it appends **no** second `ArtifactReEvaluated` for that
  artifact, and the artifact's final status is the loosen walk's. Asserted on
  the committed event stream and the projection status. The fixture must make
  the **second** reading diverge — the loosen walk reads the blob and commits,
  then that blob is unavailable to the tighten read — because over one reading
  the two directions already agree and such a fixture stays green with R1
  removed (`run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk`,
  `policy_use_case.rs:13955`, is exactly that vacuous shape today).
- The same for a loosen walk that **re-quarantines** (window still open), with
  the same forced divergence — the second of the two moving outcomes, and the
  one a `Released`-only id set would miss.
- A loosen row that another writer moved out of the population mid-pass
  (`NotJudged::Superseded`) **is** judged by the tighten walk: it is not in the
  id set, because the loosen walk committed nothing for it.
- **Scoped population identity:** for every artifact whose loosen transition
  this pass committed, the pass produces exactly one row outcome, and
  `population()` counts it once. Concurrent moves are excluded from this
  criterion by the bullet above, and `population == released + re_held +
  unchanged + not_judged` continues to hold over the whole pass.
- A tighten re-hold taken on `Unreadable` or `Truncated` evidence is counted in
  `re_held` **and** in `summary_fallback_re_held`, the second never exceeding
  the first, and both reach `result_summary` and the pass-end line, together
  with the cause and bounded affected ids.
- The `Unreadable` fixtures include a blob that **reads successfully and fails
  to decode**, because that is the arm a read-recovery promise gets wrong, and
  neither cause's text tells an operator that re-running the pass heals the
  evidence.
- Every statement of the old "one per **walked** row" promise is corrected in
  the same change — not only the catalog. `hort_policy_reevaluation_artifacts_total`
  becomes one increment per **judged** row outcome, and an artifact the loosen
  walk judged is skipped *before* the tighten population increment, so the four
  values continue to sum to `hort_policy_reevaluation_population`. The census:
  `docs/metrics-catalog.md:3836-3842,3884-3892`,
  `hort-app/src/metrics.rs:4003-4010,4050-4053,4070-4079`, and the two places
  that call every handed-out row judged —
  `policy_use_case.rs:3563-3565` (`PageReadFailed`'s own doc) and `:3738-3749`
  (the failed-page `error!`). Cursor rows are **encountered**; only an outcome
  is **judged**, which is also what keeps `KeysetWalk.walked` honest when it
  exceeds `tighten.population`.
- In each case a test that **fails when exactly that mechanism is removed**:
  the skip, the id set's commit-only membership, the subset counter's wiring,
  and the cause carried onto the committed row.
- No migration.

**What this list cannot prove**, because it stays green with R1 removed: the
cross-cutting claim that a loosen release is not reversed by the same pass over
the *same* findings reading. That is the verdict agreement cited above, it
holds today, and `run_pass_a_loosen_release_is_not_re_held_by_the_tighten_walk`
already pins it. It stays as a regression; it is not evidence for this item.

## Out of scope, with the reason

- **The ADR 0041 sentence and the curator how-to paragraph.** Both state the
  invariant this issue falsifies, and narrowing an invariant without naming
  the residual legitimises it — so the honest sentence is a decision, and it
  is Tom's. `crates/hort-domain/src/entities/artifact.rs:1220-1223` is the
  same claim in a code comment and was already qualified by item 527.
- **Making the divergent reading impossible.** R1 makes the *pass* consistent
  with itself. A blob that reads for one walk and not for the other is a CAS
  property, and the fallback above is the designed answer to it.
- **A retry of the unreadable blob inside the pass.** A second read of the
  same object in the same tick answers the same way often enough that it
  would buy a false sense of coverage; the operator-driven pass is the
  recovery instrument and R2 is what tells the operator to reach for it.
- **The job's status for a fallback re-hold, and the failed-summary write
  path it would need.** Deferred to ADR 0041's Invariante #2 decision, which
  is already with the project owner; the measurement above says what that
  decision costs and that it still needs no migration. This item delivers the
  named count the specification asks for, which does not depend on it.
- **#491's stale-row refusal.** Different mechanism (a row older than the
  stream it is paired with), its own ticket, and it lands first.
