# 524 — A waived scope releases its undecided holds

**Issue:** #480 (Mechanism 1)
**Governing decisions:** ADR 0007 (the fail-closed release predicate, its
`ScanWaived` authority, and the `scan_indeterminate` hold — this item amends
its prose, see "ADR work"); ADR 0028 (scheduler-free server — both sweeps are
externally driven).

**Read first:**
- `crates/hort-adapters-postgres/src/quarantine_release_candidates.rs:71`,
  `:169-217`, `:258-273` — the module's own contract ("selection is by
  deadline, never by current policy") and the Rust-side per-repo policy
  resolution this item extends; `:232` and `:369` are the two statements that
  change
- `crates/hort-app/src/use_cases/quarantine_use_case.rs:200-291` — the
  authority ladder; step 3 mints `ScanWaived` for `Unobserved` ∧ empty
  backend list
- `crates/hort-app/src/use_cases/scan_history.rs:298-347` — the fold, whose
  wildcard arm is why an indeterminate-only stream is `Unobserved`
- `crates/hort-domain/src/entities/quarantine_transitions.rs:249-263`,
  `:458-463` — `Release` from `ScanIndeterminate` already exists;
  `FailScanIndeterminate` is admitted from `None` as well as `Quarantined`
- `crates/hort-app/src/use_cases/scan_orchestration.rs:1535-1604` (the
  abstention arm) and `:1715-1753` (the retry-exhausted arm) — the two
  producers of `scan_indeterminate`, and which status each comes from
- `migrations/022_artifacts_release_attempt_at.sql:57` — the partial index
  serving the ORDER BY today

## The decision this implements

A scan waiver — a resolved `ScanPolicy` with `scan_backends: []`, scoped
`Global` or `Repository(id)` — means *"this scope is not scanned"*. Excluding
such an artifact from the rescan is therefore correct and `select_stranded`'s
guard stays exactly as it is. The missing exit is a release on the
`ScanWaived` authority for an artifact held at `scan_indeterminate`.

## What already works — verify, do not rebuild

Each of these was executed against unmodified code during the specification
review. Re-verify cheaply; do not re-derive.

1. **The FSM admits it.** `Release` from `ScanIndeterminate` to `Released`
   carries the full `RELEASE_TRIGGERS` pairing, `(Timer, ScanWaived)`
   included, with the provenance precondition. No new row, no new authority,
   no predicate change.
2. **An indeterminate-only stream is `Unobserved`**, so step 3 of the ladder
   mints `ScanWaived` for it.
3. **The score projection is coherent across the new edge.** `status_delta`
   treats `ScanIndeterminate` as untracked on both sides, so there is no
   double count and no missing decrement. The curator's waive has driven this
   same edge in production already.
4. **The application layer needs no change.** Nothing between candidate
   selection and `Artifact::release` filters on status, and `mark_attempted`
   has no status guard. Handed such an artifact's id today, `release_expired`
   already releases it.

**The gap is candidate selection alone** — `quarantine_release_candidates.rs`
at `:232` (the repo pre-selection) and `:369` (the single ordered query).

## This item

Admit `scan_indeterminate` artifacts to the release sweep's candidate set
**in waived scopes only**, and give an anchor-less row no window to wait for.

### Resolve the waiver where the duration is already resolved

The module resolves every candidate repository's effective quarantine
duration **in Rust** (`:169-217`), deliberately — the tier chain stays out of
SQL by the module's own statement (`:258-260`) — and carries the result into
one ordered statement as a `(repository_id, cutoff)` relation.

Resolve the waiver in that same pass and widen the relation to
`(repository_id, cutoff, waived)`. Add `cardinality(scan_backends) = 0 AS
waived` to the existing policy read, carry `(secs, waived)` through the maps,
and resolve as `repo_scoped.or(global).unwrap_or((default_secs, false))`.

Do **not** mirror `rescan_candidates`' `LEFT JOIN LATERAL`. Two reasons, and
not the one an earlier draft gave — "one resolution, one statement" is loose
(this path is three statements with one policy read, and `release_expired`
re-resolves policy per candidate anyway, so a straddling operator edit is a
race the module already carries):

- the duration and the waiver then come from **the same policy row by
  construction**, rather than from two reads that could disagree;
- "no resolvable policy scans" falls out of the Rust `unwrap_or`, with no SQL
  `COALESCE` to get wrong — the mistake criterion 6d exists to catch.

**Uncomputable duration stays fail-closed.** `repo_cutoff` returning `None`
skips the repository today; after the change that skip also drops a waived
repository's `scan_indeterminate` rows, which is correct — a repository whose
duration cannot be computed releases nothing. Update the `error!` text, which
currently says only "Its quarantined artifacts stay held".

### The predicate

- `quarantined` — unchanged in every respect: unconditional, the existing
  deadline test, the existing ordering, and the existing
  `quarantine_window_start IS NOT NULL` requirement in the pre-selection.
- `scan_indeterminate` — admitted only where the resolved policy is waived
  (`scan_backends` empty), with the deadline tested as
  **`COALESCE(a.quarantine_window_start, a.created_at)`** against that
  repository's cutoff.

The pre-selection becomes:

```sql
WHERE ((quarantine_status = 'quarantined' AND quarantine_window_start IS NOT NULL)
        OR quarantine_status = 'scan_indeterminate')
  AND deleted_at IS NULL
```

The pre-selection picks repositories to resolve, not rows to release, and the
ordered statement re-applies its own status and `deleted_at` tests to every
row it returns. An `A AND deleted_at IS NULL OR B` precedence slip in the
pre-selection therefore selects no soft-deleted row: it admits a repository
whose only held rows are soft-deleted into the resolution loop — one wasted
query, and a spurious `error!` when that repository's duration is
uncomputable — and changes no candidate. The parentheses that keep
soft-deleted rows out of the batch are the **ordered statement's**: a slip
there selects them and still passes the textual guard
`live_reads_exclude_deleted`, which matches on statement text. Criterion 7
exists for that slip.

Keep the module's stated shape: one query, one `LIMIT`, and the
`ORDER BY release_attempt_at ASC NULLS FIRST, quarantine_window_start ASC`
anti-starvation rule over the combined set.

### Why the deadline falls back to `created_at` rather than being skipped

A stored `NULL` anchor is **not** evidence that the artifact never entered an
observation window. `Artifact::fail_scan_indeterminate` is valid from `None`
as well as `Quarantined` and writes no anchor, so a `None`-origin row arrives
NULL — but `supersede_absent_verdict` then stamps a *derived* anchor on the
entity and on the `ArtifactQuarantined` event, and the batch commits through a
write that is column-scoped by design and does not persist that column. The
stored row stays NULL while its own stream records a window. An arm that read
NULL as "no window owed" would release such a row inside the window its
stream records.

`created_at` is the right fallback because it is what the domain itself
derives for this population, and it is conservative: `derive_for_re_entry`
seeds the anchor from `minted_at` (the artifact's `created_at`), and
`derive_quarantine_anchor` only ever moves it **earlier** — first-seen
evidence, a clamped upstream publish time and the descendant carve-out all
compose by `min`, and the one source that can move it later
(`explicit_override`, seed import) is not passed on the re-entry path. So the
fallback never releases earlier than the anchor the domain would have
computed, and under the permissive deployment this item exists for
(`quarantineDuration: 0`) it is identical to no wait at all.

This is not a new semantic. The item's earlier draft claimed deriving an
anchor from `created_at` would be one; that was wrong.

## Why the scoping is load-bearing — correctness, not only cost

Unconditionally widening the status set would be wrong, not merely wasteful,
and the reason is measured:

**It would release on a verdict older than the abstention that caused the
hold.** The fold ignores `ScanIndeterminate`, so a stream of
`ScanCompleted(0), PolicyEvaluated(Pass), ScanIndeterminate` reads as
`Clears` — and `release_expired` releases such an artifact on `ScanSucceeded`
**under a scanning policy too**. That scope is still scanning and still owes
the artifact a verdict; the abstention is the most recent thing anyone knows
about it. The waiver scoping excludes exactly that row.

**The same sentence describes the waived arm, and that is consistent.** A
`Clears` row under a waiver is also released on `ScanSucceeded`, on a verdict
older than the abstention. The discriminator is the next clause, not the
first: a scanning scope still **owes** the artifact a verdict, so acting on a
superseded one pre-empts an answer that is coming. Under a waiver no newer
verdict is obtainable, and the ladder still honours what is known in both
directions — `Clears` releases, `Holds` under `reject` and `Superseded` are
skipped. State this where the argument is made; a reader who checks the
headline against criterion 5 otherwise finds a contradiction.

Second, and smaller: sweep capacity spent on rows with no exit. Rotation
dilutes it rather than blocking anything — the `release_attempt_at ASC NULLS
FIRST` cursor is this module's explicit anti-starvation contract, so
never-attempted rows always lead. **Do not argue this item from starvation**;
it is refutable from the file being edited.

### Declare the departure

The module states in three places, and the port doc in a fourth, that
selection is by computed deadline and never by current policy. This arm is
the first place the release selection reads policy at all. That is a
deliberate departure, licensed by the correctness argument above, and it must
be stated where those sentences are — not left to contradict them.

## Two shapes that are selected and still obtain no authority

Both are accepted. Name them; do not build around them.

1. **A blocking verdict in a waived scope.** `ScanWaived` requires
   `Unobserved`, so a `scan_indeterminate` artifact whose stream carries a
   `ScanCompleted` with a blocking verdict is selected and skipped. The
   reachable route, verified: scan 1 returns `Fail` under `enforcement:
   record` while the artifact is `quarantined` and in-window (status stays
   `quarantined`); scan 2 **abstains** (`NothingAnalysable`, which has no
   "already carries a verdict" guard) and moves it to `scan_indeterminate`;
   the operator then sets **both** `enforcement: reject` and
   `scan_backends: []`. Under `record` the artifact releases instead, on
   `ScanRecorded`. Generally: the skipped set is every standing the ladder
   answers `None` for under the resolved policy — `Holds` under `reject`, and
   `Superseded`, which **is** reachable at this status: `Rejected` →
   `ReEvaluate` in-window → `Quarantined` → `FailScanIndeterminate`, with
   re-evaluation appending no new `ScanCompleted`.
2. **A parent-gated blob under `Required` provenance.**
   `cascade_provenance_clearance` is forbidden from `ScanIndeterminate` and
   the cascade skips such a constituent, so a layer blob that went
   indeterminate before its parent verified is selected every rotation,
   counted `held_parent_gated`, and never released. This is a pre-existing
   property of the cascade that the widening makes visible, and it is
   **executed**: across three sweep ticks the artifact stays
   `scan_indeterminate` with `held_parent_gated = 1`, no enqueue and no
   skip-count, while the same artifact given a `ProvenanceVerified` on its own
   stream releases. Pin it with a test — about forty lines on the existing
   helpers `seed_required_provenance_policy`, `seed_inbound_edge` and
   `seed_scan_waived_policy` — and do not fix it here. Its reachability is
   narrow: a constituent blob reaches `scan_indeterminate` only through
   `UnusableArchive`, retry exhaustion from `None`, or rows older code wrote.

Neither is closed by a stream read in candidate selection: the standing that
would decide lives in the event store and in no column, so testing it would
mean reading a candidate's stream before knowing whether it is one.

## One comment moves with the change

`release_expired`'s comment that candidates "are already past their computed
deadline" stops being true for a row whose deadline came from the `created_at`
fallback, and its two "artifact stays quarantined" log lines are wrong for a
`scan_indeterminate` candidate. The final-verify enqueue also now fires for
these rows, which is harmless — `complete_provenance` reads no window.

## Schema — additive only

The ORDER BY is served today by a partial index predicated on
`quarantine_status = 'quarantined'`, which does not contain the new rows. If
an index is needed, add a **new** `CREATE INDEX`; do not drop and do not
narrow the existing one. An index build migrates no data.

## ADR work — in this item

ADR 0007 needs a dated amendment recording decision (b). No row, authority or
predicate changes, but three of its statements stop being true:

- line 464 — a `None`-status or already-terminal artifact lands in
  `scan_indeterminate` and "in both cases the timer cannot release it";
- lines 422-427 and 443-444 (the 2026-11-07 amendment) — a non-blocking
  verdict returns the artifact to `quarantined`, "never directly to
  `released`", and "no release path changes";
- line 49 — "Terminal states (`rejected`, `scan_indeterminate`) … remain
  never selected", which has been stale for the rescan since the
  `SupersedeAbsentVerdict` amendment and is now stale for the release sweep.

## Acceptance

Selection is the half that fails today. `release_expired` already releases
every one of these artifacts when handed its id, so an outcome-level
assertion passes on unmodified code — state each criterion against the
**adapter's candidate list** unless it says otherwise.

Two fixture rules apply to criteria 1 and 2 alike, and both are load-bearing:
the fixture's repository must hold **no anchored row of either status** — no
`quarantined` row and no anchored `scan_indeterminate` one. Without that, a
change that widens the candidate query but not the pre-selection, or one that
widens the pre-selection while keeping `IS NOT NULL` across both statuses,
passes while stranding exactly the population this item exists for.

1. **The anchored waived row is selected.** `scan_indeterminate`, resolved
   policy with `scan_backends: []`, anchor set and elapsed ⇒ in the candidate
   list. Its negative is required: the same row with an **open** window is
   **not** selected. Without it an arm that drops the deadline test satisfies
   every criterion. (Seed the stream so the ladder answers `ScanWaived`, but
   do not assert "no `ScanCompleted` anywhere" at the adapter — the adapter
   cannot observe it.)
2. **The anchor-less waived row is selected when `created_at` is older than
   the window, and not before.** Both halves: `created_at + D` elapsed ⇒
   selected; `created_at + D` still in the future ⇒ **not** selected. The
   second half is what distinguishes the `COALESCE` from skipping the test
   altogether. Fails today on three predicates — the status filter, the
   pre-selection's `IS NOT NULL`, and the two `<=` tests.
3. **A scanning scope is not selected** — `scan_indeterminate` under a policy
   with a non-empty backend list, anchored or not.
4. **Resolution precedence**, enumerated rather than described, with the
   reason each case exists (these are Rust-side mistakes, not SQL ones):
   (a) repo-scoped scanning + Global waived ⇒ **not** selected — fails if the
   repo-scoped row stops shadowing the global one;
   (b) repo-scoped waived + Global scanning ⇒ selected;
   (c) **archived** repo-scoped policy + Global waived ⇒ selected — the
   release-side twin of the Part A rescan test;
   (d) no resolvable policy ⇒ **not** selected — fails if the `unwrap_or`
   default is written as waived rather than scanning.
5. **The ladder's answers for a `ScanCompleted`-bearing row are unchanged**,
   seeded **under a waived policy** — seeded under a scanning one they would
   pin the very release this item calls wrong. `Clears` ⇒
   `ScanSucceeded`/`ScanCleared`, `Holds` under `record` ⇒ `ScanRecorded`,
   `Holds` under `reject` and `Superseded` ⇒ skipped. All pass on current
   code: they are pins against a later change to the ladder, not tests of
   this one. Say so where they stand.
6. **`quarantined` selection and ordering are unchanged**, including
   `select_expired_falls_back_to_default_duration_when_no_policy_resolves`,
   which fails if the waiver test leaks onto the `quarantined` arm. Add the
   combined-set ordering test the shared `LIMIT` now needs: never-attempted
   rows of **either** status lead stamped rows of either status. Do **not**
   assert an order *among* never-attempted anchor-less rows — they tie on
   both sort keys and nothing guarantees their relative order.
7. **A soft-deleted waived row is not selected.** The module has no
   behavioural soft-delete test, and the structural guard is textual: a
   precedence slip in the ordered statement, described under *The
   predicate*, passes it.
8. **An uncomputable duration drops the repository's new rows too**, and the
   `error!` text says so.
9. **A domain test pins the timer release from `ScanIndeterminate`.** Today
   `hort-domain` asserts only the curator's release from that state and one
   denial, and the comment at `artifact.rs:5703-5707` reads the curator's as
   "the only one". This item makes the timer cell load-bearing; a later
   narrowing of the timer arm to `Quarantined` would currently fail nothing in
   the domain crate. A test, and that comment corrected — no production
   change.
10. **The parent-gated stuck shape is pinned** (see above).
11. **The Part A diagnostic test is rewritten from an open question to the
    decision.** Only `select_stranded_resolves_global_waiver_after_repo_policy_archived`
    carries one; its assertion stays, and the sentence that becomes false is
    "`select_stranded` is that artifact's only automatic re-ask"
    (`tests/rescan_candidates.rs:1405-1407`). The sibling test pins a cast
    error and has nothing for (b) to decide — leave it.

## Not in acceptance: plan shape

Do not assert which index the planner chooses. That is a cost question and
belongs on a production-shaped corpus. Part B of this same issue burned the
lesson twice: an "index-served" assertion that was an unsound conjunction of
two independent substring checks over one plan text, and then — once tightened
— an assertion that could not fail for its own reason, because over a few
hundred seeded rows every access path costs about the same and the planner's
choice is noise. Assert **which rows** reach the batch, and in what order.
