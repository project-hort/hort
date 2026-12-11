# 529 — The fold reads the corruption axis, and the repair asks what is in force

**Issue:** #496 (one item; the issue's two forms are R1 and R2 below, plus
**R2a**, a pre-existing defect on `develop` that R2 cannot be written without
closing — measured, see R2a — and **R4**, the operator how-to this change
falsifies)
**Governing decisions:** this item **amends one** — ADR 0007's statement of
what the condemnation fold holds — and that amendment is R3, written as its own
step rather than as a side effect of R1. The project owner has chosen the axis:
**corruption only, not provenance.** Do not widen it to `ProvenanceRejected`;
the reason is in the issue and belongs in the ADR text R3 writes.

Otherwise standing and unchanged: ADR 0039's 2026-09-12 amendment (D6, the
companion rejection and the illegal state the repair exists for), ADR 0003's
read-verification amendment (corrupt bytes fail the read path regardless of
status), ADR 0025 (a caller-reachable state precondition is a 409).

**Read first** (line numbers against `develop` at `3406542e6`, which this
branch is based on). They were measured at `293ad3f4` and hold unchanged here:
every file this list cites is byte-identical between the two — the only merge
in between, #494, touched the notifier and the composition root and none of
them. On the branch's *previous* base they were all three lines out, which is
why this says which trunk it means:

- `crates/hort-domain/src/entities/condemnations.rs` **whole** — the fold,
  `observe`, `release`, `is_re_judgeable`, `check_release`,
  `check_re_judgement`. R1 is one arm in `observe`.
- `crates/hort-domain/src/entities/artifact.rs:1451-1500` —
  `tombstone_from_corruption`, the **only** producer of `ArtifactCorrupted` in
  the workspace (measured: one emit site, `:1492`). Its only target is
  `Rejected`.
- `artifact.rs:751-825` — `TerminalRejectionRecord` and
  `has_terminal_rejection_event`, including the rationale for the
  `CorruptionTombstone` variant that R2 makes redundant **for the repair** and
  not for the guard.
- `artifact.rs:2383-2446` — `repair_provenance_misrejection`'s guard: the
  source-state check, the three `TerminalRejectionRecord` arms, and the two
  provenance-evidence arms that stay exactly as they are.
- `docs/adr/0007-fail-closed-quarantine-release-predicate.md:601-611` — the
  boundary sentence R3 narrows.

## R1 — `ArtifactCorrupted` is a condemnation on the corruption axis

`CondemnationsInForce::observe` gains one arm: an `ArtifactCorrupted` puts
`RejectionReason::Corruption` in force.

**Why this is safe by census, and say so at the site.** The census is of
**production transition emitters**, found by searching every constructor of
the variant and following each append path: exactly one,
`tombstone_from_corruption` (`artifact.rs:1492`, guard and assignment at
`:1456-1468`), whose only target is `Rejected`, reached from the CAS-mismatch
arm of the scrub (`cas_scrub_use_case.rs:698-745`). So every
`ArtifactCorrupted` a production path put on a stream marks an artifact that
transition condemned, and the fold reconstructs a condemnation that was
really taken rather than inventing one.

State it that precisely, because "exactly one producer in the workspace" is
literally false and would not survive the next reader's grep: test fixtures
construct the variant directly (for example
`hort-domain/src/retention/held_state_entry.rs`,
`hort-domain/tests/rejected_requires_terminal_event.rs`), and
`DomainEvent` is deserializable, so a persisted legacy event is replayed into
the fold without passing through any constructor. The safety claim is about
**persisted production tombstones**, and it is a census rather than a
type-level guarantee — a future direct append would need a new one. The fold
must therefore not infer the companion from what the current producer writes.

(This is the asymmetry the issue decides on, and it is not about a disproof:
a legacy `ProvenanceRejected` can record an **unsigned, point-in-time**
finding whose terminal effect depended on the historical mode and window, so
reconstructing that variant could condemn an artifact that was legitimately
only held. A *positive* provenance disproof was terminal then and is terminal
now — `complete_provenance` makes it terminal on every shape and immediately,
even mid-window (`artifact.rs:1841-1846`).)

**One tombstone is one condemnation.** A tombstone written since D6 carries
`ArtifactCorrupted` **and** `ArtifactRejected{Corruption}` in one append, so a
naive push would hold the same axis twice. Push the axis **idempotently** — if
`Corruption` is already in force, the second event adds nothing — and state why
at the site: the two events are one fact recorded twice, not two
condemnations. `in_force_kinds()` and `unwaivable_kinds()` already deduplicate
by wire kind, so the refusal *messages* are unaffected either way; what the
idempotent push protects is `in_force()` itself, which the property suite and
every future reader see.

**Nothing lifts it, and that is already true.** `is_curator_overridable` and
`is_scan_clearable` both refuse `Corruption`, so a waive does not reach it and
a re-judgement does not clear it. R1 adds no new lift and must not: a legacy
tombstone becomes permanently unwaivable, which is the whole point.

**What changes, observably, for a legacy tombstone** (`ArtifactCorrupted`, no
companion, row `Rejected`):

- a curator's waive is refused by `check_release`'s **rule 1** naming the
  corruption axis, where today rule 2 answers "a rejection with no recorded
  reason". Both refuse; the new message is the true one, and it tells the
  curator which axis;
- `check_re_judgement` refuses it as not scan-clearable, where today it
  refuses it for an empty set. Same answer, better reason;
- #491's `Condemned` row expectation is **satisfied** — something is in force —
  so the **pairing** now succeeds where it previously refused on every pass,
  and the `policy-reevaluation` job stops accumulating a skipped-row failure.
  That is the second consequence the issue names, and it closes here rather
  than needing its own work. Be exact about what pairing buys: the row is
  **not** re-judged. `derive_rejected_outcome` returns `Ineligible` on
  `check_re_judgement` *before* it reads any scan verdict
  (`rejected_reevaluation.rs:111-116`), and the loosen walk labels it
  `LoosenRow::HeldCrossAxis` (`policy_use_case.rs:2479-2492`) — the same arm a
  current tombstone already takes. No scan is judged and nothing is released.
- **One retrospective change to name, because it is a real difference in a
  fold answer:** an `ArtifactReEvaluated` that an older fold could count as a
  re-judgement over a legacy corruption stream is now refused by the fold, so
  `StreamEvidence` can answer `Superseded` where it previously answered
  `ReJudged` (`scan_history.rs:377-405,550-560`). Release stays fail-closed
  either way — `ArtifactCorrupted` does not itself set
  `DecidedSince::Rejection` (`:396-400`) — but the answer changes, and a
  consequence list that omits it is incomplete.

## R2 — the repair asks what is in force, not what was ever recorded

`repair_provenance_misrejection` takes the fold as a mandatory parameter — the
shape `release` and `re_evaluate` already use — and its rejection-axis conjunct
becomes **"nothing is in force"** instead of `TerminalRejectionRecord::Absent`.

**The domain guard alone reaches none of the new population, and this is the
half the item previously missed.** The application preflight decides first and
independently: `provenance_misrejection_repair.rs:425-434` computes
`TerminalRejectionRecord::from_events` over the whole stream and returns
`Ok(false)` for **every** stream that ever carried an `ArtifactRejected` —
before the dry-run probe at `:460` and before the real commit at `:475`, both
of which it also feeds that same value. A lifted rejection still has the
event in its history, so it never reaches the domain at all. So R2 is two
changes, not one: the preflight asks `paired.condemnations()?.any_in_force()`
from the **same** observation the pairing already took, and that fold is what
both domain calls receive. Without the application change no new row is
repaired, and a domain-only test cannot detect it.

The three populations it must then answer, each with a test:

| Stream | Today | After |
|---|---|---|
| A live `ArtifactRejected` | refused (`Present`) | refused — it is in force |
| `ArtifactCorrupted`, no companion | refused (`CorruptionTombstone`, a variant that exists only for this) | refused — R1 puts corruption in force |
| An **earlier** rejection that a competent authority has since lifted | refused as `Present`, with a reason that is false for this row | **judged** on its three conjuncts |

The third row is the half the issue calls the wrong question: the recorded
verdict was lifted, so "the rejection is a real recorded verdict" does not
describe it. It stays narrow because the provenance-evidence conjunct
(`Contradicted` / `NeverTerminal`) still has to hold, so a row with **no**
provenance verdict is refused by its own arm.

### R2a — a pre-existing hole this item must close, measured

**A companion-less positive disproof is repairable today, and the release
sweep can then release it.** This is a defect on `develop`, not one R2
introduces, and it was measured rather than argued: on `293ad3f4`, adding a
single `verified(id, 1)` to the fixture of
`leaves_a_historical_disproof_with_no_companion_untouched`
(`provenance_misrejection_repair_tests.rs:1369-1403`) makes that guard fail on
its own message — *"UntrustedIdentity is a positive disproof and must stay
terminal"*. The run was a scratch worktree off `develop`, one test, 0 passed /
1 failed.

The chain, each link at source:

1. a pre-D6 positive disproof carries its `ProvenanceRejected` **alone** (ADR
   0039 D6), so `TerminalRejectionRecord::from_events` — which tests only
   `ArtifactRejected` and `ArtifactCorrupted` (`artifact.rs:810-825`) —
   answers `Absent` and conjunct 2 passes **today**;
2. `provenance_rejection_evidence` returns `Contradicted` **first**, on a
   `ProvenanceVerified` found **anywhere** on the stream in any order
   (`provenance_misrejection_repair.rs:261-264`;
   `release_clearance.rs:124-133`), so conjunct 3 passes before the
   `Disproved` arm is ever reached;
3. the repair returns the row to `Quarantined` on its original anchor, and the
   sweep reads that same verification as `Cleared` under `Required`, so scan
   and curation are all that stand between it and release
   (`quarantine_use_case.rs:2435-2442,2594-2624`).

The code documents the invariant it fails to hold: the `Disproved` arm's own
rustdoc calls itself *"the only thing standing between a historical
forged-signature rejection and the release sweep"* (`artifact.rs:917-925`), and
`:2310-2323` names both `Disproved` and `NoVerdict` load-bearing for exactly
that reason. `Contradicted` is tested before either.

**So R2 carries a fourth requirement: a positive disproof with no
`ArtifactRejected` companion of its own is refused, whatever verification the
stream carries.** The ordering in `provenance_rejection_evidence` is what
defeats this today — a disproof has to be looked for before a verification can
answer `Contradicted`, or the unpaired case excluded some other way. The item
does not prescribe the site, only that the refusal holds and that the computed
fact travels through the application preflight **and** both the dry-run and
commit domain calls, whichever layer derives it.

**"Companion" is per disproof, and that is the whole of the requirement.** A
stream-wide *"is there an `ArtifactRejected{Provenance}` anywhere?"* test is
the shortcut an implementer will otherwise write, and it is wrong: a curator
waive empties the fold, so a stream with one **paired, waived** disproof and a
later **unpaired** one has an empty fold and a historical provenance
rejection — and the shortcut admits it while the second disproof is unpaired
and was never lifted. **One companion may not cover two disproofs.**

Pairing cannot be by reference: neither payload carries a companion id
(`events/artifact_events.rs:1161-1166`). What the producer writes is
`ProvenanceRejected` immediately followed by `ArtifactRejected{Provenance}` in
one returned batch (`artifact.rs:1936-1961`), and the two observable
consequences of that on the read path are **adjacency in `stream_position`**
and an **equal `correlation_id`** (`events/mod.rs:866-867`,
`ports/event_store.rs:53-71`).

**The rule is those two observations, and it is not a proof of one append —
say so where it is implemented.** The store exposes no append boundary to a
reader: `correlation_id` is documented as linking related events *across*
streams, and `AppendEvents` carries one batch-level id with no
unique-per-append constraint, which the Postgres adapter writes verbatim onto
every event of the batch. So two separate adjacent appends that happened to
carry the same id are indistinguishable from one. The rule is therefore:

- **both halves are required** — adjacent positions **and** an equal
  correlation id;
- **either one failing means unpaired, and unpaired means refused.** That is
  the fail-closed direction: classifying a disproof as *paired* is what lets
  the repair act, so ambiguity must never resolve to paired. A false refusal
  costs an operator a repairable artifact and is visible; a false pairing
  lets the repair touch a stream it must not.
- **Adjacency alone is not sufficient** and may not be substituted for the
  pair of observations. An adjacent `ArtifactRejected{Provenance}` from a
  *different* append is exactly the shape the correlation half exists to
  exclude.
- An `ArtifactRejected` on another axis never satisfies the requirement,
  whatever its position.

**The rule is an accepted heuristic, and the item says so rather than
claiming a guarantee.** It is *not* backed by a port contract. The port
requires the correlation id to be **server-generated** rather than client
supplied (`ports/event_store.rs:53-71`) — that is about provenance, not about
one mint per append — and a measured production writer reuses one
server-generated id across several appends: bulk curation mints it once per
call and writes it into each per-artifact batch
(`curation_use_case.rs:1698-1707`, `:1892-1909`, `:2707-2714,2789-2805`).
Reading that security note as a per-append uniqueness rule is the same error
as calling the two observations a *same-append* test, one level down, and an
implementation must not repeat it at the refusal site.

**What the shape that defeats it requires, measured.** Two *adjacent* appends
on *one* stream sharing a correlation id, the first **ending** in an unpaired
`ProvenanceRejected` and the second **beginning** with an
`ArtifactRejected{Provenance}`. Both halves are beyond what any live writer
can produce:

- **No production path writes an unpaired disproof.** The one production
  `ProvenanceRejected` construction returns its companion in the same batch
  (the census above), so the first half can only come from stored pre-D6
  history.
- **No production path writes a lone provenance rejection either.**
  `RejectionReason::Provenance` has exactly **one** production construction in
  the workspace, and it is that companion (`artifact.rs:1954`). The entity's
  five other `ArtifactRejected` constructions carry `Scanner` (`:1199`),
  `CurationRetroactive` (`:1231`), `ScanPolicyRetroactive` (`:1334`),
  `Curator` (`:1404`) and `Corruption` (`:1502`); `held_state_entry.rs:206`
  synthesises a classification placeholder with `Uuid::nil()` and an empty
  reason and appends nothing. So the second half, too, can only come from
  stored history. Measured on `3406542e`.
- **And the one reuse pattern that exists cannot assemble it.** Bulk
  curation's loop writes one batch per *artifact* stream, so its shared id is
  spread across different streams and never produces two adjacent appends on
  one.

So the heuristic fails only on a stream whose stored history already contains
**two** independent anomalies — an unpaired disproof and a lone provenance
rejection — adjacent and sharing an id. That is the accepted risk, and it is a
census rather than a guarantee: a future writer that emits a bare
`ArtifactRejected{Provenance}` would widen it, which is why the implementation
states the dependency where it refuses.

**What acceptance buys, and what the alternative actually costs.** A false
pairing lets the repair move the artifact `Rejected → Quarantined`, after which
the ordinary live gates can release it — that is why the rule resolves
ambiguity to *unpaired*.

The alternative is a blanket refusal of every stream carrying a positive
disproof, since nothing on the read path can prove a pairing. **What that
costs is case 4, not the repair.** An earlier draft of this paragraph said it
would refuse "the entire population the repair exists for" and leave the
instrument useless; that is false, and this item says otherwise a few sections
below: a stream with **no** positive disproof stays eligible through R2's
existing evidence arm (`Unsigned`, or a verification). So a blanket rule keeps
the repair working for those streams and discards only the authorized,
waived-and-verified positive-disproof case — a narrower loss than claimed, and
the honest trade to record before accepting the residual.

The residual is accepted on that basis, not on the alternative being unusable:
it needs two independent historical anomalies, adjacent and sharing a
server-generated id, on one stream, and no measured production path can write
either half.

**The rule rests on a census, not on that one reading.**
`ProvenanceRejected` is constructed in exactly **one** production location in
the workspace — the `ProvenanceOutcome::Rejected` arm at
`artifact.rs:1936-1961` — and it returns the companion immediately after, in
the same `Ok(vec![…])`, with the arm's own comment saying why (*"the typed
attribution rides the `ArtifactRejected` companion below, which is where every
caller re-derives a rejection reason from"*). The four other constructions are
inside `#[cfg(test)]` modules: `artifact.rs:7069`,
`quarantine_use_case.rs:12444`, `domain_event.rs:1079` and
`held_state_entry.rs:435`, against module gates at `artifact.rs:2694`,
`quarantine_use_case.rs:3133`, `domain_event.rs:890` and
`held_state_entry.rs:339` — **and three more that a first pass of this census
missed**: `provenance_misrejection_repair_tests.rs:146` and `:163`, and
`provenance_orchestration_tests.rs:2238`, behind the module gates at
`provenance_misrejection_repair.rs:526-528` and
`provenance_orchestration.rs:1925-1927`. Seven test constructions, one
production construction. Measured on `293ad3f4`; the incomplete enumeration is
recorded because a census a reader cannot re-derive is worth nothing, and the
conclusion — one production emitter — is unchanged by it. And the same caveat
this item already states for `ArtifactCorrupted` applies here verbatim:
`DomainEvent` is deserializable, so a legacy persisted `ProvenanceRejected` is
replayed into the read path **without passing through any constructor**. The
census bounds what a live path can write; it says nothing about what a pre-D6
stream already holds, which is exactly the population the refusal is about.
Two things follow, and both belong in the implementation:

- **An unpaired positive disproof is stored history, not something a live path
  writes.** Every disproof this producer writes is paired, so the refusal is
  about pre-D6 streams and no producer has to change to satisfy it. That is
  also why the hole stayed invisible: nothing a test could provoke through the
  entity produces the shape.
- **The adjacency is already pinned — what is missing is the stated
  dependency.** An earlier pass of this item claimed nothing held it; that was
  a census of *producers* mistaken for a census of *tests over the producer*,
  and it is wrong.
  `artifact.rs`'s `complete_provenance_rejected_drives_status_to_rejected_and_appends_both_events`
  asserts, for all six reject reasons, that the returned batch is `events[0]`
  `ProvenanceRejected` and `events[1]` `ArtifactRejected` with
  `RejectionReason::Provenance` (`artifact.rs:5023-5075`), and the
  orchestration test asserts one committed batch with those two events in that
  order (`provenance_orchestration_tests.rs:1363-1386`). So the shape is held
  behaviourally at the one site that writes it. What neither test says is that
  a *reader* now depends on the order: an editor who inserted a third event
  between the two would make both tests fail without learning what else
  breaks. So the requirement is not a new guard and certainly not a source
  scan — it is to **extend or rename those two tests so the dependency is
  named at the assertion**, in the repair's terms.

**With that, four cases partition the streams that contain a positive
disproof** — a stream with none is outside this set by design and is answered
by R2's pre-existing evidence arm (`Unsigned` or a verification can qualify;
no verdict cannot). The priority is explicit, because several of these can be
true of one stream at once:

1. **any rejection still in force** — refused by the fold;
2. **any positive disproof unpaired** — refused, whatever else the stream
   carries, and this test outranks 3 and 4 (R2a; the hole above);
3. every positive disproof paired, **no verification** — refused by the
   evidence arm as `Disproved`;
4. every positive disproof paired and its rejection lifted by a **curator
   waive**, with a verification — admitted. The waive already carried
   authority on the provenance axis, and the repaired row still faces the live
   scan, curation and provenance gates.

The mixed shapes, so the priority is not re-derived per reader: several
disproofs all paired and waived with a verification are case 4; any one of
them unpaired makes the whole stream case 2. A paired disproof waived and then
a second unpaired disproof is case 2 — the earlier waive does not lift the
later disproof. A paired disproof whose rejection a **scan re-judgement**
touched is still case 1, because a re-judgement cannot clear a provenance
reason. An `Unsigned` rejection alongside a positive disproof changes nothing:
it cannot make a positive reason `NeverTerminal`, since any positive reason
already wins over `Unsigned` in the evidence scan
(`provenance_misrejection_repair.rs:265-280`).

An empty fold is therefore **not** evidence that a rejection was lifted — for
an unpaired disproof nothing was ever in the fold to lift, and for a stream
with two disproofs it can mean one was lifted and the other never recorded.
Conflating "nothing in force" with "lifted" is what produced both the hole and
the wrong sentence an earlier draft of this item carried.

**Where the refusal becomes visible, stated honestly.** The bulk path reports
a non-matching artifact as a silent `Ok(false)` — *"deliberately not logged per
row"* (`provenance_misrejection_repair.rs:370-374`) — because every genuinely
rejected artifact takes that branch. So R2a does **not** get an operator-facing
reason on the report: the refusal is a log line at the refusal site naming the
unpaired disproof, and the answer an operator reads off a narrowed dry run is
the artifact's **absence from `affected`**. Giving a single-artifact request a
reason would be a change to the report API, and this item deliberately does
not take it — R4's text must not promise a reason the surface does not
return.

Say it explicitly, because the implementer will otherwise read the current
rustdoc and "fix" the admitted case back: `artifact.rs:889-895` argues that a
stream carrying both a verification and a disproof "is refused one conjunct
earlier anyway (a disproof writes the `ArtifactRejected` companion, so its
`TerminalRejectionRecord` is `Present`)". That argument is **exactly** the
conjunct R2 replaces — and for a pre-D6 disproof it was never true, which is
the hole. It is a B4 search hit whose disposition is the four-case statement
above, together with `:917-925` and `:2310-2323`, whose claim that the
`Disproved` arm protects this population has to become the claim that the
companion-less refusal does. Do not rewrite any of the three mechanically to
"nothing in force".

**Two boundaries that must not move:**

- `has_terminal_rejection_event` stays **exactly** "is there an
  `ArtifactRejected`". The structural D6 guard asks that predicate, and it is
  about the event vocabulary rather than about what is in force. Only the
  repair's *use* of it changes.
- **`TerminalRejectionRecord` goes, and so does its classifier.** This is
  decided here rather than left to the implementation, because "say whether it
  goes or stays" is the implementer re-taking a decision. Once the preflight
  and the domain guard both read the fold, the enum has no production reader
  at all: `from_events` has exactly one production call site, the preflight at
  `provenance_misrejection_repair.rs:431`, and the enum's only other
  production use is the parameter of `repair_provenance_misrejection`
  (`artifact.rs:2379,2397,2405,2415`). Remove both and move the
  historical-corruption rationale to R1's fold arm and the repair tests.

  **The cleanup obligation is an identifier search, not a list of sites.** Run
  `rg -n TerminalRejectionRecord crates docs` and resolve **every** hit:
  production code, inline `#[cfg(test)]` and integration tests, rustdoc and
  intra-doc links, emitted log text, and the transition table's
  `required_triggers` data. Replace each obsolete predicate statement with
  "nothing in force", and leave `has_terminal_rejection_event`'s D6 meaning
  exactly as it is. An earlier draft of this item named five regions and was
  wrong — in `artifact.rs` alone the identifier occurs ~41 times, 26 of them
  inside the test modules — so treat any enumeration here as a starting set
  and the search as the criterion. Historical backlog records are not
  rewritten.

  Four traps that enumeration missed, named so they are not rediscovered:
  - **The compiled test callers** (`artifact.rs:3231-3240` and through
    `:7010-7494`) break `cargo test --workspace` if the enum goes without
    them. Classifier-only assertions become fold assertions; repair calls take
    the new mandatory fold value.
  - **An emitted statement that becomes false.** The success `info!` at
    `provenance_misrejection_repair.rs:513-520` says the repaired row was
    "Rejected with no ArtifactRejected on the stream". That is exactly the row
    R2 newly admits. Replace it with the predicate the code now applies —
    *"Rejected with no condemnation in force on its paired stream, and
    provenance evidence satisfying the repair"* — and **not** with a
    description of the live axis set: on success that set is always empty, so
    naming it says nothing and invites the reader to infer that no rejection
    was ever recorded.
  - **Two hits whose disposition is decided here, not mechanically.**
    `artifact.rs:889-895` carries the obsolete safety argument for a
    verification-plus-disproof stream (see R2's three-way statement) — rewriting
    it to "nothing in force" would replace one false claim with another.
    `held_state_entry.rs:105-112` should **keep** the historical fact that such
    a tombstone carries no companion and only replace its link: "nothing in
    force" is false for that tombstone after R1.
  - **The queue-filter explanation** at `:326-330`, which reasons from the old
    predicate and has to be re-checked against the new population.
  - **`has_terminal_rejection_event`'s own rustdoc** (`artifact.rs:831-840`),
    which names the removed classifier as its second consumer; after this it
    has one consumer, the D6 guard.

  `docs/adr/0039`'s statement that the *type* survives because old tombstones
  must stay unrepairable (`:20-34`) is replaced by the fold-based reason. That
  is a reference correction to a sentence describing shipped state this unit
  changes — it asserts no new decision, and it is not the ADR 0007 rewrite in
  R3.

**And one consequence to check, because #492 reasoned on the old shape:** a
repaired row leaves with nothing in force and `Quarantined`, so the timer can
release it. #492's analysis relied on the repair's population having no
`ArtifactRejected` at all for exactly that reason. Under R2 a row whose
rejections were lifted also becomes repairable, and the timer's treatment of
it is **conditional on the live gates, not an unconditional release** — say
so rather than implying otherwise. A repaired row leaves `Quarantined` with
its original anchor and no rejection reason (`artifact.rs:2444-2450`), and the
repair's own `ArtifactReEvaluated` carries a `ProvenanceMisrejectionRepair`
trigger that the fold does not count as a scan re-judgement
(`condemnations.rs:126-134`) — there was nothing in force to lift. The sweep
then reads that same empty fold and applies its independent scan and
provenance gates (`quarantine_use_case.rs:2435-2442,2594-2624`):
`Contradicted` evidence yields `Cleared` and may release if the other gates
pass, while `NeverTerminal` under `Required` stays `Pending` and held. Pin
both outcomes, not just the releasing one.

## R3 — ADR 0007's boundary sentence, narrowed with its reason

`docs/adr/0007-fail-closed-quarantine-release-predicate.md:601-611` currently
says the fold reads condemnations "from `ArtifactRejected` events and from
nothing else", and names the legacy `ArtifactCorrupted`-or-`ProvenanceRejected`
stream as outside what it can hold. After R1 that is false for corruption and
still true for provenance.

Rewrite it to say what ships **and why the two axes differ**, in these terms,
because the obvious phrasing is false: corruption is a measured fact about the
bytes, with one production transition emitter and a terminal effect that never
depended on configuration; whereas a legacy `ProvenanceRejected` can record an
**unsigned, point-in-time** finding whose terminal effect depended on the
historical mode and window, so the event alone cannot establish that a
terminal condemnation occurred — and reconstructing the variant could condemn
an artifact that was legitimately only held. **A positive provenance disproof
remains terminal** and must not be described as mode- or window-dependent:
`complete_provenance` terminalises it on every shape, immediately, even
mid-window (`artifact.rs:1841-1846`), and ADR 0039 D1 is explicit that the
*unsigned* finding is the time-dependent one. The present text at
`scan_history.rs:515-524` and `condemnations.rs:28-37` carries the same
boundary and changes with it.
Keep the paragraph's existing statement that a `rejected` status with nothing
on the rejection axis at all puts nothing in force and is held as incoherent.

Do not restate a decision that was not taken, and do not describe R2 as an ADR
0039 change: the repair's conjunct is the application of this fold, not a new
provenance decision.

## R4 — the operator how-to stops directing the wrong action

`docs/architecture/how-to/recover-stranded-artifacts.md` is the page an
operator follows for exactly this population, and this item falsifies it in
two sections. It is corrected **here**, because the item itself cites it as
what already covers the operator — and a how-to that survives a change by
describing the behaviour the change removed is worse than no page.

- **§5's eligibility predicate** (`:498-506`) states the repair's second
  conjunct as "its stream records **no terminal condemnation** — no
  `ArtifactRejected` … and no `ArtifactCorrupted`". After R2 that is the wrong
  question: eligibility is **nothing in force**, which admits a row whose
  earlier `ArtifactRejected` a competent authority has since lifted, and still
  refuses a live rejection and a corruption tombstone.
- **§5's diagnostic** (`:454-461`) says a row with a non-null
  `rejection_reason_kind` is a real rejection and "is not part of this
  population". Two corrections, and the first needs the field's provenance
  stated: `rejection_reason_kind` is projected from the artifact's **latest
  `ArtifactRejected` event** (`curation_queue_repository.rs:297-346`), so it is
  a *historical discriminator* — not the row's own column and not a live-axis
  verdict. A non-null kind can therefore describe a rejection that was since
  lifted, and must no longer preclude the narrowed dry run, which is what
  decides eligibility. Second, `?reason=provenance` is described as "the
  opposite group — artifacts a positive disproof rejected … terminal by design
  and stay that way"; it selects the latest *recorded* provenance rejection,
  which may also have been lifted, so it does not identify a uniformly
  terminal group. The command comment at `:447-448` ("null — no
  `ArtifactRejected` behind the status") stays true for well-formed streams
  and is not to be erased.
- **§5's "what it leaves alone"** (`:517-525`) states that a positive disproof
  refuses "whether or not it carries the `ArtifactRejected` companion".
  Replace it with R2's **four** cases, carrying the **per-disproof** rule: the
  row is left alone if **any** positive disproof lacks a companion of its own,
  even when another disproof on the same stream was paired and waived. That
  sentence is the only one on the page currently *right about the intent and
  wrong about the code* (R2a), so the replacement must not read as a
  relaxation. The one case that becomes repairable is a stream whose every
  positive disproof is paired and whose provenance rejection a curator waive
  lifted, with a verification present — and it is eligible for the **dry run**,
  subject to the live gates, not repaired as a matter of course.
- **§7's "a `rejected` row with nothing in force"** (`:730-756`) files a
  legacy corruption tombstone under that heading. R1 reverses that: corruption
  **is** in force, the waive is refused naming it, and the replacement must
  also say what else changes for that row — it now **pairs** successfully
  (`RowExpectation::Condemned` is satisfied) and is held as `HeldCrossAxis`,
  so it stops recurring among the `policy-reevaluation` pass's skipped ids
  (`mod.rs:931-961`; `policy_use_case.rs:2331-2360,2473-2492`). Moving it also
  makes `:762-763`'s "the same no-remedy class as the tombstone above" dangle —
  correct that reference rather than leaving it pointing at a row that left.
- **§7's diagnostic query** (`:735-741`) counts `ArtifactRejected` and
  `ArtifactCorrupted` event types, and the section reads "nothing in force" and
  "every rejection was lifted" off those counts. It cannot establish either:
  the fold also consumes `ArtifactReleased` and eligible `ArtifactReEvaluated`
  **in stream order** (`condemnations.rs:115-149`), so what is in force is a
  replay, not a count. Keep the query as an **event inventory** and say what it
  cannot answer.
- **§7's routing of the `ArtifactRejected`-present row** (`:764-771`) sends it
  to projection diagnosis. It may now be a §5 dry-run candidate instead —
  **conditionally**: when its fold has nothing in force, its provenance
  evidence qualifies, and **every** positive disproof on the stream has a
  companion of its own (R2a). State all three; an unconditional re-route would
  be the opposite error, and stating the third loosely — "no companion-less
  disproof" read stream-wide — would point an operator at the hole. The dry
  run's answer is the artifact's presence or absence in `affected`; it returns
  no reason, so the text must not promise one.
- **§7's provenance-interaction sentence** (`:781-787`) says a later
  disproving verification over a corruption tombstone leaves "only a
  curator-waivable reason". After R1 a later disproof appends its own rejection
  and **never** makes corruption waivable, and it does not move the tombstone
  out of the no-remedy class. Say that directly.

What does **not** change, and this is a **non-exhaustive** list of keeps
rather than the complete one: a corruption tombstone is still unrepairable and
its artifact stays condemned; a re-scrub still cannot tombstone from
`Rejected`; a curator block still records `already_rejected`; a waive still
cannot lift corruption; the absence of a held-state entry still denies
retention; and OCI manifest deletion remains available where it applies.
Relocate that corruption note with §7's reorganisation and change only its
*reason* — the repair refuses the tombstone because corruption is **in force**,
not because §5's predicate names the event.

R4 is a documentation correction and adds no operator capability of its own.
**R2 does widen the repair's eligible population**, and the guide has to
describe that — the two statements are not in tension, and R4 must not read as
if nothing an operator can do has changed.

## Acceptance

Each criterion names the fixture that makes it fail when its mechanism is
absent, because several of the obvious shapes pass vacuously.

- The production chain from #492's own fixture, extended at
  `curation_use_case.rs:3874-3907`: a **legacy** tombstone (`ArtifactCorrupted`
  alone), a waivable rejection landing over it, and the single waive
  **refused** — rule 1 naming the corruption axis, not the later reason.
  **Fails today.** Pin the bulk preflight and apply as well
  (`OutOfReach`), since R1 states a bulk consequence.
- A tombstone written since D6 (both events) behaves exactly as it does now
  and holds the corruption axis **once** — asserted on `in_force()`, not only
  on the rendered message. On its own this one passes when R1 is absent
  entirely, so it is evidence only paired with the bullet above.
- A re-judgement over a legacy tombstone is refused **naming
  corruption / not scan-clearable**. A bare `is_err` assertion passes today
  and proves nothing.
- The three repair populations in R2's table, each pinned **at the application
  level** — only the lifted-rejection row fails without R2, and only an
  app-level fixture can detect the preflight blocker. That fixture reaches
  `repair_one`, exercises **both** the dry run and the commit, and asserts the
  resulting status and event pair.
- The timer criterion starts from the newly admitted lifted-rejection fixture
  — an old fixture with no `ArtifactRejected` at all passes without R2 — and
  pins **both** outcomes: a genuine release under live scan and provenance
  clearance, and `Pending` under `Required` staying held.
- `has_terminal_rejection_event`'s own tests are unchanged and the D6
  structural guard stays green without editing — including its negative
  corruption-only fixture, which must keep refusing. Both are regression
  evidence only: they pass without R1 and R2.
- The property suite's census assertion still holds, but it never seeds a
  legacy tombstone, so it cannot establish R1's legacy effect: add a
  **directed** legacy sequence for that and keep the random walk as a
  regression check.
- The `TerminalRejectionRecord` removal leaves the workspace building **and**
  `rg -n TerminalRejectionRecord crates docs` returning **zero** hits. Zero,
  not "only intended ones": after the removal and the ADR 0039 correction
  there is no intended occurrence left in either tree. A green
  `cargo test --workspace` alone is not the criterion — it passes with an
  unused enum definition and stale prose still in place.
- **R4's behavioural claims are checked against fixtures; its prose is
  checked by review, and the list says which is which.** Promising that every
  replacement sentence is fixture-exercised would be false, and a criterion
  that overstates its own reach is the same defect as the page it corrects.
  - Covered by fixtures this list already requires: §5's eligibility predicate
    (the three app-level repair populations), §7's later-provenance/waive
    sentence (the directed legacy-corruption-then-waivable-rejection fixture),
    and the `ArtifactRejected`-present row's dry-run route (the
    lifted-rejection `repair_one` fixture, provided it really exercises the
    narrowed dry run and the commit).
  - **R2a's refusal, which no fixture covers today.** Extend
    `leaves_a_historical_disproof_with_no_companion_untouched` with a
    `ProvenanceVerified` **before** the disproof and a second case with one
    **after** it: both must stay refused. That test as it stands fails the
    moment the verification is added, which is the proof the hole is real, so
    it is also the regression that must go green.
  - **The pairing rule needs its own fixtures, and each must name the
    defective implementation it kills.** The two fixtures above do not reach
    the rule: both stay green under a stream-wide *"some
    `ArtifactRejected{Provenance}` exists"* shortcut, which is what R2a
    forbids. A fixture only discriminates if the *other* three cases would
    admit the stream — otherwise case 1 (a live provenance condemnation) or
    case 3 (no verification) refuses it anyway and the fixture proves nothing
    about pairing. So all three carry a **curator waive** (emptying the fold,
    so case 1 does not fire) **and** a verification (so case 3 does not fire):
    - **(a)** a paired positive disproof, a curator waive, then a second
      **unpaired** positive disproof, plus a verification. Dry run **and**
      commit refuse, although the fold is empty and a provenance rejection
      exists in the history. *Kills:* a checker that, once a **paired**
      disproof has been curator-waived, treats every later positive disproof
      as already covered — it catches (b)'s second pre-waive disproof and the
      single unpaired disproof in (c), (d) and the impostor, so this fixture
      is its only discriminator. (**Not** the stream-wide "some
      `ArtifactRejected{Provenance}` exists" shortcut, which an earlier draft
      named here: the different-id impostor kills that one too, so it is not
      unique to (a).)
    - **(b)** two positive disproofs with only **one** purported companion
      (paired to the first), **both disproofs placed before the curator
      waive**, plus a verification. Refused, because one companion cannot
      cover two. *Kills:* a checker that validates only the **first positive
      disproof in each waiver interval** — it catches (a)'s disproof in the
      later interval and the single unpaired disproof in (c), (d) and the
      impostor, so this fixture is its only discriminator. The placement is
      the whole point: without it, (b) is (a) in different clothes. (**Not**
      the "scan only after the last waive" checker an earlier draft named
      here, which also misses (c)'s and (d)'s pre-waive disproofs, and not the
      "count the companions" mutant before it, which refuses (a) as well.)
      Without the waive and the verification it is refused by case 1 or case 3
      and discriminates nothing.
    - **(c)** a positive disproof with an `ArtifactRejected` on **another
      axis** that is **adjacent to it and carries the same correlation id**,
      that off-axis rejection **curator-waived**, plus a verification.
      Refused, because an off-axis rejection never satisfies the requirement
      whatever its position. *Kills:* an otherwise correct per-disproof
      adjacency-and-correlation matcher **that omits the axis check** — which
      passes (a), (b), the impostor and the positive control. The adjacency
      and the shared id are what give this fixture its own target: seeded any
      other way it is refused for an unrelated reason and proves nothing.
      Note what it does **not** kill: the axis-blind "some `ArtifactRejected`
      exists" shortcut already fails (a), so (a) remains that one's
      discriminator. Without the waive the off-axis reason is in force and
      case 1 refuses it regardless of pairing.
  - **And the fixtures must seed the pairing they claim.** The streams above
    are hand-built, and the existing `persisted` builder assigns a fresh
    `Uuid::new_v4()` **per event**
    (`provenance_misrejection_repair_tests.rs:89-101`), including both members
    of today's apparent pairs (`:668-675`). Under this rule those pairs are
    *unpaired*, so the new negative tests would go green for the wrong
    reason — the purported companion was never paired in the data — while an
    implementation that refused every positive disproof passed them all. The
    fixtures therefore require, explicitly:
    - **equal `correlation_id` and consecutive `stream_position`** on each
      member of a genuine pair;
    - an **impostor** case: an adjacent `ArtifactRejected{Provenance}` with a
      *different* correlation id — seeded like (d), with a curator waive and a
      verification so the fold is empty and the stream is otherwise
      admissible, and refused in dry run **and** commit. Without that seeding
      another conjunct refuses it and the correlation half of the rule is
      never tested;
    - **(d), the fixture that makes the adjacency half executable**: a
      positive disproof and an `ArtifactRejected{Provenance}` carrying the
      **same** correlation id but **separated by an intervening event**, plus
      a curator waive and a verification, so the fold is empty. Refused in dry
      run **and** commit. *Kills:* a matcher that checks the provenance axis
      and correlation equality and **ignores `stream_position`** — which passes
      (a), (b), (c), the impostor and the positive control, because the
      builder gives each unpaired disproof its own id. Without this fixture
      the adjacency half of the rule is prose; with it, it is a test. The
      store can hold and return that order: a batch's events are validated
      individually (`event_store.rs:1433-1443`) and a read is an unfiltered
      scan by `stream_position` (`:467-503`);
    - a **positive control**: a paired, waived, verified stream that the
      repair **admits**, so a blanket refusal fails at least one test.
  - **And the producer's pair is already pinned — name the dependency there.**
    `artifact.rs:5023-5075` and `provenance_orchestration_tests.rs:1363-1386`
    already assert the returned batch is `ProvenanceRejected` then
    `ArtifactRejected{Provenance}`, in that order, at the one production site.
    Neither says that a reader now depends on the order, so extend or rename
    them to say it in the repair's terms. No new guard, and no source scan.
  - **The sweep assertion, with its limit stated.** Reachable in this file's
    harness — the `ordinary_sweep` fixture plus a direct
    `release_expired(vec![id])` (`provenance_misrejection_repair_tests.rs:283-310,398-407`)
    — seeding the clean scan, an elapsed anchor and a `Required` policy, and
    running the repair before the sweep. Without R2a the repair makes the row
    `Quarantined` and the sweep releases it; with R2a it stays `Rejected` and
    cannot timer-release. That proves the **end-to-end** consequence and
    nothing more: it does not show the sweep itself recognises an unpaired
    disproof, because the row is only safe by virtue of the repair having
    refused. Say so where the criterion is written, rather than letting it read
    as a second, independent guard.
  - **Two claims need a fixture this list did not have.** First, §5's
    diagnostic about a non-null queue kind passes vacuously today, and more
    deeply than "the fixture seeds `None`": the repair fixture does set
    `rejection_reason = None`
    (`provenance_misrejection_repair_tests.rs:184-200`), **and**
    `MockCurationQueueRepository::list_queue` returns seeded rows verbatim
    without ever applying the reason filter, while `queue_entry_for` always
    sets the kind to `None` (`test_support.rs:1830-1885,1897-1914`). So a
    fixture that injects a kind into the mock proves nothing about either the
    filter or the derivation. Require a fixture that seeds
    `Some("provenance")` independently of the artifact row and uses a
    filter-aware double or the Postgres adapter, failing if the repair asks
    for a null-only reason filter; and classify the **derivation** of the kind
    from the latest event as adapter-verified or source-reviewed, since an
    injected mock value cannot establish it. Second, §7's claim that the
    legacy tombstone stops being a repeatedly skipped policy row is **not**
    proved by a refused waive: require the loosen/pairing fixture to assert a
    satisfied `RowExpectation::Condemned` and `HeldCrossAxis` rather than
    `NotJudged::Skipped`.
  - Checked by source review and not by any fixture: the guide's static routing
    text, the stated limits of the SQL inventory, and the historical-retention
    wording. A fixture does not prove a prose sentence; say so here rather than
    implying otherwise.
  - The retained statements are named as deliberate keeps — explicitly as a
    non-exhaustive set — so a later reader can tell a keep from an overlooked
    line.
- No migration, no backfill. The fold is a read: every R1, R2 and R4 effect
  derives from the complete stored stream, and R3 is prose.

**What this list cannot prove**, and all four limits belong here rather than
only the first: that a legacy tombstone exists in any deployment (not
measurable from here — the change is sound whether the population is empty or
not, which is also why there is nothing to backfill); that the
one-production-emitter census is complete; that every historical persisted
event is well-formed; and that the ADR wording is right. The last three rest
on the source and document review recorded in the refinement reviews, not on
any runtime fixture.

## Out of scope, with the reason

- **The provenance axis.** Decided: not reconstructed. The reason is the
  **unsigned** finding, not a disproof: ADR 0039's own amendment removed the
  defect that made an unsigned, point-in-time hold terminal, so reconstructing
  `ProvenanceRejected` would put that defect back for historical streams and
  condemn artifacts that were legitimately only held. A positive disproof was
  terminal then and is terminal now (`artifact.rs:1841-1846`), so it is not
  what makes the axis unreconstructable.
- **Healing a legacy tombstone's row.** The artifact stays condemned; that is
  correct. This item removes the *inconsistency*, not the condemnation. It no
  longer claims the how-to already covers the operator: R4 corrects the two
  sections this change falsifies.
- **The `policy-reevaluation` job's reporting.** R1 stops the refusal for this
  population; #495 owns the reporting shape.
- #488, #493, #494, and #495's two parts.
