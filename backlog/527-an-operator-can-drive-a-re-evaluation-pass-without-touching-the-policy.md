# 527 — An operator can drive a re-evaluation pass without touching the policy

**Issue:** #485 (the second of two items; the pass's own completeness is
item 526)
**Governing decisions:** this item applies three that already stand, and
**owes one ADR 0041 clarification that is Tom's to answer** — see the
2026-12-10 amendment, §3. Do not write that ADR edit before the answer
arrives.

- **The kind is already declared admin-invokable.**
  `crates/hort-domain/src/events/authorization_events.rs:583-597` carries
  `policy-reevaluation` in `ADMIN_INVOKABLE_TASK_KINDS` with a paragraph
  explaining why it is non-destructive. The authorization decision was taken;
  the door was never built.
- **ADR 0028** — destructive kinds carry a per-UTC-day idempotency key.
  `policy-reevaluation` is not one of them (the domain says so, and
  `task_kind_is_destructive_classifies_every_valid_kind` pins the set), so
  the new route enqueues with `None` exactly as the policy-mutation path
  already does.
- **ADR 0046 / ADR 0038** — `admin_task_invoke` is the coarse grant for every
  invoke route; the per-kind destructive grants do not apply. The route
  inherits `invoke::<P>`'s existing authz step and introduces no permission.

**One ADR 0041 clarification is owed** (amendment §3) and may not be written
until it is answered. Nothing else is.

**Read first** (line numbers against `develop` at `68267695`):

- `crates/hort-http-admin-tasks/src/lib.rs:11-20`, `:88-118` — the router's
  own documented route table and its eleven `invoke` routes. This is the door
  (`POST /{id}` swallows an unrouted kind and answers 405, which is why
  membership in the domain list is not reachability).
- `crates/hort-http-admin-tasks/src/params.rs:52-61` — the `TaskParams`
  trait; `:67-118` — `NoopParams` and `StagingSweepParams`, the two typed
  params to mirror; `:124-135` — `RawTaskParams`, the permissive untyped
  fallback this item must **not** use.
- `crates/hort-http-admin-tasks/src/handlers/invoke.rs:168-213` — the
  handler. It re-serialises the **typed** struct
  (`serde_json::to_value(&params)`) and forwards that as the job params, which
  is what makes a server-stamped field possible.
- `crates/hort-app/src/task_handlers/policy_reevaluation.rs:44-66` — the
  handler's `PolicyReEvaluationParams` (`policy_id` + `trigger`, both
  required, a garbled field a non-retryable `Failed`), the shape the route's
  output must satisfy.
- `crates/hort-domain/src/events/artifact_events.rs:918-972` —
  `ReEvaluationTrigger`: the externally-tagged serde form, the legacy
  `trigger_exclusion_id` mapping, and `CuratorRequested`'s doc, which says in
  so many words that it is the **single-artifact** verb and that *"the
  loosen-direction population pass can never say [an operator asked for this]
  about itself."*
- `crates/hort-cli/src/admin/mod.rs:137-147` — the `v1 allowlist:` help text
  the guard parses.
- `crates/hort-app/tests/cli_advertises_only_routed_task_kinds.rs:159`
  (`DELIBERATELY_UNADVERTISED`), `:531`, `:556-600` — the guard that pins
  help-text and router against each other in both directions.
- `crates/hort-app/src/use_cases/policy_use_case.rs:471-514` — the existing
  enqueue, whose `warn!` names "re-apply to recover a tighten" as the only
  recovery, and the no-op test
  (`update_policy_noop_enqueues_no_reevaluation`) that shows re-applying an
  unchanged policy enqueues nothing.

## The domain view

The retroactive pass is the mechanism by which a policy change reaches
artifacts already judged. Everything that *drives* it today is a side effect
of mutating the policy, so the only way to ask for a pass is to change the
gate — and an operator whose pass was lost does not want to change the gate,
they want the pass they already decided on. The documented escape ("re-apply
the policy") is not one: an unchanged policy enqueues nothing by design.

So the instrument this item adds is not new authority. It is the missing
*verb* for an authority the domain already granted, and the audit trail has to
say which verb was used — which is why a new trigger is part of it rather than
a nicety. An operator-driven pass that claims `ExclusionAdded` would put a
false cause in every `ArtifactReEvaluated` it writes.

## R1 — a typed invoke route whose trigger the caller cannot choose

Add `POST /policy-reevaluation` to the admin-tasks router, keyed on a **typed**
params struct:

```rust
pub struct PolicyReEvaluationInvokeParams {
    pub policy_id: Uuid,
    // server-stamped: ignored on the way in, emitted on the way out
    trigger: ReEvaluationTrigger,
}
```

The trigger is **not** caller-settable. `invoke::<P>` forwards
`serde_json::to_value(&params)`, so the struct's `Serialize` is what reaches
the `jobs` row: skip the field on deserialisation and default it to the new
operator variant, and a request body carrying `"trigger": {"ExclusionAdded":
…}` enqueues the operator trigger regardless. A `RawTaskParams` route would
forward the body verbatim and hand the caller the audit cause — that is the
reason this route is typed and the reason the choice must be tested, not
merely written.

`validate()` rejects the nil UUID; a policy that does not exist is **not** a
validation failure — the pass already treats a missing or archived policy as a
no-op, and an HTTP 422 here would need a projection read inside a validator
that has none.

Advertise the kind in `hort-cli admin task invoke`'s `v1 allowlist:` help text
(it becomes eight) so `cli_advertises_only_routed_task_kinds` stays green by
being *true* rather than by an entry in `DELIBERATELY_UNADVERTISED` — an
instrument nobody is told about does not recover anything. The help text's
own comment states the parse the guard depends on: the kinds are **one**
comma-separated run ending in a period, and a kind named anywhere else in
that doc comment is a kind the guard cannot see.

## R2 — the pass says an operator asked for it

Add one `ReEvaluationTrigger` variant for an operator-requested **pass**.
`CuratorRequested` must not be reused: its own doc scopes it to the
single-artifact verb and explicitly disclaims the population pass.
`PolicyUpdated` must not be reused either — nothing about the policy moved,
and that is the whole point of the instrument.

The variant is a unit variant (no payload): the `policy_id` is already on the
job params and on every event the pass writes, and the operator's identity
rides the append envelope's `actor` — **which this item has to make true; it
is not true today.** See the 2026-12-10 amendment. Keep the file's existing doc discipline — say
what the variant means and what it is distinct from.

**It needs an arm in `ReEvaluationTrigger::re_derives_scan_verdict`**
(`crates/hort-domain/src/events/artifact_events.rs:999`), which #484 added
after this item was written: the method is exhaustive and wildcard-free, so
the new variant is a compile error there until it is classified. The answer is
**`true`** — an operator-requested pass runs the same re-derivation over the
same stored findings as a policy-change-driven one, and the method's question
is about what the pass did, not about who asked for it. A `false` would make
an operator-driven pass unable to re-judge a scan-axis rejection, which is the
one thing the instrument exists to do; `ProvenanceMisrejectionRepair` is
`false` because it judged nothing, and that is not this variant's case. Say so
in the arm's doc, and extend
`re_derives_scan_verdict_is_true_for_every_trigger_but_the_provenance_repair`
(`artifact_events.rs:2536`) rather than adding a second test beside it.

Being an externally-tagged serde enum, the addition is append-only on the read
side: no past event changes, and the legacy `trigger_exclusion_id` mapping is
untouched. A reader of the **previous** release cannot deserialise the new
variant, which is inherent to every variant this enum has gained; it is not a
migration and needs no DDL.

## Amendment 2026-12-10 (specification review)

The review was **BLOCKING** on §1.

### 1. The operator's identity does not ride the actor today — this item must thread it

The first form justified a payload-free trigger variant by saying the
requester "rides the append envelope's `actor`, exactly as
`CuratorRequested`'s doc records". That is true of the **curator verb**
(`curation_use_case.rs:1597` appends with `Actor::Api(actor.clone())`) and
false of the **pass**. The review followed it end to end:

- `TaskUseCase::enqueue` does put the requester on the row —
  `Some(actor.user_id)` (`task_use_case.rs:554`) — and `Actor::Api` on
  `TaskInvoked` (`:621-623`);
- the dispatcher then builds the handler's context with
  `Actor::Internal(InternalActor::Timer)` regardless of the row
  (`task_dispatcher.rs:1446`);
- the handler discards the context entirely (`policy_reevaluation.rs:83`,
  `_ctx`);
- and both commits append with `system_actor()` (`policy_use_case.rs:2038`,
  `:2543`).

So as written, the only record of who asked is the `jobs` row and
`TaskInvoked` — and `TaskInvoked` carries a params *digest*, not the
`policy_id` (`task_use_case.rs:584-591`), while the artifact events carry a
fresh `correlation_id` and no job id. "Who asked for the pass that released
this artifact" would be answerable only through a row retained for seven days.
For a system whose point is the trail, that is not good enough, and the item
asserting it was already handled would have produced no implementation at all.

**The requirement.** When the pass runs from an operator invocation, every
event it appends names the operator. The mechanism needs no dispatcher change
and no payload on the trigger, because the information is already in the
handler's hand:

- `TaskContext` carries `job_row: JobRow` (`ports/task_handler.rs:43-50`) and
  `JobRow::actor_id: Option<Uuid>` (`ports/jobs_repository.rs:496`);
- `ApiActor` is exactly one `Uuid` (`events/mod.rs:602-604`), so
  `Actor::Api(ApiActor { user_id })` is constructible from it with no lookup;
- the handler stops discarding `ctx`, and the pass takes the actor it should
  append under: `Actor::Api` when the row names a user, the existing
  `system_actor()` when it does not — which is every policy-mutation-driven
  pass, whose trail is complete through the policy event instead.

The fallback is what keeps this additive: a `None` `actor_id` behaves exactly
as today. **Do not change the dispatcher's hardcoded context actor** — that
would alter the envelope every other handler appends under, and is a
cross-cutting decision this item has no business making.

Pin it with a test that drives the real handler with a `job_row` carrying an
`actor_id` and reads the appended envelope, and one with `actor_id: None` that
still appends under the system actor.

### 2. Four corrections and under-specifications

- **The route path is `/api/v1/admin/tasks/policy-reevaluation`** — the
  router is mounted at `/api/v1/admin/tasks` (`hort-http-admin-tasks/src/lib.rs:6`).
- **Test 4 must send a nil `policy_id`, not `{}`.** `Json<P>` deserialises
  before the handler body runs (`invoke.rs:172` precedes `:193`), and this is
  the first typed params struct in the crate with a **required** field —
  `NoopParams`, `StagingSweepParams` and `RetentionEvaluateParams` default
  everything. An unauthorised caller sending `{}` therefore gets 422, not 403,
  and "403 before param validation" holds for `validate()` only.
- **Say what a second invocation for the same policy does.** The route
  enqueues with no idempotency key by design (the kind is non-destructive), so
  two passes for one policy can overlap — and item 526's amendment §7 records
  that the domain's "concurrent passes are safe" sentence is false by #491's
  stale-row mechanism. State the behaviour plainly in the route's doc and in
  the operator-facing text: a second invocation enqueues a second pass, and an
  `Idempotency-Key` header dedups a retried request but not a deliberate
  second one. Do not add a DB idempotency key here; what counts as "the same
  pass" is a decision this item does not need to take.
- **Name the seam the end-to-end test proves**: the JSON the route enqueued,
  fed unchanged to `PolicyReEvaluationHandler::run`, with the resulting
  statuses asserted. That is also what proves a unit variant serialised by the
  route's struct parses in the worker's.

### 3. ADR 0041 — one clarification, Tom's to answer

The first form argued "no ADR amendment is owed" against ADR 0028, ADR 0038
and the metrics catalog, and all three hold. It never tested the sentence that
actually governs this item. **ADR 0041 invariant #3** reads:

> "The audit names the policy change (the `PolicyUpdated` / `ExclusionAdded` /
> `ExclusionRemoved` event) that drove it" (`0041:100-103`)

and "Triggers and scope" enumerates four mutations (`:156-164`). An
operator-driven pass is a **fifth trigger that names no policy change**, so
the invariant as written is not true of it. That is a narrowing of what the
ADR promises about the trail, not a sentence that has merely become factually
stale — so it is Tom's call, individually, and the wording is discussed before
it is written.

**The question is with him.** Until it is answered: implement the code, write
no ADR 0041 edit, and do not soften invariant #3 in passing. Item 526 has no
ADR question and is sequenced first for that reason.

Also confirmed and worth stating in the route's doc: ADR 0038 §4
(`:126-129`) lets a service account holding only `admin_task_invoke` enqueue
non-destructive kinds, so the CronJob token gains this route. That is
consistent with the grant model and is not a new decision.

### 4. Operator-facing text this item makes stale

- The router's module doc: the route-table row, the count "eleven", and the
  paragraph at `lib.rs:30-45`, which says a routeless kind answers **404** and
  is reached through `enqueue-*`. The `cli_advertises_only_routed_task_kinds`
  guard says **405**. Two in-tree sources disagree and the review did not
  settle it — determine which is right by exercising the route, correct the
  wrong one, and say which you found.
- `hort-cli`'s help: the body defaults to `{}` (`admin/mod.rs:144-145`), so
  the newly advertised kind answers 422 until the operator writes a params
  file. Say which field it needs.
- `docs/architecture/how-to/curator-workflow.md:830-841` says each transition
  names "the policy change that drove it" — the same sentence as ADR 0041's
  invariant #3, one layer down. This one is a how-to describing shipped
  behaviour, so correcting it belongs to this item once the ADR answer sets
  the wording.
- **A `CHANGELOG.md` entry is owed**: a new operator-invokable route is
  product surface.

## Acceptance

- `POST /admin/tasks/policy-reevaluation` with `{"policy_id": "<uuid>"}`
  enqueues exactly one `policy-reevaluation` job for that policy, with no
  idempotency key, and the pass runs against it.
- A request body that also carries a `trigger` enqueues the **operator**
  trigger anyway.
- A nil `policy_id` is rejected 422; an unknown-but-well-formed `policy_id`
  is accepted and its pass is the existing no-op.
- The route requires `admin_task_invoke` and no destructive permission.
- `hort-cli admin task invoke --help` advertises the kind, and both halves of
  `cli_advertises_only_routed_task_kinds` pass without a new
  `DELIBERATELY_UNADVERTISED` entry.
- Every `ArtifactReEvaluated` an operator-driven pass writes carries the new
  trigger; no policy-change variant appears in one.
- The new variant answers `true` to `re_derives_scan_verdict`, so an
  operator-driven pass can re-judge a scan-axis rejection exactly as a
  policy-change-driven one does — proven by a test that drives the pass and
  reads the standing, not by the predicate's unit test alone.
- An operator can recover a lost pass without mutating the policy — the
  acceptance sentence from #485, demonstrated end to end in a test rather
  than argued.
- Every event an operator-driven pass appends names the operator; a
  policy-driven pass still appends under the system actor.
- No migration. No new permission. No ADR 0041 edit until §3 is answered.

## Tests

1. The route enqueues one job with the expected kind, `policy_id`, and the new
   trigger; `idempotency_key` is `None`.
2. A body with a forged `trigger` still enqueues the operator trigger (strip
   the skip-on-deserialise attribute and this must fail).
3. Nil `policy_id` → 422. Well-formed unknown `policy_id` → accepted.
4. Unauthorised caller → 403 before param validation (the handler's existing
   ordering; assert it is not bypassed).
5. The CLI help text and the router agree — the existing guard, re-run, plus
   its counter-assertion that the parsed lists are non-empty.
6. The pass, driven with the new trigger, writes it onto every
   `ArtifactReEvaluated` it appends (both directions).
7. The new variant round-trips through serde, and a legacy
   `trigger_exclusion_id` event still deserialises to `ExclusionAdded`.
8. `task_kind_is_destructive_classifies_every_valid_kind` still holds (the
   kind stays non-destructive) and `destructive_kinds_carry_db_idempotency`
   does not newly include it.

## Out of scope, with the reason

- **A `hort-server enqueue-policy-reevaluation` subcommand.** The seven
  existing `enqueue-*` subcommands are the DSN-direct path for kinds a
  CronJob drives; nothing schedules this one, and the subcommand carries
  neither RBAC nor an invoking identity. The authenticated, audited route is
  the operator instrument; a second door would be a second answer to the same
  question.
- **A scheduler for the kind.** `policy-reevaluation` is enqueue-triggered by
  design (the catalog's gauge semantics depend on it). Giving it a tick is a
  different decision, and not one this item needs.
- **The durable enqueue obligation** — #485's carved-out third direction, the
  only one with a schema question. This item makes a *lost* pass recoverable
  by hand; it does not make it recover itself.
- **`content_references` edges and the upstream index cache on a retroactive
  re-hold.** #485 recorded this as unverified. It is now measured and it is
  **not** a defect in this issue's scope: the invalidator is wired in
  `hort-server`'s composition root only
  (`crates/hort-server/src/composition.rs:3036`, `:3775`), never in the
  worker's — so *every* worker-side reject, scan-driven ones included, already
  runs the TTL-only posture the reject path's own comment documents, and the
  load-bearing close is `NonServableStatusFilter` at the next index build. The
  refcount edge converges through
  `RefcountReconcileUseCase::sweep_drift`'s `DeleteRejectedSourceRows` repair,
  which the worker runs at boot when `refcount_reconcile_on_startup` is set.
  Wiring an invalidator into the worker would change the scan-reject path too
  and is a separate decision.
