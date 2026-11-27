# 489 — a signed checkpoint can overwrite itself, and the record it replaces leaves no gap

**Issue:** #383 (audit #332, finding **F16b-1**) · **Branch:** `agent/383-checkpoint-overwrite`

Re-anchored against `develop` by #458 and carried into 0.19.0 by the
maintainer's scope decision of 2026-11-27. The audit's own line
numbers are stale; the anchors below are measured against
`develop b06d85a1`.

## The mechanism, measured

`ObjectStoreCheckpointEmitter::emit`
(`crates/hort-adapters-checkpoint-anchor/src/lib.rs:563-581`) writes the
checkpoint object with a **plain `put`**, which replaces whatever already
occupies that key:

```rust
let (key, bytes) = self.sign_and_serialize(checkpoint);
let path: object_store::path::Path = key.as_str().into();
self.store.put(&path, bytes.into()).await
```

The key is derived, not unique (`:556`, built by `checkpoint_object_key` at
`:400-405`): `hort-event-chain-checkpoints/<created_at RFC3339 to the
SECOND, ':' → '-'>-<checkpoint_seq>.json`. Both components come from the
cycle itself — `created_at` is `Utc::now()` at assembly
(`hort-app/src/task_handlers/eventstore_checkpoint.rs:346`) and
`checkpoint_seq` is derived monotonically from the checkpoints the cycle
**read before writing** (`:304-308` `read_all`, then `build_checkpoint`
at `:340-348`).

So two cycles that read the same `existing` set compute the **same seq**, and
if their assembly lands in the same wall-clock second they compute the **same
key**. The second `put` then replaces the first object with a different
witness set and a different signature.

**What makes it worse than a lost write:** the read adapter parses every
object under the prefix and ignores the key shape entirely (`:392-399` says
so). A replaced object leaves **no gap in the sequence** — seq N exists, it
is correctly signed, and nothing distinguishes "the only checkpoint for N"
from "the survivor of two". The anchor mechanism exists to make chain
evidence tamper-evident; this is the one write on that path that is not.

## Reachability — no concurrency bug required, but concurrency is available

`eventstore-checkpoint` runs on the worker `TaskHandler` + external-CronJob
model (stated at `hort-domain/src/ports/replay_seen_prune.rs:13`) **and** is
admin-invokable (`hort-http-admin-tasks/src/params.rs:303`). Nothing in that
path serialises two *rows* of the same kind: the jobs claim predicate guards a
single row against double claiming, not a kind against two concurrent rows. A
CronJob tick overlapping an operator's `admin task invoke`, or two worker
replicas claiming two enqueued rows, both produce two cycles in the same
second.

**The second cycle computing the same seq is itself the defect** — two
checkpoints claiming seq N is a contradiction regardless of which object
survives. The write is simply where it becomes invisible.

## What the current comment says, and why it is not this question

The `put` carries a comment explaining that it is plain because
*"object_store 0.13 cannot set per-object Object-Lock retention; WORM is the
operator-provisioned bucket default retention"* (`:570-572`, with the long
form at `:461-495`). That is true and about a different property:
retention protects an object **after** it exists. It says nothing about
whether a write may replace one, and the crate is on `object_store 0.14.2`
today (`Cargo.toml:377`), so the version in the comment is stale as well.

**WORM is also not a substitute.** The bucket default retention is a property
of the operator's provisioning that this code cannot read or assert; the
re-anchoring verdict already recorded that the protection is "a property the
code cannot verify and does not check".

## Required measurement before the fix is written

**Does `object_store 0.14.2`'s AWS backend support a conditional create?**
`PutOptions` is already in the crate's vocabulary (the test double at `:1219`
implements `put_opts`), so the call shape exists; what has to be established
is the S3 behaviour, not the signature.

- Read the vendored source
  (`~/.cargo/registry/src/*/object_store-0.14.2/src/aws/`) for `PutMode` /
  `S3ConditionalPut` handling and report what the default configuration does
  with `PutMode::Create`.
- Report the verdict in the report with the file and line you read it from.

**If conditional create is supported:** `emit` uses it, and a key collision
becomes a typed refusal that the task maps to its existing
`anchor_write_failed` leg — fail-closed, consistent with the project's
posture, and the retry then re-reads `existing` and computes the next seq.
The refusal must be distinguishable in the log from a transport failure,
because the two call for different operator action.

**If it is not supported** (or only under a configuration hort does not set):
do **not** fall back to a check-then-write — that is the same race one round
trip wider. Stop, report the measurement, and leave the code unchanged; the
remedy then needs a decision (a uniqueness discriminator in the key weakens
the "two emissions for one seq" signal and is a different trade).

## Acceptance

- The decisive measurement above is in the report, with the source anchor it
  was read from.
- On the supported path: `emit` refuses rather than replaces, with a unit
  test that drives two emissions onto one key and asserts the **second** is
  refused and the **first object's bytes are unchanged**. A test that only
  asserts an error is insufficient — the point is the survivor.
- The stale `object_store 0.13` reference beside the `put` is corrected to
  what the workspace actually pins, and the comment states the
  replace-vs-retention distinction rather than only the retention half.
- No issue, MR or backlog reference in any added comment (CLAUDE.md →
  *Code comments*); the anchors to name here are ADR 0002 and the port.
- The existing adapter tests stay green and the change adds no uncovered
  lines.

## Governing decisions

ADR 0002 (the checkpoint anchor and what its evidence is for), ADR 0007 (the
event-chain reading, which is what a replaced checkpoint silently misinforms).
No standing decision covers "a signed artefact's write must not replace
another" — if the measurement forces the discriminator route, that is new
ground and belongs to the maintainer, not to this unit.
