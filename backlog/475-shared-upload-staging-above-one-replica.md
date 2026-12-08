# 475 — Shared stateful-upload staging above one replica

**Issue:** #475
**Status:** refined, specification confirmed 2026-12-07 after a design review
that refuted three of four load-bearing claims. The corrections are folded in
below, not appended.

## The defect

Above one replica, chunked and resumable uploads are not reliable. The session
**record** is fleet-wide (the ephemeral store), the staged **bytes** are
pod-local, and nothing binds a session to a replica. A `PATCH` or `PUT` routed
to a different replica than the `POST` finds the session but **not its bytes**.

Every three-phase upload is affected: OCI `POST` → `PATCH` → `PUT`
(`docker push`) and, per the chart's own comment at the same place, Git LFS.

`deploy/helm/hort-server/values.yaml:51-54` already enumerates what
`replicaCount > 1` forces — `storage.backend == "s3"` (an RWO PVC cannot
multi-attach) and `ephemeralStore.backend == "redis"` (multi-node needs shared
ephemeral state) — and `values.schema.json` blocks the inconsistent middle
states. **The stateful-upload staging surface is missing from that list**, and
both stated reasons apply to it verbatim: a pod-local `emptyDir` can no more
multi-attach than an RWO PVC. So this is an **incomplete enumeration at the
place that enumerates**, not an undocumented assumption — and the schema cannot
enforce a third condition that is not written down.

## What gets built

A **second adapter behind the existing port** `StatefulUploadStagingPort`, over
object storage, sharing the staging surface across replicas. Today there is
exactly one production implementation,
`crates/hort-adapters-storage/src/filesystem_stateful_upload_staging.rs`.

Read the port's own documentation first
(`crates/hort-domain/src/ports/stateful_upload_staging.rs`) — it specifies
offset-asserted writes, the gap/truncate/extend cases, the `limit` contract and
the concurrency contract (callers serialise per session by claiming the byte
range in their own record **before** calling the port). The new adapter owes
those same guarantees; do not restate them, satisfy them.

## Why the chunks do not go through the CAS — corrected rationale

**The first rationale was wrong.** It said a half-finished upload has "no
content hash". Every finite chunk has a SHA-256.

**The real incompatibility is the contract, not the hash.** A staging entry must
support *offset writes*, *rollback/truncation*, and a **stable lookup by
`(owner, session-uuid)`**, all before the final bytes and the digest are known.
Putting each partial state through `StoragePort::put` would yield a *different*
content key on every append and does not satisfy that contract. On completion
the full stream goes through `StoragePort::put` unchanged.

**ADR 0003 is not weakened, and there is precedent in the same adapter.** The
object-store CAS adapter **already** writes temporary UUID-keyed objects under
`.staging/` while streaming to the final `cas/` key. ADR 0003's guarantee is
about the **`StoragePort` interface and the durable CAS keys**, not about every
transient object in the bucket. The condition: the non-CAS objects are addressed
**exclusively** through `StatefulUploadStagingPort`, never through
`StoragePort`. That boundary belongs in the adapter's module doc and in the
port's documentation.

## Keyspace

CAS keys are `cas/{2hex}/{2hex}/{64hex}`, the CAS enumeration is rooted at
`cas/`, and the same adapter uses `.staging/{UUID}` for its multipart
temporaries.

**The new prefix must be its own top-level component, distinct from `cas/` *and*
`.staging/`.** What must be impossible: the new adapter ever constructing
`cas/aa/bb/<a valid SHA-256>` (overwriting or deleting a real CAS blob) or
reusing `.staging/<UUID>` (disturbing an in-flight multipart write). **Test the
real key constructors and the CAS `list_all`**, not two example strings.

**Correction:** the claim that a filesystem collision "would present as silent
data corruption" is **not supported** — the filesystem variant names
`<owner>.<uuid>.part`, not hash-sharded, and would not collide with CAS paths
today. The separate root remains a good isolation rule; it is not a demonstrated
corruption defence and is not to be sold as one.

## Adapter selection, and what it does *not* guarantee

Staging follows `HORT_STORAGE_BACKEND`. **No new operator switch.**

**Correction: that is not a deployment-wide guarantee, and the evidence is
in.** Helm's schema forces S3 and Redis from `replicaCount >= 2`. But **both
Ansible server env templates pin `HORT_STORAGE_BACKEND=filesystem`** with no
process-count check; compose also selects filesystem, and its fixed host ports
only prevent an *unmodified* `--scale` — an overlay file gets around it.

**A second gap:** the server defaults its ephemeral store to **process-local
memory** while no Redis is configured. So a non-Helm multi-process deployment
needs a shared **session store** too, not only shared staging.

**No automatic boot refusal is promised here.** The server has no reliable
statement of fleet size; a refusal "above one replica" is not decidable from
today's input. The specification therefore owes an **explicit non-Helm
condition** naming shared staging **and** a shared session store — documented
rather than enforced — and states that as a boundary, not an oversight.

## The interaction with #470's sweep — corrected

#470's rationale was *"liveness is fleet-wide, bytes are local, each replica
deletes only its own."* Shared staging removes the second half. The protection
of live sessions stays real — delete only on a known owner, an age past the
window and `SessionLiveness::Ended`; `Live` and lookup failures **keep** the
entry — **but the claim "stays correct" was stated unconditionally and is
not.** Three conditions attach:

**1. The premise needs an integration test.** The protection holds only if
**all** replicas share the same durable store *and* the new adapter reports
owner and age correctly. The existing test is single-context and does not prove
that.

**2. Two concurrent sweeps: the bytes are safe, the counters are not.** Both
replicas can list the same aged entry, both read `Ended`, both call `delete`.
Idempotent deletion is a port obligation, so the bytes stay safe — **but both
increment `orphan_count` and `orphans_cleaned_total`**, and that counter claims
one deleted entry per increment.

**Decision — REVERSED 2026-12-08, on evidence: the counter stays as it is, and
the port keeps its signature.** The original decision here was that `delete`
must distinguish "deleted" from "was already gone" so only the former counts.
That is not obtainable, and it was also already contrary to the port:

- `object_store 0.14.2`'s `delete` is `fn delete(&self, location: &Path) ->
  impl Future<Output = Result<()>>` — no present/absent signal — and the crate's
  own documentation says: *"If the object did not exist, the result may be an
  error or a success, depending on the behavior of the underlying store. For
  example, local filesystems, GCP, and Azure return an error, while **S3 and
  in-memory will return Ok**."* So the distinction is **store-dependent**: the
  filesystem adapter could answer it and S3 cannot. A port contract that only
  some backends can honour is the wrong contract.
- A preceding `head` to find out would race another sweep, so it buys nothing.
- **The port already decided this, with its reason stated.** `delete`'s own doc:
  *"Idempotent — a missing file returns `Ok(())`. Finalize and GC races (both
  racing to delete the same session) are therefore benign."* The bool would have
  reversed an existing documented contract whose rationale is race-benignity.

**And the #477 analogy was wrong.** #477 is a *category* error — a counter
counting findings while its name says rejections. This is a *precision* issue
under a race: the counter counts the right event and may count it twice when two
sweeps reach one aged entry. Treating those as the same defect is what produced
an unobtainable requirement.

So: the metric's documentation states that concurrent sweeps may each count a
successful delete of the same entry, and the invariant that actually matters is
kept and tested — **deletion is idempotent, so the bytes are safe either way.**
No port signature change, no new protocol for a cleanup counter.

**3. "Live" means a session record exists — not that a request is still
running.** A `PATCH` claims the record **before** streaming its body. An
unusually long-hanging body can outlive the TTL; a sweep then sees no record and
removes the bytes **while the request is still active**. That is possible with
local staging too, but shared staging makes every replica a potential sweeper.

**Decision: "live" stays the existing record**, and the expired session is
accepted behaviour — the OCI spec permits a session to expire, the client gets a
404 and starts over, and a lease refresh would add a heartbeat to the write path
for an already pathological case. **But the consequence is not only
client-visible**, so: a write into a swept-away staging entry must **fail
cleanly**, never produce a corrupt object and never reach into another session's
entry. That is to be tested.

## How the port's semantics map onto object storage — the design the first review found missing

**This was the gap.** The specification said "a second adapter behind the
existing port" and never said how `append_at`'s contract reaches an object
store, which has **no partial write and no truncate**. That is the engineering
content of this unit, so it is settled here rather than left to the
implementation.

The resolving idea is to **split by payload size**, because the crate's two
write paths have complementary limits:

- `put_opts` supports `PutMode::Update(UpdateVersion { e_tag, version })` — an
  atomic compare-and-swap — but takes a `PutPayload`, which is *"fully
  materialized in memory"*.
- `put_multipart_opts` streams without buffering but has **no** conditional mode.

So: the **bulk bytes stream** as multipart objects, and the **tiny manifest**
gets the conditional put. Neither path is asked for what it cannot do.

### Key layout

One top-level component, distinct from `cas/` and `.staging/`:

```
upload-staging/{owner}/{session_uuid}/manifest.json
upload-staging/{owner}/{session_uuid}/chunks/{seq:08}
```

The manifest holds the owner, the session id, the last-written timestamp, and
the ordered chunk list — each entry a `seq`, its `start_offset`, its `len`, and
an optional `trim_to`. Chunk objects are **immutable** once written.

### `append_at(owner, session, offset, limit, stream)`

Read the manifest (keeping its `UpdateVersion`), compute
`len = Σ effective_len(chunk)`:

- **`offset > len`** — a gap. Write nothing, return `DomainError::Invariant`, as
  the port specifies.
- **`offset < len`** — truncation. Drop manifest entries whose `start_offset >=
  offset`; for the entry containing `offset`, set `trim_to = offset -
  start_offset`. **No object is rewritten** — the surplus bytes stay in the
  chunk and are never read again, and `len` becomes exactly `offset`. Cost is
  bounded by one chunk's tail per truncation event and is reclaimed at `delete`.
- **`offset == len`** — the ordinary case.

Then stream up to `limit` bytes into a **new** chunk object at the next `seq`
via the multipart path, set `truncated` if the stream had more, and finally
`put_opts` the updated manifest with `PutMode::Update(the version just read)`.

### `stream_read`

Concatenate the manifest's chunks in order, each read from its start and stopped
at `trim_to` where one is set. Missing manifest → `DomainError::NotFound`, as
the port specifies.

**Known cost, stated rather than discovered later:** a chunked `docker push`
produces one object per `PATCH`, so a large layer becomes many objects and
`stream_read` opens them in sequence. That is sequential and streaming, not
quadratic, but the manifest grows with the chunk count and the object count is
visible in the bucket.

### `delete`

**Delete the manifest first, then the chunks.** The order is the decision: with
the manifest gone the session is cleanly unreadable, and a crash mid-delete
leaves chunk objects that nothing references. The reverse order would let a
crash leave a manifest pointing at chunks that are gone, and `stream_read` would
then fail *mid-stream* on a session that looks present. Idempotent, per the
port.

### `list`

From the manifests — one per session, each already carrying its owner and
last-written timestamp, which is what the sweep needs and what the port
requires (entries with a recorded owner first, capped at `max`).

### The absent manifest must never be ambiguous — the tombstone

A second review refuted the first version of this design here, and the
refutation is the reason for what follows. The port says `append_at` *"Creates
the entry on first call"*, so **"no manifest" meant two different things**: a
legitimate first write, and a session the sweep has removed. An `append_at` that
was already in flight when the sweep deleted could therefore `PutMode::Create`
the manifest again and publish bytes for a dead session — and
`PutMode::Update` cannot help, because a deleted object has no version to
match. That contradicts the acceptance requirement that a write into a
swept-away entry fail cleanly.

**So the manifest is created on the first append and is never removed while the
session is discoverable. `delete` writes a tombstone over it.**

- **First `append_at`** (no manifest): `put_opts(manifest, PutMode::Create)`
  with an **empty** chunk list, then stream the chunk, then
  `put_opts(manifest, PutMode::Update(the version the Create returned))`. A
  `Create` that races another `Create` returns `AlreadyExists`; that is a
  violation of the port's caller-serialisation contract, so it is returned as an
  error and **not** retried.
- **Later `append_at`**: read the manifest with its version, apply the offset
  rules, stream a new chunk, `Update(version)`.
- **`delete`**: `Update(version)` the manifest to a tombstone carrying the
  deletion timestamp, **then** remove the session prefix's objects. Tombstone
  first, because once it is written no in-flight append can publish into the
  session.
- **`append_at` on a tombstoned manifest** → `DomainError::NotFound`. This is
  the acceptance requirement, and it is what closes the ambiguity: there is no
  longer any state in which a dead session looks like a fresh one, because the
  tombstone is *present* and `Create` therefore fails.
- **An append that was mid-stream when the tombstone landed** → its final
  `Update(old version)` fails with `Precondition`, so it publishes nothing. Its
  chunk object may still land *after* `delete` enumerated the prefix, which is
  why the reap pass below re-enumerates.
- **`stream_read` on a tombstone** → `NotFound`, as the port specifies.

### What the clean-failure guarantee does and does not cover — scoped, with evidence

A third review refuted the tombstone at the **first append**, and the refutation
is right. The interleaving: the caller claims offset zero in its session record,
execution pauses *before* the adapter's first manifest `Create`, the record
expires, the sweep calls `list` and **sees nothing at all** — there is no object
yet, so there is no entry to test or tombstone — the caller resumes, `Create`
succeeds, the chunk is written, the `Update` succeeds. A write is accepted for an
ended session, and no tombstone could have been written, because `delete` on a
missing entry must return `Ok(())` idempotently per the port.

**This is a property of the port's design, not of this adapter.** The adapter has
no knowledge of session lifetime; it can only react to objects that exist. The
**filesystem adapter has the identical window** — no file, so the sweep sees
nothing, and the resuming caller creates it. Nothing in this unit introduces it
and no adapter-level mechanism can close it, because the fence would have to
exist before the first write does.

**So the guarantee is scoped, and the acceptance wording was an over-promise.**
What holds, and is what matters:

- **The bytes can never become content.** `finalize_core` loads the session
  record from the durable ephemeral store and
  `.ok_or(DomainError::NotFound { … })?` — a finalize without a live record is a
  404 (`crates/hort-http-oci/src/upload_session.rs:1116-1146`). So the staged
  bytes of an expired session are unreachable by any client.
- **They become an ordinary abandoned upload, and are collected by the same
  path as one.** The earlier wording here said "collected one tick later", and
  that was false: the sweep tests the entry's age **before** it asks about
  liveness and keeps a young one (`crates/hort-app/src/use_cases/staging_sweep.rs:308-323`),
  and its window defaults to the longest session lifetime and is **validated to
  be no shorter** (`StagingSweepConfigError::WindowShorterThanSessionLifetime`,
  `staging_sweep.rs:182-195`) — an hour for OCI by default. The resumed write
  refreshes `last_written_at`, so the entry is retained for at least that window.
  The listing is also capped, so an eligible entry is not guaranteed to be
  picked on the first tick after it ages out.
- **And that is the system's accepted steady state, not a new leak.** A client
  that simply closes its connection mid-upload leaves exactly the same thing:
  staged bytes, no finalize, collected after the window. The sweep waits the
  window *precisely* so it never removes bytes a live session might still use.
  So this orphan is indistinguishable from an abandoned upload and is handled by
  the mechanism that already exists for one.
- **The outcome is therefore an orphan with a bounded size and no reachability —
  never a published artifact, and never a write into another session's entry.**

**The guarantee this unit owes, stated correctly:** a write into an entry the
sweep **could observe** — one that existed when the sweep ran — fails cleanly,
never producing a corrupt object and never reaching into another session. That
is what the tombstone delivers, and it is testable. A session claimed but not yet
written is outside the sweep's reach on both backends; the test for it asserts
the bounded outcome (finalize 404s, the entry is sweepable on the next tick),
not an impossible refusal.

### Discovery and reaping — the leak the review named

**`delete` removes every object under the session prefix, not only the chunks
the manifest lists.** Trusting the manifest would leave the unreferenced chunk
from a crash between a chunk upload and its manifest update.

**`list` does not report tombstones as entries.** A tombstone is not a staging
entry the sweep should try to delete — reporting it would have the sweep retry
it every tick forever. Tombstone reaping is therefore the **adapter's** own
concern, performed during `list`, which is the one method that already
enumerates: a tombstone older than the adapter's retention has its prefix
re-enumerated, its remaining objects deleted, and then the tombstone itself
removed.

**The progress rule, because "bounded by `max`" was not one.** If reaping only
examined the first `max` manifests, persistent live entries could keep older
tombstones outside that window forever. So: the scan walks the **whole**
staging prefix and reaps **at most `max`** tombstones per call, while still
returning at most `max` entries to the caller. The listing's cap is on what it
*returns*, not on what it *examines* — the port requires owner-bearing entries
first and a cap on the result, and neither constrains the traversal. A tombstone
therefore cannot be starved by live siblings. **This is stated in the
adapter's module doc and tested**, rather than left implicit — the previous
version of this design demanded that cleanup "reach a manifest-less prefix"
while `list` read only manifests, which gave the sweep no discovery path at all.

The tombstone retention must exceed the longest append a server will accept.
Session ids are UUIDs and never reused, so reaping an aged tombstone is safe
against everything except a request still streaming after that retention.

With this, **every session prefix carries a manifest from its first append until
its tombstone is reaped**, so `list` is the single discovery path and there is no
invisible state.

### The chunk count must be bounded — deferred to part 2, with the reason

The review established that the byte cap does not bound the object count: the
OCI append path takes an optional declared length with **no minimum and no
maximum PATCH count**, so a client can stay far under a 5 GiB cap while
producing arbitrarily many chunk objects and an arbitrarily large manifest. The
bound is owed.

**But an adapter-only refusal is the wrong shape, and the review showed why.**
A `DomainError::Invariant` out of `append_at` is converted by the OCI caller
into an opaque **HTTP 500** (`crates/hort-http-core/src/error.rs:238-247`), and
the caller has *already* advanced its session record to the reserved ceiling
before calling (`crates/hort-http-oci/src/upload_session.rs:853-862`) — so a
refusal leaves the record ahead of the staged bytes, which the next append reads
as a gap and refuses in turn. The session becomes unusable, and the filesystem
backend accepts the very same PATCH sequence. Backend selection would then turn
a valid client sequence into an opaque server error.

**So the bound needs a caller-visible refusal and a record-state policy, and
both live on the caller's side. It is therefore part 2's work, not part 1's.**
Part 1 builds the adapter without a chunk-count refusal. Part 2 settles: which
error the adapter returns, how the OCI layer maps it to a 4xx the client can act
on, and that the record is **not** left ahead of the staged bytes when it fires.

### The remaining crash windows, named

1. **Chunk written, manifest not updated.** The chunk is unreferenced; the next
   `append_at` at the same offset writes a new `seq` and the orphan is never
   read. Removed by `delete`'s prefix enumeration or by the reap pass.
2. **Manifest tombstoned, objects not yet gone.** Discoverable, because the
   tombstone is there; cleared by the reap pass.
3. **Conditional-put precondition failure.** A concurrent writer moved the
   manifest, or the sweep tombstoned it. The port puts serialisation on the
   **caller** (the OCI use case claims the byte range through
   `EphemeralStore::compare_and_swap` *before* calling), so in production this
   means either a contract violation or a swept session. Return the error; do
   **not** retry — a retry would write the bytes twice.

### One qualification carried forward from the review

Conditional put is the S3 builder's default (`S3ConditionalPut::ETagMatch`) and
Hort's S3 builder does not disable it, and the in-memory backend performs the
version check. **A custom S3-compatible endpoint must actually implement
conditional `If-Match`**; the crate cannot guarantee an arbitrary one does. This
design depends on it, so the adapter's module doc states the requirement, and a
`NotImplemented` from the backend is surfaced as a configuration error rather
than silently degraded.

## Acceptance

1. A second adapter over object storage, **session-keyed**, with its own
   top-level prefix component distinct from `cas/` **and** `.staging/`,
   implementing the manifest-plus-immutable-chunks design above. The **key
   constructors** and the CAS `list_all` are what get tested.
   1b. Each of these carries a test: the three offset cases; the `trim_to`
   truncation; the manifest compare-and-swap; `append_at` on a **tombstone**
   failing with `NotFound`; an append whose `Update` loses to a tombstone
   publishing nothing; `delete` removing an **unreferenced** chunk the manifest
   never listed; and the reap pass clearing an aged tombstone and its prefix
   **without being starved by live siblings**. The chunk-count bound is part 2
   (see its section above).
2. Selection follows `HORT_STORAGE_BACKEND`, no new switch — **and** a
   documented non-Helm condition naming shared staging *and* a shared session
   store. No promised boot refusal.
3. **Replica handoff: honestly named evidence rather than an unwritable test.**
   The E2E runner starts **one** `hort-server`, scales only the worker, and
   gives clients one address; a real three-replica test would need its own
   overlay with three addressable server containers, shared Redis and S3.
   **Take the cheaper option the spec allows:** a cross-instance test against
   the same adapter (two adapter instances over one bucket, proving the handoff
   at the adapter boundary) **plus** a single-server three-phase test — carrying
   the explicit sentence that this does **not** prove a replica handoff. Do not
   build the three-replica overlay in this unit.
4. The three sweep conditions above, each with a test: the shared store as a
   premise, exact counters under concurrent sweeps, clean failure after a sweep.
5. The chart enumeration at `deploy/helm/hort-server/values.yaml:51-55` names
   staging.
6. **Wording:** "completion deletes the staging entry; an aborted or expired
   session is **collected by the sweep after the window**" — not "leaves no
   objects". The sweep is capped at 1000 entries per tick and deliberately keeps
   young, undated, ownerless and lookup-failed entries.
7. No new uncovered lines, per file, naming the authoritative run. A self-skip
   without a database is **not** a pass.
8. No issue, MR or backlog reference in code, tests or YAML.
9. `CHANGELOG.md`: chunked uploads are reliable above one replica, plus the
   non-Helm condition from point 2.

## ADR — decided: none

No new ADR for a second adapter behind an existing port. ADR 0003 binds enforced
content addressing to `StoragePort`, and the object-store CAS already uses
`.staging/` internally. The adapter's module doc plus one sentence in the port
documentation about the bucket/interface boundary suffice. **An amendment would
become due** if a change touched the `StoragePort` contract, or made shared
physical buckets an operator policy **independently of this adapter**.

## Governing decisions

ADR 0003 (enforced CAS; the `StoragePort` interface is where the guarantee
binds), ADR 0008 (layering — the adapter lives in `hort-adapters-storage`), and
#470's staging-orphan sweep, whose rationale this changes.
