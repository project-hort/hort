# 506 — The staging sweep asks the owner, and never deletes live bytes — **LANDED 2026-12-06**

**Three claims in this item were wrong, and the unit measured all three. They are
corrected in place below rather than left for a reader to trip over.**

**Issue:** #470
**Branch:** `agent/470-staging-sweep`

## Three faults, each measured on `origin/develop` 2026-12-06

1. **The key-space token has drifted.** `crates/hort-app/src/task_handlers/staging_sweep.rs:53`
   holds `const FORMAT_OCI: &str = "oci_v2"` and its doc asserts it "must stay
   in lock step" with the owner. The owner writes `oci_v3`
   (`crates/hort-http-oci/src/upload_session.rs:23,57,130`). **Every lookup
   misses**, and a miss is read as "expired ⇒ orphaned ⇒ delete".
2. **The wrong store.** `crates/hort-worker/src/composition.rs:812-815` wires
   the handler with `ephemeral_evictable`; sessions live in
   `ephemeral_durable`, and the worker composition constructs **no**
   `ephemeral_durable` at all. So the lookup cannot reach a session even in
   principle.
3. **The sweep reads a directory nobody writes.** Found by UAT. The chart pins
   staging to a per-pod **`emptyDir`** for every backend — *"not a
   user-tunable value … no new volume"*
   (`deploy/helm/hort-server/values.yaml:701-709`), and that is deliberate:
   without it, `readOnlyRootFilesystem: true` makes chunked uploads fail
   silently. Uploads are staged by the **server**; the sweep runs in the
   **worker** and lists its own, always-empty `emptyDir`.

Either of 1 and 2 alone makes a live session read as orphaned. There is **no
age filter**: the only test is store presence, and `Ok(None)` goes straight to
`staging.delete(session_id)`.

**Fault 3 is the only reason 1 and 2 have not fired — and that holds for Helm
only.** On the **Ansible-native** shape the defect **fired, by default**: both
services mount the same `hort-cas` volume with the same
`HORT_STORAGE_FILESYSTEM_PATH`, neither sets
`HORT_STATEFUL_UPLOAD_STAGING_DIR`, and the worker's old default derived it by
the same rule the server applies — so the worker listed **the server's real
staging directory**. `deploy/ansible/roles/hort_timers/defaults/main.yml` ships
the sweep `enabled: true` at `*:0/15`, so each tick deleted **every** staged
upload, pushes in flight included, every 15 minutes, with nothing
misconfigured. Compose shares the same volume but schedules nothing. Read from
the templates and the code, **not observed on a host**.

On Helm, UAT measured 198 of 198 scheduled ticks completing in 49 h with
**zero** deletions
(`hort_stateful_upload_staging_orphans_cleaned_total` absent from both
registries; 0.27 ms mean run). That is not a mitigation — it means the sweep
**cannot work** in this topology, and the obvious remedy for "it cleans
nothing" is a shared volume, which arms faults 1 and 2 immediately.

## Two decisions already taken (architect), so the unit does not re-open them

**A — the sweep runs in the server process, per replica, not as a worker task.**
The staging bytes belong to the process that writes them, and an OCI upload
session is a server-side three-phase protocol. The CronJob keeps its purpose
("keeps hort-server scheduler-free"): it still calls from outside, but the
admin call performs the sweep **in-process on the receiving replica** instead of
enqueuing a worker job. Service routing therefore reaches one replica per tick,
which is **accepted and must be documented**: an orphan is not urgent, it is
collected a few ticks later. **A shared staging volume is rejected** — it
reverses a reasoned chart decision, adds an RWX requirement, and arms the two
faults rather than fixing them.

**B — `HORT_STAGING_MAX_AGE_SECS` is implemented, not removed.** The chart's own
template header already promises it (*"expire staging-area uploads that have
been pending for longer than the configured window"*), and it has **zero**
references under `crates/`. Implementing it does not add an operator knob; it
makes an advertised one real. And it is nearly the defence this defect class
needs: with an age filter, a wrong key or a wrong store deletes almost nothing
live, because a live session's bytes are *usually* young.

**Correction — "a live session's bytes are young" is nearly, not exactly,
true.** The unframed `PATCH` path settles the record with a second
compare-and-swap **after** the bytes land, which slides the record's TTL to
`settle_time + max_age` while the file's mtime is the last-write time. So for
the settle latency a still-live session can carry bytes exactly window-old.
That is why **the owner's liveness answer**, not the age filter, is the defence
that alone would have prevented this defect — and why all three are built
rather than one. Defence in depth is right for an
instrument whose failure mode is destroying a user's upload.

**And the two windows must be ordered, asserted rather than assumed:** the
staging window must be **≥** the live-session lifetime
(`HORT_OCI_SESSION_MAX_AGE_SECS`). A staging window shorter than the session
lifetime deletes the bytes of a session the system still considers valid. Assert
the ordering at boot and refuse a configuration that inverts it.

## Acceptance

1. **The sweep finds a live session and does not delete its staging** — tested
   against the key the **owner actually writes**, not against a literal in the
   sweep.
2. **The sweep reads the store that is written to** (`durable`), and the
   composition root is corrected accordingly.
3. **The sweep no longer knows the token.** Instead of a second definition it
   asks the owner whether a session is live, through a port the owner
   implements. A liveness statement about a session belongs to whoever writes
   the session. The `hort-http-oci` → `hort-app` dependency is the *reason* for
   the copy and not a justification: `hort-http-oci` already depends on
   `hort-app` and `hort-domain`, so a downward-declared port needs no new edge.
   **Moving the token into `hort-domain` is rejected** — it is not a domain
   concept, and `hort-domain` would then hold one inbound adapter's wire-format
   detail.
4. **The enumeration names the owner.** `StatefulUploadStagingPort::list`
   returns `Vec<Uuid>` today (`crates/hort-domain/src/ports/stateful_upload_staging.rs:154`),
   so the sweep cannot pick the right liveness rule for an enumerated row.
   Either the enumeration carries the owner or the port asks an all-owner
   liveness question. Without that, a second stateful-upload format is swept
   only as long as someone remembers.

   **Correction:** this item cited `stateful_upload:maven:{sid}` as "an observed
   sub-key" the registry already notes. **No code writes that key** — it existed
   only in the stale registry comment that acceptance 10 corrects. The acceptance
   stands on its own reasoning; the citation was wrong.
5. **An unknown or missing owner fails closed before deleting.** A sweep that
   cannot establish who owns a row does not delete it. This is the exact
   inversion of the defect: today "no answer" reads as "orphaned".
6. **The age filter (decision B)**, with the window ordering asserted at boot.
7. **A regression probe that fails when only one side moves**, checked against
   the owner rather than the sweep. The existing pin checked the sweep's own
   literal and its doc described the failure that then happened — *"this test
   will catch the divergence … **if both are updated together**"*. A safeguard
   that only works when both sides change anyway is not one.
8. **A structurally blind sweep must say so, not report `completed`.** Today an
   empty candidate directory and "no orphans" are indistinguishable: both are
   `completed` in 0.27 ms. Make them distinguishable, so the success signal is
   not blind to the sweep's own misconfiguration.
9. **The liveness gauge is re-stated.** `hort_staging_sweep_overdue` reads `0`
   *because* a broken sweep runs punctually, and would go red if an operator
   disabled it as a remedy. At minimum a doc correction saying what it does not
   assert.
10. The stale registry comment (`crates/hort-app/src/ephemeral_keyspace.rs`,
    "observed today: `stateful_upload:oci_v2`") is corrected in the same change.
11. The worker wires the sweep today without a `hort-http-oci` dependency; if
    the liveness implementation needs registering, the unit wires it.
12. `CHANGELOG.md` **owes an entry.** This is operator-visible twice: a sweep
    that deleted nothing starts working, and an operator who enabled it on a
    shared volume was at risk. Name both.

## A question to establish, not to assume

With pod-local staging and **more than one** server replica: is an upload
session bound to a replica? The session metadata lives in `ephemeral_durable`
(potentially shared); the **bytes** are on local disk. A `PATCH` routed to a
different replica than the `POST` finds the session and not its bytes. No
stickiness or affinity appears in `upload_session.rs`, but
`docs/architecture/explanation/stateful-upload-session-cap.md` was not read.
Establish it and report. **If resumable uploads already break across replicas,
that is its own finding and not part of this item.**
