# 511 — The decision census carries its answers, not just its questions

**Issue:** #469
**Type:** distillation (D7), plus one small guard change. **No new scope.**

## Why this exists, and why it is not optional

`crates/hort-app/tests/format_decision_census.rs` is the durable ledger of
format-layering decisions. Measured on `origin/develop` 815bacee (2026-12-08)
it holds **35 entries**: 25 `NotAGate`, 2 `Remedy`, 1 `Exclusion` — and **7
`Unresolved`**. The 2026-12-06 reading of this paragraph said 37 entries with
4 `Remedy`; two `Remedy` entries have since left the inventory as their
remedies landed. Re-measure rather than trusting either figure — the bucket
counts move with every item, which is why acceptance criterion 3 asks for them
to be updated rather than matched. **The seven `Unresolved` ids are unchanged**,
and they are the subject of this item: `prefetch-content-type`,
`sidecar-metadata`, `per-version-payload`, `per-format-keyspaces`,
`task-kind-classification`, `upstream-verification`, `provenance-carriage`.

**Six of those seven have a worked-out verdict** — and the verdicts live in
`docs/plans/469-format-contract.md`, **which never merges** (the architect
workflow's D7 requires planning docs distilled and deleted before the
initiative closes, and `docs/plans/` does not exist on `main`). The #469
feature branch is also no longer the working base (`backlog/508`), so nothing
pushes that distillation along any more.

**Two of the six are already partly owned by an ADR, and that changes what this
item may write.** A design review censused the ADRs and refuted the absolute
form of the claim above:

- **ADR 0069:116-120** states the rule D-2's *corrected* remedy rests on — "a
  row in a central registry … is a registration rather than a second definition
  **when the owning crate exports the value and the registry imports it**;
  retyping the owner's prefix into the registry is a mirror and needs the three
  conditions". It does not record D-2's five writers, the composition-root
  implementation, or the read-side guard gap.
- **ADR 0006:13** states the standing decision D-8 invokes — "**Every**
  pull-through fetch verifies a checksum … Verification uses the protocol-native
  digest where one exists". It does not record Go's `h1:` mechanism or the
  format-owned verifier port the verdict proposes.

So the appendix is the only located record of the **complete** six verdicts, and
not of every sentence in them. The consequence is a constraint, not a caveat:
**an entry must not retype what an ADR owns.** ADR 0069 D1 gives a statement one
author and permits a mirror only under three conditions, so folding ADR 0006's
verification rule or ADR 0069's registration rule into a census reason *in full*
would manufacture exactly the guarded coexistence this initiative's own criterion
calls a defect. For D-2 and D-8 the entry therefore names the ADR as the
authority — an ADR number is a durable anchor and the comment rule allows it —
and carries only what the ADR does not record. The other four verdicts were not
found in the ADR or `docs/architecture/` census and travel in full.

So the situation today is: **the guard that exists to track open format
decisions will outlive the answers to six of them.** One of those answers is
the maintainer's own, given on 2026-12-05. That is not a tidying backlog item;
it is the difference between a decision ledger and a list of questions nobody
can answer twice.

The six analyses are reproduced **verbatim** in the appendix below, so this file
is their durable home even before the guard is touched.

## The seven `Unresolved` entries, and what each is owed

| census key | verdict reached | this item |
|---|---|---|
| `task-kind-classification` (98 sites) | D-1: *"the lists are in the right place; 'not a gate' was too strong"* | fold in |
| `per-format-keyspaces` (5 sites) | D-2: *"a gate, but my remedy was unimplementable"* | fold in, **keeping the refutation** — the entry must not read as if a remedy is pending |
| `sidecar-metadata` (31 sites) | D-4: *"a gate. One neutral member; the carriage moves with it"* | fold in |
| `per-version-payload` (6 sites) | D-5: *"a gate, and the smallest sufficient move is the payload, not the builder"* | fold in |
| `provenance-carriage` (30 sites) | D-7: *"a gate, and it is distinct from Item 9's capability"* | fold in — **and see "new scope" below** |
| `upstream-verification` (24 sites) | D-8: *"answered: Go is in. And ADR 0006 needs no amendment"* — the maintainer answered 2026-12-05 | fold in — **and see "new scope" below** |
| `prefetch-content-type` | **none.** No D-entry exists. | stays `Unresolved`, and the entry says so explicitly rather than by omission |

## Acceptance

1. Each of the six entries carries its verdict and the reason, in the
   disposition the verdict implies. **The disposition is the verdict's, not the
   unit's** — if a verdict does not map cleanly onto `NotAGate` / `Remedy` /
   `Exclusion` / `Unresolved`, that is a finding for the architect, not a
   judgement call. D-2 is the likely case: a gate whose remedy was refuted is
   not the same as a gate awaiting one. **D-2's own disposition is settled** and
   is not a decision this unit makes: a design review resolved it as `Remedy`
   for the *corrected* composition-root registration, with the original
   import-direction proposal expressly refuted. The reason has to carry both
   halves — the refutation and the corrected mechanism — so the entry cannot
   read as "remedy pending". The other five map cleanly: D-1 `NotAGate`; D-4,
   D-5, D-7 and D-8 `Remedy`.
2. `prefetch-content-type` stays `Unresolved` **with its reason stated as
   "no analysis exists yet"**, so a reader can tell an unanswered question from
   an unrecorded answer.
3. The guard still fails for the right reasons: the counter-assertions that
   make it able to fail are preserved, and the bucket counts updated.
4. No `docs/plans/` path is referenced from any code comment or test — the
   verdicts travel as text, not as a pointer to a file that will not exist.
   (The repo rule against issue/MR/backlog references in comments applies here
   too: state the decision, not where it was taken.)
5. No new uncovered lines. Run `cargo llvm-cov clean --workspace` first, and
   note that `cargo-llvm-cov` drops `crates/*/tests/` sources from reports, so
   this file's own lines need an lcov export from the instrumented test binary.
6. No `CHANGELOG.md` entry: nothing an operator can observe changes.

## New scope these verdicts imply — **NOT part of this item**

Two verdicts name work that no item covers. Recording them here so they are not
lost, and **not** scheduling them: new scope is the maintainer's call.

- **D-7 `provenance-carriage`.** Item 9 makes *whether* a format can carry
  provenance one definition; *how* an attestation travels (referrers, the
  simplesigning and sigstore-bundle media types, the subject edge) is a second
  fact, and the verdict says plainly that **no item covers it**.
- **D-8 `upstream-verification`.** The maintainer's answer opens the
  verification shape for a new ecosystem. That is a feature, not a distillation.

## The larger residual this item does not close

This covers the **decision ledger** only. The rest of
`docs/plans/469-format-contract.md` — the §-numbered design sections the landed
items were specified from — still owes D7's distillation into ADRs and
Diátaxis pages, and `backlog/509` records that it now has nothing driving it.
That is its own item, larger than this one.

---

# Appendix — the eight decisions, verbatim

Reproduced unchanged from `docs/plans/469-format-contract.md` so that deleting
that file loses nothing. **D-3 and D-6 are included although they are already
landed** (#470 and Item 7 respectively): a landed decision's reasoning is still
the record of why the shape is what it is.

### D-1 `task-kind-classification` (98 sites) — **the lists are in the right place; "not a gate" was too strong.**

*Round 7 narrowed this verdict.* The placement argument survives review; the
completeness argument does not.

Verified. `REQUEUE_ON_LEASE_EXPIRY_KINDS` and `NO_REQUEUE_ON_LEASE_EXPIRY_KINDS`
(`hort-domain/src/ports/jobs_repository.rs:1042,1110`) are disjoint, their union
is **exactly** `EVENT_TASK_KINDS`, and
`requeue_policy_is_exhaustive_over_event_task_kinds` already makes a new kind
"a compile-and-test failure until someone classifies it, rather than a kind that
silently inherits either behaviour".

**The placement is right, and round 7 confirmed the reason at the call site.** The
lease sweep calls `requeue_abandoned(REQUEUE_ON_LEASE_EXPIRY_KINDS, …)`
(`task_dispatcher.rs:1121-1131`). A handler map exists on the dispatcher, but the
claim loop derives only the **locally registered** kinds (`:557-559`) while the
sweep deliberately handles a kind absent on that replica (`:1114-1119`). So the
swept row's handler instance is **not guaranteed**, the fact must be reachable
without it, and a required `TaskHandler` member would not be. This is H20's
constraint again — a join must be over compile-time declarations, never live
registrations.

**But the completeness argument was too strong, and this is the correction.** The
exhaustiveness test proves the two sets are duplicate-free, disjoint, and that
their union equals `EVENT_TASK_KINDS` in both directions
(`jobs_repository.rs:3115-3154`). It does **not** prove a kind sits in the
*correct* half. Changing an existing handler's side effects changes whether
replaying it is safe and alters neither set nor that test. So the fact *is* owned
by the handler in D1's sense — the handler's code change alters the truth of the
statement — and what the structure closes is the **silent default**, not the
staleness.

**Verdict as corrected: the lists stay where they are**, because the call-site
constraint is decisive and no alternative satisfies it — **and the residue is a
review obligation rather than a structural one**: changing a handler's effects
requires re-checking its requeue classification. Still not a #469 gate, because a
format adding a kind does classify it and that is the additive step. But the
design no longer claims the test makes the classification safe.

Adding a kind is **additive registration**: two disjoint lists plus the
`jobs.kind` migration, and that migration is D1's *permitted mirror* (the medium
cannot import the constant, the parity is asserted against the owner, and the
assertion cannot pass vacuously).

**The authority classifications stay too, and for a different reason.**
`DESTRUCTIVE_TASK_KINDS`, `ADMIN_INVOKABLE_TASK_KINDS` and the `DESTROY_*` sets
are not statements about what a handler does; they are statements about **what
authority the system requires before running it**, which ADR 0067 makes the
authorization model's. Letting a handler declare its own destructiveness is
caller-controlled exemption. Out of this contract's scope, stated rather than
omitted.

**Round 7 flagged the permissive default here as a severity-1 bypass. Verified at
the code it is narrower, and the honest size matters.** The fail-closed chain
holds for everything it can observe: `task_invocation_destructive_authority`
returns `Ok(None)` for a kind outside both authority groups
(`authorization_events.rs:902-919`) — but a kind absent from
`ADMIN_INVOKABLE_TASK_KINDS` cannot be invoked at all, and a kind that **is** in
`DESTRUCTIVE_TASK_KINDS` with no authority arm is a `DomainError::Invariant` both
call sites treat as a refusal, so a fourth kind added to the set without deciding
what it destroys cannot run unauthorized.

What nothing catches is a kind whose **behaviour** destroys and which was never
entered into the set at all. That is not a broken gate; it is an **undeclarable
fact** — no test can know a handler destroys something. It is the same class as a
new DB test omitting `#[serial(hort_pg_db)]`, and this repository closes that
class with a **source scan over the behaviour** rather than a parity test
(`db_tests_are_serialized`, `jobs_row_has_one_owner`, `no_sensitive_drops`). The
fitting shape is a heuristic scan: does a handler reach a delete/purge/archive
port method while its kind sits outside both authority groups? Carried to the
maintainer separately; not this initiative's work.

### D-2 `per-format-keyspaces` (5 sites) — **a gate, but my remedy was unimplementable.**

*Round 7 refuted the mechanism.* All five writers are `hort-http-*` crates
(`hort-http-cargo/src/index_cache.rs:233` and `upstream_pull.rs:584`,
`hort-http-pypi/src/simple_index.rs:461`, `hort-http-maven/src/sidecar.rs:129`,
`hort-http-npm/src/upstream_pull.rs:949`), **each of which depends on
`hort-app`** — and `KEYSPACE_REGISTRY` lives in `hort-app`
(`ephemeral_keyspace.rs:49-63`). "The registry imports the writer's export"
reverses that edge into a **cycle**, which ADR 0008 forbids. I proposed it without
checking which crates the writers are in.

ADR 0069 draws the line correctly: a registry row is a *registration* when the
owning crate exports the value and the registry imports it, a **mirror** when the
registry retypes it. These five retype it
(`hort-app/src/ephemeral_keyspace.rs:74,82,96,110,129`), so **the gate is real and
only the direction of the fix was wrong.**

**Corrected remedy: registration at the composition root** — the one place that
already sees both sides, which is the same answer D1 gives for any joint fact
(compute the join where both halves are in scope, hand it on as a required
parameter). The registry becomes something the composition root populates from
each writer's exported prefix, not a table in `hort-app` that retypes them. The
unit's first task is to settle that mechanism; it is **not** to move five
literals.

The read side is the other half — and the existing guard shows why:
`ephemeral_keyspace_exhaustive` checks **write** sites only, which is exactly how
the sweep's *read* of a `Durable` prefix through the `Evictable` store
([#470](https://gitlab.kdp.kloni.cloud/pub-projects/hort/-/work_items/470)) was
never caught. **So the guard gains the read side in the same unit.** A prefix
reached through a registration cannot drift; a *class* read against the wrong
store still can, and that is a second fact needing its own assertion. Round 7
confirmed the gap precisely: the guard checks that a write prefix matches some
registered row and that the row is reachable
(`ephemeral_keyspace_exhaustive.rs:1274-1303,1344-1355`) and **never that a read
uses the store the class names** — which is the half #470 fell through.

### D-3 `staging-session-key` (2 sites) — **#470's, and the shape is decided here.**

The sweep must not know the token. `hort-app` cannot depend on `hort-http-oci`
(the cycle is real, and it is the *reason* for the copy, never its
justification). Two shapes satisfy D1; the second is chosen:

1. the token moves to a type both crates reach — but the token is not a domain
   concept, and `hort-domain` would then hold a wire-format detail of one
   inbound adapter;
2. **the sweep asks the owner whether a session is live, through a port the
   owner implements** — a liveness statement about a session, owned by whoever
   writes the session. The sweep stops knowing about key spaces entirely, and a
   second stateful-upload format is then swept by construction rather than by
   someone remembering.

Shape 2 is D2's own form, and it is what #470's acceptance point 3 asks for.
**Not fixed in this initiative.**

**Round 7 refuted one sentence of this, and it is the sentence that mattered.** I
claimed a second stateful-upload format would then be swept "by construction".
It would not: `StatefulUploadStagingPort::list` returns **`Vec<Uuid>` only**
(`stateful_upload_staging.rs:148-154`), with no writer format attached, so the
sweep cannot choose the right owner's liveness rule for a row it enumerated. The
port direction itself is fine — `hort-http-oci` already depends on `hort-app` and
`hort-domain`, so a liveness port declared downward in `hort-domain` needs no new
edge — and the worker's composition has no `hort-http-oci` dependency today
(`hort-worker/Cargo.toml:20`), which the unit must wire.

**So #470 carries two obligations, not one:** the liveness port, *and* an
enumeration that identifies the owner (or an all-owner liveness contract). And
the missing-or-unknown-owner case **fails closed before deletion** — a sweep that
cannot establish who owns a row must not delete it, which is the inverse of the
behaviour that made #470 a defect.

### D-4 `sidecar-metadata` (31 sites) — **a gate. One neutral member; the carriage moves with it.**

`FormatHandler::extract_wheel_metadata_bytes` is PyPI's name on a general fact:
*this artifact carries a sidecar metadata blob, extractable from its bytes*. The
core decides it today by a `.whl` suffix test in `IngestUseCase`
(`ingest_use_case.rs:3572`) — a statement about a format's own bytes, held by
`hort-app`, which is D2 exactly.

**Decision: a format-neutral contract member, and the edge kind, the backfill
task kind and the metric label move with it.** Leaving the carriage behind would
re-create the gate one layer down: a second format with a sidecar would add
`"conda_metadata"` beside `"wheel_metadata"` and a second backfill kind, which is
the forbidden column. The edge kind becomes one neutral kind the format names its
subject with; the metric's `format` label already derives from
`RepositoryFormat`'s `Display`, so the metric needs no per-format row.

**The unverified fact is disproved, and the decision survives with a migration
obligation.** Round 7 found a production consumer outside Item C's three-crate
scan: the PyPI hosted-index reader keys a batched content-reference query on the
literal `"wheel_metadata"` and uses the returned hash to advertise PEP 658
metadata (`hort-http-pypi/src/index_source.rs:194-211,273-288`). A second reader
is `wheel_metadata_use_case.rs:259-271`; the backfill adapter's query is
wheel-only by `path LIKE '%.whl'` (`artifact_repo.rs:996-1005,1015-1054`), and
migration 013 names the value in comments rather than a constraint.

So the neutral member is still right — and **a generic edge-kind substitution is
not a rename but a data migration**: existing rows carry `"wheel_metadata"`, and
every reader including the PyPI index must move with them. **The unit carries that
compatibility path, or it keeps the stored kind and neutralises only the
contract member.** Deciding which belongs in the unit, against the reader census,
not here.

One shape to avoid, which round 7 names: keep this an **accessor whose
implementation is the answer** (the existing `None` default plus PyPI's override,
`format_handler.rs:1226`), never a `supports_sidecar` flag beside it — ADR 0005's
"a flag can disagree with reality".

### D-5 `per-version-payload` (6 sites) — **a gate, and the smallest sufficient move is the payload, not the builder.**

`PerVersionPayload`'s *variants* have **zero** production uses in scope; the
census sees the decision only through six format-named payload types
(`index_serve.rs:184-504`). The enum exists in `hort-app` because "`hort-app`
does not depend on `hort-formats`" — the dependency fence as the reason for the
closed sum, again.

Moving the whole index builder behind a port is the larger change and is **not**
chosen: the builders legitimately live beside their formats already, and what
crosses the fence is only the *shape* of what they return. **Decision: the
serving layer takes an opaque, format-owned payload** — the format renders its
own per-version document and the serving layer carries it — so a new format adds
a renderer and no variant. This is ADR 0026's shape one axis over: the consumer
holds a stream it does not interpret.

**The unverified fact holds — round 7 built the reader table and it falls in this
verdict's favour.** `hort-app` touches only the spine: the filters read `status`
and retain or drop a whole entry (`index_filters.rs:201-210,260-277`), and the
virtual merge reads `version` and the whole entry
(`index_serve.rs:645-672,686-699`). **No `hort-app` production path reads a
payload field.** Every payload reader is a format builder
(`hort-formats/src/{npm,pypi,cargo}/index.rs`, `maven/metadata.rs`), which is
where this verdict puts them.

**One constraint the verdict must carry, and it rules out the obvious
simplification.** "The format renders its own per-version document" must **not**
become a pre-rendered per-entry document: Maven chooses between its A-level and
V-level document and aggregates `lastUpdated` **across the surviving entries**
(`maven/metadata.rs:137-155,167-189`), and `IndexBuilder::build` receives the
**post-filter** set (`index_serve.rs:756-770`). So the shape is an **opaque
payload carried through the spine, plus a format-owned builder stage that still
runs after filtering** — the filter order is load-bearing and must survive.

And, again, no declared format tag beside the payload whose value could diverge
from the payload's own implementation.

### D-6 `refusal-reported-as-oci` (7 sites) — **a gate, and it is Item 7's own tail.**

`DiscoveryResult::OciUnsupported`, its twin in self-service prefetch, their
`oci_unsupported` metric labels and `OCI_UNSUPPORTED_MESSAGE` (**defined twice**)
name OCI for a refusal that is about *any* format without version discovery.
Item 7 replaces the comparison with a derivation; **it renames what it reports in
the same change**, and the message gets one definition.

This is the cheapest of the eight and the most visible: the refusal is an API
answer every client reads, and it currently tells a cargo user that OCI is
unsupported.

### D-7 `provenance-carriage` (30 sites) — **a gate, and it is distinct from Item 9's capability.**

Item 9 makes *whether a format can carry provenance* one definition. Carriage —
**how** an attestation travels: referrers, the simplesigning and sigstore-bundle
media types, the subject edge — is a second fact, and the census is right that no
item covers it.

It is **not** part the composition exclusion. Composition is "which rows make up
one artifact"; carriage is "where a format's protocol puts an attestation about
one". A format that carries attestations but composes nothing (a signed crate,
a signed wheel) needs carriage and no composition, which is the test that
separates them.

**Decision: carriage is part of the provenance capability declaration** — the
format that answers "I can carry provenance" is the only component that can say
how, and ADR 0069 D2 makes that a port it implements. **A new backlog item**
(Item 9b), after Item 9, scoped to the subject edge and the media-type
vocabulary; the cosign/sigstore helpers in `hort-domain/src/oci.rs` move with it.

Round 7 confirmed the separation at the code — the verification path fetches
`oci_subject` referrers and extracts signature layers without invoking
composition acquisition, and the subject is read from the referrer's own
descriptor (`provenance_orchestration.rs:1013-1053`,
`provenance_cascade.rs:640-662`, `oci.rs:1970-2013`) — **and corrected the
example I used to argue it.** A signed crate or wheel is *not implemented today*:
both provenance verifier adapters apply only to OCI
(`hort-adapters-provenance-sigstore/src/lib.rs:171-177`,
`hort-adapters-provenance-cosign-key/src/lib.rs:215-222`). The separation is real
in the code; my illustration was hypothetical and is now stated as such. Item 9b
exposes **implemented** carriage through the capability accessor, never a
`can_carry_provenance` boolean paired with a separate media-type table.

### D-8 `upstream-verification` (24 sites) — **answered: Go is in. And ADR 0006 needs no amendment.**

*The maintainer answered on 2026-12-05: "ja, go möchte ich auch selbst benutzen.
sollte also zeitnah berücksichtigt werden." So the verification shape opens.* The
reasoning below is kept because it was wrong in an instructive way, and the
corrected verdict follows it.

`HashAlgorithm { Sha1, Sha256, Sha512 }` plus `VerifiedIngestRequest` make "a
whole-byte digest in one of three algorithms" the only verification shape. ADR
0006 is the standing decision: *a format that cannot verify cannot proxy*.

Go does not fit. A Go module's upstream authority is `go.sum`'s **tree hash** —
a digest over a file list, not over one byte stream — backed by a transparency
log. Making it fit is not a new enum variant; it is a second *kind* of verifier.

I carried this to the maintainer as a trust-model question, framed as "open the
shape or exclude Go". **That framing was wrong, and reading ADR 0006's Decision
rather than my memory of it is what corrects it.**

ADR 0006 decides: *"Verification uses the **protocol-native digest** where one
exists"*, and its Consequences say *"adding a new format requires implementing
**its checksum source**; a format with no verifiable digest cannot be a proxy
format."* That decision is **already format-relative**. Go's protocol-native
digest is `h1:` — and Go therefore **has** a verifiable digest. **ADR 0006 is
satisfied by Go, not violated by it**, and it needs no amendment.

What cannot express Go is the *mechanism*: `HashAlgorithm { Sha1, Sha256, Sha512 }`
and `UpstreamPublishedChecksum` assume the digest is taken **over the raw byte
stream** (`checksum.rs:12-45`, `ingest_use_case.rs:381-432,1529-1568`). Go's `h1:`
is SHA-256 over a sorted summary of file names and their per-file content hashes
(`dirhash::Hash1`), so it is unaffected by zip ordering, compression and metadata
— a different *operation*, not a different trust source.

**So D-8 is a D2 gate like the rest, with the same remedy shape:** the
verification operation becomes a port the format implements, replacing a closed
algorithm enum in the domain. ADR 0006's invariants are untouched and in fact
better served — every fetch still verifies, `ingest_verified` stays the single
funnel, a mismatch still rejects at the door — and the gate stays **structural**
in ADR 0005's form: a format whose verification accessor is `None` **cannot
proxy**, which is exactly "a format that cannot verify cannot proxy" expressed by
the type system instead of by an enum's arms.

**Two premise corrections from round 7, which matter for the unit:**

- `h1:` is not "a digest over a file list" loosely: it is SHA-256 over a sorted
  summary of **names and per-file content hashes**, and a module's `/go.mod`
  entry is a *separate* hash from the module zip's.
- "`go.sum` backed by a transparency log" is **too universal**. `go.sum` is itself
  a known-value source; the checksum database is consulted when `go.sum` lacks an
  entry, and private or sumdb-disabled modules have no transparency-log backing at
  all. **The unit must not design as though the log were always there** — and
  whether hort consults sumdb is a separate question from whether it can verify
  `h1:`, which it can without one.

**A new backlog item** (Item 17), and it is the first unit whose motivation is a
format the repository does not yet serve.

### And one the census left outside its scope

`B9` / `ecosystem_supported` (`hort-adapters-scanner-osv`) has no item.
**Decision: it joins Item 8s**, the scanner seam's specification — the split is
already stated (the format declares its ecosystem; OSV owns which ecosystems it
matches), and it is the same join as `scanner-reach`. A separate item would
design half a seam twice.

### What this leaves

Of the 25 measured gates, counted the way Item C's inventory counts them — round
7 showed my first tally got 25 by splitting D-1 in two and dropping the OCI auth
carve-out, which is category-inconsistent:

- **15 already have an item** — the 14 in-scope remedies plus the OCI auth
  carve-out (Item 16), which is out of the scan's scope but not out of the design.
- **1 is D-1**, which stays where it is with a review obligation named.
- **1 is the composition exclusion.**
- **7 are newly assigned here**: D-2, D-4, D-5, D-6, D-7 (Item 9b), D-8 (Item 17)
  and B9 (into Item 8s).
- **1 is #470's** (D-3), with its shape decided and two obligations, not one.

**Nothing is unassigned.** Round 7 confirmed that independently against the
inventory.

**Three of my verdicts were wrong and are corrected above** — D-2's mechanism was
a dependency cycle, D-3's "swept by construction" was false, D-4's premise was
disproved by a reader in a crate the census does not scan — and **D-1's was too
strong**. Two verdicts rested on an unverified fact; round 7 settled both, one
each way. The pattern is the familiar one: every error was a claim about code I
had not read, in a layer the measurement did not cover. Both surviving design
units **build the cross-product table before choosing a signature**, which is the
one process rule this initiative earned the hard way.

