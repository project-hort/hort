# 0069 — A statement about an artifact belongs to whoever can observe it

- **Status:** Accepted
- **Enforced by:** per fact, with three structural instruments rather than one
  guard. A **required constructor parameter** for every set derived from a
  component's own declaration, so a caller that does not supply the real set
  fails to build (`ApplyConfigUseCase::new`'s
  `version_discovery_capable_formats` is the shipped exemplar, documented as
  "never a maintained format list"). An **accessor whose `Some` is the
  implementation** for every capability a format declares (ADR 0005). And a
  **source scan** rejecting a per-format decision spelled in a lower layer —
  a `RepositoryFormat` variant token, a literal collection of handler keys, a
  handler-key literal compared against a format field, or a string const
  compared later. The scan has no allow-list: a site that should carry such a
  decision declares its reason at the assertion.
- **Supersedes:** —
- **Relates:** [0005](0005-wasm-format-modules-capability-taxonomy.md),
  [0043](0043-oci-image-index-support.md),
  [0054](0054-content-level-age-evidence-anchors-quarantine.md),
  [0062](0062-never-advertise-what-you-will-not-serve.md) and
  [0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md) — the
  four decisions that derived this rule independently;
  [0008](0008-per-format-adapter-free-http-crates.md) (the dependency fence
  that is the usual *reason* a fact ends up misplaced);
  [0015](0015-apply-time-linter-inert-fields-and-naming.md) (the same shape
  one level down: a surface whose consumer does not exist);
  [0065](0065-irreversibility-is-a-first-class-property.md) (the precedent for
  distilling a rule the system already applies). Source: issue #469.

## Context

Hort serves one decision — may this artifact be served — and every such
decision rests on **statements about the artifact**: what its bytes are, whether
a scanner could assess them, whether it is part of a composition, whether its
age can be trusted. The architecture has always had a rule about *where code
lives* (ADR 0001's layers, ADR 0008's dependency fence). It has never had one
about **who gets to make a statement**, and the two are not the same: a fact can
sit in the architecturally correct layer and still be a second copy of a
statement someone else owns.

**Four accepted decisions already made the same move, each on a different
axis, each arguing it from scratch:**

| decision | the sentence |
|---|---|
| [0005](0005-wasm-format-modules-capability-taxonomy.md) | "a flag can disagree with reality" — so a format's capability is an accessor whose `Some` *is* the implementation, never a declaration beside it |
| [0062](0062-never-advertise-what-you-will-not-serve.md), [0043](0043-oci-image-index-support.md) | "Edges *nominate*; the bytes decide" |
| [0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md) D3 | "A layer's OS identity comes only from that layer's own verified bytes" |
| [0054](0054-content-level-age-evidence-anchors-quarantine.md) | "An upstream claim can be backdated. An observation cannot." |

**And the cost of not having written it down is measured.** The scanner
capability map — "can backend B produce a verdict for format F" — has **three
definitions**: two maintained lists in `hort-app`
(`crates/hort-app/src/scanning.rs`), the Trivy adapter's own derivation
(`crates/hort-adapters-scanner-trivy/src/workspace.rs`), and inside that
derivation a second copy of the format-to-kind association
`FormatHandler::scan_kind` already is. A test
(`crates/hort-worker/tests/scanner_capability_parity.rs`) exists to hold the
copies in agreement, and the module documents the arrangement as deliberate.
Convention produced a parity guard where the rule produces one definition.

The same shape recurs at `TIER1_PROVENANCE_CAPABLE_FORMATS` (one definition in
the wrong crate, wired through an optional builder beside a required one), at
three per-format field-effectivity tuples in `hort-config`, at the OCI auth
carve-out spelled twice as a path prefix, and at
`layer_media_type_is_openable` — the set of layer containers *the scanner* can
decode, held as a `matches!` in the zero-I/O domain, which the scanner adapter's
own module doc identifies as "the *scanner's* measured reach rather than this
crate's".

## Decision

**A statement a program reads belongs to the component that can be wrong about
it.** The test is written down rather than left to judgement: *the component
whose code change alters the truth of the statement.*

**D1 — One author per statement.** Two definitions of one statement is a
defect, and a guard asserting that two copies agree is evidence of misplacement
rather than a remedy. Where a statement is **joint** — each side owning one
half, as "can backend B verdict format F" is owned half by the format's layout
and half by the backend's analyzer inventory — the decision is *which half each
side owns*; the join is computed where both halves are in scope, and reaches its
consumers as a **required** parameter. D1 is not satisfied by naming a single
owner for a joint statement; it is satisfied by decomposing it.

D1 governs statements **a program reads**. It does not govern an enumeration
maintained for **people**: ADR 0017's metrics catalog and ADR 0018's auth
catalog are documentation of a surface, reviewed in the same change, and are
outside this rule in both directions — neither is an instance of the defect and
neither is a precedent for the remedy.

**One mirror is permitted, and the condition is what makes D1 implementable.**
Some media cannot import a definition: a SQL `CHECK` constraint cannot read a
Rust `const`, and a storage-level constraint is worth having as defence in depth
against a writer that bypasses the domain. So a **mirror** is permitted when all
three hold:

1. the mirroring medium genuinely cannot import the definition;
2. the parity is asserted **against the owner's definition**, not against the
   mirror's own text; and
3. the assertion carries a counter-assertion against passing vacuously.

The two live examples differ on exactly condition 2, and the difference is the
whole rule:

| | what the parity test compares | verdict |
|---|---|---|
| `jobs.kind` CHECK vs `EVENT_TASK_KINDS` | parses the **migration SQL** and compares it to the Rust constant, with explicit guards against a vacuous pass (`hort-adapters-postgres/tests/task_kind_check_lockstep_guard.rs`) | **a derivation check — permitted** |
| the staging sweep's OCI session token | asserted its **own literal** (`hort-app/src/task_handlers/staging_sweep.rs:757-761`, since deleted: the sweep now asks the owner, `hort-http-oci/src/staging_owner.rs`) | **the copy agreeing with itself — forbidden** |

The second is not a weaker check, it is **no check**: the owner's token moved
from `oci_v2` to `oci_v3` on 2026-11-22 and the test stayed green for thirteen
days while the sweep deleted the staging of in-flight uploads. Both changes were
reviewed and approved; under D1 the copy could not have been written at all.

**A registration is not a mirror.** A row in a central registry — the ephemeral
keyspace classes, the handler table — is a registration rather than a second
definition **when the owning crate exports the value and the registry imports
it**. Retyping the owner's prefix into the registry is a mirror and needs the
three conditions; importing it is not.

**D2 — A statement about a format's own bytes or protocol is a port the format
implements**, not a closed vocabulary the format extends. The dependency fence
that makes a lower layer hold such a statement — it may not depend on the format
crates (ADR 0008) — is the *reason* the statement ends up there and never its
justification: invert it into a port in `hort-domain`, with an accessor whose
`Some` is the implementation (ADR 0005).

Where the effect is dangerous the port is **declarative in its first tier**: the
format returns a description and the consumer executes it, so I/O, bounded
extraction and destination paths stay in the component that already has the
caps, the path containment and the link rules. Where the generic executions
cannot serve the case, the port carries a **second tier**: an I/O-free streaming
contribution the consumer drives, over the reader shape the case actually needs —
`&mut dyn SeekableRead` where a container is only readable with one, which is
what already crosses this port as `PayloadAccess::ReadSeek`.

(The first revision of this decision named ADR 0026's `&mut dyn Read` here. That
is wrong for the one case this tier exists to serve: a ZIP's entries are located
through its central directory, so a forward-only reader cannot open one, and
`.conda`'s outer container is a ZIP. ADR 0026's streaming contract for the
*metadata* members is untouched — this is a different member over a different
container.)

D2 does not reach a **decision the domain takes about a format**. ADR 0064's
release rule — whether a finding condemns this row or the composition above it —
is not a statement about the bytes. What the format declares is which **role**
its row has, choosing from a closed type; what each role *means* for release
stays the domain's.

**D3 — A new format adds rows; it never edits a decision taken for other
formats.** Mechanical registration in the core is expected: a handler in the
registry merge, a route tree mounted, a proxy instance, a dependency entry, a
declaration leaf, task kinds with their migration. What is forbidden is editing
a construct that encodes *other* formats' behaviour — an arm in a `match` over
format variants, a name in a maintained format list, a widened const set, a
tuple in an effectivity table, a format literal compared in a lower layer.

The reason is not contributor convenience: **every construct in that second list
is a place where adding one format can change what another format does.** The
first list cannot. Plug-and-play — a format contributed with no core change at
all — is a separate question and remains ADR 0005's.

## Consequences

- The four decisions above stop being four independent arguments and become
  four applications. A future decision in this class cites this ADR instead of
  re-deriving it.
- **A parity guard between two copies of one statement becomes a finding rather
  than a practice.** The scanner capability map's guard is the first to go, and
  its deletion is the unit's evidence that the fact has one home.
- A capability set reaching an apply-time or boot-time consumer is a required
  parameter, not an optional builder. Optional-with-an-empty-default is how a
  caller silently skips a row.
- **The rule is retrospective by construction** — distilled from what the
  system already does — so it creates no migration. Its value is at the next
  per-format fact, not at the existing ones; the existing ones are issue #469's
  backlog.
- A statement spelled as a const, a path prefix or a media type is as much a
  per-format decision as one spelled as an enum variant. Three such were found
  only after the rule was written, which is itself the argument for writing it.

## Alternatives considered

- **Leave it as convention and rely on review.** Rejected on the measurement in
  *Context*: convention produced three definitions of one statement, a parity
  guard to hold them together, and a module comment defending the arrangement.
  Convention is what the guard exists because of.
- **Amend [0005](0005-wasm-format-modules-capability-taxonomy.md) instead.**
  Rejected: 0005's context is WASM module loading, which is itself an open
  question, so a general rule about where statements live would sit inside a
  decision whose premise is under renegotiation and be findable only by someone
  already reading about WASM.
- **Follow [0017](0017-metrics-catalog-canonical.md)'s accepted duplication.**
  0017 states that "a small amount of result-enum duplication across adapters
  is accepted in exchange for keeping metric concerns out of the domain", and
  that is the position this ADR departs from — but the two do not conflict.
  0017 accepts duplication of a **shape**: `IngestResult`, `StorageResult` and
  `EventStoreResult` each classify a *different* operation's outcomes, and what
  repeats is `{Success, …, Error}`. D1 forbids two definitions of **one**
  statement, where a copy can disagree with the original and a guard is needed
  to notice. 0017's holder rule ("enums belong with their emitter") is D1's
  answer for that fact class.
- **A catalog document, as 0017 and 0018 use.** Rejected here: the enforcement
  available for this rule is a build failure — a required parameter, an
  accessor, a source scan — which is the stronger instrument. A catalog would
  add a second copy of exactly the kind D1 forbids.

## Amendments this decision carries

Applied in place in the amended record; listed here so a reader of this decision
knows what moved with it.

1. **[ADR 0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md),
   new amendment section** — the row's **role** in a composition (constituent /
   composition / neither) becomes a declaration the format makes, choosing from a
   closed type `hort-domain` owns, with *neither* the inherited answer. D1-D5 are
   unchanged in substance: the verdict stays on the manifest, and what each role
   *means* for release stays 0064's. The exhaustive match that admitted no fourth
   answer is relocated to the declaration type, not dropped. **Declaring the
   composition role stays reserved to OCI** until a separate decision opens it,
   because the composition path assembles an OCI image layout from manifest bytes
   (0064 D1) and a second composition-shaped format would need its own assembly,
   ordering and completeness precondition.

**No amendment to [ADR 0017](0017-metrics-catalog-canonical.md).** D1's scope —
statements a program reads — leaves 0017's catalog and its accepted result-enum
duplication outside this rule, so the two coexist without either moving. The
*Alternatives considered* entry above records why, because a reader who reaches
0017 first will expect a conflict.

**[ADR 0005](0005-wasm-format-modules-capability-taxonomy.md) needs no
amendment from this decision**, but it imposes one obligation on every unit that
adds a member under D2: 0005 requires each shipped member to be recorded as
WIT-mappable with no format structs crossing the boundary, and notes that an
amendment landing after the WIT boundary freezes "would be a breaking change for
every module author". That record is kept in 0005's realisation notes, as it is
for `MultiFileArtifact` and `VersionDiscovery`.

## Not decided here

- **Whether a format may declare that its artifacts compose.** That changes the
  vocabulary [0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md)
  D1/D4 decide over, and 0064's own "Not decided here" records the non-OCI case
  as "out of scope deliberately, not by omission". Carried by this decision's
  0064 amendment, which settles the row role and leaves the composition
  capability open.
- **Plug-and-play.** Whether a format may be contributed without rebuilding the
  server is [0005](0005-wasm-format-modules-capability-taxonomy.md)'s question
  and stays open. D3 says what registration costs when it is *not* available.
- **The multi-repository split.** Deferred; it consumes this rule rather than
  deciding anything about it.
