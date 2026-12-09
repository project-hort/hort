# 518 — A version-addressed curation decision resolves exactly

**Issue:** #480 (part B)
**Governing decisions:** ADR 0008 (layering — an application-layer resolver
reads through a repository port, never SQL); ADR 0007 (the curator's authority,
which part A delivered and this item does not touch). No standing decision
governs the resolution rule itself; the shape is taken from the existing
digest-side precedent named below, so no new decision is introduced.

**Line citations below are against `develop` with #480 part A applied** —
that is the base this item is cut from. On a `develop` that does not yet
carry part A, the `curation_use_case.rs` numbers sit about 380 lines lower;
the symbol names are the durable anchor.

**Read first:**
- `crates/hort-app/src/use_cases/curation_use_case.rs` — `resolve_versions`
  (2622), `resolve_digests` (2677), `reduce_block_entries` (3069),
  `reduce_waive_entries` (3111), `VERSION_RESOLUTION_PAGE_LIMIT` (128)
- `crates/hort-domain/src/ports/artifact_repository.rs` —
  `find_live_rows_by_repo_and_checksums` (157) and `ChecksumMatchRow` (38):
  **this item's pattern, already in the tree**
- `crates/hort-adapters-postgres/src/artifact_repo.rs` — that method's
  implementation (194), including the `= ANY(…)` bounding argument
- `crates/hort-http-core/src/handlers/admin/curation/waive_bulk.rs` — the
  per-entry verdict surface (`releasable`, `already_released`, `unresolvable`,
  `ambiguous`, `state_not_releasable`) the block side has to match
- `crates/hort-http-core/src/handlers/admin/curation/block_digests.rs`,
  `block_versions.rs` — the block side's present refusal

## The defect

Both bulk curation verbs — `waive` and `block` — share one resolver pair: a
digest resolver and a version resolver. The digest resolver is exact. The
version resolver is not: it reads **one bounded page** of the package
(`VERSION_RESOLUTION_PAGE_LIMIT = 256`) and matches the curator's list against
it with `find(…)`, first row wins. Two defects follow, both on a
curator-facing input surface, and both silent.

### 1. A version past the page reads as "not found"

`resolve_versions` asks for `offset: 0, limit: 256` and then answers
`EntryResolution::None` for every version the page did not contain. For a
package with more than 256 live rows, a version that exists resolves to
"no such row". The curator wrote that version themselves, so the answer is not
a discovery miss — it is the system disagreeing with a list it was handed, and
reporting the disagreement as absence.

On the **waive** side the entry reports `unresolvable` and the artifact stays
held. On the **block** side it becomes a `not_found` entry and the decision the
curator asked for is simply not taken. Neither says "I only looked at the first
256".

### 2. A version carrying several rows is picked, not refused

`find(…)` takes the first match. A version string can carry more than one live
row — a PyPI release holding both an sdist and a wheel is the ordinary case,
and the resolver's own doc comment names it. So the decision lands on whichever
row the page happened to order first, and **which row the curator reviewed
cannot be established**.

The digest resolver refuses exactly this situation, and the refusal's reasoning
applies verbatim to a version: *the bytes were found; what cannot be
established is which of the rows carrying them the curator reviewed.* One
addressing mode refusing what the other picks is not a difference in risk — it
is the same ambiguity answered two ways.

## The decision: a plural, version-keyed port query

`resolve_versions` becomes exact, and it reads through a **new port method that
mirrors the digest one**:

```rust
/// One **live** `artifacts` row matched by version inside one
/// `(repository, package)`: `(version, artifact_id, quarantine_status)`.
pub type VersionMatchRow = (String, Uuid, QuarantineStatus);

fn find_live_rows_by_repo_name_and_versions(
    &self,
    repository_id: Uuid,
    normalized_name: &str,
    versions: &[String],
) -> BoxFuture<'_, DomainResult<Vec<VersionMatchRow>>> { /* default: refuse */ }
```

Every property is taken from `find_live_rows_by_repo_and_checksums`, which is
why this is the design's own answer and not a new pattern:

- **The key travels back with the row.** One question can answer with several
  rows and another with none, so a row cannot be attributed to a question by
  position.
- **Not paginated, deliberately.** This is the whole point of the item: a bound
  that dropped a version's only row would not be a shorter answer, it would be
  a different one — which is defect 1 exactly. The read is bounded by its
  inputs instead: an equality set of at most the caller's per-call entry cap,
  scoped by `repository_id` and `name`.
- **`deleted_at IS NULL`**, like every live read on this port.
- **A default implementation that returns `Err(DomainError::Invariant)`**, not
  an empty vector: "no rows" is a resolution answer a caller acts on, and an
  unimplemented adapter must not be able to hand one back. Test doubles that
  never address a decision by version then compile unchanged.
- **The status decode fails closed**, through `quarantine_status_from_sql` with
  a context string, for the reason that file documents: `QuarantineStatus::None`
  is where a substituted decode lands and is the most permissive state in the
  system.

### Why a port method and not a wider page

ADR 0008 puts the SQL in the adapter, so the alternatives are: iterate pages in
the use case until exhaustion, or ask the adapter an exact question. Iterating
pages makes the use case walk a whole package to answer a list of versions,
reintroduces an unbounded read the `PageRequest` was added to bound, and still
has to de-duplicate per version. The exact query is one round trip against a
covering index (see below) and returns at most the rows the curator asked about.

**Index — corrected after measuring.** This item originally named
`idx_artifacts_repo_name_version` on `(repository_id, name, version)`. The
better index already exists and is a different one:
`idx_artifacts_repo_name_status_covering`, defined as
`(repository_id, name) INCLUDE (version, quarantine_status) WHERE deleted_at IS NULL`.
Its key, its INCLUDE columns and its partial predicate match this statement's
filter and its *entire* projection, so the ideal plan is an index-only scan
with `version` applied to an INCLUDE column — **not** `version` inside the
index condition, which is what an earlier version of this item asked a test to
assert.

The `character(64)` operator-class concern does **not** apply, and the reason
is narrower than first stated: `character varying` shares `text`'s operator
class, so no element-type spelling is needed. Measured — binding the
parameters as `character varying` produced a byte-identical plan to binding
them as `text`, so the simple binding stands. (The checksum query's
`::character(64)[]` cast is needed because `bpchar` has its own operator
class; that is not this case.)

**A plan assertion at test-corpus size is not evidence.** Forced with
`enable_seqscan = off` over 258 seeded rows the planner chose
`idx_artifacts_name_as_published` and filtered both `name` and `version` —
every index path costs about the same on a handful of rows, so the choice is
noise. The DB-backed test therefore asserts the **correctness** property it
exists for (a row past the old page is found) and deliberately asserts nothing
about the plan. If the cost question is ever worth answering, it is answered
on a production-shaped corpus, as #450 does.

**No migration is part of this item.**

## What changes at the resolver

`resolve_versions` groups the returned rows by version and answers, per entry:

| rows | answer |
|---|---|
| 0 | `EntryResolution::None` |
| 1 | `EntryResolution::One { artifact_id, status }` |
| >1 | `EntryResolution::Many(ids)` |

`EntryResolution::Many` therefore becomes reachable from the version mode. The
two reducers already handle it and **must not change**:

- `reduce_block_entries` refuses the whole call before the first append, which
  is already the right disposition — continue-on-error is about per-append
  failures, and an unreadable request is not one.
- `reduce_waive_entries` reports `ambiguous` per entry with the candidate ids.

The doc comment on `resolve_versions` that states it *"never answers
`EntryResolution::Many`"* and names first-row-wins as the rule is the contract
being replaced; it must go, not be qualified. So must
`VERSION_RESOLUTION_PAGE_LIMIT`, and its removal is the proof the page is gone
— a const left behind with no caller invites the page back.

## And the second half: the block side's refusal becomes machine-readable

The waive side answers an ambiguity as **structured data** — a per-entry
verdict `ambiguous` carrying `candidate_artifact_ids`. The block side answers
the same ambiguity as a `DomainError::Validation` whose **prose message**
embeds the positions and ids (`reduce_block_entries`, via
`describe_ambiguous_entry`). A client that wants to re-address the decision at
the artifact id has to parse English out of a message string.

Give the block refusal the same shape the waive report already has: the
offending entries as structured members, each with its position and its
candidate artifact ids. The existing constraints hold and are load-bearing:

- **The key is never echoed.** It is operator-supplied and unbounded; the ids
  are what the curator re-addresses with.
- **Nothing is blocked.** The refusal stays *before* the first append, and the
  status code stays what it is today — this item changes the body's shape, not
  the verdict or the code.

## Acceptance

1. `find_live_rows_by_repo_name_and_versions` exists on
   `ArtifactRepository` with a refusing default impl, and is implemented in
   `crates/hort-adapters-postgres/src/artifact_repo.rs`.
2. `resolve_versions` answers `None` / `One` / `Many` exactly, reads through
   the new port method, and no longer reads a page.
   `VERSION_RESOLUTION_PAGE_LIMIT` is gone from the tree.
3. A version held by more than one live row is a refusal on the block path and
   an `ambiguous` entry on the waive path — the same disposition the digest
   mode already gives, proven by a test per verb.
4. A version that exists beyond the 257th row of its package resolves to that
   row. A DB-backed test seeds more than `256` live rows under one
   `(repository, package)` and addresses the last one; it fails on the current
   code and passes after. **This is the test that pins the defect** — without
   it the change reads as a refactor.
5. The block path's ambiguity refusal carries the offending entries as
   structured members (position + candidate artifact ids), echoes no key, and
   blocks nothing. The status code is unchanged.
6. Both verbs' existing behaviour is unchanged for every entry that resolves to
   exactly one row.
7. Every DB-backed test added carries `#[serial(hort_pg_db)]`.
8. The full local gate is green, and the change adds no uncovered lines
   (intersect the diff's added line numbers with
   `cargo llvm-cov --show-missing-lines`, per touched file).

## Explicitly out of scope

- **The curator's authority and the waive's reach.** Delivered in part A; this
  item changes only *which row* a decision addresses, never *whether* it may.
- **The digest resolver.** Already exact; it is the model here, not the target.
- **Any migration.** The index this needs exists.
- **Mechanism 1 of #480** (`select_stranded`'s waiver guard) and the open
  question behind it — what a scan waiver may say about an artifact already
  held without a verdict. Carried forward on the issue, presented separately.
