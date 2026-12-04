# 500 — The serving path folds the verdict over the bytes

Issue: **#459** (the open item `backlog/467` left behind). 0.19.0 cycle.

## The invariant this closes a gap against

A scan verdict is about the **bytes**, not the artifact row: one verdict per
content, narrowed to the most precise and strictest available, folded at read
time. Decided and recorded in `backlog/467` (resolved 2026-11-26, !1031) on the
maintainer's own statement that only one result per bytes makes sense and that
hort must always narrow to the strictest verdict.

The fold exists for manifest admission and manifest delivery, through
`ConstituentStatusReader`. **It does not reach the download gate.**

## Measured, 2026-11-29

- `crates/hort-http-oci/src/blobs.rs`'s module header says the handler
  *"inspects `Artifact.quarantine_status` DIRECTLY"*, and the authoritative gate
  is `Artifact::is_downloadable()`
  (`crates/hort-domain/src/entities/artifact.rs:2460`) over **one row** —
  `deleted_at IS NULL` and the status in `{None, Released}`.
- Production callers of that gate are **two**, both in one place:
  `crates/hort-app/src/use_cases/artifact_use_case.rs:590` and `:1211`. So the
  fold belongs in the application layer, once, and then it holds for **every**
  format rather than only OCI — the invariant is about bytes and says nothing
  about protocols.
- Since units 462/465 made OCI rows name-scoped, identical content can be
  `Released` under one name and `Rejected` under another, reachable wherever the
  two rows were last scanned at different times.

## The shape, and why the read side

**The query already exists and needs no new SQL or port.**
`STRONGEST_TERMINAL_CONSTITUENT_SQL`
(`crates/hort-adapters-postgres/src/constituent_status.rs`) joins `artifacts` on
`checksum_sha256`, filters `repository_id` and `deleted_at IS NULL`, orders by
the bound terminal-precedence array and takes `LIMIT 1`. Called with a single
hash it is exactly the download gate's question.

**The write side is the worse option, and concretely so.** Propagating a
*rejection* to every row over the same bytes is safe; propagating `Released` is
not — each row carries its own quarantine window anchor, so one row reaching
`Released` says nothing about a sibling still inside its own window. A
write-side fold would therefore be rejection-only and the read path would still
need the strictest-wins query for the hold states. One read-side fold is both
simpler and complete.

**What it costs is an index, not a query count.** The download path already
makes several awaited port calls, so one more point query is marginal *in
count*. What decides its cost is coverage, and coverage is missing: the only
checksum index is `idx_artifacts_checksum` on `(checksum_sha256)` **alone**
(`migrations/003_artifacts_cas.sql:115`), with no `(repository_id,
checksum_sha256)` in any migration. A popular base-image layer lives in many
repositories, so the scan returns every row over those bytes across **all**
repositories and filters `repository_id` afterwards, with a heap visit per
candidate to read `quarantine_status`.

The remedy has a precedent in this very file:
`idx_artifacts_repo_name_status_covering` — `(repository_id, name) INCLUDE
(version, quarantine_status) WHERE (is_deleted = false)` — created with the
stated rationale that *"the served-document filter cannot afford a heap fetch
per match"*. The analogue is `(repository_id, checksum_sha256) INCLUDE
(quarantine_status)`, which makes the fold an index-only scan bounded by the
rows **in this repository** over those bytes: one or two in practice, at most
the number of names binding them.

**One trap, named because it makes a partial index silently useless.** The
existing covering index is partial on `WHERE (is_deleted = false)`, the legacy
column; the fold query filters `deleted_at IS NULL`, which is a different
column. A partial index whose predicate does not match the query's predicate is
not usable for it. So the new index either matches `deleted_at IS NULL` exactly
or carries no `WHERE` at all. Decide which, state why, and verify the planner
uses it rather than asserting it does.

## The response-shaping question to resolve, not to leave

`blobs.rs` inspects the row's status directly to shape its answer (the
`Quarantined` 503 with a deadline, the `ScanIndeterminate` 503 without one, the
`Rejected` 403 and its axis), and the use-case gate is what actually refuses. If
the fold lives only in the use case, a row that is locally `Released` but
terminal over its bytes reaches the handler's shaping as servable and is then
refused underneath it — and the client's answer must still be the one the
**folded** verdict earns, with the same disclosure posture the manifest path
already settled (identical code and message for the two holds, so which hold an
artifact is in stays opaque). Resolve where the folded status enters, and say
in the report what each of the three refusal shapes answers afterwards.

## Acceptance

- The download gate refuses content that is terminal anywhere in the repository
  over the same bytes, whatever the asked row's own status says, with the
  strictest verdict winning.
- A row whose own status is a hold is unchanged — this adds a refusal over
  content, it does not release anything.
- Every format goes through the same gate; no per-format copy of the rule.
- The new index exists, its predicate matches the query's, and the report shows
  the planner using it (`EXPLAIN` on a seeded table, not an assertion).
- `cargo test --workspace` green, with a test that pins the cross-name case:
  same bytes, two rows, one `Rejected`, and the download refused under the other
  name.

## Not in this unit

- `is_promotable()` has no production caller today; leave it.
- No change to what a *manifest* path answers — that fold already exists.
- No write-side propagation and no backfill of existing rows.
