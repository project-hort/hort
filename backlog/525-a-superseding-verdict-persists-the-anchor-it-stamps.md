# 525 — A superseding verdict persists the anchor it stamps

**Issue:** #488
**Governing decisions:** ADR 0007 (the quarantine window and the fail-closed
release predicate); the column-scoped verdict write exists for issue #90 and
this item does **not** relax it.

**Read first:**
- `crates/hort-adapters-postgres/src/artifact_lifecycle.rs:122-133` — why the
  verdict commit is column-scoped. Read this before touching the write.
- `crates/hort-adapters-postgres/src/artifact_repo.rs:1444-1500` —
  `save_verdict_status_in_tx`, the statement that changes
- `crates/hort-adapters-postgres/src/artifact_repo.rs:2404-2513` — the two
  #90 tests that pin the scoping
- `crates/hort-domain/src/entities/artifact.rs:1065-1087` —
  `supersede_absent_verdict`, which stamps the anchor on the entity and its
  event
- `crates/hort-app/src/use_cases/quarantine_anchor_assembly.rs:256-286` and
  `crates/hort-domain/src/policy/quarantine_anchor.rs:263-310` — the derived
  anchor, and why it is never later than `created_at`
- `crates/hort-adapters-postgres/src/quarantine_release_candidates.rs` — the
  release sweep's selection, as #480 leaves it

## The defect

An artifact that reaches `scan_indeterminate` from status `None` and then
receives a non-blocking verdict is stored as
`(quarantined, quarantine_window_start = NULL)`, and the release sweep never
sees it again.

The entity is right: `supersede_absent_verdict` moves it to `Quarantined` and
stamps the derived anchor on the entity **and** on the `ArtifactQuarantined`
event. Only the row is wrong. The batch commits through
`commit_scan_result_with_score`, whose artifact write is column-scoped —
`quarantine_status` and `updated_at` only — so the anchor exists on the
stream and in memory, and never in the column the sweep reads.

Three readers then answer fail-closed and none of them heals it: the sweep's
pre-selection requires a non-NULL anchor, the fast path answers
`unwrap_or(false)`, and `is_window_elapsed` answers `false`. A clean artifact
with a non-blocking verdict stays held until a curator acts.

A second, legacy population has the same shape: `repair_provenance_misrejection`
set `Quarantined` with an event anchor and no row write between its
introduction and `398952e2`.

## This item

### Forward — fill a NULL anchor, never overwrite one

The column scoping is **not** the defect and must survive. It exists because
the artifact is loaded at the top of `record_scan_result`, before findings
validation, policy resolution and the findings CAS write, so the in-memory
snapshot's other columns can be stale by commit time; a full-row write-back
would clobber whatever a concurrently-committed transition wrote.

So the write becomes monotone rather than wide:

```sql
SET quarantine_status = $1,
    updated_at = $2,
    quarantine_window_start = COALESCE(artifacts.quarantine_window_start, $5)
```

This cannot clobber by construction — it only fills a NULL — and a NULL is
never a legitimately written value: every anchor assignment in the domain
writes `Some` and no production path clears the column. Where the entity
carries no anchor either, the expression is `COALESCE(NULL, NULL)` and the
write is a no-op. The CAS fence on the prior status is unchanged.

The anchor is already available at the call site: `commit_scan_result_with_score`
receives the whole `Artifact`.

### Backward — heal the stranded rows without a migration

The release sweep's `quarantined` arm tests
`COALESCE(quarantine_window_start, created_at)` and drops the
`quarantine_window_start IS NOT NULL` guard from the pre-selection. This is
the shape #480 added for the `scan_indeterminate` arm, and the same reasoning
carries it: a `(quarantined, NULL)` row is defect-produced, so it has no
legitimate reason to be anchor-less, and `created_at` is never *earlier* than
the anchor the domain would have derived for it —
`derive_quarantine_anchor` starts at `minted_at` and only ever moves earlier.
The healing is therefore conservative: it never releases before the correct
anchor would have.

No migration, no backfill, no row moved.

## Acceptance

- An artifact that reaches `scan_indeterminate` from `None` and then receives
  a non-blocking verdict carries the derived anchor **in the row** after the
  commit. Assert against the real adapter and re-read the row — not against
  the snapshot the caller passed in, which is what the existing supersede
  tests do and why they do not show this. **Fails today.**
- An artifact whose row already carries an anchor keeps it unchanged across
  the same path, even when the entity holds a different value. This is the
  #90 property: the existing
  `save_verdict_status_in_tx_does_not_clobber_other_columns` stays green
  **unchanged**. If it needs editing to pass, the write is too wide.
- A `(quarantined, NULL)` row whose `created_at + D` has elapsed is selected
  by the release sweep; the same row before that is **not**. Assert against
  the adapter's candidate list, not the sweep's outcome — `release_expired`
  releases such an artifact today when handed its id, so an outcome-level
  assertion passes without the change.
- `quarantined` selection, ordering and budget are unchanged for anchored
  rows, including
  `select_expired_falls_back_to_default_duration_when_no_policy_resolves`.
- A soft-deleted anchor-less `quarantined` row is not selected. The guard
  that would catch a precedence slip here is textual, so this needs a
  behavioural test.
- The `scan_indeterminate` arm #480 added is untouched and its tests stay
  green.

## Sequencing

Cut the branch from `develop` **after #480 has merged**: the backward half
edits exactly the statements #480 changes. The item's own file does not
conflict, but the implementation would.
