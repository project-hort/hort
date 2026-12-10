# 519 — De-configuring a repository must not delete its artifacts

**Issue:** #483
**Governing decisions:** ADR 0030 (soft delete and the expand/contract policy
for destructive DDL); ADR 0003 (CAS — bytes are reclaimed through the purge
worklist, never by forgetting about them). The event-sourced lifecycle premise
itself (`CLAUDE.md`, *Architectural Direction*) is what this violates.

**Read first:**
- `crates/hort-app/src/use_cases/apply_config_use_case/repositories.rs:24-28` —
  the apply loop over `plan.delete`
- `crates/hort-adapters-postgres/src/repository_repo.rs:640-660` —
  `delete_managed`, a bare `DELETE FROM repositories`
- `migrations/003_artifacts_cas.sql:109` — `artifacts.repository_id … ON DELETE CASCADE`
- `migrations/026_artifact_purge_worklist.sql:14-26` —
  `artifact_purge_worklist.artifact_id … ON DELETE CASCADE`
- `crates/hort-app/src/use_cases/artifact_use_case.rs` — `delete`, the
  event-producing path a deletion is supposed to take

## The defect

Removing a repository from the gitops config deletes every artifact row it
holds, directly in SQL. There is no check for a still-populated repository
anywhere between the plan and the `DELETE`.

Three things follow, and the third is the worst:

1. The artifact rows go with **no `ArtifactDeleted` event**. There are exactly
   two such paths and both delete a repository: the gitops apply through
   `delete_managed`, and the local repository deletion through
   `RepositoryUseCase::delete`
   (`crates/hort-app/src/use_cases/repository_use_case.rs:233-249` →
   `crates/hort-adapters-postgres/src/repository_repo.rs:320-336`). Neither
   checks whether the repository still holds artifacts.
2. `artifact_purge_worklist` cascades off `artifacts`. An entry there is created
   during purge preparation after a byte-release event
   (`crates/hort-app/src/use_cases/purge_use_case.rs:78-93`), so an ordinary
   live artifact has none; where one exists it vanishes with the row, taking
   the only route by which those bytes would ever be reclaimed. For the rest,
   the row that referenced the bytes is simply gone — whether the bytes survive
   as another artifact's content is decided by the cross-artifact reference
   check (`purge_use_case.rs:94-107`). Unreferenced CAS content left behind is
   the ordinary outcome, not the exception.
3. `events` has **no** foreign key to `artifacts`, so the streams survive.
   Afterwards the stream says the artifact existed and had a lifecycle and the
   catalog says it never existed. Stream and projection disagree permanently,
   and no repair closes the gap because the projection row has no identity left.

## This item

**The application-layer guard, on both deletion paths.** A repository that still
holds **any** `artifacts` row is not deletable — neither by the gitops apply nor
by the local repository deletion. The issue decides both paths are in this
stage: the ruling is against the behaviour, not against one trigger.

The refusal is a **named validation error carrying the blocking count**, not an
entry in the apply report. `ApplyReport` has counts and no refused-object entry
(`crates/hort-app/src/use_cases/apply_config_use_case.rs:332-352`), and
pre-write validation returns `Err` before that report is built (`:1533-1558`) —
so "reported like any other rejected object" names a mechanism that does not
exist.

**Any row, live or soft-deleted.** A soft-deleted artifact is still a physical
`artifacts` row and still cascades, so excluding soft-deleted rows from the
count would permit exactly the defect this item prevents. Count live and
soft-deleted alike; do not reach for the purge worklist as the criterion.

**Refuse before the first write.** The apply has no rollback and its contract is
a predictable refusal ahead of the first write, so the check belongs in
acceptance/validation, not in a later apply stage after stage-1 rows have
already been written.

**State the residual race, do not paper over it.** A count followed by the
existing unqualified `DELETE` is not atomic against a concurrent ingest. Either
make the check and the delete one statement or one transaction, or record in the
implementation that this guard is an interim mitigation whose remaining window
is closed by the foreign-key change. What the item must not do is claim a
guarantee the implementation does not make.

Deliberately **not** in this item: changing the foreign key. That is the clean
end state, covers both deletion paths at once, and is scheduled separately — it
replaces a constraint, so it falls under the expand/contract policy
(`migrations/CONTRACTIONS.toml` plus version arithmetic, a two-release shape).
It moves no row data. A trigger-based database backstop was considered and
rejected: exactly one migration uses a trigger today, and introducing the
pattern to bridge the window between this guard and the foreign-key change is
more mechanism than the problem warrants.

## Acceptance

- A gitops apply that removes a repository holding at least one live artifact
  leaves every artifact row, every worklist entry and every stream untouched,
  and reports the repository as refused rather than deleted.
- An empty managed repository still deletes.
- A repository holding only **soft-deleted** artifacts is equally refused, on
  both paths, and a test says so.
- The refusal is produced before any apply write, and a test asserts that a
  refused apply left stage-1 state untouched.
- The local (non-gitops) repository deletion is refused under the same
  condition.
- Tests drive the use-case paths, not only the adapter.
- No migration.
