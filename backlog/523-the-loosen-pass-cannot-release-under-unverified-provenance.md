# 523 — The loosen pass cannot release under unverified Required provenance

**Issue:** #487
**Governing decisions:** ADR 0039 / ADR 0041 (provenance clearance as a release
precondition); ADR 0007 (the fail-closed release predicate this path bypasses).

**Read first:**
- `crates/hort-app/src/use_cases/policy_use_case.rs:1583` — the pass's single
  `now` for the whole population
- `crates/hort-app/src/use_cases/policy_use_case.rs:2276-2284` — the
  `ResetToQuarantined` arm and its hard-coded `ProvenanceClearance::NotRequired`
- `crates/hort-app/src/use_cases/policy_use_case.rs:2486-2495` —
  `commit_re_evaluation`'s own `Utc::now()` and the `re_evaluate` call
- `crates/hort-app/src/use_cases/curation_use_case.rs:1591` — the curator path,
  which passes one clock to both and reads `new_status` back from the entity

## The defect

Two clocks in one commit path.

The pass reads `now` once for the whole population and decides, per artifact,
whether the observation window is still open. If it is, it takes the
`ResetToQuarantined` arm and calls `commit_re_evaluation` with a hard-coded
`ProvenanceClearance::NotRequired` — consistent with that decision, since
returning an artifact to its window releases nothing and needs no provenance
gate. `commit_re_evaluation` then calls `re_evaluate` with a **fresh**
`Utc::now()`.

If the artifact's deadline falls between the two clocks, the entity takes the
**release** arm and is handed the non-gating provenance value the caller chose
for the other arm. The result is a release under `Required` provenance that was
never verified. The window is as long as the pass runs.

The same call also stamps the caller's assumed `new_status: Quarantined` onto
the audit event while an `ArtifactReleased` was in fact committed, and computes
the repository score delta from that wrong value — so the audit record
describes something other than what happened.

## This item

Pass the derived provenance clearance on **both** arms rather than substituting
a value that is only true of one, and take `new_status` from the entity after
the transition instead of from the caller's assumption — which is what the
curator path already does. Using one clock for both decisions is an acceptable
alternative; say which was chosen and why.

No schema change.

## Acceptance

- An artifact under `provenance_mode: Required` with no verification is **not**
  released by the loosen pass even when its deadline passes mid-pass. A test
  that advances the clock between the two read points fails before the change.
- The `ArtifactReEvaluated` carries the status the entity actually reached.
- The score delta is computed from that same value.
- The existing re-evaluation tests stay green, including the in-window
  `ResetToQuarantined` case.

## Note for sequencing

#484 makes the `ResetToQuarantined` arm load-bearing for release: after it, an
artifact returned to its window is expected to release at window end. Closing
this fail-open first is the safer order.
