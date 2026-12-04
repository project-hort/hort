# 494 — The curation surface forgets the default observation window

Issue: #383 (register position S8-2). Scheduled for the 0.19.0 cycle.

## Why

Hort is **quarantine-by-default**: a repository with no `ScanPolicy` holds
every fresh ingest for 24 hours while the scan pipeline runs
(`DefaultPolicy::quarantine_duration_secs()` = `86_400`,
`crates/hort-domain/src/policy/scan.rs`; ADR 0007). That posture is not a
convenience default — the same doc forecloses the other reading: an operator
who wants permissive ingest declares `quarantineDuration: 0`, and "an
explicit operator zero is honoured — it does NOT fall back to this default".
A window-less repository is therefore a **declared** state, never an
unconfigured one.

Two sites on the curation surface resolve the window without that default
tier, and both reach an unconfigured repository:

1. **`crates/hort-app/src/use_cases/rejected_reevaluation.rs:143-150`** —
   `derive_rejected_outcome` computes the deadline as
   `policy.and_then(|p| artifact.quarantine_window_start.map(...))`. With no
   resolved policy the deadline is `None`, which
   `decide_rejected_transition` is contractually required to read as
   "elapsed" (`crates/hort-domain/src/policy/re_evaluation.rs:347-351`), so a
   re-evaluation whose scan verdict came out non-blocking lands on
   `ResetToReleased` instead of `ResetToQuarantined` — up to 24 hours early.
   The same function already treats "no policy" as `DefaultPolicy` for the
   threshold, the negligible lane and enforcement
   (`evaluate_scan_summary(.., None)`); the window is the one leg it drops.

2. **`crates/hort-adapters-postgres/src/curation_queue_repository.rs`**, the
   `effective_policy_duration` CTE — `COALESCE(repo-scoped, global)` and
   nothing after it, so an unmatched repository yields `NULL` and the queue
   row shows no deadline at all. Its doc comment states the precedence is
   "the same precedence `quarantine_release_candidates` uses (repo-scoped >
   global; no policy => NULL => no deadline)", and that citation is **stale**:
   backlog 132 added the default tier to the candidacy resolution
   (`crates/hort-adapters-postgres/src/quarantine_release_candidates.rs:298`,
   `.unwrap_or_else(DefaultPolicy::quarantine_duration_secs)`).

**The two are one unit and must not be split.** They are the list and the
act of a single operator instrument: fixing the verdict alone would leave the
curator's worklist saying "no deadline" for a row whose re-evaluate verb now
answers "quarantined until T" — a sharper disagreement than today's.

### What the defect costs, and to whom

`policy: None` is reachable from exactly one of `derive_rejected_outcome`'s
two callers. `PolicyUseCase::re_evaluate_one_rejected` takes
`policy: &ScanPolicyProjection` by signature and passes `Some(policy)` — a
policy mutation is what triggers it, so the branch is unreachable there.
`CurationUseCase::reevaluate` resolves through
`resolve_active_policy_for_repo` and treats an absent policy as a non-error.
So the entire affected population is the **out-of-the-box deployment**: a
repository with no `ScanPolicy`, which is the deployment ADR 0007's posture
was written for.

On such an installation the halves of one window disagree. The ingest path
stamps `quarantine_window_start` resolving the duration through the 86 400
default (`ingest_use_case.rs:3219`, `:5637`), and the release sweep holds the
artifact against that same default (`quarantine_release_candidates.rs:298`).
The curator's re-evaluate then reads that very anchor and resolves its
duration to nothing. One anchor, two readings, and the reading that
disagrees is the one that writes `ArtifactReleased`.

It takes a privileged action (`Permission::Curate` or `Admin`) on a
`Rejected` artifact whose stored evidence has since stopped blocking — a
rescan, or ADR 0064 D2's condemning narrowing dropping the findings. The
cost is that an action aimed at the **scan** axis silently satisfies the
**time** axis too, collapsing one leg of ADR 0041 invariant #6's cross-axis
conjunction on the basis of nothing.

### Census — every other window resolver has the tier

`.unwrap_or_else(DefaultPolicy::quarantine_duration_secs)` or the literal
default, in production: `ingest_use_case.rs:3219`, `:5637`;
`quarantine_use_case.rs:886`, `:1997`; `artifact_use_case.rs:1025`;
`discovery_use_case.rs:308`;
`quarantine_anchor_assembly.rs:309`; `quarantine_release_candidates.rs:298`;
`effective_repository_config_use_case.rs:105`;
`hort-server/src/composition.rs:1209`. ADR 0007's 2026-11-02 footnote
records the last approximate consumer being brought onto the same fallback.

One site omits it **with a declared reason and is not in scope**:
`crates/hort-adapters-postgres/src/held_set_reader.rs`'s `JOIN LATERAL` is
`INNER` — "no resolvable policy => no deadline => the row is not in the
category" — and that category is keyed on `provenance_mode` from the same
policy row, so a repository with no policy is legitimately outside it.

## What to do

1. **`rejected_reevaluation.rs`** — make the anchor the outer gate and give
   the duration the default tier, the shape every other resolver uses:

   ```rust
   let quarantine_deadline = artifact.quarantine_window_start.map(|anchor| {
       effective_quarantine_deadline(
           anchor,
           chrono::Duration::seconds(
               policy
                   .map(|p| p.quarantine_duration_secs)
                   .unwrap_or_else(DefaultPolicy::quarantine_duration_secs),
           ),
       )
   });
   ```

   An artifact with no anchor still yields `None`, and that is correct —
   nothing ever opened a window for it. **Do not touch
   `decide_rejected_transition`**: its `None` arm is the domain's own
   policy-free, time-source-free contract and the artifact-without-an-anchor
   case still reaches it. `reset_to_released_when_clean_and_no_quarantine_deadline`
   stays as it is.

2. **`curation_queue_repository.rs`** — add the default as the last
   `COALESCE` tier, bound as a **query parameter** carrying
   `DefaultPolicy::quarantine_duration_secs()`, never a literal `86400` in
   the SQL text: the constant has one definition and the adapter already
   imports it next door in `quarantine_release_candidates.rs`. Keep the
   resolution inside the single query — the use case deliberately does not
   pre-resolve a duration, so that the `limit` cap and the cross-repo result
   set survive. Rewrite the doc comment's precedence ladder to name the
   default tier, and drop the stale claim about
   `quarantine_release_candidates`.

3. Tests: `derive_rejected_outcome` with `policy: None`, an anchor, and
   `now` inside the default window ⇒ `ResetToQuarantined`; the same with
   `now` past `anchor + 86_400` ⇒ `ResetToReleased`; no anchor ⇒ the
   deadline stays `None`. For the queue, a no-policy repository's row
   carries `Some(anchor + 86_400)`.

## Acceptance

- A `Rejected` artifact in a repository with **no** `ScanPolicy`, whose
  stored evidence no longer blocks, re-evaluates to `ResetToQuarantined`
  while `now < quarantine_window_start + 86_400` and to `ResetToReleased`
  after it. An artifact with no `quarantine_window_start` is unaffected.
- A repository **with** a policy is bit-for-bit unaffected on both sites.
- The curation queue reports the same deadline for a no-policy row that the
  release sweep enforces for it.
- No comment in either file still asserts that an unresolved policy means no
  deadline.
- The change adds no uncovered lines.
