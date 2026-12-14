# 505 — An abstention is not a verdict: an sdist is scanned with both targets — **LANDED 2026-12-06**

**Outcome.** `PySdist` declares both evidence classes; every `Plan` arm carries
`targets: Vec<ScanMode>`; one materialisation serves both invocations over one
directory (pinned through a fake Trivy that logs each invocation with its path
and file list); and `fold_targets` applies the backend rule to targets.

**`gates_release` did not have to change at all**, which is better than the
acceptance asked for. Instead of splitting `NotApplicable`, an empty `rootfs`
report became `NoAnalyzerMatched(RootfsEmptyReport)` — and the existing arm
`NoAnalyzerMatched(_) => !role.is_constituent()` then holds a `Neither` row and
still releases a constituent. The exemption is keyed on the **role**, which is
what it was always about.

**Blast radius: exactly the four kinds named, nothing else.** `MavenJar`,
`NpmTarball`, `PyWheel`, `PySdist` move false → true; the OCI layer is unchanged
(pinned at the orchestrator, not only in the adapter). A fifth kind —
`OciManifest`, i.e. from-scratch images — was **deliberately not** moved and
came to the architect instead, as acceptance 4 required.

**Red-before is real:** the five acceptance tests, with their committed text,
run against the unfixed tree gave exit 101, 4 failed, with the defect visible as
`Err((NotApplicable, false))`. The one that passed is explained (`rootfs` was
the only target then).

**Issue:** #471
**Branch:** `agent/471-sdist-two-targets`

## The rule this serves

**hort must take a vulnerability into account when a configured scanner could
deliver it** (maintainer, 2026-12-06). The measure is the **reachability of the
finding**, not the release decision: a target that leaves a finding unseen which
the same configured scanner would produce over the same bytes violates the rule,
even if the artifact ends up held rather than released.

## The four sites, re-measured against `origin/develop` 2026-12-06 after Items 7 and 10

The issue's anchors were taken before those landed and `pypi.rs` moved.

1. **`crates/hort-formats/src/pypi.rs:1148-1151`** —
   `ArtifactKind::PySdist => LayoutRule::new(tree(GzipTar), EvidenceClasses::only(EvidenceClass::Installed))`.
   `Installed` maps to `ScanMode::Rootfs`
   (`crates/hort-scanner-claim-trivy/src/lib.rs:120`), so `fs` — the target that
   reads declarations — never runs for an sdist.
2. **`crates/hort-adapters-scanner-trivy/src/workspace.rs:488-493`** —
   `fn single_target_of(evidence) -> Result<ScanMode, PlanRefusal>`:
   `[mode] => Ok(*mode)`, everything else `Err(PlanRefusal::SeveralTargets)`.
   Its own `Display` says *"this adapter has no fold of several targets' reports
   into one verdict"* — the open question is the **fold**, not the capability.
3. **`crates/hort-scanner-claim-trivy/src/lib.rs:127-132`** — `targets_of`
   already returns a sorted, deduplicated `Vec<ScanMode>`. The plural vocabulary
   exists; only the plan refuses to use it.
4. **`crates/hort-domain/src/ports/scanner.rs:627-631`** — `gates_release`:
   `NotApplicable => false` **unconditionally**, while every other reason holds
   or holds for a non-constituent.

## The measurement that makes this a defect, not a preference

Trivy `0.76.2` (the version `docker/Dockerfile.worker` pins), three real sdists,
each in the mode the plan assigns today:

| sdist | backend | shape | `trivy rootfs` (what hort runs) | `trivy fs` |
|---|---|---|---|---|
| `six 1.17.0` | setuptools | `six.egg-info/PKG-INFO` | 1 result, 0 vulns | **0 results** |
| `httpx 0.29.0` | hatchling | root `PKG-INFO` only | **0 results** | 0 results |
| `flask 3.1.3` | flit-core | root `PKG-INFO` only | **0 results** | **2 results, 17 vulnerabilities** |

- **flask** is the rule violation: the *same tree* yields findings under `fs`
  that `rootfs` cannot see, because `rootfs`'s analyzer set is the post-build set
  and does not read `requirements.txt` / `uv.lock`.
- **six** proves the two targets are **complementary, not ranked**: `rootfs`
  finds egg metadata that `fs` misses. **A flag-flip to `fs` trades one blind
  spot for another and is not a fix.**
- httpx and flask are the modern majority; only the setuptools-built one ships
  `egg-info` at all.

## Acceptance

1. **`PySdist` declares both evidence classes** — `Declaration` **and**
   `Installed`. The measurement carries both directions.
2. **The several-targets refusal is lifted.** A layout whose classes need two
   targets yields two invocations of the same backend over the **same**
   materialised tree, not two materialisations.
3. **The fold is decided and matches the level above it:** **all targets abstain
   → held; one produces a verdict → verdict**, findings unioned. That is
   `ScanTerminalReason::NothingAnalysable`'s existing semantics for backends,
   applied to targets. An abstention must carry the surface it speaks about, so
   whether *all* or only *one* target abstained stays distinguishable — the hold
   depends on it.
4. **`NotApplicable` stops carrying two facts.** "This artifact has no scannable
   bytes" (an OCI manifest, an `Other` row) and "this target's analyzers claimed
   nothing" are different, and only the first may be exempt from fail-closed.

   **Size this before landing it.** Item 8s measured that the arm's only live
   effect today is to release four `Neither` kinds: `PySdist`, `MavenJar`,
   `PyWheel`, `NpmTarball`. Acceptance 1 covers the sdist; the split therefore
   changes hold/release behaviour for the other three as well. Report the
   measured set of affected kinds. **If it exceeds those four, that is a finding
   for the architect before the change lands** — holding an artifact that is
   released today is a risk decision, not an implementation detail.
5. **A fixture-based test, no network** (the maintainer's requirement): a
   PEP-517-built sdist with no `egg-info` whose tree carries a package surface
   under `fs`. It must be **red before the fix** and show exactly what was
   measured — empty `rootfs` report → `NotApplicable` → `gates_release == false`.
   After: the finding is produced, and when no target claims anything the
   artifact is **held** rather than released.
6. `CHANGELOG.md` **owes an entry**: artifacts of affected kinds that were
   released unassessed are now scanned, and some will be held. Name what an
   operator does about an artifact already released under the old behaviour.
7. No new uncovered lines, per touched file, with the authoritative run named
   per file. No issue, MR or backlog reference in any code comment, test or YAML.

## Relation to #473 and #474 — one sentence, three sites

| | site | the abstention is booked as |
|---|---|---|
| **#474** | `extract.rs:268` | nothing — **the abstention itself is a false positive** (an unguarded compression-ratio cap refuses a well-formed 397 KB archive) |
| **this item (#471)** | `gates_release` | "nothing to assess" ⇒ **releases** (too permissive) |
| **#473** | `is_terminal` | a **terminal verdict** ⇒ **blocks**, and displaces a completed verdict over identical bytes (too restrictive) |

The shared sentence is **an abstention is not a verdict; it is the statement
that nobody judged** — it may neither release nor displace a verdict. This item
formulates it, because the measurement is here. #473 then **applies** it rather
than restating it; #474 is independent and fixes the trigger.
