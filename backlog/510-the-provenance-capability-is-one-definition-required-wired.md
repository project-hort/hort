# 510 — Provenance capability: one definition, required wiring

**Issue:** #469, Item 9 (design doc §7.2)
**Branch:** `agent/469-item9-provenance-capability`

**Self-contained** — see `backlog/508`'s note on why #469 items no longer read
the design doc from the long-lived feature branch. Anchors below are measured
against `origin/develop` on 2026-12-06.

## What is actually wrong — measured, and it is NOT a fail-open

The entry this item comes from asked whether an empty set is fail-closed on each
path. **It is, on all three, and one path already asserts it.** Establishing
this first, so the unit does not have to and does not treat it as a security
fix:

| Path | Site | Empty set means |
|---|---|---|
| Lint | `static_validate.rs:1308,1313` — `.filter(\|f\| !set.contains(f))` | **every** format reported → over-reports. Fail-closed, noisy. |
| Ingest | `ingest_use_case.rs:854` — `resolve_late_joiner_clearance` early-returns | the artifact **stays held**. The function's own doc says "fail-closed in every direction". |
| Seed import | `seed_import_use_case.rs:36` (+ tests at `:1036`, `:1106`) | same: a format outside the set leaves the artifact held. **A third consumer the entry does not name.** |

`apply_config_use_case.rs:10256` already holds a test named for this:
*"ACCEPT: an empty `provenance_capable_formats` set fail-closes…"*, constructing
the use case **without** the builder on purpose.

**So the defect is not unsafety — it is that a deployment can be wrong while
staying safe, and nothing says so.** A composition root that forgets
`with_provenance_capable_formats` boots happily and produces a noisy lint plus
artifacts that never clear, diagnosable only by someone who knows this set
exists. The required form exists precisely so that caller **fails to build**
instead. `version_discovery_capable_formats` sits in the same constructor as a
required parameter with no stated reason for the asymmetry.

## The obstacle the entry does not mention, and the design answer

The entry says to derive the set "from the registered `ProvenancePort`
verifiers". **The server cannot ask them: it does not link them.** Measured —
`crates/hort-server/Cargo.toml` has no provenance dependency at all; the
verifier crates are depended on by `hort-app` and `hort-worker`. And the reason
is stated at the call site (`gitops_boot.rs:460-463`), which calls the set

> "necessarily static: apply runs server-side while a verifier's live enablement
> (`worker.provenance.cosign.enabled`) is a worker deploy concern apply cannot
> see"

**This is exactly the obstacle Item 8c already solved**, for exactly the same
reason — `hort-server` must not link a scanner adapter either. Its answer was a
**leaf claim crate per backend**, over `hort-domain` alone:
`crates/hort-scanner-claim-{trivy,osv}`, each exposing a `pub const CLAIM`, with
the real adapter and the composition root both depending on the claim rather
than on each other. **Mirror that.** Under this project's deviation discipline,
a shape the design names elsewhere for the same reason is the design's own
answer.

Two details that follow:

- **`ProvenancePort::applies_to(&self, format: &str) -> bool`
  (`hort-domain/src/ports/provenance.rs:479`) is a predicate, not an
  enumeration**, so a union needs a candidate list to ask over — the same
  structure as Item 8c's per-row-shape join.
- **The candidates are the format registry's keys, not protocol names.** Item 5
  landed exactly this trap: `gradle`'s handler reports `format_key() == "maven"`,
  so a set built from protocol names silently refuses every alias.
  `hort_formats::compiled_in_format_handlers()` enumerates the keys.
- **The claim and the runtime verifier must be asserted to agree**, per
  registered format — otherwise the claim crate is a second definition of the
  fact it was introduced to single-source.

## Acceptance

1. **`TIER1_PROVENANCE_CAPABLE_FORMATS` no longer lives in `hort-app`**
   (`provenance.rs:29`), and the set is derived rather than listed.
2. **`ApplyConfigUseCase::with_provenance_capable_formats` is gone** and the set
   is a **required** constructor parameter, beside
   `version_discovery_capable_formats`. This is the item's main value: deliver it
   even if point 1 lands in a reduced form.
3. **`IngestUseCase`'s equivalent builder gets the same treatment, or the commit
   body says why it differs.** "Why it differs" is an acceptable outcome — an
   unreasoned difference is not.
4. The claim/verifier agreement is asserted per registered format (above).
5. A test shows an alias is admitted when its handler's format is covered — the
   Item 5 lesson, carried over rather than relearned.
6. **If the claim-crate shape is disproportionate** for a set that is `{"oci"}`
   from two verifiers that both answer `"oci"`, that is **a finding for the
   architect** — reasoned, with the cheaper alternative named — and not the
   unit's decision to skip point 1. Point 2 is unconditional either way.
7. No new uncovered lines, per touched file, with the authoritative run named
   per file. Run `cargo llvm-cov clean --workspace` first; a stale instrumented
   binary reports doc-comment lines as uncovered. `cargo-llvm-cov` also drops
   `crates/*/tests/` sources from every report, so measure a guard's own lines by
   exporting lcov from the instrumented binary.
8. No issue, MR or backlog reference in any code comment, test or YAML.
9. `CHANGELOG.md`: decide and say why. A derived set equal to today's `{"oci"}`
   is not operator-observable; a set that **differs** is, and that difference is
   itself a finding for the report.

## Parked for Item 14, not for this item

Each capability set added to `StaticConfigValidator::new` is another place a
composition root enumerates — it is six after Item 5. A single assembled
`FormatCapabilities` is the natural end state and is the conformance proof's
question. **Do not restructure the constructor here.**
