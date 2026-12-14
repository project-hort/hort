# 508 — The virtual-serve capability is declared by the serving crates

**Issue:** #469, Item 5 (design doc §4 D)
**Branch:** `agent/469-item5-virtual-capability`

**This item is self-contained.** Earlier #469 items read the design doc on the
long-lived feature branch; that branch has accumulated a parallel history of
changes develop already carries in squashed form, so merging develop into it
conflicts on every commonly-touched file. Everything this item needs is quoted
here, and the branch is cut from `develop`.

## The rule, quoted from §4 D

> So this lands on **§4 D's shape**: the crate that owns the splice point
> declares, and the composition root supplies the set.

And the reason the *handler* is not the declarant, from the same section:

> a fact about what another crate does is not the handler's to assert

A format is served virtually by an **inbound HTTP crate**, so the fact "this
format can be served virtually" belongs to that crate, not to the format
handler and not to a list in `hort-config`.

## Anchors, re-measured against `origin/develop` 2026-12-06

- `crates/hort-config/src/repository.rs:457` — `VIRTUAL_SERVE_SUPPORTED_FORMATS`,
  the list to delete
- `crates/hort-app/src/lint/static_validate.rs:710-716` — the constructor (see
  the pattern note below)
- `crates/hort-app/src/use_cases/apply_config_use_case.rs:725` —
  `PRE_WRITE_REJECT_ROWS`
- `crates/hort-app/src/use_cases/apply_config_use_case/virtual_members.rs:105,125`
  — **a site the original entry did not name**: it reasons about
  `VIRTUAL_SERVE_SUPPORTED_FORMATS` in comments, so deleting the const leaves
  that prose dangling
- The four crates that serve virtually today: `hort-http-{cargo,maven,npm,pypi}`
  (`crates/hort-http-*/src/lib.rs`)

The doc anchors the original entry named — `declare-gitops-config.md:163-167`,
`apply-time-linter-rows.md:125`, ADR 0031 `:132`, and the metrics catalog's rule
list — are **not** re-measured. Re-verify each before editing and report any
that moved.

## The required-parameter shape is a pattern with four instances, not a template

`StaticConfigValidator::new` already takes four capability sets as **required**
parameters:

```rust
pub fn new(
    provenance_capable_formats: Arc<HashSet<String>>,
    version_discovery_capable_formats: Arc<HashSet<String>>,
    composite_capable_formats: Arc<HashSet<String>>,
    scan_coverage: Arc<ScanCoverage>,                     // Item 8c
    effective_storage_backend: Option<EffectiveStorageBackend>,
) -> Self
```

So the virtual-capable set is the **fifth** instance, wired in composition roots
that already wire four. **Mirror the shape; do not invent one.** Under this
project's deviation discipline, following a convention the design names is the
design's own answer rather than a choice.

## Acceptance

1. The virtual-capable set is the **union of the formats each mounted inbound
   crate declares it serves virtually**, passed to `StaticConfigValidator` as a
   **required** parameter.
2. `VIRTUAL_SERVE_SUPPORTED_FORMATS` and the `hort-config` check are **deleted**,
   and the `virtual_members` prose that reasons about the const moves with it.
3. A new lint row exists **and is listed in `PRE_WRITE_REJECT_ROWS`** — the row
   existing without the listing is the failure mode this clause names.
4. The rejection message **renders the derived set**, so an operator reads what
   is actually supported rather than a stale sentence.
5. **A test asserts that a `type: virtual` Gradle repository still applies.**
   This is the Item 0 interaction: `gradle` resolves Maven's handler, so an
   alias must not be refused by a set keyed on protocol names.
6. The doc surfaces listed above are updated, after re-verifying their anchors.
7. No new uncovered lines, per touched file, with the authoritative run named
   per file. If a `crates/*/tests/` guard is added or extended, note that
   `cargo-llvm-cov` **drops `tests/` sources** from every report, so measure
   those lines by exporting from `llvm-cov` directly — and run
   `cargo llvm-cov clean --workspace` first, or a stale instrumented binary
   reports doc-comment lines as uncovered.
8. No issue, MR or backlog reference in any code comment, test or YAML.
9. `CHANGELOG.md`: decide. If the derived set equals today's list, an operator
   observes nothing and no entry is owed — **say that rather than adding one.**
   If it differs, that difference is the entry, and it is also a finding worth
   stating plainly in the report.

## Parked, deliberately, for Item 14

Five capability sets as five constructor parameters means **five places a
composition root enumerates**, which sits uneasily beside this initiative's own
thesis that a contributor adds a format without editing lower layers. A single
assembled `FormatCapabilities` would be the natural end state. That is the
conformance proof's question (Item 14) — **not a licence for this item to
restructure the constructor.**
