# 490 — the proxied npm packument advertises versions hort will refuse to pull

**Issue:** #383 (audit #332, finding **F7b-2**, npm half) · **Branch:**
`agent/383-npm-unverifiable-versions`

The cargo half of this finding landed on 2026-11-22 as `8b4678de` under #458.
This is the same defect in the other format, with the same remedy shape and a
landed precedent to mirror. Anchors measured against `develop 9ade31f7`.

## The defect

hort's npm pull **refuses** a version whose `dist.integrity` it cannot accept,
and the refusals are deliberate and documented
(`hort-formats/src/npm.rs:683-700`):

- no `dist.integrity` at all — *"SHA-1 `dist.shasum` fallback is **rejected**:
  a packument that publishes only `dist.shasum` without `dist.integrity`
  produces a `Validation` error, not a softer fallback. SHA-1 has been
  collision-broken since 2017"*;
- a multi-algorithm SRI with no `sha512` entry;
- an SRI that fails the length / base64 / algorithm checks.

The **served** packument carries `dist.integrity` through **verbatim and
unvalidated**: the projection copies it as `Option<String>`
(`hort-formats/src/npm/projection.rs:274-275`) and the serve path's own module
doc says it is *"left **verbatim** — clients verify the tarball against
`dist.integrity` downstream"* (`hort-http-npm/src/packument.rs:71-72`).

So a proxy repository advertises versions that resolve and then cannot be
downloaded — `npm install` picks one and fails at the tarball. The client's
error names a fetch failure, not the reason.

## Why ADR 0062 reaches this, despite its "decides nothing" clause

ADR 0062 says it *"decides **nothing** about a version hort has never ingested
— that tier is unknown rather than non-servable"*. **Do not read this entry
into that tier.** A never-fetched version is unknown because hort has not yet
asked. A version whose published checksum hort has already read and already
knows it will reject is not unknown: the determination is complete, from a
document hort holds, before any fetch. That is non-servable.

The enforcement shape is ADR 0062's own: *"where hort **constructs** the
document (npm packument, PyPI simple index, Cargo index lines, Maven
`maven-metadata.xml`) the non-servable entry is **omitted**"* — the npm
packument is named. And *"a surface that does not hold the rule is a defect
against this ADR, not an exception to it."*

## The precedent to mirror, one for one

`8b4678de` (#458) did this for cargo:

- the acceptance predicate is **one public function**,
  `hort_formats::cargo::parse_index_cksum` (`hort-formats/src/cargo.rs:242`);
- the served-index builder calls it and withholds the line
  (`hort-http-cargo/src/index_source.rs:475`), logging the withheld set once
  per response (`:508`);
- tests from `:713` cover omitted / short / non-hex `cksum`.

npm's analogous predicate exists but is **private**:
`decode_sha512_sri` (`hort-formats/src/npm.rs:1376`). Expose the acceptance
decision as one public function in `hort-formats::npm` and have **both** the
pull's `parse_upstream_checksum` and the new serve-side filter consume it. A
re-typed copy is the defect one level up — the same reason
`require_https_metadata_url` and `parse_index_cksum` each have exactly one
definition and a guard that says so.

## Where the filter goes, and one trap in it

`hort-http-npm/src/serve.rs` already runs a Source → Filter pipeline
(`resolve_served_versions`, `:187`) with `NonServableStatusFilter` then
`IndexModeFilter`, a withheld-version diagnostic (`ResolvedIndex::held`,
`:131`) and a `hort_index_versions_filtered_total{format, repository}` counter.

**The trap: this exclusion must NOT be reported in the `hort.held` block.**
That block is for a **hold** — "not yet", which resolves, and for a timed hold
it even carries the deadline (`collect_held`, `:161`, classified by
`HeldReason::from_status`, exhaustive over `QuarantineStatus`). An
unverifiable upstream checksum is **terminal**: it never becomes servable, and
the #456/S5-2 decision of 2026-11-23 turned on exactly this line — a hold
promises "later" and that is true; a terminal verdict would promise something
that never arrives. Omit the version and report the exclusion the way the
cargo side does, in the log and the counter, not as a hold.

**Do not withhold a version the pull would accept.** A multi-algorithm SRI
carrying a `sha512` entry beside weaker ones is accepted by the pull and must
stay advertised. That is precisely why the predicate has to be the pull's own
and not a new "starts with `sha512-`" test.

## Blast radius, and the changelog obligation

Legacy npm packages that publish only `dist.shasum` will disappear from a
proxied packument. That is correct — they were never pullable — but it is
visible: a client gets "no matching version" instead of a tarball failure. One
changelog line under `### Fixed`, the same shape the cargo entry took, naming
that resolving to such a version already broke the install.

## Acceptance

- One public acceptance predicate in `hort-formats::npm`, consumed by both the
  pull parser and the serve filter. Neither re-states the rule.
- A proxied packument omits a version whose `dist.integrity` is absent or
  rejected, and keeps one whose multi-algorithm SRI carries a usable `sha512`.
- The omission is counted on the existing filter counter and logged once per
  response; it does **not** appear in `hort.held`.
- Tests cover: absent `integrity`, `shasum`-only (the legacy packument),
  malformed SRI, non-`sha512`-only multi-algorithm, and the accepted
  multi-algorithm case. The last one is the regression that stops the filter
  from over-withholding.
- A `### Unreleased` changelog entry, one or two lines, under `### Fixed`.
- No issue, MR or backlog reference in any added comment; cite ADR 0062 and
  ADR 0006 instead.
- The change adds no uncovered lines.

## Governing decisions

ADR 0062 (never advertise what you will not serve — the rule, the omission
shape for a constructed document, and the "decides nothing about a
never-ingested version" clause this item reads narrowly and says why),
ADR 0006 (mandatory upstream verification — why the pull refuses at all).
