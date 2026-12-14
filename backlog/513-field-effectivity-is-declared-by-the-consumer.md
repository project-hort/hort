# 513 — Field effectivity derived from the component that consumes the field

**Issue:** #469, Item 11 (design doc §7.4)
**Branch:** `agent/469-item11-field-effectivity`

**Self-contained** (see `backlog/508`). Anchors measured against
`origin/develop` on 2026-12-07.

## The defect

Two per-format config fields have their effectivity decided by a **format
literal in `hort-config`**, a crate that consumes neither field:

- `crates/hort-config/src/repository.rs:766` — `if env.spec.format != "cargo"`
  gates `indexUpstreamUrl`.
- `crates/hort-config/src/desired.rs:1841` —
  `[(NAME_PREFIX, env.spec.upstream_name_prefix.is_some())]` gates
  `upstreamNamePrefix` to OCI (its tests are named
  `validate_rejects_upstream_name_prefix_on_non_oci_repository` and siblings).

A field's effectivity is a fact about **who reads it**. Stated anywhere else it
is a second definition that goes stale the day a consumer appears or moves —
which is exactly what happened to this item's own premise (below).

## Three measurements that make this item simpler than its original entry

**1. The original entry's blocker is gone.** It said of `indexUpstreamUrl`:
*"Its only production consumer is `hort-app`'s cargo prefetch arm; no
`hort-http-cargo` production code reads it — so before §4 E's download-leg
member exists there is nothing on the handler to derive from."*

**That is false on today's develop.** `crates/hort-http-cargo/src/upstream_pull.rs`
reads `repo.index_upstream_url` in **production** code (`:149`, `:176`, `:219`
and the prose at `:135-141`, all well above the `#[cfg(test)]` at `:773`). Item 6's
download-leg work moved it in. So **both halves can now use one shape** — the
crate that consumes the field declares which formats it is effective for —
instead of the entry's two-shapes split.

**2. No claim crate is needed, and building one would be cargo-culting Item 9.**
`hort-server/Cargo.toml:133` already depends on `hort-adapters-upstream-http`,
so the composition root can read a `pub const` from the adapter directly. Item 9
needed `hort-provenance-claim-*` leaf crates **only** because `hort-server` does
**not** link the verifier adapters; that reason does not apply here. Check the
dependency before inventing an indirection.

**3. `build_url` is still private** (`hort-adapters-upstream-http/src/lib.rs:1276`,
no `pub`, 10 call sites in that file). So the OCI format handler still never
sees it, and the **adapter**, not the handler, is `upstreamNamePrefix`'s
consumer — the entry was right about that half.

## The shape

**Item 5's, which is now a pattern with six instances** (provenance, version
discovery, composite, scan coverage, virtual-serve, and Item 9's): the component
that consumes declares, the composition root supplies, and the validator takes a
**required** parameter. Mirror it — under this project's deviation discipline a
convention the design names is the design's own answer.

**One constraint on the declaration's content:** it must state what the
component *does*, not restate `"oci"` in a new location. "The formats whose
fetch paths apply upstream name prefixing" is a fact the adapter owns; "oci" is
the answer that fact currently yields.

## Acceptance

1. **Neither `"cargo"` nor `"oci"` appears as a format literal in a `hort-config`
   effectivity check.** Both sites above are gone.
2. Each field's effectivity is supplied to the validator as a **required**
   parameter, declared by the component that consumes the field:
   `upstreamNamePrefix` → the proxy adapter; `indexUpstreamUrl` → the cargo
   serving crate (unblocked, per measurement 1).
3. **The rejection messages render the derived set** instead of naming a format,
   as rows 7 and 19 now do.
4. **The ADR 0015 guarantee is unchanged**: a field with no consumer for that
   format is still rejected at apply, not silently inert. Assert it per field.
5. A test shows an **alias** behaves correctly — and mind Item 9's correction
   here: ask the question the *consumer* asks. If the consumer keys on the
   declared repository format, the derivation must too; if it keys on the
   protocol, likewise. **A mismatch between the derivation and the consumer's own
   lookup is a fail-open**, which is how Item 9's acceptance was wrong before its
   unit caught it.
6. No new uncovered lines, per touched file, with the authoritative run named per
   file. `cargo llvm-cov clean --workspace` first; `cargo-llvm-cov` drops
   `crates/*/tests/` sources, so a guard's own lines need an lcov export from the
   instrumented binary. A composition-root argument line that no DB-free test
   reaches is an accepted residual — say so with the evidence, as Items 5, 9 and
   16 did, rather than restructuring the root.
7. No issue, MR or backlog reference in any code comment, test or YAML.
8. `CHANGELOG.md`: decide and say why. If the derived sets equal today's
   literals, nothing an operator does changes. **If either differs, that
   difference is a finding**, not just a changelog line.

## Context, not scope

ADR 0069 line 62 lists four instances of this shape. Items 9 and 16 closed two;
this closes the third. The fourth (`layer_media_type_is_openable`) has no item
and is unmeasured, which is why the sentence is not yet tensed — see
`backlog/509` entry 6. **Do not tense it here**, and do not measure the fourth
as a side quest.

## Parked for Item 14

Two more required parameters means two more places the composition root
enumerates — eight after this. That is Item 14's `FormatCapabilities` question.
**Do not restructure the composition root.**
