# 512 — The OCI auth carve-out is single-sourced and declared

**Issue:** #469, Item 16 (design doc §7.8)
**Branch:** `agent/469-item16-oci-carve-out`

**Self-contained** (see `backlog/508`). Anchors measured against
`origin/develop` on 2026-12-07.

## This is an inbound-auth change. Read this clause first

**The unit is about *where the fact is declared*, not about *what it permits*.**
The posture must come out byte-identical for every existing route. If you find
yourself reasoning about whether some route *should* be challenged differently,
stop and report — that is a decision, and it is not this item's.

**ADR 0018 makes an inbound-auth change that does not update
`docs/auth-catalog.md` in the same change a hard block.** Read the catalog's
Entry 7 (OCI `/v2/auth` token) and its *Challenge posture on `/v2/*`* and
*Anonymous mint posture* paragraphs **before** touching the router. The catalog
outranks individual design docs on any inbound-auth conflict.

## The duplication, measured — and it is duplication, not a disagreement

Two definitions of one carve-out:

- `crates/hort-http-core/src/router.rs:283` —
  `fn is_oci_path(path: &str) -> bool`
- `crates/hort-http-core/src/middleware/auth.rs:461` —
  `fn is_oci_path(req: &Request) -> bool`

Both bodies are **the same expression**:
`path == "/v2" || path == "/v2/" || path.starts_with("/v2/")`; the middleware's
version extracts `req.uri().path()` first. **So they agree today** — this is the
drift hazard, not a live defect, and the fix must not change the predicate.

`router.rs:279-282` admits the duplication in its own comment, and states a
reason that is trivially removable:

> *"Identical predicate to `crate::middleware::auth::is_oci_path` — duplicated
> here because that one takes a `Request` reference while we need to inspect the
> path string-only without forcing callers to construct a `Request`."*

A `&str` predicate and a `&Request` wrapper that calls it is one definition.

**Why every census in this initiative missed it:** the carve-out is a **path
prefix**, not a format token. The §3 defect in its plainest form, invisible to a
scan keyed on format literals.

## The declaration half, and the one constraint that decides its shape

The posture should be declared by the **mounted inbound crate that owns the
protocol** (`hort-http-oci`) rather than spelled as a path-prefix literal in
`hort-http-core` — Item 5's shape, which landed on 2026-12-06.

**The constraint: `hort-http-core` must NOT depend on `hort-http-oci`.** Core is
the shared inbound layer every format crate builds on; that edge inverts the
layering (ADR 0008). So the flow is Item 5's exactly — *the crate that owns the
splice point declares, and the composition root supplies it*:
`hort-http-oci` exposes the declaration, and `hort-server`
(`http.rs::build_router_with_oci_config`) passes it into core's router builder
and the auth-middleware config. Core keeps a parameter, not a literal.

If the cleanest declaration turns out to be richer than a prefix (a posture
descriptor rather than a path), that is a reasonable outcome — say what you
chose and why.

## A site this item names so it is not a surprise

`crates/hort-app/tests/format_decision_census.rs:424` holds `"fn is_oci_path"`
as a known site. Deleting a copy interacts with the guard, exactly as Items 5
and 9 did. Re-aim it at a site that still exists rather than removing the
counter-assertion — a guard that cannot fail is worse than no guard.

## Acceptance

1. **The `/v2/` carve-out has one definition**, and the duplicate is gone.
2. **The posture is declared by `hort-http-oci` and supplied by the composition
   root**; `hort-http-core` holds no `/v2` path literal for this purpose and
   gains no dependency on a format crate.
3. **Behaviour is unchanged for every existing route, asserted per route** — not
   "the predicate is the same", but a test per route class showing the same
   outcome. Include at minimum: a `/v2/` consume path, `/v2/auth`, a non-OCI
   format path (npm/pypi/cargo), an `/admin` path, and the exact-match edges
   `/v2` and `/v2/`.
4. **`docs/auth-catalog.md` is updated in the same change** (ADR 0018 hard
   block). If the catalog's wording about where the carve-out lives becomes
   false, correct it with old and new quoted in the commit body.
5. No new uncovered lines, per touched file, with the authoritative run named
   per file. `cargo llvm-cov clean --workspace` first; `cargo-llvm-cov` drops
   `crates/*/tests/` sources, so a guard's own lines need an lcov export from
   the instrumented binary.
6. No issue, MR or backlog reference in any code comment, test or YAML.
7. `CHANGELOG.md`: decide and say why. A change that moves where a fact is
   declared without changing any route's behaviour is not operator-observable;
   say that rather than adding an entry. **If you find any observable
   difference, that is a finding, not a changelog line** — report it.

## Parked for Item 14

Another declaration supplied by the composition root is another place it
enumerates. Item 14's `FormatCapabilities` question covers it. **Do not
restructure the composition root here.**
