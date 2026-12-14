# 542 — One format registry value reaches every derivation

**Issue:** #469 · **Sequence:** second implementation item, after the
served-set gate. This item creates an injectable registry seam while retaining
the distribution's one authored list of shipped handlers. The handler crate
split is a later unit.

**Governing decisions.** ADR 0008 requires application and domain code to
name domain ports without importing a format adapter. ADR 0064 D2 requires the
scan run and later re-evaluations to resolve a stored row's composition role
from the same shipped handler set. A capability set used by apply or boot is a
required input, not an optional builder setting. No new operator surface is
introduced here.

## What is actually broken

`hort_formats::compiled_in_format_handlers()` is a zero-argument function
over five concrete handlers (`crates/hort-formats/src/lib.rs:90-126`). The
production source has **13 calls in 5 files** across `hort-server` and
`hort-worker`: `crates/hort-server/src/{composition.rs,gitops_boot.rs,
format_capabilities.rs,cli/reconcile_groups.rs}` and
`crates/hort-worker/src/composition.rs`. That count includes the worker's call to its
own re-export (`crates/hort-worker/src/composition.rs:208-209`, `:556`);
`crates/hort-server/src/http.rs:1753`
is inside `mod tests`, as are the remaining calls in other crates. A root
cannot supply a caller-chosen handler set to all consumers because some
derivations call the global again. **Re-take these counts after item 541:**
its required served-set and virtual-set derivations add registry reads, and
every derivation it introduces must take this item's registry value too.

`registry_of` already accepts an arbitrary handler iterator and places each
handler under `format_key()` plus every `alias_formats()` entry, cloning the
same `Arc` and panicking on a collision with the claimed key named
(`crates/hort-formats/src/lib.rs:128-163`). Its only production caller is
`compiled_in_format_handlers` (`:119`); the other direct call is a test
(`:311`). The construction mechanism exists, but its value is not part of
the shared domain vocabulary or carried end to end.

All **seven** server derivations in
`crates/hort-server/src/format_capabilities.rs` are zero-argument today:
`version_discovery_capable_formats` (`:69-75`),
`composite_capable_formats` (`:85-91`),
`virtual_serve_capable_formats` (`:113-124`),
`provenance_capable_formats` (`:150-155`), `scan_coverage` (`:179-184`),
`index_upstream_url_formats` (`:198-200`) and
`upstream_name_prefix_formats` (`:211-213`). Six directly or through
`registry_keys_speaking` call `compiled_in_format_handlers`; the virtual
derivation currently unions four hand-kept serving-crate lists. Four of the
six call the global directly (`:70`, `:86`, `:153`, `:182`); two use the
helper (`:199`, `:212`). After the served-set item, the virtual derivation
also reads the registry. The provenance and
scanner joins already take a handler map in `hort-app`
(`crates/hort-app/src/provenance.rs:63-71`,
`crates/hort-app/src/scanning.rs:123-138`); the server wrappers are what
discard injection by rebuilding the global.

The server's live apply construction calls all seven at
`crates/hort-server/src/gitops_boot.rs:429-474`, and its offline
`validate-config` path repeats them at
`crates/hort-server/src/cli/validate_config.rs:451-460`. The worker constructs
the built-in registry at `crates/hort-worker/src/composition.rs:556`; it already
passes a handler map into its own `scan_coverage` and
`provenance_capable_formats` functions (`:236-267`). These call sites must
share one explicit registry value per composition path. The server's push
enqueue gate is a third production derivation caller:
`crates/hort-server/src/composition.rs:3300` calls
`provenance_capable_formats()` and must receive that same root value.

### Re-runnable source census

Before editing, run and classify the hits by production versus `mod tests`:

```bash
rg -n 'compiled_in_format_handlers\(' crates --glob '*.rs'
rg -n 'registry_of\(' crates/hort-formats/src/lib.rs
rg -n '^pub fn (version_discovery_capable_formats|composite_capable_formats|virtual_serve_capable_formats|provenance_capable_formats|scan_coverage|index_upstream_url_formats|upstream_name_prefix_formats)\(' \
  crates/hort-server/src/format_capabilities.rs
rg -n 'format_capabilities::(version_discovery_capable_formats|composite_capable_formats|virtual_serve_capable_formats|provenance_capable_formats|scan_coverage|index_upstream_url_formats|upstream_name_prefix_formats)\(' \
  crates/hort-server/src
rg -n 'HashMap<String, Arc<dyn FormatHandler>>' \
  crates/hort-{domain,app,server,worker,formats-upstream}/src
```

The last search finds existing required map parameters, not evidence that
every consumer must grow a second parameter. Record which caller built each
map; the failure is a consumer silently rebuilding the fixed list. Update
test-target callers when signatures change, including
`hort-worker/tests/scanner_capability_parity.rs`,
`hort-server/tests/gitops_trees_validate.rs`, and
`hort-server/tests/oci_cross_mount_scan_enqueue_real_db.rs`.

### What is NOT broken

- The built-in list has one author today. Its own documentation says why:
  scan, both policy re-evaluation directions and the curator's single-artifact
  re-evaluation must agree about a row's composition role; two registries free
  to drift could give a stored finding a different role at re-evaluation
  (`crates/hort-formats/src/lib.rs:104-114`, ADR 0064 D2).
- The alias registration and collision refusal are implemented in `registry_of`.
  This item preserves their semantics; it does not invent a second alias
  mapping or silently overwrite a duplicate key.
- `hort-formats-upstream::UpstreamMetadataAdapter::new` already requires the
  handler map (`crates/hort-formats-upstream/src/lib.rs:145-180`). Its existing
  constructor dependency is not the defect. Hits for
  `compiled_in_format_handlers` in that crate are test-only.
- `hort-adapters-scanner-trivy` uses the compiled-in registry only inside
  tests. Its production scanner does not need a new registry construction
  path. The two `hort-app` join functions named above already take a map.
- The built-in list's home remains `hort-formats` in this item. Moving
  handlers into separate crates and creating a thin shipped-list crate above
  them is a later dependency-graph change. There is no deploy-time WASM loader
  in this build (`crates/hort-formats/src/lib.rs:1-45`).

## Target form

Add a named `FormatRegistry` type in `hort-domain`, holding the registry-key
to `Arc<dyn FormatHandler>` map. Its constructor accepts a caller's handler
iterator and enforces the existing invariants at construction: register each
handler under its own `format_key()` and all `alias_formats()` keys, all entries
for that handler referring to the **same `Arc`**; if two handlers claim one key,
construction fails and names that key. Do not expose a mutable map that can
break these invariants after construction. The type lives beside the domain
port rather than in `hort-app` or a format crate, so lower layers can name it
without reversing the dependency graph. Preserve the current built-in
registry function as the distribution's **one** list author for now, returning
the new value. The precise error carrier (panic or `Result`) may follow the
existing construction convention, but collision must be an observable failure
with the key in it.

Every registry consumer receives the root's registry as a **required** input,
directly or through its existing required handler-map parameter. All seven
server derivations take `FormatRegistry`; none may construct the built-in list
internally. The served-set derivations introduced by item 541 take it as well.
The server composition and its live apply, offline validation,
reconcile and push-enqueue paths share the registry they built, instead of
making independent fresh maps. The worker constructs its registry once and
shares it with its scan, provenance, ingest and re-evaluation consumers;
remove the worker's `compiled_in_format_handlers` re-export at
`crates/hort-worker/src/composition.rs:196-209`.

**Migration decision for this item:** the map-typed constructors in
`hort-app` and `hort-formats-upstream` stay as they are; pass them a read-only
view or cloned map from the root's `FormatRegistry`. Migrate those signatures
only when a later step needs the named type there. `hort-app` therefore does
not name `FormatRegistry` yet. The guarantee here is that neither root nor
any consumer rebuilds or substitutes the handler list behind that root; the
roots and seven derivations supply it without migrating every lower-layer
constructor now.

**One shipped-format list remains a hard invariant.** Both binaries call the
same author in `hort-formats`; neither assembles a separate list of five
handlers. A DB-free source guard in the `crates/hort-app/tests/` family, with
no allow-list, proves that each binary constructs its production registry
once in its composition root by calling the single `hort-formats` author,
with no other production `FormatRegistry` construction in either binary.
Construction tests separately prove an alias resolves to the same `Arc` as
its own key. A caller-built registry is used in derivation tests, not as a
second hard-coded distribution list. The later handler split will move the
list above the handler crates; this item does not move the crates or change
normal/dev dependency topology.

## Acceptance

- Construction tests prove own-key and every alias lookup return the same
  `Arc`, and that collisions on an own key, two aliases, or own-key versus
  alias fail with the claimed key named. No public mutable registry access can
  install a key under the wrong handler after construction.
- All seven server derivations require a `FormatRegistry` argument and are
  evaluated from the one caller-supplied value; the served-set derivations
  introduced by item 541 require it too. Remove every production
  `compiled_in_format_handlers()` call inside
  `crates/hort-server/src/format_capabilities.rs`; the `registry_keys_speaking`
  helper takes the same value. The live apply path and offline
  `validate-config` path pass their root's value to each of the seven, with no
  hidden global fallback. The worker re-export is gone.
- A DB-free test builds a registry different from the shipped one, with a
  capability-bearing stub and an alias of a mounted protocol, then passes it
  through **each** derivation. Assert each result against that registry's
  declarations and the existing scanner/provenance claims: additions appear
  exactly where the relevant claim permits them, removals disappear, and
  virtual-serving keys follow the served-set derivation. A test that only
  checks the built-in five cannot satisfy this criterion.
- A DB-free, no-allow-list source guard in `crates/hort-app/tests/` proves the
  only production construction of a `FormatRegistry` in each of `hort-server`
  and `hort-worker` is one call in its composition root to the single
  `hort-formats` author. Mutating either root to construct a second list or
  call the author elsewhere fails the guard. The scan and re-evaluation
  role lookups use that same root-supplied set; no per-binary handler arrays
  or new hard-coded format-key lists appear. Alias `Arc::ptr_eq` is covered
  by the construction tests, without a server-to-worker test dependency.
- The `hort-formats-upstream` constructor remains a required registry
  consumer, and Trivy's production scanner remains unaffected. Re-run the
  source census and account for every production registry construction; hits
  inside `mod tests` do not count as production globals.
- Tests for this item use stubs and do not require a database. Any test that
  actually opens Postgres carries `#[serial(hort_pg_db)]`. For each changed
  function, the change adds no uncovered lines: inspect the whole function
  with `cargo llvm-cov --show-missing-lines`, and use a killed mutation where
  instrumentation leaves no line records.
- Any new public application method uses `#[tracing::instrument(skip(self))]`
  without `err`; the pure `hort-domain` registry has no tracing dependency.
  This item adds no metric or label.
- Run the full local gate: `cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, `cargo audit --deny warnings`,
  `cargo deny check`, and `bash scripts/run-shell-guards.sh`. Code comments
  state invariants without issue, MR, or backlog references.
