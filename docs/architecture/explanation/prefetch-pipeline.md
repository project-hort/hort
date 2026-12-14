# The Prefetch Pipeline

Quarantine creates build friction by design: the first pull of a cold
artifact through a proxy repository lands in quarantine, and the build
that requested it waits out the observation window. Prefetching exists
to move that wait off the critical path — pull the artifact *before* a
build asks for it, so the quarantine clock starts (and usually expires)
ahead of demand. Prefetched bytes pass through exactly the same
verification and quarantine gates as client-driven pulls; the pipeline
changes **when** the clock starts, never **whether** the gates apply.

Because warming costs storage, bandwidth, and scan load proportional to
its aggressiveness, the entire pipeline is opt-in per repository with
conservative defaults. A repository that never opts in never prefetches
anything — upgrading the binary cannot silently start mirroring
upstream traffic.

## The policy gate

`PrefetchPolicy` (`crates/hort-domain/src/entities/repository.rs`,
`PrefetchPolicy` + `PrefetchTrigger`) is the per-repository contract:

- **`enabled`** — master switch, default `false`.
- **`triggers`** — which trigger paths may schedule prefetches. Empty
  default; even with `enabled = true`, no triggers means no work.
- **`depth`** — newest N versions to warm per package on the
  non-transitive triggers. Serde-defaulted to `3`.
- **`transitive_depth`** — cascade depth cap. Serde-defaulted to `5`.
- **`max_age_days`** — optional age filter, defaulted to `None`.
- **`max_descendants`** — global breadth cap on the transitive cascade:
  the total number of rows one cascade may enqueue, summed over every
  branch. Serde-defaulted to `200`; `0` collapses transitive
  enqueueing entirely while leaving the trigger configured.

The serde posture is deliberate and asymmetric. The numeric knobs carry
`#[serde(default = …)]` functions pinned to the design values
(`default_prefetch_depth`, `default_transitive_depth`,
`default_max_descendants`), so a minimal
`prefetchPolicy: { enabled: true, triggers: […] }` gitops block parses
with the documented defaults applied — the YAML wire, the DB row
mapper, and the struct `Default` agree. But `enabled` and `triggers`
stay **required**: there is no struct-level `#[serde(default)]`, so
`prefetchPolicy: {}` is a parse error rather than a silently disabled
policy. A policy block must declare what it enables and which triggers
fire.

## Trigger surfaces

Three trigger kinds live in the policy (`PrefetchTrigger`), and one
surface sits outside it:

- **`on_dist_tag_move`** — the hot-path trigger. When a format crate
  serves upstream index/metadata (the npm packument, the PyPI simple
  index, the cargo index), it checks whether the upstream's newest
  version has moved past the locally held set and fires the planner
  inline (`fire_prefetch_trigger_npm` in
  `crates/hort-http-npm/src/packument.rs`, the PyPI sibling in
  `crates/hort-http-pypi/src/simple_index.rs`, cargo in
  `crates/hort-http-cargo/src/index_source.rs`). The name comes from
  npm's mutable `dist-tags.latest` pointer; formats without a native
  mutable tag synthesise "newest" by per-format version ordering. OCI's
  variant (`crates/hort-http-oci/src/prefetch.rs`) detects real
  upstream tag-digest divergence at the manifest-fetch path.
- **`scheduled`** — a periodic sweep driven by the `prefetch-tick`
  worker task (below). The operator chooses the cadence at deployment
  time; the binary contains no scheduler.
- **`transitive_deps`** — the on-ingest cascade: when an artifact
  ingests into a repository listing this trigger, its declared runtime
  dependencies are resolved and warmed (below).
- **Self-service** — `POST /api/v1/repositories/:repo_key/prefetch`
  (`crates/hort-http-discovery/src/handlers/prefetch.rs` →
  `SelfServicePrefetchUseCase::enqueue_self_service`). This is an
  authenticated request surface, not a policy trigger: a developer who
  knows next sprint's dependency list warms it explicitly. The
  `Read ∧ Prefetch` permission gate and the token-kind gate live inside
  the use case.

Anonymous reads must never trigger prefetch. An earlier implicit
trigger-on-index-fetch pathway was removed precisely because it let
unauthenticated traffic drive upstream fetches; the self-service
endpoint is its explicit, authenticated replacement (see the removal
note on `PrefetchTrigger` in
`crates/hort-domain/src/entities/repository.rs`).

Removing that trigger only removed the *unconditional* case, though.
`on_dist_tag_move` and PyPI's Mode-2 `transitive_deps` gate both fire
from an index serve, which on a public proxy is reachable with no
credential — so the rule holds only where the trigger is actually
handed the serve's caller and returns on a `None` one. **The PyPI
hot-path trigger does that** (`fire_prefetch_trigger_pypi` takes
`Option<&CallerPrincipal>`). The npm, cargo and OCI hot-path triggers
do not yet consult theirs, and until they do the rule is a statement
about PyPI alone on those surfaces.

## The planner

`PrefetchUseCase::plan`
(`crates/hort-app/src/use_cases/prefetch_use_case.rs`) is a pure
planner — no upstream call, no DB read, no spawn. Callers hand it the
repository (carrying the policy), the requested trigger, the upstream
version set, the locally held set, and a per-format `VersionOrdering`;
it returns the newest-first list of versions to warm, capped at
`policy.depth`. Every early exit is a counted skip: `disabled`,
`trigger_not_enabled`, `already_held`, `not_newer` — emitted on
`hort_prefetch_skipped_total{reason}`, with
`hort_prefetch_enqueued_total{trigger}` emitted once per planned
version. The `not_newer` filter is what bounds the planner to "warm
the newest depth" rather than back-filling a package's full history.

What happens to the plan depends on the caller. The hot-path triggers
are request-scoped and naturally rate-limited by client traffic, so
they spawn the pull-throughs directly (`spawn_prefetch_pulls_npm` and
siblings). The scheduled tick is a bulk walk and instead routes every
planned version through the jobs table, where deduplication, priority,
retry, and backpressure live.

## Two job kinds: leaves and drivers

The jobs table carries two prefetch kinds with strictly separated
roles:

- **`prefetch`** — the *leaf-ingest*. Its params carry the artifact
  identity: `{ repository_id, package, version }`, with `package`
  already normalised and `version` always concrete (never a range).
  The leaf fetches and ingests; it never walks dependencies.
- **`prefetch-dependencies`** — the *cascade driver*. It walks one
  artifact's manifest and enqueues; it never ingests.

`PrefetchIngestHandler`
(`crates/hort-app/src/task_handlers/prefetch_ingest.rs`) consumes the
leaf kind. Per claimed row it loads the repository and format handler,
resolves the catch-all upstream mapping (`path_prefix = ""`), and asks
the handler's `VersionDiscovery` download members for the version's
**download legs**: `download_metadata_requests` names the upstream
documents the handler needs, the leaf fetches every one of them, and
`download_legs` reads them — inside one `spawn_blocking`, streaming each
body from its cache file (ADR 0026) — into the legs to fetch. Each leg
carries its logical path, an **authoritative** reference (an absolute
URL or a path under the mapping) and the checksum to verify it against:
one an upstream document published, or a list of sidecars for the leaf
to probe, strongest first. Per leg the leaf runs
`UpstreamProxy::fetch_artifact` → `IngestUseCase::ingest_verified` with
that checksum as the integrity target. A format whose handler does not
discover versions has no legs and short-circuits.

The handler answers in one of three ways, and the leaf keeps the
consequence of each:

- **legs** — fetched in order. A leg the handler could not compose
  fails alone, and a leg that *gates* the rest (Maven's POM) stops the
  remaining legs when it does not ingest.
- **no legs** — an upstream condition (the version is not listed, its
  checksum is missing, its download reference is unusable): the item
  completes, short-circuited, and nothing is fetched.
- **an error** — the handler refuses the coordinate it was handed: the
  item fails without retry.

The leaf also keeps the rules that are not the format's to make: which
host a metadata request goes to (the mapping's, or
`repository.index_upstream_url` for a request that asks for the index
host), the per-version fan-out cap, and the https rule. A leg whose
absolute URL came out of an upstream metadata document declares
`require_https_metadata_url`'s rule, and the leaf applies it to that leg
— one call, whatever the format — so this path, which has no request
behind it, refuses a downgrade target exactly as the inbound
pull-through paths do.

The download reference is never a heuristic — each format resolves the
one its protocol spec defines, the same resolution the client-driven
pull-through uses, so prefetch and serve-site cannot diverge:

- **cargo** — the URL comes from the sparse-index `config.json` `dl`
  field, not the index host. Both the version's index entry (for its
  `cksum`) and `config.json` are requested from the index host, so
  `repository.index_upstream_url` applies to them; the handler parses
  the `dl` template and substitutes the spec's five placeholders, or
  appends the spec-default `/{crate}/{version}/download` suffix when the
  template has none (crates.io's shape →
  `https://static.crates.io/crates/{crate}/{version}/download`). The
  download leg follows the resolved (absolute) `dl` URL, so the
  index-host override never affects it. The protocol admits a `dl` on
  `http://`, and the leg says so; whether it is fetched is the
  operator's call, not the format's — the leg is fetched only if the
  repository's upstream mapping carries `insecure_upstream_url`. Without
  it the leaf refuses the leg before the fetch (a `WARN` naming the
  remedy; the leg counts as attempted and failed; the rest of the cohort
  proceeds), exactly as the upstream adapter would refuse the request
  itself. Every other scheme is refused by the handler. An `http://`
  `repository.index_upstream_url` needs the same flag on the catch-all
  mapping, and the apply refuses it otherwise.
- **npm** — the URL is the packument's
  `versions[version].dist.tarball`, the publisher-asserted origin,
  recovered from the same packument the checksum comes from (one fetch,
  two memory-bounded streaming walks). A non-`https` tarball is
  rejected.
- **PyPI** — the multi-distribution case: one version maps to many
  files (sdist + wheels) with per-file checksums, so the handler names
  one leg per entry of the per-version JSON manifest's `urls[]` array,
  one verified ingest per distribution. That fan-out is bounded by
  `MAX_METADATA_FILES_PER_VERSION` (128,
  `hort_domain::ports::format_handler`), applied by the leaf over the
  legs the handler named: nothing in the protocol bounds how many
  entries the manifest carries, so without a ceiling the only limit is
  the metadata body's storage backstop — 64 MiB by default, on the order
  of a million entries. The same ceiling bounds the hot-path trigger's
  per-version file fan-out. A version over it warms its admitted prefix
  and reports the refused tail (`urls_refused_over_cap`); it is not
  skipped whole.
- **Maven** — no metadata document at all: the repository layout IS the
  URL, so the handler composes the GAV paths directly (the POM, then the
  jar, which is attempted only once the POM ingested) and hands the leaf
  the upstream checksum sidecars to probe for each, strongest first.
- **Other formats** (OCI, generic) inherit no resolution method
  and short-circuit — they have no compose-style prefetch URL.

Individual URL failures are non-fatal — the leaf completes with
`urls_attempted / urls_succeeded / urls_failed` counts in its
`result_summary`, and the next pull re-derives anything missed. A
config.json / metadata fetch or compose failure short-circuits the
leaf (it never falls back to a guessed URL).

A prefetch row's ordinal is not a per-trigger-source number: it follows
from *who is waiting* on the row (ADR 0066,
`hort_domain::types::task_tier`). Nobody waits on a warm, so the
scheduled tick's leaves, the cascade's own child rows and the cascade
root an ingest seeds all sit in the bottom band — the root included,
because the push that caused it has already answered and the next pull
of any dependent re-derives what the walk missed. The operator's
`hort-cli prefetch` root is the one exception: an operator is reading
that answer, so it ranks in the middle band. Warming is a background
concern; starving it under load is acceptable because the cascade is
stateless and re-derivable.

## The transitive cascade

When a repository's triggers include `transitive_deps`, an ingest fires
a seed hook (`IngestUseCase::enqueue_prefetch_cascade` in
`crates/hort-app/src/use_cases/ingest_use_case.rs`) that enqueues one
root `prefetch-dependencies` row for the just-ingested artifact at
depth 0. `register_by_hash` — the OCI cross-repository blob mount and
the pull-dedup followers — is the second producer of a root and
delegates to the same method, so both take the same decisions. The hook
runs strictly after the transition commits and is best-effort: an
enqueue failure logs a warning and leaves the ingest's success
untouched — the next pull re-triggers.

**The trigger is not the whole gate: the artifact has to be the
document.** The trigger is the operator's opt-in, and it says nothing
about whether *this* artifact declares any dependencies. So the hook
asks the format, through
`VersionDiscovery::path_carries_dependency_specs` — Maven answers for
the `.pom` and refuses the jar, the sources jar, the signature and the
checksum sidecar; cargo answers for the `.crate` and npm for the
`.tgz`, where the archive IS the document; PyPI answers for the wheel
and the gzip sdist. A format that declares no `VersionDiscovery` group
at all (oci, helm, rpm, debian, generic) refuses structurally: there is
no `extract_dependency_specs` for a walk to call, so a root over its
artifacts has no reachable outcome.

Without that question the hook enqueued a root per ingest, and for
Maven most of those roots could not succeed: the extractor reads the
POM's own bytes and reports `Err` for anything whose root element is
not `<project>`, which is the correct contract — `Err` is what keeps a
genuinely corrupt POM distinguishable from a file that was never one —
so the refusal has to happen before the enqueue rather than be absorbed
after it. The refusals are counted on
`hort_prefetch_cascade_seed_skipped_total{format}` and deliberately not
logged per artifact: a Maven repository holds far more jars than POMs,
so the skip is the ordinary case.

`PrefetchDependenciesHandler`
(`crates/hort-app/src/task_handlers/prefetch_dependencies.rs`) drives
the walk. It reads the stored artifact from CAS (a buffered, capped
read) and hands the archive to
`FormatHandler::extract_dependency_specs` to obtain the declared
runtime dependency specs. Resolution is then a two-pass hybrid. Pass 1
is held-set resolution, free of upstream I/O: each spec's range is
resolved against the versions the repository already holds
(`resolve_range_max`); a satisfiable spec is already warm and drops
out. Pass 2 takes the cold cohort, coalesces it by normalised package
name so two specs for the same package make one metadata fetch, pulls
the upstream version set, and resolves each range to a **concrete**
version. A range upstream cannot satisfy is logged and skipped — the
cascade never fabricates versions.

> **Why ranges are resolved here at all:** a range has no hash, so it can be
> neither quarantined nor scanned nor attested. Resolving it to a concrete
> version is what lets the artifact enter the normal lifecycle — see
> [ADR 0053](../../adr/0053-dependency-ranges-resolve-and-pin.md) for the
> reasoning and for why the cascade deliberately does not serve
> lockfile-pinned consumption.

Each resolved cold dependency produces a *pair* of rows: a `prefetch`
leaf (the warming) and — while `current_depth + 1` is within
`transitive_depth` — a child `prefetch-dependencies` driver. The depth
cap is on cascade *recursion*, not on warming: at the cap the leaf is
still enqueued, only the child walk is omitted. The child row cannot
carry an `artifact_id` (its artifact does not exist until the paired
leaf ingests), so it carries the `(repository_id, package, version)`
coordinate and the handler re-resolves the artifact on claim; if the
leaf has not landed yet, the claim retries.

Breadth is bounded by `max_descendants`, carried in the task params
(`descendant_budget`) rather than a progress store. A node's budget is
how many rows it *and its whole subtree* may enqueue: the cohort is
truncated to that budget *before* the insert, child rows truncated in
lockstep, and the leftover divided **equally** among the children, so
the sum over the whole cascade — every branch, not one root-to-leaf
path — is bounded by the root's budget.

The alternative carry, a cumulative spent-so-far counter, is what makes
the cap per-branch: siblings inherit the same counter and each spends
the full remaining headroom, so the cascade amplifies as the branching
factor to the depth rather than as the cap. The budget is divided by
integer division with no remainder spread: the at-most-`cohort - 1`
rows that forfeits buy a deterministic allocation, so two runs of the
same cascade warm the same subtree. A child whose share comes out at
zero is not enqueued at all — it could enqueue nothing, so the row
would only resolve its artifact, read its manifest and stop.

A rolling deploy is covered from both sides: a row carrying only the
old counter resolves to the headroom the previous release intended, and
a child row still carries that counter alongside the budget so a worker
on the previous release bounds itself at least as tightly.

### Seed suppression

Every cascade-enqueued row carries `trigger_source = "prefetch"`. When
a cascade leaf ingests, `is_cascade_internal_leaf`
(`prefetch_ingest.rs`) sets `cascade_internal`, which rides the ingest
request as `suppress_cascade_seed` — and the on-ingest seed hook does
not fire. This matters twice over: the artifact is already covered by
its parent's depth-carrying child row, so a seed would double-walk it;
and a seed restarts at depth 0, which would reset the
`transitive_depth` and `max_descendants` accounting and unbound the
cascade. Genuine seeds — client pulls, self-service roots
(`trigger_source = "self_service"`), scheduled rows
(`trigger_source = "scheduled"`) — leave the flag unset and fire the
hook normally.

### Stateless re-derivation

The cascade keeps no progress state beyond the jobs rows themselves. A
failed driver leaves a terminal row; the dedup index (below) excludes
terminal states, so the next pull of any dependent re-derives the
missing subtree from the artifacts projection. Terminal `prefetch%`
rows are garbage-collected by the `prefetch-row-retention-sweep` task
(`crates/hort-app/src/task_handlers/prefetch_row_retention_sweep.rs`),
which also covers terminal `oci-index-child-ingest` rows — the OCI
eager index-child ingest is the same class of high-churn, best-effort
pull-through work, and its jobs row is likewise not the layer that makes
the work idempotent.

## Archive-aware dependency extraction

`FormatHandler::extract_dependency_specs`
(`crates/hort-domain/src/ports/format_handler.rs`) takes the stored
artifact stream — the format's own archive, the ground truth the
publisher shipped — not a registry-derived metadata document. Each
handler locates its declared-runtime manifest inside the archive:

| Format | Container | Manifest located | Classes followed |
|---|---|---|---|
| npm | gzip-tar `.tgz` | `package/package.json` | top-level `dependencies` only (`crates/hort-formats/src/npm.rs`, `parse_npm_runtime_dependencies`) |
| cargo | gzip-tar `.crate` | the single top-level `{dir}/Cargo.toml` | `[dependencies]` only; the `package` rename key wins over the table key (`crates/hort-formats/src/cargo.rs`) |
| pypi | magic-byte sniff | wheel (`PK\x03\x04`) → `*.dist-info/METADATA` `Requires-Dist`; sdist (`\x1f\x8b`) → best-effort empty | extras-gated deps (`; extra == '…'`) dropped (`crates/hort-formats/src/pypi.rs`) |
| OCI / others | — | trait default | `Ok(vec![])` — no cascade |

PyPI gets only a `Read`, not a filename, hence the magic-byte sniff;
sdists are skipped because `PKG-INFO` frequently lacks `Requires-Dist`.
A manifest that is present but unparseable, or absent from a container
that must carry one, is a `Validation` error — a non-retryable walk
failure, since the bytes will not change.

All archive decoding routes through
`crates/hort-formats/src/archive_bounds.rs` — the single sanctioned
home for archive extraction (`deny.toml` locks the archive crates to
`hort-formats` for this reason). `read_tar_gz_entry` (gzip-tar) and
`iter_zip_entries` (zip) enforce a compression-ratio bound, an output
cap, an entry-count cap, and nested-archive rejection; a guard trip is
an `Err`, never a silent partial result. Entries are read in memory
only — nothing is extracted to disk, so there is no path-traversal
surface. One asymmetry to know: the tar reader's output bound is
cumulative across the sequential scan, so a manifest ordered after the
cap's worth of decompressed bytes is unreachable — fine in practice,
because real npm and cargo archives place their manifest as an early
entry, while zip's central directory lets the wheel path seek straight
to `METADATA`.

## Maven: the POM's own bytes, and where that stops

Maven has no archive to open for this — the `.pom` file **is** the
manifest, stored as its own group member, so `extract_dependency_specs`
(`crates/hort-formats/src/maven/pom.rs`, `parse_pom_dependencies`) reads
it directly rather than reaching into a container. What it resolves:

- The `<parent>` coordinate, when the POM declares one, emitted
  **first**. Maven requires a `<parent>` block to spell out groupId,
  artifactId and version in full, in this document, so the edge needs no
  parent fetch. It is emitted ahead of the `<dependencies>` specs because
  a consumer cannot read the dependency list at all until it has the
  parent; otherwise it is an ordinary edge, spending the descendant
  budget and the depth bound like any other rather than being exempt from
  them.
- A `<dependencyManagement>` entry that is a **BOM import**
  (`<type>pom</type><scope>import</scope>`), emitted after the parent
  and ahead of the `<dependencies>` specs. It is not a dependency of
  the project: Maven requires the type to be `pom` because the entry's
  whole effect is to supply versions, which makes the imported
  document a precondition of resolving the dependency list — the same
  argument that puts `<parent>` in this set, and the reason neither
  passes through the scope filter. Like the parent, ordering within
  the bound is all it gets: an import edge spends the descendant
  budget and the depth bound like any other. A managed entry that is
  **not** an import stays a version-table row and is never an edge of
  its own; warming every coordinate a BOM manages is a separate
  question this reader does not answer.
- `<dependencies>` entries whose effective scope is `compile` or
  `runtime` (an absent `<scope>` is Maven's own `compile` default) —
  the same runtime-declaration class boundary ADR 0053 D5 draws for
  every format. `import` is not one of the scopes this boundary
  excludes, because Maven accepts it in `<dependencyManagement>` only
  and an import is a resolution input rather than a dependency —
  unlike `provided`/`test`/`system`, which are real dependencies
  outside the warmed class.
- Versions written literally, or through a property this POM's own
  `<properties>` declares, or through the model built-ins computable
  from the POM alone (`${project.version}`, `${project.groupId}`, and
  their `pom.`-prefixed spellings).
- Versions supplied by this POM's **own** `<dependencyManagement>`
  block — local bytes, not a parent and not a BOM import.

**What it cannot reach, stated plainly: the *contents* of a parent POM,
and of an imported BOM.** `extract_dependency_specs` is a pure function
over one artifact's own bytes — it holds no port, no HTTP client, no
fetcher — so a parent's `<dependencyManagement>` and `<properties>`, and
the managed coordinates inside a BOM this POM imports, are structurally
unreachable from here, and that is exactly where a Spring Boot or
Quarkus tree keeps most of its versions. **A project that keeps its
dependency versions in a parent or a BOM will still see a high skip
count** — the reason is architectural, not a bug in this cut: resolving
a version held beyond a single POM needs a change to the
`VersionDiscovery` (ADR 0005) contract itself, not more effort spent
against the current one. What is *not* beyond a single POM is the
*coordinate* of the parent and of each imported BOM, both written out in
full in this document — which is why warming those artifacts is in reach
while reading what they manage is not, and why the cascade walks the
parent chain and the import chain one level per cascade depth rather
than one level per quarantine window.

**A POM that emits no edge at all while declaring managed coordinates
says so at `info`.** A pure BOM declares no `<dependencies>` and, unless
it imports BOMs of its own, yields no spec — and no skip either, because
a version-table row is not an edge the reader declined and there is
nothing to count. That leaves it reading exactly like a leaf artifact in
the walk's `deps_extracted=0`. The signal that separates the two carries
how many managed coordinates the POM declared; see
[the metrics catalog](../../metrics-catalog.md#maven-pom-dependency-extraction-skip-accounting).

Everything this reader cannot resolve is a **counted skip, never an
`Err`** — a POM whose every dependency version lives in its parent is a
*valid* POM and yields `Ok` carrying just the parent and import edges,
with every `<dependencies>` entry skipped, so the cascade partially
warms the tree instead of aborting the walk.
`PomSkipReason` (`crates/hort-formats/src/maven/pom.rs`) names five
reasons, and an operator must read them as **two different classes**:

- **Deliberate class boundary — expected, not a coverage gap:**
  `scope_excluded` (`provided` / `test` / `system` scope on a
  `<dependencies>` entry, declined on purpose per ADR 0053 D4/D5). A
  high count here is normal and simply explains why the warmed set is
  smaller than the full dependency list in the POM.
- **Reader limits — the tree really was only partly reached:**
  `version_from_parent_or_bom` (the dominant reason on a managed
  tree — the version lives in a parent or an imported BOM),
  `unresolved_property` (a `${...}` placeholder this POM's own
  properties/built-ins could not resolve), `unsupported_range` (a
  Maven version range; per ADR 0053 D2 a range upstream cannot
  satisfy is skipped, never guessed at), and `incomplete_coordinate`
  (no `<groupId>` or `<artifactId>` to enqueue — on a `<dependency>`,
  or a `<parent>` block missing any of its three parts, which no
  `<dependencyManagement>` entry can complete).

Presenting these five as one "skipped" number defeats the signal in
both directions: a healthy cascade (mostly `scope_excluded`) reads as
broken, and a half-blind one (mostly the four reader-limit reasons)
reads as fine. See
[the metrics catalog](../../metrics-catalog.md#maven-pom-dependency-extraction-skip-accounting)
for how the reasons are surfaced and how to read them.

## Three layers of dedup

Prefetch traffic overlaps with itself (consecutive ticks, overlapping
ranges) and with client pulls. Three layers absorb the duplicates:

- **L1 — pull single-flight.** Concurrent fetches of the same blob
  coalesce in the upstream proxy; the second caller sees the leader's
  outcome. The leaf handler composes with this for free.
- **L2 — projection uniqueness.** The artifacts projection is keyed on
  `(repository_id, path)`; a terminal re-ingest of the same logical
  artifact is absorbed.
- **L3 — enqueue-time job dedup.** `jobs.target_key` carries a
  canonical `(repository, format, normalised package, concrete
  version)` coordinate (`prefetch_dependencies::target_key`), and a
  partial unique index over pending/running `prefetch` rows
  (`jobs_prefetch_unique`, `migrations/009_scan_jobs_and_findings.sql`)
  makes `JobsRepository::enqueue_prefetch_batch`'s
  `ON CONFLICT (target_key) DO NOTHING` the dedup itself — no
  read-then-insert race. Keying on the concrete version (never the
  range string) is what lets overlapping ranges (`^1.0`, `~1.2`) that
  resolve to the same release collapse into one row. The partial WHERE
  excludes terminal states, so a failed row never blocks
  re-derivation.

The `trigger_source` column keeps the sources distinguishable in audit
and metrics: a runaway `scheduled` rate is a runaway scheduler, a
runaway `prefetch` rate is a runaway cascade, and `self_service`
attributes to an operator request.

## The scheduled tick

`PrefetchTickHandler`
(`crates/hort-app/src/task_handlers/prefetch_tick.rs`, kind
`prefetch-tick`) is the periodic sweep. It is dispatched like any
other admin task — an external CronJob (or operator cron) invokes the
task endpoint, the worker claims the row — so the server binary stays
scheduler-free. Per tick it walks every repository whose policy lists
`scheduled` (bounded by `MAX_REPOS_PER_TICK` ×
`MAX_PACKAGES_PER_REPO`), and for each *tracked* package — a distinct
name already held in the repository — fetches the upstream version
set, runs the planner with the `Scheduled` trigger, and enqueues one
`prefetch` leaf per planned version through `enqueue_prefetch_batch`
with `trigger_source = "scheduled"` and a real `target_key`.

Routing through the batch path rather than a plain enqueue is
load-bearing. The planner filters only on the held set and has no view
of pending jobs, so a version planned at tick N but not yet ingested
by tick N+1 is re-planned every tick until it lands; the `target_key`
conflict collapses each re-plan into the existing row instead of
accumulating duplicates. A per-tick budget (`MAX_PREFETCHES_PER_TICK`,
checked between packages) bounds genuinely-new enqueues; when it
trips, the tick records `budget_exhausted` and the next tick resumes.
The tick's `result_summary` reports `prefetches_planned`,
`prefetches_enqueued`, and `prefetches_deduped` separately, so the
operator sees actual warming rather than planner intent.

Because `"scheduled"` is not the cascade-internal trigger source, a
scheduled leaf is a seed: when the repository also lists
`transitive_deps`, the root's ingest fires the cascade hook and the
dependency tree follows — the identical path a client pull takes.

## One constructor for the logical path

The artifacts projection is keyed on `(repository_id, coords.path)`,
so every site that writes a row must produce the exact string the
read-side lookup computes — or the row is unreachable and its
quarantine state splits from the package's identity.
`FormatHandler::build_artifact_logical_path`
(`crates/hort-domain/src/ports/format_handler.rs`) is the single
constructor for that string: it embeds `normalize_name(name)` — the
registry's own identity rule (PEP 503 for PyPI, lowercase-only for
cargo, case-preserving for npm) — as the name segment and assembles
the format's path shape. `parse_download_path` (the read side),
publish, on-demand pull, and the prefetch leaf (each handler's
`VersionDiscovery::download_legs` composes every leg's `logical_path`
with the same constructor) all delegate to it, so read and write cannot
drift apart. The default implementation
fails loudly (`Err(Validation)`) for formats without a logical-path
projection (OCI is digest-addressed), rather than writing a wrong
path.

Two invariants ride on this. Identity collapses to the protocol rule —
`Foo.Bar`, `foo_bar`, and `foo-bar` are one PyPI row with one
quarantine verdict, while npm's case-sensitive names stay distinct —
with `name_as_published` retaining the as-typed spelling for display
and audit. And the path's basename stays the verbatim upstream
filename, because the upstream-checksum match
(`parse_upstream_checksum` matching the metadata's `urls[]` entry by
filename) reads it; normalisation applies to the directory segments,
never the file segment.

## No gate bypass

Every byte the pipeline warms enters through
`IngestUseCase::ingest_verified` with an upstream-published checksum
as the integrity target — the same mandatory upstream verification
every pull-through fetch carries
([ADR 0006](../../adr/0006-mandatory-upstream-verification.md)). From
there the artifact flows the normal lifecycle: quarantine per the
repository's scan policy, scanning, and the fail-closed release
predicate ([ADR 0007](../../adr/0007-fail-closed-quarantine-release-predicate.md)).
There is no prefetch-specific trust shortcut, no reduced observation
window, and no release-gate input the pipeline can influence. Prefetch
is purely a scheduling optimisation on top of an unchanged security
pipeline — which is exactly why it is safe to leave it opt-in,
best-effort, and starvable.

## Related pages

- [Format handlers](format-handlers.md) — the `FormatHandler` port the
  pipeline leans on (`normalize_name`, `parse_upstream_checksum`, and
  the `VersionDiscovery` group's `download_metadata_requests` /
  `download_legs` / `parse_probed_checksum`,
  `extract_dependency_specs`, `resolve_range_max`).
- [Content-addressable storage](cas-storage.md) — where the warmed
  bytes land.
- [Event sourcing](event-sourcing.md) — the lifecycle events a
  prefetched artifact emits like any other ingest.
- [Metrics catalog](../../metrics-catalog.md#prefetch-amplification) —
  the `deps_upstream_unsatisfiable` / `deps_routing_dead_end` split and
  the Maven `PomSkipReason` accounting.
