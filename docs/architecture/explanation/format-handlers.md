# Format Handlers

Different package ecosystems have very different wire protocols. The
rewrite handles this by splitting format concerns along two axes:

1. **Pure coordinate parsing** — a small synchronous trait
   (`FormatHandler`) in the domain layer.
2. **HTTP mechanics** — multipart extraction, content negotiation, body
   size limits — in the axum handler for that format.

## The `FormatHandler` port

```rust
pub trait FormatHandler: Send + Sync {
    // Identity + wire contract (always required):
    fn format_key(&self) -> &str;
    fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords>;
    fn normalize_name(&self, name: &str) -> String;

    // Metadata plumbing (all three have trait defaults; override per format):
    fn metadata_expected_max_bytes(&self) -> usize { 64 * 1024 }
    fn metadata_strategy(&self) -> MetadataStrategy { MetadataStrategy::Inline }
    fn extract_metadata_summary(&self, full: &serde_json::Value)
        -> serde_json::Value { full.clone() }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataStrategy {
    Inline,
    HashReference { inline_threshold_bytes: usize },
}
```

The last three methods carry the per-format size cap and the
split-payload strategy. A handler that only overrides the
first three inherits a conservative 64 KB cap and the `Inline` strategy.
Formats with long-tail outliers (npm) override
`metadata_strategy` to `HashReference` and raise the cap; see
[domain-model.md](domain-model.md) for how the two
strategies route the payload.

**`metadata_expected_max_bytes` and `inline_threshold_bytes` answer
different questions, and only the second is bounded by the event cap.**
The former bounds the payload the pre-dispatch check will *accept* for
this format, and is deliberately allowed above the 64 KB event ceiling
(npm 5 MB, cargo 8 MB, PyPI 128 KB) — otherwise it would reject the
very payloads `HashReference` exists to spill. The latter says how much
of an accepted payload may stay **inline**, which means riding the
`ArtifactIngested` event, so it is clamped to
`hort_domain::events::MAX_EVENT_JSON_BYTES` by
`MetadataStrategy::inline_event_budget_bytes` — one place, and the only
statement of that relation. A handler declaring more gets the cap; a
handler declaring less keeps its own value. `MetadataStrategy::Inline`
declares no threshold, so the cap is the whole of its budget.

Because the budget bounds the payload while the cap bounds the whole
serialised envelope, the ingest path does not stop at the budget: it
asks the candidate event itself (`DomainEvent::fits_storage_cap`)
whether it fits, for the full payload and then for the handler summary.
Whatever does not fit goes to CAS, and the choice is invisible to
readers — `ArtifactUseCase::load_full_metadata` follows the reference
transparently and is the one place that knows there is one.

Upload parsing is **not** in the trait. Each ecosystem's upload shape
(PyPI multipart, npm base64 JSON, Maven PUT) is tied to HTTP specifics
that belong in the handler, not in a domain port.

Index generation and upstream-checksum verification will join the
capability taxonomy when WASM modules land
([ADR 0005](../../adr/0005-wasm-format-modules-capability-taxonomy.md))
— for now
they live in the format handler module alongside the axum routes.

## Today: compiled-in, one crate per format

Each supported format has **two** crates:

- `hort-formats::<format>` — the domain-layer `FormatHandler` impl (pure
  Rust, zero I/O).
- `hort-http-<format>` — the inbound-HTTP adapter (axum handlers + route
  builder). Depends only on `hort-domain`, `hort-app`, `hort-formats`, and
  `hort-http-core` — no adapter crate imports, no `sqlx`, no `reqwest`.

```plantuml
@startuml
skinparam shadowing false
skinparam component {
  BackgroundColor<<done>>    #E8FFE8
  BackgroundColor<<planned>> #FFF6E0
}

component "hort-http-pypi" as pypi_h <<done>>
component "hort-formats::pypi\n(PyPiFormatHandler)" as pypi_f <<done>>
component "hort-http-cargo" as cargo_h <<done>>
component "hort-formats::cargo\n(CargoFormatHandler)" as cargo_f <<done>>
component "hort-http-npm" as npm_h <<done>>
component "hort-formats::npm\n(NpmFormatHandler)" as npm_f <<done>>
component "hort-http-oci" as oci_h <<done>>
component "hort-formats::oci\n(OciFormatHandler)" as oci_f <<done>>
component "hort-http-maven\n(serves Maven + Gradle)" as maven_h <<done>>
component "hort-formats::maven\n(MavenFormatHandler)" as maven_f <<done>>
component "WASM host\n(wasmtime + WIT)" as wasm <<planned>>
component "Tier A simple formats\n(helm, rubygems, ...)" as tiera <<planned>>
component "Tier B signed / multi-file\n(debian, rpm, go)" as tierb <<planned>>

pypi_h  --> pypi_f  : parse_download_path
cargo_h --> cargo_f : parse_download_path
npm_h   --> npm_f   : parse_download_path
oci_h   --> oci_f   : OCI coords built explicitly\nby the /v2/* classifier
maven_h --> maven_f : parse_download_path\n+ classify_group_member\n+ resolve_mutable_version
wasm --> tiera
wasm --> tierb
@enduml
```

PyPI, Cargo, npm, OCI, and Maven/Gradle are wired in today.
`hort-server::http::build_router_with_oci_config`
nests each per-format crate's `routes()` under its path prefix
(`/cargo`, `/npm`, `/pypi`, `/maven` — the last serves both
`RepositoryFormat::Maven` and `RepositoryFormat::Gradle`) and merges OCI's
`/v2/*` subtree. Maven is the first **MultiFileArtifact** format
([ADR 0032](../../adr/0032-maven-gradle-multi-file-handler.md)); the plan
from here:

1. WASM modules loaded from `$WASM_PLUGIN_DIR` replace the compiled-in
   Tier A / Tier B handlers, served by a dedicated
   WASM-host crate under `hort-http-core`
   ([ADR 0005](../../adr/0005-wasm-format-modules-capability-taxonomy.md)).
2. OCI and Git LFS (Tier C — stateful upload) are likely to stay
   compiled-in even after the WASM host lands; the WIT interface for
   chunked uploads
   is complex enough that owning it as a native crate is cleaner than
   threading it through the WASM host.

### One compiled-in registry

`hort_formats::compiled_in_format_handlers` in
`crates/hort-formats/src/lib.rs` is the single construction of built-in
handlers and their aliases. Composition roots consume it rather than
reassemble the handler list; `crates/hort-worker/src/composition.rs` delegates
to it. This keeps the format keys used by the server and worker aligned with
the handlers that declare them, within the mechanical registration allowed by
[ADR 0069 D3](../../adr/0069-a-statement-about-an-artifact-belongs-to-whoever-can-observe-it.md).

`registry_of` registers each handler's `format_key()` and
`alias_formats()` keys, and panics if two handlers claim the same key instead
of letting one replace the other. The construction contract is pinned by
`registry_tests::two_handlers_claiming_one_key_refuse_to_build` in
`crates/hort-formats/src/lib.rs`.

`registry_of` also refuses a **non-canonical declaration**: a `format_key()` or
`alias_formats()` entry whose registry key does not parse back to the format it
was derived from. `RepositoryFormat::Other("conda")` renders as `conda`, which
parses as the named `Conda` — registered, that handler would serve every
`conda` repository while every typed comparison against `Conda` said it does
not. `conda_native` parses as `Conda`, which renders as `conda` — registered,
it would be a key no repository's format can render to. Either is a defect in
the handler, refused where it is composed.

What the refusal secures is agreement with the **typed** consumers, not with
the string lookup: a lookup by `repo.format.to_string()` and ingest's admission
check are the same membership test over the same set of keys with or without
it. The typed consumers are the capability sets a composition root derives by
filtering the registry on `protocol_format`, and ingest's own coordinate
comparison — each compares `RepositoryFormat` values rather than their
renderings. The refusal is also what keeps every registered key reachable: a
repository's format arrives through `FromStr`, so a key that is not the
rendering of its own parse is one no repository can ever resolve.

### Which repositories a protocol may write into

A serving route stamps the **resolved repository's** `format` on the
coordinates it submits to ingest, on publish and on pull-through — not its own
protocol key. So an artifact in a `gradle` proxy is stored, grouped and
measured as `gradle`, and the Maven handler that served the request is an
implementation detail of it rather than the identity of the row. Every `format`
metric label and every `artifact_metadata.format` on that path is the
repository's declared format for the same reason.

Two independent invariants hold at one site,
`IngestUseCase::verify_repository_and_format`
(`crates/hort-app/src/use_cases/ingest_use_case.rs`), which runs before
`storage.put` so a refusal cannot leave a CAS orphan:

- **Consistency** — the coordinates describe this repository
  (`coords.format == repo.format`). A caller that stamps them from the resolved
  repository satisfies it by construction; a caller that takes the format from
  elsewhere is held to the repository by it. Seed import is that caller — it
  takes the format from the operator's input and selects the handler by the
  same value.
- **Admission** — the handler the caller passed declares the repository's
  format, as its own `format_key` or one of its `alias_formats`. A protocol
  writes only into a repository its handler serves, which is what keeps a
  repository whose format no handler declares — `bower`, `conda`, `generic`,
  `docker` — from acquiring an artifact at all. The comparison is on the
  rendered key, both halves, because that is the relation the registry is built
  from: a repository resolves its handler by `repo.format.to_string()`, and a
  typed containment test over the aliases is a different relation that can
  disagree with it. What it proves is that *this* handler declares the format;
  the use case is handed a handler, never the registry it came from.

Consistency is checked first: coordinates that do not describe the repository
are the caller's defect whichever handler was passed. The order is load-bearing
for anything that reads the refusal — reverting a route's stamp to its protocol
key moves the answer from the admission refusal to the consistency one, which
is how a stamp is observed.

Three `IngestUseCase` entry points create an artifact and all three run the
check: `ingest_inner` (upload and the pull-through leader),
`register_by_hash_inner` (the cross-repository mount and the pull-through
follower) and the signature-manifest path. One further creator of an
`artifacts` row runs no part of it —
`ProvenanceOrchestration::commit_referrer_manifest` writes a referrer
manifest's row against the lifecycle port — and needs none, because it writes
only beside an artifact that already exists, into that artifact's repository. A
creator that chooses its own repository has no such premise.

### Which repositories a protocol answers for

A protocol route addresses a repository by the key in its URL, and that key
names a repository of whatever format it was declared with. So every
resolution that hands a repository to a serving route carries
`ServedFormats` — the formats that route's protocol speaks — and a repository
outside it resolves exactly as a missing one does: same status, same headers,
same body. A route never confirms that a key exists under another protocol,
and never hands such a repository to its own handler.

The set is **derived, never declared**: `registry_keys_speaking` over the same
handler registry every lookup by a repository's format goes through, so a
protocol serves its own key and each alias its handler lists, and adding an
alias to a handler is the whole of making the protocol serve it.
`ServedFormatsByProtocol` is built once at the composition root; each route
tree asserts its own protocol's entry while it is built, so a protocol mounted
without one fails at boot naming the protocol rather than on its first
request.

The same set governs three surfaces beyond the routes: the OCI catalog lists
only OCI-served repositories, both OCI token-exchange grant paths mint scopes
only for them, and a virtual repository's members are classified against the
protocol serving the virtual.

**A virtual member the protocol does not speak refuses the whole request**, as
a configuration error, before any format's member closure runs — never as the
`NotFound` a format crate reads as "this member does not have it". Reading it
as absent would drop a non-proxy member out of the name-ownership question and
let a lower-priority proxy serve a name it owns, which is
[ADR 0031](../../adr/0031-virtual-repository-aggregation.md)'s substitution
defence inverted. Apply refuses a member whose format differs from its
virtual's, so this is a stored membership no apply writes.

Whether a crate serves virtual repositories at all is the crate's own
statement (`ServingProtocol::SERVES_VIRTUAL`), because the member walk runs in
the inbound crate; **which** formats it serves them for is derived from the
registry like everything else.

### Provenance capability at composition

The provenance-capable format set is the intersection of compiled-in verifier
claims and registered handler keys. `hort_app::provenance::provenance_capable_formats`
in `crates/hort-app/src/provenance.rs` performs the join, and
`hort-server::format_capabilities::provenance_capable_formats` in
`crates/hort-server/src/format_capabilities.rs` supplies the claims and the
compiled-in registry. Claims describe the build, independent of which verifier
an operator enables on a worker.

`ApplyConfigUseCase::new` in
`crates/hort-app/src/use_cases/apply_config_use_case.rs` requires that set as
an argument. A composition root that omits it fails to compile, instead of
silently defaulting to an empty set and declaring no formats provenance-capable
at apply time.

## How handlers reach data

The read-side data path is structurally narrow
([ADR 0008](../../adr/0008-per-format-adapter-free-http-crates.md)). Every
`hort-http-<format>` handler reaches state through one of two channels:

- **Use cases on `AppContext` for data + authz + visibility.**
  - `ctx.repository_access_use_case` —
    `resolve(served, repo_key, actor, AccessLevel::{Read, Write})`,
    `resolve_granted_write`, `resolve_by_id`, `list_visible`,
    `find_by_key_unchecked`, `find_repo_id_by_key_unchecked`, plus
    `metric_label` and `repository_format`, which return no repository and
    so carry no served set. Every resolution that hands back a
    `Repository` takes the serving protocol's **served set as its first
    argument**; omitting it is a compile error. Anti-enumeration on Read
    denial; `Forbidden` only when the actor has Read. The `…_any_format`
    siblings exist for callers that serve no protocol — the security
    score, a manual rescan, the discovery listing — and a serving crate
    naming one is a red test
    (`crates/hort-app/tests/serving_resolution_is_scoped.rs`).
  - `ctx.artifact_use_case` — `find_visible_by_path`,
    `find_visible_by_id`, `find_in_repo_by_hash`, `download_range`,
    `list_by_raw_name_visible`, `list_distinct_names_visible`,
    `batch_metadata`, plus the existing `download` /
    `list_by_raw_name`.
  - `ctx.content_reference_use_case` — `find_by_visible_target`,
    `insert_for_repo`, `delete_by_source_for_repo` (consumed today
    only by OCI Referrers and manifest write/delete).
  - `ctx.ingest_use_case`, `ctx.ref_use_case`,
    `ctx.artifact_group_use_case`, `ctx.quarantine_use_case`,
    `ctx.promotion_use_case` for the corresponding write paths.
- **Format-shaped infrastructure ports, still `pub` on
  `AppContext`.** `ephemeral` (TTL-bounded KV), `stateful_upload_staging`
  (chunks-in-flight scratch), `upstream_resolver`, `upstream_proxy`,
  `pull_dedup` (request-coalescing service — see "Pull-through
  coalescing" below). These represent format-specific coordination,
  not authz-bearing data; the upload state machine, pull-through
  resolver, backend-matched upload staging, and dedup leader/follower
  coordination legitimately live in `hort-http-<format>`.

The seven raw data ports (`repositories`, `artifacts`, `refs`,
`artifact_groups`, `content_references`, `artifact_metadata`,
`storage`) are `pub(crate)` on `AppContext`. A format handler that
types `ctx.repositories.find_by_key(...)` or `ctx.storage.get(...)`
fails to compile with `error[E0616]: field is private`. The fix is
the appropriate use case — `RepositoryAccessUseCase`,
`ArtifactUseCase`, `ContentReferenceUseCase` — not widening
visibility back to `pub`. See
[ADR 0008](../../adr/0008-per-format-adapter-free-http-crates.md)
for the full design.

## Pull-through coalescing

Every upstream-pull path in v2 — Cargo sparse index entries, Cargo
crate blobs, Cargo `config.json`, npm packuments, npm tarballs, PyPI
JSON metadata, PyPI files, OCI manifests, OCI blobs — runs through
**`PullDedup`**, a two-layer request-coalescing service that lives in
`hort-app::pull_dedup` and hangs off `AppContext::pull_dedup`.

The contract is one method per fetch shape, each taking the key, the
resolved mapping's `404` window and the fetch:

```rust
ctx.pull_dedup
    .coalesce_metadata(dedup_key, mapping.not_found_ttl(), || async { /* fetch + verify */ })
    .await?;

ctx.pull_dedup
    .coalesce_blob(dedup_key, mapping.not_found_ttl(), || async { /* fetch + ingest_verified */ })
    .await?;
```

A `DedupKey` comes from one of three constructors, and each is its own
keyspace. A key has two halves: the **election key**, which callers wait
on together and which holds the in-flight lock and a success, and the
key a **failure** is recorded under.

| Constructor | Election key | Failure recorded under |
|---|---|---|
| `DedupKey::metadata(format, repo_id, path)` | `pulldedup:meta:{format}:{repo_id}:{path}` | the election key |
| `DedupKey::blob_by_url(format, repo_id, path)` | `pulldedup:blob_by_url:{format}:{repo_id}:{path}` | the election key |
| `DedupKey::blob_by_hash(algorithm, digest, format, repo_id, path)` | `pulldedup:blob_by_hash:{algorithm}:{digest}` | `pulldedup:blob_by_hash_miss:{algorithm}:{digest}:{format}:{repo_id}:{path}` |

**A miss answers only the request that produced it; a success answers
everyone.** `(format, repo_id, path)` is the request: the URL or path
the leg fetches, in the repository that fetches it — on OCI the request
path, which carries the `pathPrefix` and the image name. The first two
constructors coalesce on the request itself, so a failure is recorded
under their election key. Nothing in them is shared across formats or
repositories, because coalescing across those would couple unrelated
trust configurations: one repository's upstream response would answer
another repository's request.

The digest leg's election is coarser than any one request. A
pre-declared digest names the content, so callers from any repository
and any format asking for the same digest wait on one election and share
its success — content is content. A failure is not content: a `404`,
`5xx`, `429`, timeout or refuted checksum is the upstream's answer to
one request. So it is recorded under the miss key — the digest together
with the request, which `blob_by_hash` is given exactly as `blob_by_url`
would be — and it answers only callers making that request. No format
has to say what its upstream answers per: an upstream that answers per
path prefix, per image name or per tarball URL answers per request. In
place of the failure, the election key gets a short-lived release
marker, so followers making other requests are let go rather than left
waiting on a lock nobody holds: exactly one of them is re-elected to ask
its upstream, and the rest wait on that attempt.

The two layers compose:

- **Layer A — in-process, `DashMap<String, LayerAEntry>` keyed by the
  election key.** An entry holds the leader's `broadcast::Sender`
  (weakly) and the leader's miss key. N parallel handler invocations
  on the same replica for the same election key produce one running
  fetch closure; followers `await` on a `broadcast::Receiver`, and
  adopt a broadcast failure only when the leader's miss key is their
  own. Sub-microsecond on the hot path; zero allocations on the
  leader-already-running path.
- **Layer B — cluster-wide, `EphemeralStore`-backed.** A caller with
  no in-process leader to join issues `put_if_absent` on the election
  key against the cluster's shared `EphemeralStore`. Whichever replica
  wins the create runs the fetch closure; other replicas `await` on
  TTL-bounded polling of the election key and read the result from
  its record — the bytes themselves from `coalesce_metadata`, a
  content hash to re-resolve from CAS from `coalesce_blob` and
  `coalesce_to_hash`. The `pulldedup:` keyspace is
  registered as **Evictable** in the `KEYSPACE_REGISTRY` (whose
  exhaustiveness is pinned by the `ephemeral_keyspace_exhaustive`
  guard test) —
  losing a coalescing record under memory pressure converts at worst
  into a duplicate upstream fetch, never into a correctness violation.

Failure outcomes are coalesced too. Upstream `404`, `5xx`, `429`,
network errors, timeouts, and checksum mismatches each tick
`hort_pull_dedup_total{layer, format, outcome}` and short-cache the
failure — on the digest leg, for the request that produced it — for a
separate per-failure TTL: `HORT_PULL_DEDUP_TTL_NOT_FOUND_SECS`
(default 30s), `HORT_PULL_DEDUP_TTL_UNAVAILABLE_SECS` (10s),
`HORT_PULL_DEDUP_TTL_TIMEOUT_SECS` (10s),
`HORT_PULL_DEDUP_TTL_CHECKSUM_MISMATCH_SECS` (60s). A single 429 burst
against the upstream registry produces one upstream request and N
short-cached `502 Bad Gateway` responses, not N retries — on the digest
leg, one upstream request per distinct request in the burst. The `404`
window alone can also be set per upstream: every format's pull-through
legs hand the resolved mapping's `spec.notFoundCacheSeconds` to
`PullDedup` as a mandatory parameter, so a mapping declaring it overrides
the deployment default whatever its format.

Single-replica deployments get coalescing for free: the in-memory
`EphemeralStore` adapter is functionally identical to Redis at this
scale (`HashMap` with TTL, sub-microsecond `put_if_absent`). No new
infrastructure required; no feature toggle. Operators tune behaviour
through seven `HORT_PULL_DEDUP_*` env vars (above + `HORT_PULL_DEDUP_FOLLOWER_WAIT_SECS`,
default 300s; `HORT_PULL_DEDUP_LEADER_TIMEOUT_SECS`, default 600s —
the leader-liveness bound from issue #55; and `HORT_PULL_DEDUP_LEADER_LOCK_TTL_SECS`,
default 90s — the cluster-wide lock lease, issue #65); see
[`how-to/deploy/values-reference.md`](../how-to/deploy/values-reference.md).

## Capability taxonomy (the target)

Not every format fits a single flat interface. The taxonomy is:

```plantuml
@startuml
skinparam shadowing false
hide circle
hide empty members

class Core {
  parse_coords
  build_index
  verify_upstream_checksum
}

class SimpleIndex {
  serve_index
}

class SignedIndex {
  sign_index
  verify_index_signature
}

class MultiFileArtifact {
  classify_group_member
  build_artifact_logical_path
  resolve_mutable_version
}

class ProtocolNativeIntegrity {
  content_descriptor
  verify_manifest_digest
}

class StatefulUpload {
  begin_upload
  append_chunk
  finalize_upload
}

Core                    -[hidden]- SimpleIndex
SimpleIndex             -[hidden]- SignedIndex
SignedIndex             -[hidden]- MultiFileArtifact
MultiFileArtifact       -[hidden]- ProtocolNativeIntegrity
ProtocolNativeIntegrity -[hidden]- StatefulUpload
@enduml
```

Each format declares the groups it implements via its module manifest:

| Format(s) | Groups |
|---|---|
| npm, PyPI, Cargo, Helm, NuGet, RubyGems, Conda, Composer, Hex, Pub, Terraform, Ansible, CRAN | Core + SimpleIndex |
| Maven, **Gradle** (Maven-handler alias) | Core + MultiFileArtifact |
| Go | Core + SimpleIndex + MultiFileArtifact |
| Debian, RPM, Alpine | Core + SimpleIndex + SignedIndex |
| OCI / Docker | Core + ProtocolNativeIntegrity + StatefulUpload |
| Git LFS | Core + StatefulUpload |

Three migration tiers correspond to these groupings: Tier A (simple
index — ~14 formats), Tier B (signed or multi-file — ~4 formats),
Tier C (stateful — OCI, Git LFS).

### MultiFileArtifact, as built (Maven / Gradle)

MultiFileArtifact is **shipped** — Maven (and Gradle, which is a Maven-handler
alias serving the identical wire protocol) is the first realisation, compiled-in
in `hort-formats::maven` + `hort-http-maven`
([ADR 0032](../../adr/0032-maven-gradle-multi-file-handler.md)). The capability's
realised members differ from the original ADR 0005 sketch
(`{artifact_files, primary_file, …}`) — the as-built realisation is authoritative:

- **`classify_group_member` (a push model, not an `artifact_files` pull).** Each
  uploaded file is ingested independently as its own immutable CAS artifact;
  the ingest path's **post-commit** hook then asks
  `handler.classify_group_member(coords, path)`, which returns a
  `GroupMembership { group_coords, role, is_primary }` for real content files
  (Maven: `pom` / `jar` / `sources` / `javadoc` / `module`) and `None` for
  checksum sidecars and the generated `maven-metadata.xml`. That membership is
  pushed to `ArtifactGroupUseCase::add_member`, which creates the
  [`ArtifactGroup`](domain-model.md) aggregate on the first member and attaches
  thereafter. The group is a **projection assembled bottom-up from members**,
  not a manifest the handler enumerates top-down — so files can arrive in any
  PUT order. `group_coords` carries only the GAV identity (the trait's
  canonicalisation contract); `is_primary` fixes the group's `primary_role`
  (Maven marks only the binary `jar` primary).
- **`build_artifact_logical_path` (read/write path symmetry).** The single
  logical-path constructor — `parse_download_path`'s inverse — so every write
  site and the read lookup produce the same stored path. Maven: GAV + filename
  ⇄ `{group-path}/{artifact}/{version}/{filename}`.

  **The format's namespace scopes artifact identity, not only its refs.** The
  logical path therefore carries the normalised name, which is why every
  implementer embeds it: cargo `crates/{name}/{version}/…`, npm
  `{name}/-/{filename}`, PyPI `{name}/{filename}`, Maven the GAV path. The
  namespace concept itself is domain-level — `MutableRef` is keyed
  `(repository_id, namespace, ref_name)` and binds `namespace` per format —
  and a handler that scopes its refs by name while leaving its artifact
  identity scoped only by the repository makes two artifacts in different
  namespaces resolve as one. See [OCI namespace and
  identity](../reference/oci-namespace-and-identity.md) for the one format
  where that happened and what it cost.
- **`resolve_mutable_version`.** Resolves a mutable (re-deployable) version
  request to the concrete immutable stored path among the group's members. Maven
  SNAPSHOT is the only v1 implementer: a request for the base
  `…/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar` resolves to the highest
  `(timestamp, buildNumber)` timestamped build matching the requested
  `(classifier, extension)`. Default `Ok(None)` — immutable-version formats
  never resolve.

`maven-metadata.xml` (A-level + V-level) is **server-generated** through the same
Source → Filter → Builder index pipeline the SimpleIndex formats use (a new
`MavenMetadataXmlBuilder` consuming filtered `VersionEntry`s ordered by
`MavenVersionOrdering`), and checksum sidecars are **generated on demand** from
the stored bytes (`.sha256` = the CAS hash; `.sha1`/`.sha512`/`.md5` streamed
through the hasher, memoised in the Evictable `mavensum:` keyspace, inheriting
the target file's quarantine status). Client-PUT metadata and sidecars are
accepted-and-discarded — the server copy is authoritative. See the
[format-implementer guide](../how-to/add-a-format-handler.md) for the worked
walkthrough and ADR 0032 for the full decision.

## Upstream verification

Upstream-checksum verification is a type-system invariant rather
than an operator opt-in
([ADR 0006](../../adr/0006-mandatory-upstream-verification.md)).
Every pull-through fetch verifies; a format
that cannot verify cannot proxy. Three trait methods compose into the
two cases each format must handle:

```rust
fn protocol_native_integrity(&self) -> bool { false }
fn upstream_checksum_metadata_path(&self, &ArtifactCoords) -> Option<String> { None }
fn parse_upstream_checksum(&self, &mut dyn std::io::Read, &ArtifactCoords)
    -> DomainResult<UpstreamPublishedChecksum> { /* default Invariant */ }
```

**Case A: protocol-native integrity.** The protocol embeds the digest
in the request itself. OCI is the canonical example — `/v2/{name}/blobs/sha256:<digest>`
carries the digest in the URL, and pull-through reads
`Docker-Content-Digest` from the upstream response. Override
`protocol_native_integrity → true`; leave the other two methods at
their defaults. The use case reads the digest from the
`VerifiedIngestRequest::ProtocolNative` variant the handler builds.

**Case B: upstream-published-metadata integrity.** The format does not
embed the digest in the artifact request. The handler instead fetches
a small metadata body (Cargo sparse-index NDJSON, PyPI per-version
JSON, npm packument) and parses out the published checksum. Override
both `upstream_checksum_metadata_path` (returns `Some(_)`) and
`parse_upstream_checksum` (returns `Ok(UpstreamPublishedChecksum)` on
success, `Err(DomainError::Validation)` on a malformed body or a
well-formed body that contains no checksum for these coords —
**there is no soft-fail path**). The handler builds
`VerifiedIngestRequest::UpstreamPublished` with the parsed checksum.

There is no third case. A format that cannot do either is by design
not proxiable — operators who need such content publish it via direct
upload (`ingest_direct`) and own verification out-of-band. The Generic
"fetch arbitrary HTTP" format falls in this category and is supported
direct-upload-only.

For the operator-facing PyPI walkthrough — declaring a Remote PyPI
repository, configuring `pip`, and diagnosing the two `502` failure
modes — see
[`how-to/pypi-pull-through.md`](../how-to/pypi-pull-through.md).

## Security model for WASM modules

When they land, format modules will run in a wasmtime sandbox with only
the capabilities the host grants them:

- Groups 1–4 receive **no I/O** — they operate on the arguments the host
  passes in and return data. Producing an incorrect index is the worst
  they can do.
- Group 5 (StatefulUpload) receives a host-provided session store
  scoped to its own module and repository.

The domain layer is never reachable from a format module. Storage
writes, event emissions, and signing operations all happen in the host
under the host's audit instrumentation.

## Publish-time input safety

Before any client-supplied package name is passed to `normalize_name`,
written to disk, persisted in the index, or used to construct a
storage URL, every publish-path handler runs a **per-format
validator** that rejects names violating the format's grammar.

| Format | Validator | Where called |
|---|---|---|
| Cargo | `hort_formats::cargo::validate_cargo_name` (`crates/hort-formats/src/cargo.rs`) | `crates/hort-http-cargo/src/lib.rs` publish handler |
| PyPI | `hort_formats::pypi::validate_pep_503_name` (`crates/hort-formats/src/pypi.rs`) | PyPI publish handler |
| npm | `hort_formats::npm::validate_npm_name` (`crates/hort-formats/src/npm.rs`) | npm publish handler |
| OCI | `hort_http_oci::name::validate_oci_name` (`crates/hort-http-oci/src/name.rs`) | OCI manifest + blob handlers |

The validators run
strictly before any persistence side effect. Each enforces the
format's published name grammar (`[a-zA-Z0-9_-]{1,64}` for cargo,
PEP 503 for PyPI, the npm name spec, the OCI Distribution-Spec name
grammar) and explicitly rejects path traversal (`..`, `../etc`),
control characters (`CR`, `LF`), mixed-case where the format
forbids it (PyPI, npm), Unicode where the format forbids it, and
over-cap lengths. Error messages are prefixed with the format-
qualified field name (`cargo.name:`, `npm.name:`, …) and **never**
echo the offending bytes — log scrubbing is preserved, and a single
shape-of-error tells operators which validator fired without
needing the request body in the log.

`BoundedPath<T>` (see `crates/hort-http-core/src/limits.rs`)
sits one layer up: it caps every path-parameter capture at
`MAX_ROUTE_PARAM_BYTES` (512) before extraction, so a 600-byte
`*tail` is rejected at the extractor before any handler body runs.
The grammar-level validators above run inside the handler and
assume `BoundedPath` has already enforced the byte cap.

## Normalisation stability

Format handlers turn client input into the identities we index by:

```
"Foo_Bar"  ──FormatHandler::normalize_name──▶  "foo-bar"  ──▶  Artifact.name
                                                                   │
                                    lookup key used by find_by_name_in_repo
```

If `normalize_name` ever returns a different result for the same input
— whether from a deliberate spec tightening, a "bug fix," or an
accidental regression — every artifact ingested under the old algorithm
becomes silently unreachable. Bytes remain in CAS; the event log is
intact; the `artifacts` row still exists; but clients querying by name
find nothing.

This is a different failure mode from CAS orphans. Orphans waste
storage. Normalisation drift wastes **reachability** — the more
valuable property of the two.

### The contract

`normalize_name`'s output for a given input is part of the format's
**wire contract**. Changing it across plugin versions without a declared
migration path is a breaking change on par with modifying the on-disk
schema. Path construction inside `parse_download_path` falls under the
same rule: if the stored `Artifact.path` changes how it's built,
`find_by_path` misses.

### Layered protections

```plantuml
@startuml
skinparam shadowing false
skinparam component {
  BackgroundColor<<now>>      #E8FFE8
  BackgroundColor<<beforewasm>> #FFF6E0
  BackgroundColor<<withwasm>>  #EEE8FF
  BackgroundColor<<later>>    #F5F5F5
}

component "Trait doc declares\nnormalize_name as\nwire contract" <<now>>
component "Artifact stores\nname AND name_as_published\n(raw client input)" <<now>>
component "Lookup fallback:\nname miss →\nlist_by_raw_name\n→ find_by_name_as_published" <<now>>
component "WASM manifest:\nnormalization-algorithm-hash\n+ migrate-from list" <<withwasm>>
component "Host refuses silent swap;\nopt-in migrate-name on accept" <<withwasm>>
component "Coord index as\nrebuildable projection\n(OCI-style: digest is canonical)" <<later>>
@enduml
```

**Today (compiled-in handlers).** Breaking change = code
change = deliberate binary upgrade. Risk is bounded by operator
awareness. The trait-doc statement above is the formal guard; the
query-side safety net below is already in place.

**Query-side safety net (landed — commit `1b89f68`).** Every `Artifact`
row stores both the normalised `name` (the lookup key) and the raw
`name_as_published` (the client-supplied form). Handlers must call
`ArtifactUseCase::list_by_raw_name`, which runs the current
normalisation first and, on a primary-lookup miss, falls back to
`find_by_name_as_published`. Any algorithm change whose effect is
"slightly different normalised form for the same raw input" is
recovered automatically, with a tracing `info!` so drift is visible to
operators. Calling `find_by_name_in_repo` directly from a handler
reopens the silent-unreachability hole — the architect checklist
blocks it at review.

**Hard prerequisite for the WASM host.** The WIT module manifest
carries a stable fingerprint of the normalisation algorithm plus an
optional `migrate-from` list. The host compares the fingerprint on
module load: same hash → hot-reload; different hash without coverage →
**refuse to load** and continue serving the previous module; different
hash with coverage and explicit operator acceptance → run a
`migrate_name` task that re-normalises every existing row's `name`
from its preserved `name_as_published`. Silent plugin swaps become
structurally impossible.

**Longer term (option to evaluate with WASM-host operational experience).**
Treat the name index as a rebuildable projection from
`(repository_id, content_hash, name_as_published)`. Normalisation drift
becomes "rebuild the index," not "data-reachability incident." This is
OCI's model — the digest is canonical, tags (names) are an alias layer
that can be regenerated. Out of scope for the WASM-module work, but the layered design
does not close the door on adopting it later.
