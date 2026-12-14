# 0005 — WASM format modules with a capability-group taxonomy

- **Status:** Accepted
- **Enforced by:** format handlers are dispatched through `hort-formats` behind a `FormatPort`; the per-format index path runs through the `IndexBuilder` spine (`crates/hort-formats/src/index_serve.rs`, re-exporting `hort_app::use_cases::index_serve`). The capability taxonomy is documented in the architect skill and is the planned WIT boundary for deploy-time WASM modules.
- **Supersedes:** —

## Context

The system supports 18+ package formats. A single flat handler interface cannot capture their structural differences: npm/PyPI/Cargo are simple-index pull-through; Maven and Go ship multiple files per artifact; Debian/RPM require signed indices; OCI and Git LFS are stateful chunked-upload protocols. Compiling every format into the server binary also makes adding or updating a format a full release.

## Decision

Format handlers are **modules selected by a capability taxonomy**, with deploy-time **WASM** as the target boundary. Each format declares which **capability groups** it implements:

- **Core** (all formats): `parse_coords`, `build_index`, `verify_upstream_checksum`.
- **SimpleIndex** (npm, PyPI, Cargo, …): realised by the `IndexBuilder` + `BuildContext` spine in `hort-formats`/`hort-app`.
- **SignedIndex** (Debian, RPM), **MultiFileArtifact** (Maven, Go), **ProtocolNativeIntegrity** (OCI), **StatefulUpload** (OCI blob upload, Git LFS), **VersionDiscovery** (npm, PyPI, Cargo, Maven).

**Realisation note (MultiFileArtifact — shipped).** MultiFileArtifact is realised today via the `classify_group_member` → `GroupMembership` → `ArtifactGroup` **push model** on the compiled-in `FormatHandler` trait (each uploaded file is classified post-commit and pushed to the group aggregate, bottom-up), NOT the original `{artifact_files, primary_file, …}` sketch above. **Maven/Gradle is the shipped instance** ([ADR 0032](0032-maven-gradle-multi-file-handler.md)): its realised members are `classify_group_member`, `build_artifact_logical_path`, and `resolve_mutable_version`, all WIT-mappable as written (strings + `list<string>`; no format structs cross the boundary). WASM remains the future target boundary — the realised members map cleanly onto it.

**Realisation note (VersionDiscovery — shipped, issue #58).** Discovering a format's upstream-published versions and resolving their download URLs, split off `FormatHandler` into its own `VersionDiscovery` trait (`crates/hort-domain/src/ports/format_handler.rs`) with **ten members**: `extract_upstream_versions`, `upstream_metadata_path`, `upstream_metadata_accept`, `resolve_range_max`, `extract_dependency_specs`, `path_carries_dependency_specs`, `version_ordering`, and the prefetch download leg's three — `download_metadata_requests`, `download_legs`, `parse_probed_checksum` — which replaced the per-format trio `download_config_path`, `compose_download_url_from_config` and `resolve_download_url_from_metadata` and the per-format branch in the prefetch handler that chose between them. Realised the same way MultiFileArtifact is — a compiled-in trait, not yet WASM — but via an **accessor**, not a push model: `FormatHandler::version_discovery(&self) -> Option<&dyn VersionDiscovery>` (default `None`). A format either implements the whole group or inherits `None`; there is no per-method opt-in and no `capabilities() -> &[Group]` flag (a flag can disagree with reality — a format could declare the group and still inherit no-op defaults, reproducing the exact problem this accessor closes, with extra ceremony). **npm, Cargo, PyPI, and Maven are the shipped instances** — each participates in a strict subset of the ten members (cargo 8, npm 8, pypi 9, maven 9). Two members carry the rest: `upstream_metadata_accept` returns the empty list the group's `FormatHandler`-level default used to supply for the three formats that negotiate no content type (cargo, npm, Maven), and `parse_probed_checksum` is a refusal for the three that publish their checksum rather than probe for it (cargo, npm, PyPI) — one no caller reaches, because it is called only for a probe the handler itself returned. `path_carries_dependency_specs` joined the group later than the other eight, and is one of two members with **no inert answer available** (the other is `version_ordering`, which every participant answers with its own comparator): it gates the transitive cascade's root enqueue, so a defaulted "yes" enqueues a dependency walk over an artifact that declares nothing (the failure that prompted it — a Maven repository seeded a walk per `.jar` ingest, each one guaranteed to fail because the extractor correctly reports that a ZIP is not a POM) and a defaulted "no" silently stops warming a format that does participate. Every participant therefore answers it, which is also why it belongs on this trait rather than on `FormatHandler`, where it would need exactly such a default across forty-odd implementors. Maven joined later than the other three: its members read the A-level `maven-metadata.xml` for the upstream version set and the POM's own `<dependencies>` for declared runtime deps, which is what gives a Maven proxy the warm-up path npm/PyPI/Cargo get from their transitive cascade. Gradle repositories participate through the same handler: a handler lists the formats whose clients speak its protocol in `FormatHandler::alias_formats` and the registry holds it under each of them as well as under its own key, so a `gradle` repository resolves the Maven handler, as `yarn` and `pnpm` resolve npm's and `poetry` PyPI's. `conda` is not among them — it names the native conda format, whose protocol is not PyPI's, and no handler ships for it. OCI and Helm do not implement the trait at all and inherit the accessor's `None`. The six members other than `version_ordering` that predate the download leg are WIT-mappable as written (strings, `bool`, `list<string>`, and a small opaque-body streaming-reader shape; no format structs cross the boundary); the download leg's three add closed records and variants (the metadata request, the leg, the resolution, the checksum source), the artifact coordinate, and a fetched-documents handle through which the host serves the bodies it fetched — the records and variants map directly, the handle is the shape of a host-provided resource, and the coordinate's free-form `metadata` has no WIT type as written; none of that has yet been exercised against a WIT boundary. Whatever the member shapes, a WASM module either exports a `version-discovery` interface or it does not, which is exactly what an optional trait plus a `None`-default accessor maps onto; eight defaulted no-op methods on one flat interface did not map onto anything a module author could reason about, and fixing that ambiguity before the WIT boundary freezes was this initiative's motivation (an ADR 0005 amendment landing after the freeze would be a breaking change for every module author).

**Amendment (2026-12-06) — `version_ordering` at the WIT boundary.** The
member is excluded from the sentence above because it returns a **borrowed
trait object** (`&(dyn VersionOrdering + Send + Sync)`), and a trait object has
no WIT equivalent: there is no pointer two sides of a module boundary can
share. What does not map is the **Rust shape, not the capability.** Every
comparator is stateless — a unit struct — so the capability needs no
Component-Model `resource` either; it maps onto plain functions as trivially as
the other nine members.

**Decision: the member keeps its in-process shape, and the reshape belongs to
the WIT design rather than preceding it.** A comparator composes with `max_by`
and `sort_by`, which is what the in-process consumers want, and
`version_ordering` is the honest form for that. The boundary, however, must
**not** freeze a per-comparison callback: the production consumers reach the
comparator through `max_by` (`pick_latest`, the prefetch trigger, the prefetch
use case) plus one planner sort, so each operation is N−1 host→module calls for
a single answer — thousands of crossings for one npm packument. The consumers
ask only two questions, *which version is newest* and *is this a prerelease*,
so the boundary-friendly shape is also the smaller surface
(`newest-version(list<string>) -> option<string>`,
`is-prerelease(string) -> bool`). That trade is a property of the boundary, not
of the trait, which is why it is recorded here and not acted on in the
in-process code.

**`resolve_mutable_version` belongs to MultiFileArtifact, not VersionDiscovery.** This mis-assignment is the concrete mistake #58's own first design pass made — and the argument for the split in the first place: on a flat interface there is no way to tell which capability a method serves, so getting one wrong from inspection alone is easy. `resolve_mutable_version` resolves a mutable (re-deployable) version request to a concrete immutable stored path; its only production consumer is `hort-http-maven/src/lib.rs`'s Maven SNAPSHOT resolution, and it is already realised as a MultiFileArtifact member (see the realisation note above) — it stayed on `FormatHandler` unmoved by this initiative.

WASM modules run in a wasmtime sandbox, receive only declared capabilities, and reach all I/O (storage, event log) exclusively through host-provided ports — never direct network/filesystem/DB access. Stateful-upload protocols (OCI, Git LFS) may remain compiled-in (Tier C) where the request/response Core interface cannot model them.

## Consequences

- A format's complexity is explicit in its declared groups; a flat "implement everything" interface is rejected.
- Formats become deploy-time artifacts loaded from `$WASM_PLUGIN_DIR`, hot-reloadable on SIGHUP, without rebuilding the server. *(planned — handlers are currently compiled-in behind the `FormatHandler` trait; WASM loading is a post-v1 target)*
- The sandbox is the security boundary: a format module cannot do I/O the host did not grant.
- Modelling a stateful-upload protocol (OCI/Git LFS) with a flat Core interface is an anti-pattern — it needs the `StatefulUpload` group or a compiled-in adapter.

## Alternatives considered

- **One flat `FormatHandler` trait for every format.** Rejected: cannot express signed-index, multi-file, or stateful-upload differences without a lowest-common-denominator interface that lies about capabilities.
- **All formats compiled into the binary forever.** Rejected: ties every format change to a server release and forfeits the sandbox isolation WASM provides. (Tier C compiled-in is the bounded exception, not the rule.)

## References

- `crates/hort-formats/` — WASM host, dispatch, `src/index_serve.rs`.
- `crates/hort-app/src/use_cases/index_serve.rs` — the `IndexBuilder` spine.
- The architect skill → Format Capability Taxonomy and WIT sketch.
