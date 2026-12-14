use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;

use crate::entities::artifact::Artifact;
use crate::entities::repository::RepositoryFormat;
use crate::error::{DomainError, DomainResult};
use crate::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use crate::types::payload_layout::LayoutRule;
use crate::types::{ArtifactCoords, ArtifactKind, PayloadAccess, PayloadLayout, Sbom};

/// How a format handler wants ingest to persist its payload metadata.
///
/// Declared by [`FormatHandler::metadata_strategy`] (default `Inline`).
/// This enum is the wire between the handler's declaration and the
/// ingest-path's routing logic; the split-payload design is described
/// in `docs/architecture/explanation/format-handlers.md`.
///
/// - [`Inline`](Self::Inline) — the full payload rides in the event
///   and the 1:1 projection row, for formats whose metadata fits in an
///   event.
/// - [`HashReference`](Self::HashReference) — if the serialised payload
///   exceeds `inline_threshold_bytes`, the full payload is written to
///   CAS and the event + projection row carry the handler-extracted
///   summary plus a `ContentHash` pointing at the blob. Below the
///   threshold, behaviour is identical to `Inline` — no point paying
///   a CAS round-trip for a small packument.
///
/// Neither arm is a declaration that a payload *may* exceed what an
/// event can hold: see [`Self::inline_event_budget_bytes`], which is
/// where the two numbers are related.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataStrategy {
    Inline,
    HashReference { inline_threshold_bytes: usize },
}

impl MetadataStrategy {
    /// How many serialised payload bytes this strategy will keep inline
    /// — **the** statement of the relation between a handler's declared
    /// threshold and the event cap.
    ///
    /// Whatever stays inline rides the `ArtifactIngested` event, and an
    /// event over [`MAX_EVENT_JSON_BYTES`] is one no store in the
    /// system will hold (`DomainEvent::validate_serialized`). So a
    /// handler declaring a threshold **above** the cap gets the cap —
    /// clamped, not rejected, because the declaration is still a
    /// meaningful read-path statement about everything below the cap —
    /// and a handler declaring **less** keeps its own value, which is
    /// what `inline_threshold_bytes` is for: avoiding a CAS round-trip
    /// for small payloads is an optimisation a format may decline to
    /// take as far as the cap allows.
    ///
    /// [`Inline`](Self::Inline) declares no threshold at all, so the
    /// cap is the whole of its budget. That is not a special case of
    /// this function but the general one: *every* strategy's budget is
    /// bounded by what an event can carry, and a handler's
    /// `metadata_expected_max_bytes` — which may legitimately exceed
    /// the cap, because it bounds the payload the *pre-dispatch* check
    /// admits for spilling — is a different axis and never a budget.
    ///
    /// The budget bounds the payload; the cap bounds the whole
    /// envelope. The ingest path closes that gap by asking the
    /// candidate event itself
    /// (`DomainEvent::fits_storage_cap`) rather than by subtracting an
    /// allowance here, so no caller has to estimate what the event's
    /// own fields cost.
    ///
    /// [`MAX_EVENT_JSON_BYTES`]: crate::events::MAX_EVENT_JSON_BYTES
    #[must_use]
    pub fn inline_event_budget_bytes(&self) -> usize {
        match self {
            Self::Inline => crate::events::MAX_EVENT_JSON_BYTES,
            Self::HashReference {
                inline_threshold_bytes,
            } => (*inline_threshold_bytes).min(crate::events::MAX_EVENT_JSON_BYTES),
        }
    }
}

// ---------------------------------------------------------------------------
// The https rule for a metadata-supplied download URL
// ---------------------------------------------------------------------------

/// What [`require_https_metadata_url`] calls the URL it refused: the
/// format's own clause, rendered into `upstream {clause}: {url}`.
///
/// # Whose wording this is
///
/// The clause names a field of one format's metadata document — npm's
/// `dist.tarball`, PyPI's `urls[].url` — so it is a statement about that
/// format, and the format states it (ADR 0069 D2). The domain holds the
/// **verdict** (the scheme test in [`require_https_metadata_url`]) and the
/// **shape** of the refusal; it holds no format's noun. A format that
/// recovers a download URL from its metadata adds one constant of this type
/// in its own crate and edits nothing here (ADR 0069 D3).
///
/// # What keeps the wording from drifting
///
/// The refusal wording is what operators search the logs for. It does not
/// reach the wire: the per-format 502 mappings key off the error *type*
/// and send a fixed body, so the clause travels in the `Validation`
/// message, its `Display`, and the `warn!` that carries it. A clause each
/// call site spelled for itself could read differently at each site, and
/// two sites of one format disagreeing is exactly the drift a single rule
/// exists to end. What prevents that is **where the value is defined**,
/// not this type: each format defines its clause **once**, as a `pub const`
/// of this type beside its metadata parser (npm's is
/// `hort_formats::npm::NPM_TARBALL_URL_SUBJECT`), and every call site either
/// names that constant or forwards the one a [`DownloadLeg`] declares.
///
/// The type cannot carry that guarantee by itself, and does not claim to.
/// A `&'static str` is any literal, written anywhere, and a formatted
/// string can be leaked into one; Rust has no way to make "constructed only
/// from the format's constant" a property of a type. So it is held by
/// `crates/hort-app/tests/https_rule_is_single_sourced.rs`, which pins
/// every production construction of this type to one `pub const` per
/// format and every call site to the constant it names, and by review. What
/// the type does buy is that a clause built per call takes a deliberate
/// leak rather than a `format!` — it holds no `String` and no
/// `impl Display` — and that no bare string stands where a subject belongs:
/// every construction spells `MetadataUrlSubject::new`, which is the token
/// the guard counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataUrlSubject(&'static str);

impl MetadataUrlSubject {
    /// A subject whose refusals read `upstream {refusal_clause}: {url}`.
    /// `const`, so a format defines its clause as a `pub const` and every
    /// site names that constant.
    #[must_use]
    pub const fn new(refusal_clause: &'static str) -> Self {
        Self(refusal_clause)
    }

    /// The clause, as the format defined it. Private: the rule below is its
    /// only reader, so the rendering has one shape.
    fn refusal_clause(self) -> &'static str {
        self.0
    }
}

/// **The** https rule for a download URL recovered from upstream metadata:
/// a URL that is not `https://` is never promoted to a fetch URL.
///
/// `http://`, a missing scheme, and any other scheme are all refused as
/// [`DomainError::Validation`] — the error type every call site already
/// produced, so the per-format wire mappings
/// (`UpstreamPullError::TarballUrlInvalid` → 502, PyPI's
/// `ParseError` → 502) are untouched.
///
/// # Why this lives in the domain layer
///
/// The rule has three kinds of consumer and they sit in three different
/// crates: the format handlers that parse the metadata
/// (`hort-formats`), the inbound adapters that re-derive the URL off their
/// own projections (`hort-http-npm`, `hort-http-pypi`), and the
/// application layer's prefetch task handlers, which resolve the same URL
/// with no request behind them (`hort-app`). ADR 0008 forbids `hort-app`
/// depending on an `hort-http-*` crate, so a format crate cannot host it;
/// the rule is a pure, I/O-free predicate over a string, so the domain
/// layer — which every one of those three already depends on — can. The
/// wording of a refusal is the one part that is not the domain's, and it
/// arrives as the caller's [`MetadataUrlSubject`].
///
/// All five copies of this check that lived at call sites are gone, and
/// `crates/hort-app/tests/https_rule_is_single_sourced.rs` is what keeps
/// the next one from appearing: the consumer that had no copy was
/// precisely the one with no request behind it, which is how the gap
/// stayed invisible.
///
/// # Scope — what this rule is NOT
///
/// It governs a URL that arrived inside an **upstream metadata document**.
/// It is not the operator-declared-configuration rule
/// (`hort-config`'s `upstream_url` / `issuer_url` validation), and it is
/// not an "is this an absolute URL?" test — cargo's index `dl` field
/// deliberately admits `http://` today, and promoting that to an
/// https-only rule would be a new operator contract rather than the
/// closing of a gap.
pub fn require_https_metadata_url(url: &str, subject: MetadataUrlSubject) -> DomainResult<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    Err(DomainError::Validation(format!(
        "upstream {}: {url}",
        subject.refusal_clause()
    )))
}

// ---------------------------------------------------------------------------
// The per-version distribution-file fan-out ceiling
// ---------------------------------------------------------------------------

/// **The** ceiling on how many distribution files one upstream-advertised
/// version may fan a prefetch out to.
///
/// A version's file set is enumerated from an upstream metadata document
/// (PyPI's per-version JSON `urls[]`, or the simple-index projection's
/// `files[]`), and each entry becomes an upstream fetch plus a CAS write.
/// Nothing in the protocol bounds how many entries that document carries,
/// so without a ceiling the per-version fan-out is bounded only by the
/// metadata body's storage backstop — `metadata_cache_max_bytes`, 64 MiB
/// by default, which is on the order of a million entries.
///
/// `128` is the chosen bound. A package publishing the full CPython
/// matrix — five or six interpreter versions across ten
/// platform/arch wheel tags — lands near 50 files for a version, plus an
/// sdist and any pure-Python wheel; the widest real publishers sit in the
/// 20-60 range. 128 leaves room for that matrix to roughly double (free-
/// threaded builds, more arches) before a legitimate publisher meets the
/// ceiling, while cutting the hostile case by three to four orders of
/// magnitude. It is a cap, NOT a target: a version that meets it is
/// either a publisher far outside observed practice or an upstream
/// amplifying against us, and both are worth a `warn!`.
pub const MAX_METADATA_FILES_PER_VERSION: usize = 128;

/// Split a per-version distribution-file cohort at
/// [`MAX_METADATA_FILES_PER_VERSION`], returning
/// `(admitted, refused)`.
///
/// `admitted` is how many of `total` entries may be fetched; `refused`
/// is the remainder, which the caller logs once and does not fetch. The
/// two always sum to `total`, so a caller cannot report a count it did
/// not account for.
///
/// # Why this lives in the domain layer
///
/// Both consumers enumerate the same upstream document and neither can
/// see the other: the autonomous prefetch leaf-pull in the application
/// layer (`hort-app`'s `prefetch_ingest`) and the hot-path trigger in
/// the inbound PyPI adapter (`hort-http-pypi`). ADR 0008 forbids
/// `hort-app` depending on an `hort-http-*` crate, and the ceiling is a
/// pure arithmetic split, so the domain layer — which both already
/// depend on — is where one number can serve both. Same placement
/// rationale, and the same failure it prevents, as
/// [`require_https_metadata_url`].
#[must_use]
pub fn split_metadata_files_per_version(total: usize) -> (usize, usize) {
    let admitted = total.min(MAX_METADATA_FILES_PER_VERSION);
    (admitted, total - admitted)
}

/// How a format orders its own version strings: semver for npm and Cargo,
/// PEP 440 for PyPI, Maven's `ComparableVersion` for Maven.
///
/// **Ordering only**, not range satisfaction. Picking "the newest served
/// version" and planning a prefetch newest-first need a comparator and
/// nothing more; satisfying a declared range is
/// [`VersionDiscovery::resolve_range_max`], a separate member with its own
/// grammar.
///
/// The trait is here and the implementations are not: each format's
/// comparator lives beside its handler, which hands it out through
/// [`VersionDiscovery::version_ordering`]. A comparator is the format's own
/// grammar, so the format is the component that can be wrong about it.
pub trait VersionOrdering {
    /// Compare two version strings. Returns `Ordering::Less` if `a < b`,
    /// `Equal` if `a == b`, `Greater` if `a > b`. Inputs are unvalidated
    /// (whatever the upstream document supplied) — implementations
    /// should *never* panic on malformed input. A consistent ordering
    /// over the full string domain is the contract; semantic
    /// reasonableness for well-formed versions is the goal.
    fn compare(&self, a: &str, b: &str) -> std::cmp::Ordering;

    /// True iff `version` is a pre-release under this format's version
    /// scheme (e.g. npm/semver `1.2.3-rc.1`; build metadata alone,
    /// `1.2.3+build.5`, is NOT a pre-release). Used to keep a
    /// pre-release from winning a served-set "latest" resolution while
    /// any release is present.
    ///
    /// Default `false`: a format without pre-release semantics (or
    /// whose ordering hasn't opted in) treats every version as a
    /// release, so `latest` resolution is unaffected — the safe
    /// default is "no filtering", matching pre-existing behavior for
    /// every ordering except the one that overrides this.
    fn is_prerelease(&self, version: &str) -> bool {
        let _ = version;
        false
    }
}

/// Discovering a format's upstream-published versions and resolving their
/// download legs — the **VersionDiscovery** capability group (ADR 0005).
///
/// A format that cannot do this does not implement the trait at all;
/// absence (via [`FormatHandler::version_discovery`] returning `None`) is
/// the declaration, not a defaulted no-op. See ADR 0005's `VersionDiscovery`
/// realisation note for the extraction history — eight methods
/// that used to live directly on [`FormatHandler`] as defaulted no-ops,
/// indistinguishable from "not yet implemented."
///
/// **No default method bodies.** Every method here is required for any
/// format that implements the trait at all — the group either fully
/// participates or is fully absent. A participating format that does not
/// need a particular member (e.g. cargo's sparse index negotiates no
/// `upstream_metadata_accept` content type) writes the inert answer
/// directly in its own impl (`None` / `Vec::new()` / `Ok(None)`, per
/// method); see each format's `impl VersionDiscovery for …FormatHandler`
/// block for exactly which members it participates in.
///
/// Members and their semantics are unchanged from their pre-extraction
/// `FormatHandler` doc comments (reproduced below); only the "default"
/// framing changes, since there is no longer a trait-level default to
/// inherit.
///
/// Two members are newer than the extraction:
/// [`path_carries_dependency_specs`](VersionDiscovery::path_carries_dependency_specs)
/// was added here, beside the extractor it gates, and the no-default
/// rule above is why it is here rather than on [`FormatHandler`]. On
/// that trait it would need a default body across forty-odd
/// implementors, and the only defaults available are the two answers
/// themselves: a defaulted "yes" is how the next format inherits a job
/// whose handler cannot read what it was pointed at, and a defaulted
/// "no" silently un-warms a format that does participate. Here the
/// group's four implementors each answer in their own body and the
/// compiler reaches every one of them.
/// [`version_ordering`](VersionDiscovery::version_ordering) followed for
/// the same reason: a participant that could not order the versions it
/// discovers would be one whose accepted prefetch policy plans nothing.
///
/// The prefetch download leg is three members —
/// [`download_metadata_requests`](VersionDiscovery::download_metadata_requests),
/// [`download_legs`](VersionDiscovery::download_legs) and
/// [`parse_probed_checksum`](VersionDiscovery::parse_probed_checksum) —
/// and none of them has an inert answer either: a participant that
/// "resolves no download legs" is one whose prefetch does nothing while
/// reporting completion, and an empty request list is Maven's deliberate
/// answer, which a default would make indistinguishable from an unwritten
/// one. They replace three of the extracted eight —
/// `download_config_path`, `compose_download_url_from_config` and
/// `resolve_download_url_from_metadata` — each of which spoke for one
/// format's way of naming its download URL, behind a per-format branch in
/// the caller that decided which of them to call.
pub trait VersionDiscovery: Send + Sync {
    /// Extract the set of upstream-published version identifiers from a
    /// just-fetched upstream metadata body.
    ///
    /// **Streaming contract (ADR 0026).** `body` is a streaming
    /// reader over the upstream metadata body — implementations
    /// project the reader (via the per-format `hort-formats` projectors)
    /// without buffering the whole body.
    ///
    /// The caller already obtained `body` via
    /// [`crate::ports::upstream_proxy::UpstreamProxy::fetch_metadata`]
    /// (or any other byte source); this method only parses bytes into
    /// the format's published version-string set. Used by the
    /// `PrefetchTickHandler` to compute the divergence between
    /// upstream and the registry's held set on the cron path — the
    /// handler-tier equivalent of the per-format hot-path triggers
    /// (`fire_prefetch_trigger_npm` / `fire_prefetch_trigger_cargo` /
    /// `fire_prefetch_trigger_pypi`).
    ///
    /// Returns the version-string set in the order they appear in the
    /// upstream document (no sort, no dedup at this layer — the planner
    /// handles both via [`crate::entities::repository::PrefetchPolicy`]
    /// and its `VersionOrdering` arg).
    ///
    /// **Phase-1 scope cap.** Reference implementations exist for
    /// `npm` (packument `versions{}` keys), `cargo` (sparse-index
    /// NDJSON `vers` field per line), `pypi` (PEP 503 HTML anchor
    /// list parsed via the filename → version extractor), and `maven`
    /// (A-level `maven-metadata.xml` `<versioning><versions>` list).
    /// A format that
    /// does not implement `VersionDiscovery` at all (oci, helm,
    /// rpm, debian, generic, …) never reaches this method — the
    /// scheduled tick reads `version_discovery() == None` as "format has
    /// no Phase-1 upstream-version discovery" and silently skips it.
    /// When a Phase-2 implementation lands (e.g. OCI prefetch-on-tag-move),
    /// the format SHOULD implement the whole `VersionDiscovery` group in
    /// the same commit that wires the hot-path counterpart — keeping
    /// non-participation structural (rather than a per-method override)
    /// prevents a stray override from "discovering versions" via an inert
    /// path while the hot-path serve-site is still a no-op.
    fn extract_upstream_versions(&self, body: &mut dyn std::io::Read) -> DomainResult<Vec<String>>;

    /// The comparator this format orders its versions with — the versions
    /// [`extract_upstream_versions`](Self::extract_upstream_versions)
    /// discovers, and the ones a repository holds.
    ///
    /// **No default, and no `Option`.** Declaring this group is what makes
    /// gitops apply accept `prefetchPolicy.triggers: [scheduled]` for the
    /// format, and the scheduled tick and the self-service endpoint cannot
    /// plan a single version without a comparator. A participant that
    /// answered "no ordering" would be a policy accepted at apply and
    /// inert at runtime (ADR 0015), so the answer is required wherever the
    /// group is implemented.
    ///
    /// A repository declared with an alias resolves its protocol's handler
    /// ([`FormatHandler::alias_formats`]), so its versions are ordered by
    /// that handler's answer here: a `gradle` repository's by Maven's.
    ///
    /// Borrowed from `&self` rather than `'static`, so a handler may hold
    /// a configured ordering instead of a unit struct. `Send + Sync`
    /// because callers hold the reference across `.await` points inside a
    /// `Send` future.
    fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync);

    /// Return the format-native
    /// path for fetching the version-AGNOSTIC metadata-index document
    /// (npm packument, cargo sparse-index entry, PyPI PEP 503 simple
    /// index). Composed onto an upstream-mapping's base URL.
    ///
    /// Distinct from [`upstream_checksum_metadata_path`](FormatHandler::upstream_checksum_metadata_path)
    /// — that one returns the per-VERSION checksum-metadata path
    /// (which for PyPI is `/pypi/<name>/<version>/json`). For npm and
    /// cargo the two paths happen to coincide (their packument /
    /// sparse-index documents carry both the version-set and the
    /// checksum metadata); for PyPI they differ structurally.
    ///
    /// Consumed by [`super::super::ports`]-adjacent task handlers that
    /// need to discover the upstream version-set divergence without
    /// already having the body in hand from a serve-path fetch
    /// (the scheduled `prefetch-tick` handler is the current consumer).
    ///
    /// `None` — formats without a metadata-index concept
    /// (oci, generic, raw) simply do not implement `VersionDiscovery`, so
    /// this method is never called for them. Returns `Option` rather
    /// than `Err` because absence is a normal state for a participating
    /// format too, not an error; the caller skips and continues.
    fn upstream_metadata_path(&self, package: &str) -> Option<String>;

    /// Return the `Accept` header values the upstream-metadata fetch
    /// should send for this format. Empty `Vec` = no Accept header
    /// (the upstream's default representation is fine).
    ///
    /// Currently only PyPI uses this — it negotiates PEP 691 JSON via
    /// `Accept: application/vnd.pypi.simple.v1+json` falling back to
    /// `text/html`. npm / cargo / others accept the upstream default
    /// representation and need no Accept header (their own impls return
    /// `Vec::new()`, the same inert value the old trait-level default
    /// used to supply). Future formats with content negotiation
    /// (RubyGems JSON/marshal, Conda repodata variants) implement this
    /// for real.
    fn upstream_metadata_accept(&self) -> Vec<String>;

    /// Whether an artifact stored at `path` IS the document
    /// [`extract_dependency_specs`](Self::extract_dependency_specs)
    /// reads — "does this format declare its dependencies in a file at
    /// this path?"
    ///
    /// **Total on the path, and free of I/O.** Which stored shape
    /// carries a format's declarations is a property of the format's own
    /// layout, and a path already states it; nothing has to be opened to
    /// answer. Callers consult this BEFORE enqueuing work that would
    /// read the artifact, so that a job exists only when there is
    /// something for it to read.
    ///
    /// The participating formats answer differently, and the difference
    /// is the whole reason the question is asked per format:
    ///
    /// - **cargo** — the `.crate` tarball, and **npm** — the `.tgz`
    ///   tarball. For both, the archive IS the document: the declared
    ///   manifest (`Cargo.toml`, `package/package.json`) lives inside
    ///   the artifact the client pulls.
    /// - **pypi** — the `.whl` zip and the `.tar.gz` sdist, the two
    ///   containers the extractor recognises.
    /// - **maven** — the `.pom`, and nothing else. Maven is the one
    ///   participating format whose declared manifest is stored BESIDE
    ///   the binary rather than inside it, so a `.jar`, a sources jar,
    ///   a checksum sidecar or a `maven-metadata.xml` is not input to
    ///   `extract_dependency_specs` at all.
    ///
    /// **`false` is not "unparseable".** This separates "not input" from
    /// "bad input", which the extractor's own contract above depends on:
    /// `extract_dependency_specs` returns `Err` for bytes that are not
    /// the expected container, and that `Err` is the signal that
    /// distinguishes a genuinely corrupt manifest from a file that was
    /// never one. Teaching the extractor to tolerate the wrong container
    /// would destroy the distinction; asking this question first means it
    /// is never handed the wrong container to begin with.
    ///
    /// **Never derived from a media type.** A `Content-Type` is a
    /// presentation default an inbound HTTP adapter chose, and a stored
    /// media type is a copy of one — binding a read decision to either
    /// hands the next MIME-type adjustment the power to change which
    /// artifacts get read. The format answers from its own layout.
    ///
    /// A format that cannot extract dependency specs at all answers "no"
    /// structurally rather than through this method: it does not
    /// implement `VersionDiscovery`, [`FormatHandler::version_discovery`]
    /// is `None`, and a caller holding only a `&dyn FormatHandler` never
    /// reaches here.
    fn path_carries_dependency_specs(&self, path: &str) -> bool;

    /// Extract the *declared runtime*
    /// dependency specs from the **stored artifact stream** (the format's
    /// own archive).
    ///
    /// **Input contract.** `content` is the raw stored
    /// artifact the transitive prefetch cascade read from CAS — for the
    /// archive formats this is the format's OWN container, NOT a
    /// pre-selected manifest body:
    ///
    /// - **npm** — the `.tgz` gzip tarball; the declared `dependencies` live
    ///   in `package/package.json` INSIDE it.
    /// - **cargo** — the `.crate` gzip tarball; `[dependencies]` live in the
    ///   top-level `<dir>/Cargo.toml` inside it.
    /// - **pypi** — the wheel (zip) / sdist (gzip-tar); `Requires-Dist` lives
    ///   in `*.dist-info/METADATA` inside the wheel.
    /// - **maven** — the `.pom` itself. The one participating format whose
    ///   declared manifest is NOT inside a container: the POM is stored as
    ///   its own group member, so there is no archive to open.
    ///
    /// Each implementing handler whose artifact IS a container is
    /// **archive-aware**: it locates its declared
    /// runtime manifest inside the artifact (via the audited
    /// `hort-formats::archive_bounds` extractor) and parses it. (An earlier
    /// contract — "a just-ingested artifact's pre-selected manifest body" —
    /// was a bug: the cascade never pre-selects a manifest, so an impl
    /// that JSON/TOML-parsed `content` directly tripped on the archive's
    /// magic byte and the cascade was inert for every archive format.)
    ///
    /// Runtime classes ONLY — never `devDependencies` / `peerDependencies`
    /// / `optionalDependencies` / `bundleDependencies` (npm), never
    /// `Requires-Dist` lines carrying a test/dev `extra` marker (PyPI),
    /// never `[dev-dependencies]` / `[build-dependencies]` entries (cargo
    /// `Cargo.toml`), never `scope = test`/`provided`/`system` (Maven).
    /// The runtime-vs-dev class boundary is load-bearing for the
    /// transitive prefetch cascade: a TypeScript devDependency
    /// closure can be 1000+ packages that none of the production code
    /// needs. Getting the class boundary wrong inflates the prefetch
    /// fan-out by 10–100×.
    ///
    /// The `range` field stays opaque (a [`String`] in the format's
    /// native range syntax — `"^1.2"` for npm, `">=2,<3"` for PyPI,
    /// `"2.x"` for cargo, `"31.1-jre"` for Maven, whose bare version is a
    /// soft requirement satisfied only by itself). Parsing the range
    /// is the per-format
    /// [`resolve_range_max`](Self::resolve_range_max) implementation's
    /// concern, not the caller's; different formats have different
    /// range grammars, and the call-site does not need to know which.
    ///
    /// **Streaming contract (ADR 0026).** `content` stays a
    /// `&mut dyn std::io::Read` (the `streaming_metadata_port`
    /// guard test pins the signature). Implementations read the
    /// stored artifact via the per-format `hort-formats` archive helpers.
    ///
    /// A format without a machine-readable runtime-dep concept
    /// (oci, generic, raw uploads, helm) simply does not implement
    /// `VersionDiscovery`; a participating format with nothing to declare
    /// returns `Ok(Vec::new())`, which the cascade reads as "no
    /// transitive deps to enqueue". Returning
    /// `Err` is reserved for a *structurally* invalid artifact — input that
    /// is not the expected container (e.g. npm input that is not a gzip-tar),
    /// a missing declared manifest entry, an unparseable manifest, or an
    /// `archive_bounds` guard trip; a well-formed artifact whose manifest
    /// declares zero runtime deps must return `Ok(vec![])`, not `Err`.
    ///
    /// **"Well-formed but unresolvable" is `Ok`, not `Err`.** A manifest a
    /// handler parses successfully but cannot fully interpret — a Maven POM
    /// whose versions are all held by its parent, an sdist whose PKG-INFO
    /// carries no `Requires-Dist` — is valid input, and returning `Err`
    /// there aborts the cascade for the whole artifact instead of partially
    /// warming it. Handlers count what they could not resolve (see
    /// `hort-formats::maven::pom::PomSkipReason`) rather than failing.
    fn extract_dependency_specs(
        &self,
        content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<DependencySpec>>;

    /// Resolve a declared `range` against an
    /// `available` set of concrete versions, returning the highest
    /// version that satisfies the range.
    ///
    /// **Range-max only — NOT a SAT solver.** This is one range against
    /// one set, picking the highest match. Resolving a whole dependency
    /// graph (multi-dep co-satisfaction across a closure) is out of
    /// scope and never gets implemented at this layer — the transitive
    /// cascade just calls `resolve_range_max` per declared
    /// dep and accepts that the registry's pick may differ from a strict
    /// resolver's. This is a deliberately "plausible closure"; the
    /// deterministic exact closure is the job of
    /// seed-import / lockfile prewarm. See
    /// `docs/architecture/explanation/prefetch-pipeline.md`.
    ///
    /// Returns `Option<String>` — the matching version string in the
    /// format's native form (suitable to feed back into
    /// [`ArtifactCoords::version`](crate::types::ArtifactCoords::version)):
    ///
    /// - `None` — no version in `available` satisfies `range`, OR
    ///   `range`/`available` are unparseable (best-effort; an
    ///   unparseable user-supplied range silently no-ops rather than
    ///   surfacing a `DomainError`). The cascade reads `None` as
    ///   "skip this dep" — a transient or malformed range must not
    ///   abort the rest of the walk.
    /// - `Some(version_string)` — the highest version in `available`
    ///   satisfying `range`, in the format's native string form.
    ///
    /// A format without a range concept (oci tags are exact pointers, not
    /// ranges) simply does not implement `VersionDiscovery`. The
    /// signature returns [`DomainResult`] for parity with
    /// [`extract_dependency_specs`](Self::extract_dependency_specs);
    /// the `Err` arm is reserved for genuinely structural errors,
    /// not "unparseable input" (which is the silent-`None` path).
    fn resolve_range_max(&self, range: &str, available: &[&str]) -> DomainResult<Option<String>>;

    /// The upstream documents needed to resolve `coords`' download legs, in
    /// fetch order — the first half of the prefetch download leg.
    ///
    /// Resolution needs upstream fetches and the handler may not perform
    /// them: the mapping, the index-host override, the cache handle and
    /// ADR 0026's streaming are the application layer's. So the member is
    /// **declare-then-read**: this method says which documents to fetch,
    /// the caller fetches every one of them, and
    /// [`download_legs`](Self::download_legs) turns them into legs.
    ///
    /// Every path is known from the coordinate alone — no document's path
    /// depends on another's content, which is what lets this be one
    /// declaration instead of a resolver loop. An **empty vector is a
    /// complete answer**: Maven composes its legs from the coordinate and
    /// needs no document. That is also why this member has no default: an
    /// empty answer a participant wrote and one it inherited would be
    /// indistinguishable.
    ///
    /// `coords` carries the package, the concrete version and the
    /// repository's declared format; its `path` is empty, because what is
    /// being resolved is a version, not one of its files.
    fn download_metadata_requests(&self, coords: &ArtifactCoords) -> Vec<DownloadMetadataRequest>;

    /// Turn the fetched documents into this version's download legs.
    ///
    /// `documents` serves the bodies of
    /// [`download_metadata_requests`](Self::download_metadata_requests)'
    /// answer in request order, re-openable: a body may be read more than
    /// once (npm reads its packument twice) and no body is ever buffered
    /// whole to make a second read possible.
    ///
    /// **Three verdicts, and the handler is the one that tells them apart.**
    ///
    /// - [`DownloadResolution::Legs`] — every leg the documents name. The
    ///   caller, not the handler, bounds how many it fetches
    ///   ([`MAX_METADATA_FILES_PER_VERSION`]), so the handler returns them
    ///   all. A leg the document names but the handler cannot compose is an
    ///   `Err` in its own slot, failing that leg alone.
    /// - [`DownloadResolution::NoLegs`] — an upstream condition: the
    ///   documents do not name anything this version can be fetched from
    ///   (cargo's `config.json` carried no `dl`, the packument has no such
    ///   version). The caller completes the item and records the
    ///   short-circuit.
    /// - `Err` — the handler refuses the coordinate it was handed. It had
    ///   every byte it asked for and still cannot compose a leg, so a
    ///   retry would refuse it again: the caller fails the item without
    ///   retry. Maven's malformed `groupId:artifactId` is the case.
    ///
    /// An `Err` returned by [`FetchedMetadata::with_document`] means the
    /// caller could not deliver a document; the handler passes it through
    /// and the caller, which knows it failed to deliver, does not read it
    /// as a refusal.
    ///
    /// The legs carry paths and filenames, never [`ArtifactCoords`]: the
    /// caller stamps the repository's declared format on what it ingests,
    /// which is what lets an alias repository's prefetch be admitted.
    fn download_legs(
        &self,
        coords: &ArtifactCoords,
        documents: &dyn FetchedMetadata,
    ) -> DomainResult<DownloadResolution>;

    /// Parse one probed checksum-sidecar body for `algorithm`.
    ///
    /// Called only for a [`ChecksumSource::Probe`] candidate this handler
    /// returned, so a handler that never probes never has it called — and
    /// answers that it does not probe rather than inheriting an answer.
    /// `Err` falls through to the next candidate.
    ///
    /// **Streaming contract (ADR 0026).** `body` is a streaming reader over
    /// the fetched sidecar.
    fn parse_probed_checksum(
        &self,
        algorithm: HashAlgorithm,
        body: &mut dyn std::io::Read,
    ) -> DomainResult<UpstreamPublishedChecksum>;
}

// ---------------------------------------------------------------------------
// The prefetch download leg
// ---------------------------------------------------------------------------

/// Which upstream host serves a metadata document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataHost {
    /// The repository's upstream mapping.
    Base,
    /// The repository's `index_upstream_url` when set, else
    /// [`Base`](Self::Base). Only a protocol that separates its index host
    /// from its download host asks for this; that separation is a protocol
    /// fact, which is why the handler states it.
    IndexOverride,
}

/// A metadata document needed to resolve a version's download legs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadMetadataRequest {
    /// Path relative to [`host`](Self::host).
    pub path: String,
    pub host: MetadataHost,
}

/// Where a leg's bytes are fetched from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadRef {
    /// An absolute URL recovered from an upstream document. The caller
    /// applies the scheme rule the reference declares — at one place, so a
    /// new format cannot forget it.
    AbsoluteUrl {
        url: String,
        /// Which scheme rule governs this reference. Carried by the leg
        /// because a call site in the application layer cannot name a
        /// format crate's refusal wording (ADR 0008).
        scheme: UrlSchemeRule,
    },
    /// A path relative to the repository's upstream mapping, composed by
    /// the handler. Not a URL, so no scheme rule reaches it.
    MappedPath(String),
}

/// Which scheme rule governs a [`DownloadRef::AbsoluteUrl`].
///
/// Two arms rather than an `Option<MetadataUrlSubject>`, because the
/// absence of the https rule must be *stated* rather than defaulted: a
/// `None` is what the consumer of the rule with no request behind it did
/// when it carried no copy of the rule at all, which is the gap
/// `https_rule_is_single_sourced` exists to keep closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlSchemeRule {
    /// [`require_https_metadata_url`] governs this reference, reporting
    /// under `subject`.
    Https(MetadataUrlSubject),
    /// The https rule does not reach this reference, and the handler says
    /// why. A format choosing this arm is choosing a plaintext-tolerant
    /// download reference — an operator contract, so a decision rather than
    /// an implementation detail, and the written reason is what puts it in
    /// front of a reviewer.
    ///
    /// It declares what the protocol tolerates and grants nothing. Whether
    /// a plaintext URL is actually fetched is the operator's decision, and
    /// only the repository's upstream mapping carries it
    /// (`RepositoryUpstreamMapping::transport_consent`); without it the
    /// request is refused like any other plaintext request. `reason` is
    /// documentation for the reviewer, never a credential a consumer reads.
    PlaintextTolerated { reason: &'static str },
}

/// How the caller obtains the checksum the ingest verifies against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChecksumSource {
    /// Recovered by the handler from a document it already asked for.
    Published(UpstreamPublishedChecksum),
    /// Fetch each candidate in order (against the repository's upstream
    /// mapping) and take the first body
    /// [`VersionDiscovery::parse_probed_checksum`] accepts. Every candidate
    /// is optional: absent, untransportable or malformed falls through to
    /// the next, and exhausting the list fails this leg alone.
    Probe(Vec<ChecksumCandidate>),
}

/// One checksum sidecar a [`ChecksumSource::Probe`] may try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumCandidate {
    /// Path relative to the repository's upstream mapping.
    pub path: String,
    pub algorithm: HashAlgorithm,
}

/// One artifact to fetch and ingest for a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadLeg {
    /// The artifact's logical path inside the repository, composed by the
    /// handler — so path composition and its validation stay with the
    /// format.
    pub logical_path: String,
    /// The per-leg filename, when the format names one per leg (PyPI's
    /// distributions); `None` when the version's artifact is named by the
    /// path alone.
    pub filename: Option<String>,
    pub reference: DownloadRef,
    pub checksum: ChecksumSource,
    /// When true, the legs after this one are attempted only if this one
    /// ingested. Maven's jar follows its POM; for a format whose legs are
    /// independent — or that resolves one leg — this is `false`.
    pub gates_the_remaining_legs: bool,
}

/// The outcome of resolving one version's download legs.
#[derive(Debug)]
pub enum DownloadResolution {
    /// Every leg the documents name, in fetch order. A slot holding `Err`
    /// is a leg the document names that the handler could not compose —
    /// a PyPI distribution whose `urls[]` entry carries no SHA-256 digest:
    /// the caller fails that leg alone, as it does a fetch that failed,
    /// and the rest of the cohort proceeds. An `Err` slot gates nothing.
    Legs(Vec<DomainResult<DownloadLeg>>),
    /// Upstream says this version has nothing to fetch. The caller
    /// completes the item as a short-circuit and logs `reason`.
    NoLegs { reason: String },
}

/// The already-fetched metadata documents
/// [`VersionDiscovery::download_legs`] reads, in request order.
///
/// Implemented by the application layer, which holds the fetched bodies:
/// each read opens a fresh stream over the same bytes, so a second read
/// re-reads rather than buffers (ADR 0026). The port exists because
/// *opening* a fetched body is I/O, which the domain does not do.
pub trait FetchedMetadata {
    /// Run `op` over a fresh stream of document `index`.
    ///
    /// `Err` is either the caller failing to deliver the document (no such
    /// index, an unreadable body) or `op`'s own `Err`, passed through.
    fn with_document(
        &self,
        index: usize,
        op: &mut dyn FnMut(&mut dyn std::io::Read) -> DomainResult<()>,
    ) -> DomainResult<()>;
}

/// Read fetched document `index` once with `read`, returning what `read`
/// returned — the `FnOnce` shape a handler wants, over the `FnMut` the
/// object-safe [`FetchedMetadata::with_document`] takes.
///
/// The outer `Err` is the delivery failure; `read`'s own result is the
/// inner value, so a handler can tell an upstream condition it parsed from
/// a document it was never handed.
pub fn read_fetched_document<T>(
    documents: &dyn FetchedMetadata,
    index: usize,
    read: impl FnOnce(&mut dyn std::io::Read) -> T,
) -> DomainResult<T> {
    let mut read = Some(read);
    let mut out = None;
    documents.with_document(index, &mut |body| {
        if let Some(read) = read.take() {
            out = Some(read(body));
        }
        Ok(())
    })?;
    out.ok_or_else(|| {
        DomainError::Invariant(format!(
            "fetched metadata document {index} was reported read but never opened"
        ))
    })
}

// ---------------------------------------------------------------------------
// PayloadSbom capability group
// ---------------------------------------------------------------------------

/// How a [`PayloadSbom`] extraction derived the SBOM it returned.
///
/// The four arms are not interchangeable and must not be collapsed:
/// "the artifact carries no resolved-dependency document", "it carries a
/// dependency *declaration* whose versions are constraints" and "it
/// carries a resolve that cannot be trusted to describe what was built"
/// are different facts about the artifact, and only the caller can
/// decide what posture each deserves. The scan orchestrator maps them
/// onto distinct metric label values so an operator can tell a registry
/// full of lockfile-less artifacts from one whose lockfiles are failing
/// to parse.
///
/// **Overstating is the dangerous direction** (ADR 0007): a value that
/// claims more than was derived turns a partial reading of the artifact
/// into release authority over it. That is why [`Self::Declared`] exists
/// rather than being folded into [`Self::Resolved`] whenever a
/// declaration's constraints happen to be exact pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomResolution {
    /// The payload yielded a resolved-dependency document and the
    /// closure walk succeeded — every component in
    /// [`PayloadSbomExtraction::sbom`] carries an exact version.
    ///
    /// Both halves are required. A handler that reads only an
    /// artifact's **direct** declarations has not walked a closure and
    /// must report [`Self::Declared`] instead, however exact the
    /// versions it recovered are.
    Resolved,
    /// The payload carried no resolved-dependency document. An expected,
    /// truthful state (nothing forces a publisher to embed one), not a
    /// failure.
    ///
    /// Paired with a subject-only BOM: the component list is empty
    /// because there was no document to build one from. A handler that
    /// *did* read a declaration and found it empty is also this arm —
    /// the component list it produces is empty for the same reason, and
    /// an empty declaration is as truthful as an absent one.
    NoLockfile,
    /// The payload carried a dependency **declaration** rather than a
    /// resolve: its components are named, and each version is whatever
    /// the declaration's constraint pins it to — a concrete version
    /// where the constraint is a single exact one, absent where it
    /// admits a range.
    ///
    /// Distinct from [`Self::Resolved`] on two counts, and either alone
    /// is enough to disqualify `Resolved`: the versions are constraints
    /// rather than the versions something was built against, and the
    /// list is the artifact's direct edges rather than a closure. A
    /// finding against such a component is a statement about what a
    /// consumer *may* resolve, not about what this artifact was built
    /// with — and `payload_contains_components() == false` is how the
    /// caller learns the artifact does not carry the component either.
    ///
    /// PyPI's `Requires-Dist` is the shape: PEP 508 specifiers, direct
    /// edges only, environment markers stripped.
    Declared,
    /// The payload carried a dependency document that could not be used
    /// — unparseable, over a parser cap, or not a self-consistent
    /// resolve — or the extraction itself failed before reaching one.
    ///
    /// Also the arm for a document that was read successfully and
    /// proves nothing: a declaration the artifact itself marks as not
    /// canonical (PEP 643's `Dynamic: Requires-Dist`), or one in a
    /// metadata version whose silence about a field carries no
    /// guarantee. "Absent" and "absent, and that tells you nothing" are
    /// the same bytes and opposite facts, so they must not share
    /// [`Self::NoLockfile`].
    ///
    /// **The caller is expected to treat this as a gating absence**, not
    /// as a thinner BOM: whatever subject-only BOM accompanies it, the
    /// artifact's declaration went unread, so a backend whose whole
    /// input is that BOM assessed nothing (ADR 0007).
    UnusableLockfile,
}

/// What a [`PayloadSbom::extract_sbom_from_payload`] call produced.
///
/// `sbom` follows [`FormatHandler::extract_sbom`]'s convention: `None`
/// for a payload the handler cannot describe at all, `Some` otherwise —
/// including the subject-only BOM a handler returns when it could not
/// resolve a component list. `resolution` says which of those happened;
/// a caller that only reads `sbom` cannot tell a resolved closure from a
/// degraded fallback, which is exactly the distinction an operator needs.
///
/// `skipped_non_registry` counts reachable dependencies that were
/// traversed but not emitted because they carry no registry coordinates
/// (path- and git-sourced entries) — an advisory database has nothing to
/// say about them. It is a **count, never a metric label**: the value is
/// unbounded, and a per-value label series would be a cardinality
/// hazard. The emitting layer folds it into a counter's value.
#[derive(Debug)]
pub struct PayloadSbomExtraction {
    /// The extracted BOM, or `None` when the handler can say nothing
    /// about this payload.
    pub sbom: Option<Sbom>,
    /// How `sbom`'s component list was derived.
    pub resolution: SbomResolution,
    /// Reachable dependencies skipped for having no registry
    /// coordinates. Zero when `resolution` is not
    /// [`SbomResolution::Resolved`].
    pub skipped_non_registry: usize,
}

/// Deriving an SBOM from the artifact's **stored payload** — the
/// **PayloadSbom** capability group (ADR 0005).
///
/// [`FormatHandler::extract_sbom`] builds its component list from
/// `format_metadata`: the *declared* dependency table, whose versions are
/// the publisher's ranges. A range floor (`serde = "1"` scanned as
/// version `1`) matches advisories that the actually-built `serde 1.0.x`
/// never had, so a release verdict computed from it reports findings
/// against code no consumer ever compiles. A format whose artifact
/// embeds its own **resolved** dependency document — cargo's
/// `Cargo.lock` — can name every dependency at the exact version that
/// was built, but only by reading the payload.
///
/// This group is that capability. It is a separate trait behind
/// [`FormatHandler::payload_sbom`] rather than another defaulted method
/// on [`FormatHandler`] for two reasons:
///
/// - **The caller must know before it opens I/O.** Streaming an artifact
///   out of CAS costs a storage round-trip per scan, and the scan
///   orchestrator runs over every format. `payload_sbom() == None` is
///   what lets it skip that read entirely — a question it must be able
///   to answer without having already paid for the answer.
/// - **A defaulted no-op would be indistinguishable from
///   "not yet implemented"** — the exact failure ADR 0005's
///   `VersionDiscovery` realisation was extracted to close. Structural
///   non-participation keeps the declaration honest.
///
/// **Streaming contract (ADR 0026).** `payload` is a
/// [`PayloadAccess`] — the orchestrator hands over
/// [`PayloadAccess::ReadStream`] wrapping the CAS read, so the artifact
/// never lands in a whole-body buffer on the way to the handler.
/// Implementations enforce their own input caps.
pub trait PayloadSbom: Send + Sync {
    /// Build the SBOM from `payload`, reporting how the component list
    /// was derived.
    ///
    /// `format_metadata` is still available and still useful — cargo
    /// reads the stored registry-index `deps` out of it to learn which
    /// first-hop edges are dev-only, information the lockfile itself
    /// does not carry.
    ///
    /// **Fail-soft is the implementation's job, not the caller's.** SBOM
    /// enrichment is not release authority (ADR 0007's fail-closed rule
    /// governs the latter), so a handler that cannot resolve a closure
    /// SHOULD degrade to a subject-only BOM with the matching
    /// [`SbomResolution`] rather than return `Err`. `Err` is reserved
    /// for a handler that cannot produce any BOM at all; the caller
    /// treats it as "no SBOM for this scan".
    fn extract_sbom_from_payload(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<PayloadSbomExtraction>;
}

/// Composing stored rows into one unit of assessment — the **composite**
/// capability (ADR 0064, amended 2026-12-05).
///
/// A format that has it is one whose artifacts are composed before they are
/// assessed: some of its rows are steps in building a composition, and the
/// composition, not any one of them, is what a filesystem verdict is about.
/// OCI is the only such format today — a layer blob is a constituent and the
/// image manifest is the composition.
///
/// # Both answers, or neither
///
/// The trait has two members and neither has a default, because a format
/// that answers one of them must answer the other. A constituent's filesystem
/// findings do not condemn it: the obligation moves to the composition
/// (ADR 0064 D2, D4). A constituent with no composition to move to is a row
/// whose filesystem findings never condemn anything and whose unassessed
/// surface never holds anything — the obligation would not move, it would
/// disappear. Requiring the composition beside the constituent question is
/// what makes that unreachable: no implementation can make a row a
/// constituent without also naming the row its obligation goes to.
///
/// The two answers are combined in exactly one place,
/// [`CompositionRole::of`](crate::types::CompositionRole::of), which asks the
/// composition first. An implementation answers questions about its own
/// shapes; it never hands back a role.
///
/// # What this stage does not carry
///
/// Only the role. Assembling a composition, ordering its constituents and
/// deciding whether it is complete stay where they live for OCI and are
/// reached through its implementation: extracting them into this trait from a
/// single implementor would fit the interface to that implementor's accidents
/// (ADR 0005's realisation lesson, recorded in ADR 0064's amendment).
pub trait CompositeFormat: Send + Sync {
    /// The shape of the row that **is** a composition: assessed as one unit,
    /// and the row the composite verdict is carried on (ADR 0064 D4).
    ///
    /// Required, and a value rather than a predicate, so that a format with
    /// the capability always has a composition for its constituents'
    /// obligation to move to. It must be a shape this format's own
    /// [`FormatHandler::scan_kind`] produces for a real row — a composition
    /// no row has is no composition — which `hort-formats`' scan-kind
    /// classification tests pin for every registered implementor.
    fn composition_kind(&self) -> ArtifactKind;

    /// Whether a row of shape `kind` is a **constituent** of a composition —
    /// one step in building it, whose filesystem is assessed only as part of
    /// the whole (ADR 0064 D1).
    ///
    /// Never consulted for [`Self::composition_kind`]: the composition is not
    /// a constituent of itself, whatever this answers for it.
    fn is_constituent_kind(&self, kind: ArtifactKind) -> bool;
}

/// Declaring how this format's stored bytes are put on disk for a content
/// scanner — the **payload materialisation** capability.
///
/// A scanner that reads a payload selects its analyzers by file name and
/// directory layout, so the bytes have to land under a name, or as a tree,
/// that the ecosystem's tooling recognises: a Java archive keeps its
/// extension, a POM is the project file `pom.xml`, an npm package is
/// planted where an installed package lives. That knowledge is the
/// format's, and a format states it here as a [`PayloadLayout`] — a shape
/// and the classes of evidence the bytes are read for (see
/// [`crate::types::payload_layout`]).
///
/// # Declarative, never executing
///
/// The answer is a value. Nothing here reads the payload, opens an
/// archive or names a location on disk: the scanner adapter owns all
/// three — the bounded extraction route, the workspace root every
/// relative path is joined onto, and the refusal when something does not
/// fit. A format that executed its own plan would put filesystem writes in
/// the crate that parses untrusted bytes and open a second extraction path
/// beside the bounded one; one that named a destination would hand a
/// traversal surface to repository data.
///
/// # Keyed by the row's shape, and stated with no row in hand
///
/// The input is an [`ArtifactKind`] — for a row being scanned, the one this
/// format's own [`FormatHandler::scan_kind`] gave it. The shape is the one
/// key the format's capabilities answer by — the composition role
/// ([`CompositeFormat`]) is read off the same value — so a row's layout and
/// its role cannot be answered for two different shapes.
///
/// The answer is a [`LayoutRule`], not a layout: everything about how rows
/// of that shape are laid out, with each name it carries (a file name, a
/// package directory) still to be read off a row. That is what lets one
/// declaration answer two readers. The scan run resolves the rule for the
/// row it is scanning ([`payload_layout_of`]); the questions asked **per
/// format**, with no row at all — which shapes this format's rows can have
/// ([`RowShape::range_of`](crate::types::RowShape::range_of)), and so which
/// scanner backends can read any of them — read the rule's name-free key.
/// Both read this one method, so what a scanner is claimed to cover and
/// what it is handed are the same statement.
///
/// # What a declaration claims
///
/// A format that implements this claims that at least one of its shapes
/// has a layout a payload-reading backend can execute, and that claim is
/// what puts the format in such a backend's coverage. It stands on
/// evidence, not on the declaration: a test that materialises a
/// known-vulnerable fixture of the format **through this implementation**
/// and gets a finding back. For a backend in this workspace that test lives
/// with the backend's adapter — Trivy's in
/// `hort-adapters-scanner-trivy/tests/materialisation_evidence.rs`, which
/// takes each layout from the registered handler rather than writing it
/// down a second time — and a contributed format adds its case there.
pub trait PayloadMaterialisation: Send + Sync {
    /// How every row of shape `kind` is materialised, with the names the
    /// layout carries still to be read off the row; `None` when that shape
    /// carries nothing a scanner reads (a descriptor document, a sidecar, a
    /// row the format does not classify).
    ///
    /// A shape this format never gives a row has no layout here: answering
    /// one would put a scanner's coverage of this format on rows it never
    /// stores.
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule>;
}

/// The layout rule `handler` states for rows of shape `kind` — the single
/// place a layout is read off a format, with or without a row in hand.
///
/// `None` both when the format declares no [`PayloadMaterialisation`] and
/// when it declares one that gives this shape no layout: either way nothing
/// about such a row is a scanner's to read.
#[must_use]
pub fn layout_rule_of(handler: &dyn FormatHandler, kind: ArtifactKind) -> Option<LayoutRule> {
    handler
        .payload_materialisation()
        .and_then(|materialisation| materialisation.layout(kind))
}

/// The layout `artifact`'s bytes are materialised as, per `handler` — the
/// single place a row's layout is resolved.
///
/// `kind` is what `handler`'s own [`FormatHandler::scan_kind`] said about
/// the row. `None` exactly when [`layout_rule_of`] is: nothing about these
/// bytes is a scanner's to read, and a consumer handed `None` reports that
/// rather than an empty finding list.
#[must_use]
pub fn payload_layout_of(
    handler: &dyn FormatHandler,
    kind: ArtifactKind,
    artifact: &Artifact,
) -> Option<PayloadLayout> {
    layout_rule_of(handler, kind).map(|rule| rule.resolve(artifact))
}

/// The repository format whose protocol `handler` speaks: its own
/// [`FormatHandler::format_key`], as a [`RepositoryFormat`].
///
/// A handler looked up by a repository's declared format may have been
/// registered under that format as an alias
/// ([`FormatHandler::alias_formats`]): a `gradle` repository resolves the
/// Maven handler. A decision the protocol owns — how its versions order,
/// how one version is fetched — is therefore keyed by this, while the
/// repository's declared format stays what is stamped on what the
/// repository stores.
#[must_use]
pub fn protocol_format(handler: &dyn FormatHandler) -> RepositoryFormat {
    let Ok(format) = handler.format_key().parse();
    format
}

/// Every key of `registry` whose handler speaks `protocol`
/// ([`protocol_format`]): the protocol's own key and every alias its
/// handler lists.
///
/// Keyed by the registry key because a repository's declared `format:` is
/// that key — an alias names a format whose clients speak the protocol, so
/// whatever a protocol does for its own key it does for the alias. Every
/// set of formats a protocol answers for is this join and nothing else: a
/// set written out beside the registry is a second statement of each
/// handler's `alias_formats()`, free to disagree with the one every
/// lookup resolves through.
///
/// Pure over its two inputs, so the registry it joins can be any caller's
/// — the composition root's compiled-in one, or a test's own.
#[must_use]
pub fn registry_keys_speaking(
    registry: &HashMap<String, Arc<dyn FormatHandler>>,
    protocol: &RepositoryFormat,
) -> HashSet<String> {
    registry
        .iter()
        .filter(|(_, handler)| protocol_format(handler.as_ref()) == *protocol)
        .map(|(key, _)| key.clone())
        .collect()
}

/// Outbound port for format-specific artifact parsing.
///
/// Synchronous and stateless — a pure strategy pattern, not an I/O port.
/// Each format (PyPI, npm, Maven, etc.) provides one implementation.
///
/// Upload parsing is NOT in this trait — it is tightly coupled to HTTP
/// mechanics (multipart, content negotiation, path patterns) and belongs
/// in the axum handler layer.
pub trait FormatHandler: Send + Sync {
    /// Format key (e.g., `"pypi"`, `"npm"`, `"maven"`).
    fn format_key(&self) -> &str;

    /// The repository formats, other than [`Self::format_key`]'s own,
    /// whose clients speak this handler's protocol — so a repository
    /// declared with one of them is served by this handler. Default: none.
    ///
    /// The handler registry registers the handler under each of these
    /// keys as well as under its own, as the same `Arc`. A lookup by a
    /// repository's declared format therefore resolves an alias exactly
    /// as it resolves the format itself, with no canonicalisation step a
    /// caller could forget, and every set derived from the registry names
    /// the alias wherever it names the handler's own key. The relation
    /// lives here and nowhere else.
    ///
    /// **A protocol fact, not a grouping.** List a format only when its
    /// clients use this handler's wire protocol unchanged. Two formats
    /// that share a family name but not a protocol are not aliases: the
    /// handler would then parse, classify and scan another protocol's
    /// bytes as its own. Two handlers listing one key is a registry
    /// collision, refused where the registry is built.
    fn alias_formats(&self) -> &[RepositoryFormat] {
        &[]
    }

    /// Parse a download request path into artifact coordinates.
    fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords>;

    /// Normalize a package name for matching.
    ///
    /// Format-specific (e.g., PyPI: `[-_.]+` → `-`, lowercase per PEP 503).
    /// The normalized form is stored in `Artifact.name` at ingest time.
    ///
    /// **`normalize_name`'s output for a given input is part of the
    /// format's wire contract.** Changing it across plugin versions —
    /// deliberately, by "bug fix", or via WASM hot-swap — without a
    /// declared migration path is a breaking change on par with a schema
    /// migration: artifacts ingested under the old algorithm become
    /// unreachable via primary lookups, even though their bytes, rows,
    /// and event history remain intact.
    ///
    /// A query-side safety net (`Artifact.name_as_published` +
    /// `ArtifactUseCase::list_by_raw_name` fallback) recovers drift-era
    /// artifacts on lookup. A planned loader-side contract refuses a
    /// plugin swap whose `normalize_name` output differs from the
    /// currently-active algorithm without operator opt-in. See
    /// `docs/architecture/explanation/format-handlers.md`
    /// §"Normalisation stability".
    fn normalize_name(&self, name: &str) -> String;

    /// THE single logical-projection-path constructor — the inverse of the
    /// (name, version, filename) extraction
    /// [`parse_download_path`](Self::parse_download_path) performs.
    ///
    /// Embeds `self.normalize_name(name)` as the protocol-canonical name
    /// segment, then assembles the format's path shape. Both
    /// `parse_download_path` (read) and every write-site (publish,
    /// on-demand pull, prefetch leaf) call it so read and write can never
    /// diverge — the projection is keyed on `(repository_id, coords.path)`,
    /// so a write that produces a different string than the read-side
    /// lookup yields an unreachable row.
    ///
    /// `filename` is REQUIRED for multi-distribution formats (pypi: one
    /// `(name, version)` maps to many distribution files) and IGNORED by
    /// single-artifact formats (npm/cargo derive the filename from
    /// name+version). The filename is embedded VERBATIM — it is the real
    /// upstream artifact filename, not an identity segment.
    ///
    /// Default impl returns `Err(DomainError::Validation(...))` so a format
    /// without a logical-path projection (OCI is digest/descriptor-based)
    /// fails LOUDLY rather than writing a wrong path — fail-safe.
    fn build_artifact_logical_path(
        &self,
        name: &str,
        version: &str,
        filename: Option<&str>,
    ) -> DomainResult<String> {
        let _ = (name, version, filename);
        Err(DomainError::Validation(
            "build_artifact_logical_path not supported for this format".into(),
        ))
    }

    /// The registry's **registration-uniqueness key** for `name`, if the
    /// registry enforces uniqueness under a fold the *lookup* path does NOT
    /// apply. `None` (the default) = the format permits any names its
    /// `normalize_name` keeps distinct, so no extra publish-time check is
    /// needed; `Some(key)` = a second artifact whose `collision_key` equals
    /// `key` but whose `normalize_name` differs is a registration collision
    /// the publish path must reject.
    ///
    /// This is DISTINCT from `normalize_name` (the lookup/storage/path key)
    /// and must not be conflated with it. cargo is the only v1 format that
    /// needs it: crates.io forbids publishing `foo_bar` when `foo-bar`
    /// exists (case- AND `-`/`_`-folded uniqueness), yet the cargo index
    /// *lookup* path preserves separators (`normalize_name` lowercases
    /// only). npm (case-sensitive) and pypi (PEP 503 already collapses
    /// `[-_.]` at the identity layer) return `None`. See the
    /// `collision_key` section of
    /// `docs/architecture/how-to/add-a-format-handler.md`.
    fn collision_key(&self, name: &str) -> Option<String> {
        let _ = name;
        None
    }

    /// Format-declared expected maximum serialized length (in bytes) of
    /// upload-payload metadata (`IngestRequest.payload_metadata`).
    ///
    /// The middle layer of the three-layer size model:
    ///
    /// 1. DB absolute ceiling — 1 MB `CHECK` on the event-payload column.
    /// 2. **Format-declared expected max** — this method. The envelope the
    ///    format itself considers reasonable for compliant metadata.
    /// 3. Operator override — per-tenant tightening via
    ///    `METADATA_CAP_BYTES_<FORMAT>`, checked against this value as the
    ///    fallback when the operator did not configure an override.
    ///
    /// Invariant: `operator_override ≤ format_declared ≤ db_ceiling`.
    /// The cap is enforced in the outer `IngestUseCase::ingest` method
    /// before any I/O — a violation emits `hort_ingest_total` with
    /// `result="metadata_too_large"` and returns an `AppError` without
    /// invoking `classify_ingest_error`.
    ///
    /// **This is not a storage size and is not bounded by the event
    /// cap.** It bounds what the pre-dispatch check *accepts*; how much
    /// of an accepted payload may stay inline — i.e. ride the
    /// `ArtifactIngested` event — is
    /// [`MetadataStrategy::inline_event_budget_bytes`], which is
    /// clamped to [`MAX_EVENT_JSON_BYTES`]. A value above the cap here
    /// is correct and necessary: capping this at 64 KB would reject the
    /// very payloads the split exists to spill.
    ///
    /// The default (64 KB) is a conservative fallback for format handlers
    /// that have not yet declared a specific envelope. The compiled-in
    /// handlers override with envelopes calibrated against real-world
    /// corpus measurements:
    ///
    /// | Format | Override | Source |
    /// |---|---|---|
    /// | PyPI  | 128 KB | corpus measurement (max 109.9 KB) |
    /// | Cargo | 8 MB   | pessimistic 1000 versions × ~5 KB, plus headroom |
    /// | npm   | 5 MB   | pathological-input cap, sized above the measured 1.37 MB max and below the 10 MB `HORT_METADATA_BLOB_MAX_SIZE` safety net |
    ///
    /// [`MAX_EVENT_JSON_BYTES`]: crate::events::MAX_EVENT_JSON_BYTES
    fn metadata_expected_max_bytes(&self) -> usize {
        64 * 1024
    }

    /// Declares how ingest persists this format's payload metadata.
    ///
    /// Default is [`MetadataStrategy::Inline`] — the full payload rides
    /// in the event and the `artifact_metadata` row for as much of it as
    /// an event can hold. Formats whose p99 payload regularly exceeds
    /// that (notably npm) override to
    /// [`MetadataStrategy::HashReference`] with a per-format threshold
    /// measured against real-world corpora, so that the spill happens
    /// where the format expects it rather than only where the cap
    /// forces it.
    ///
    /// Either way the inline portion is bounded by
    /// [`MetadataStrategy::inline_event_budget_bytes`]: a declared
    /// threshold is a statement about the read path, never a licence to
    /// put more in an event than one can carry.
    fn metadata_strategy(&self) -> MetadataStrategy {
        MetadataStrategy::Inline
    }

    /// When [`metadata_strategy`](Self::metadata_strategy) is
    /// `HashReference`, extract the subset of `full` that must remain
    /// inline for index/listing rendering (e.g. PyPI
    /// `pkg_info.requires_python`, npm `dist-tags` and a minimal
    /// per-version record). Handler-defined — drive from the real
    /// consumers of the format's index/listing responses.
    ///
    /// Default is the identity function, which matches `Inline`
    /// handlers — the ingest path never invokes this method for them.
    /// `HashReference` handlers must override.
    fn extract_metadata_summary(&self, full: &serde_json::Value) -> serde_json::Value {
        full.clone()
    }

    /// Classify an uploaded file as a member of an artifact group.
    ///
    /// Returns `Some(GroupMembership)` when the file belongs to a group;
    /// returns `None` when the format has no group structure or the
    /// uploaded file is a single-file artifact (PyPI sdist, Cargo
    /// `.crate`). The ingest path consults this method AFTER storage
    /// commit to either create the group (if new) or attach the file to
    /// an existing group. See the refs/groups section of
    /// `docs/architecture/explanation/domain-model.md`.
    ///
    /// Default implementation returns `None` — formats that do not use
    /// groups need not override. Formats WITH groups override and return
    /// the canonical group coords plus the role of the uploaded file.
    ///
    /// **Canonicalisation contract:** [`GroupMembership::group_coords`]
    /// MUST carry ONLY the identity fields of [`ArtifactCoords`] —
    /// `name`, `name_as_published`, `version`, `format`. Per-file fields
    /// (`path`, `metadata`) MUST be their type-default values.
    /// Divergence creates duplicate groups — see the `ArtifactGroup`
    /// entity docstring.
    fn classify_group_member(
        &self,
        coords: &ArtifactCoords,
        path: &str,
    ) -> Option<GroupMembership> {
        let _ = (coords, path);
        None
    }

    /// Whether this format's protocol embeds the content digest in the
    /// request itself — making a separate metadata fetch redundant.
    ///
    /// `true` for OCI (`/v2/{name}/blobs/sha256:<digest>`); the
    /// `IngestUseCase` reads the digest from the
    /// [`crate::types::checksum::UpstreamPublishedChecksum`]-equivalent
    /// position in the request URL via the `VerifiedIngestRequest::ProtocolNative`
    /// variant rather than calling
    /// [`upstream_checksum_metadata_path`](Self::upstream_checksum_metadata_path).
    ///
    /// Default `false`. See ADR 0006 (mandatory upstream verification).
    fn protocol_native_integrity(&self) -> bool {
        false
    }

    /// Whether `artifact` is a **provenance constituent** — a row that can
    /// never carry an attestation of its own, because the format's signing
    /// tooling signs only a top-level *subject* digest whose signed bytes
    /// transitively bind this row's digest.
    ///
    /// OCI is the only v1 format that has such rows: cosign signs the
    /// manifest / index digest, so an image's config and layer **blobs**
    /// are constituents while manifests and indexes are subjects. Every
    /// other format signs the artifact the client downloads, so the
    /// default is `false` — "every row is its own subject".
    ///
    /// # Why the classification comes from the artifact's own identity
    ///
    /// The answer MUST be derivable from `artifact` alone — its path /
    /// media type — and never from `content_references` edges. Edges are
    /// *nominations* recording that some other artifact points at this
    /// one; they are not clearance authority (ADR 0039 §11), and they are
    /// racy: a blob pushed before its manifest has no inbound edge yet, so
    /// an edge-derived classification would answer `false` exactly in the
    /// window where the answer matters most.
    ///
    /// # What the caller does with it
    ///
    /// Under [`crate::entities::scan_policy::ProvenanceMode::Required`] an
    /// unsigned constituent is **held** (`Quarantined`), never terminally
    /// rejected as unsigned: its provenance authority is its subject's
    /// signature, delivered later by
    /// [`crate::entities::artifact::Artifact::cascade_provenance_clearance`]
    /// (or by the ingest-time late-joiner self-clear when the constituent
    /// arrives after the subject was verified). Terminally rejecting it
    /// would race ahead of that clearance and permanently brick a
    /// correctly-signed image, because a rejected constituent is terminal
    /// and the cascade refuses it. Holding is the fail-closed direction:
    /// held bytes never leave quarantine, and a constituent whose subject
    /// never arrives simply stays held.
    ///
    /// A `true` answer grants **no release authority whatsoever** — it
    /// only suppresses a terminal self-rejection.
    fn is_provenance_constituent(&self, artifact: &Artifact) -> bool {
        let _ = artifact;
        false
    }

    /// Format-specific path for fetching the upstream-published
    /// checksum metadata body. The upstream-proxy adapter composes this
    /// onto the mapping's `upstream_url` base (or treats it as an
    /// absolute URL when prefixed `https://` / `http://`).
    ///
    /// Returns `None` when the format publishes no per-artifact
    /// checksum, or when [`protocol_native_integrity`](Self::protocol_native_integrity)
    /// is `true`. Returning `Some(_)` mandates also overriding
    /// [`parse_upstream_checksum`](Self::parse_upstream_checksum) — the
    /// default parser produces an `Invariant` error if those two
    /// methods get out of sync.
    ///
    /// Default `None`. See ADR 0006 (mandatory upstream verification).
    fn upstream_checksum_metadata_path(&self, coords: &ArtifactCoords) -> Option<String> {
        let _ = coords;
        None
    }

    /// The evictable-store key of the cached **projection** of this
    /// format's upstream index document for `(mapping_id,
    /// package_raw_name)`, or `None` when the format keeps no such cache.
    ///
    /// One function, called by both parties that must agree on the key:
    /// the inbound crate that writes the row and the upstream-index cache
    /// invalidator that evicts it after an `ArtifactRejected`. The
    /// invalidator lives in `hort-app`, which cannot depend on a format
    /// crate, so the key can only be shared through this trait. A writer
    /// that spelled the key itself would leave a rejected artifact still
    /// advertised by the cached index until its TTL.
    ///
    /// `package_raw_name` is the name as the protocol carries it, before
    /// any normalisation; the member applies the format's own
    /// normalisation, so the writer and the evictor cannot normalise
    /// differently.
    ///
    /// What the key addresses, and what it deliberately does not:
    /// - It is the small **projection** row, never the raw body. The raw
    ///   body lives in the `MetadataMirrorStore` (overwrite-on-refresh,
    ///   lifecycle on the retention pipeline), so it is not a key an
    ///   evictor owns.
    /// - It is per package. Per-mapping rows (cargo's
    ///   `cargo_index_config:`) are not returned: evicting one on every
    ///   rejection would force a re-read of the whole upstream config.
    /// - It is one row per package, not one per wire representation: a
    ///   format that serves several representations of one index and
    ///   projects them to the same value (PyPI's HTML and JSON Simple
    ///   API) returns the single shared key.
    ///
    /// Default `None`, which is the truthful answer for every format with
    /// no upstream-index cache (OCI, Maven, Helm, RPM, Debian, NuGet): it
    /// owns no key, so there is nothing for an invalidator to evict. A
    /// format that does cache a projection must override this and build
    /// its writer's key through it.
    fn upstream_index_projection_key(
        &self,
        mapping_id: uuid::Uuid,
        package_raw_name: &str,
    ) -> Option<String> {
        let _ = (mapping_id, package_raw_name);
        None
    }

    /// Parse the body returned from
    /// [`upstream_checksum_metadata_path`](Self::upstream_checksum_metadata_path)
    /// and recover the published checksum for `coords`.
    ///
    /// - `Ok(checksum)` — checksum was successfully extracted.
    /// - `Err(DomainError::Validation)` — body is malformed OR is
    ///   well-formed but contains no usable checksum for these coords
    ///   (legacy package without `dist.integrity`, PyPI release with
    ///   only md5 in `digests`, etc.). Surfaces as
    ///   `UpstreamErrorKind::ParseError` and `502 Bad Gateway` from the
    ///   handler. There is no soft-fail path — the design rejects the
    ///   "skip verification when upstream omits the checksum" case
    ///   (ADR 0006).
    ///
    /// The default returns
    /// [`DomainError::Invariant`] — every format that overrides
    /// [`upstream_checksum_metadata_path`](Self::upstream_checksum_metadata_path)
    /// to return `Some(_)` MUST override this method too. The default
    /// is unreachable for OCI (which uses `protocol_native_integrity =
    /// true`) and for any handler that has not yet implemented
    /// pull-through (its handler never calls this method).
    ///
    /// **Streaming contract (ADR 0026).** `body` is a streaming
    /// reader over the just-fetched upstream metadata body, NOT a
    /// buffered byte slice — the whole-body-never-buffered guarantee is
    /// structural at the port boundary. Overriding implementations
    /// stream the reader (via the per-format projectors in
    /// `hort-formats`) and never materialise the full body. The default
    /// ignores the reader entirely.
    fn parse_upstream_checksum(
        &self,
        body: &mut dyn std::io::Read,
        coords: &ArtifactCoords,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        let _ = (body, coords);
        Err(DomainError::Invariant(format!(
            "format handler {} declared an upstream_checksum_metadata_path \
             but did not implement parse_upstream_checksum",
            self.format_key()
        )))
    }

    /// `Some` iff this format declares the [`VersionDiscovery`] capability
    /// group (ADR 0005) — discovering upstream-published versions and
    /// resolving their download URLs. Default `None`.
    ///
    /// **Why an accessor returning `Option<&dyn VersionDiscovery>` rather
    /// than a `capabilities() -> &[Group]` flag:** a flag can disagree
    /// with reality — a format could declare the group and still inherit
    /// no-op defaults, reproducing the exact problem this accessor closes
    /// with extra ceremony. The accessor makes the declaration and the
    /// implementation the same fact; `None` is not a default that lies,
    /// it is the honest answer. See ADR 0005's `VersionDiscovery`
    /// realisation note (issue #58).
    ///
    /// **Why the default is `None` and not a required method:** every
    /// non-participating format (OCI, Helm, and any future Tier-C)
    /// would otherwise need a boilerplate `None` override. The default is
    /// safe here precisely because it is *one* method whose meaning is "I
    /// do not participate" — unlike the eight per-method defaults this
    /// accessor replaced, each of which used to silently fake a behaviour.
    ///
    /// npm, cargo, pypi, and maven implement [`VersionDiscovery`] and
    /// return `Some(self)`. Every other format inherits this default.
    /// `hort-formats/tests/version_discovery_participation.rs` pins the
    /// participating set against an exhaustive `RepositoryFormat` match,
    /// so a change here cannot drift from the declared classification.
    fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
        None
    }

    /// The request this format's own protocol answers with a package's
    /// published versions — or with what stands for them, as OCI's tags
    /// do — for a format whose handler declares no
    /// [`version_discovery`](Self::version_discovery).
    ///
    /// Read by one consumer: the refusal discovery and self-service
    /// prefetch give a format that lists no versions through them. Both
    /// derive that refusal from `version_discovery()` being `None`, and
    /// name this request so the refusal says what to ask instead. An empty
    /// listing in its place reads exactly like "this package has no
    /// versions", which is the answer the refusal exists not to give.
    ///
    /// `repository_key` and `package` are the caller's, as the refusal
    /// received them; `package` is a placeholder when the refusal answers a
    /// batch rather than one package.
    ///
    /// Default `None`: the format names no such request, and the refusal
    /// names the format alone. A format that declares
    /// [`VersionDiscovery`] is never asked.
    fn native_version_listing(&self, repository_key: &str, package: &str) -> Option<String> {
        let _ = (repository_key, package);
        None
    }

    /// What **shape** this artifact's stored row has — the key this
    /// format's capabilities answer by.
    ///
    /// Two of them read it: the composition role
    /// ([`CompositeFormat`], through
    /// [`CompositionRole::of`](crate::types::CompositionRole::of)) and the
    /// payload layout ([`PayloadMaterialisation`], through
    /// [`payload_layout_of`]). The shape names neither answer itself; it is
    /// the one value both are taken for, so a row's role and the
    /// materialisation its scan is given cannot be answered for two
    /// different readings of the row.
    ///
    /// Answer from what the handler already knows about its own layout —
    /// a Maven path's extension, an OCI row's path prefix, the one
    /// payload shape npm and cargo publish. This is a classification of
    /// the row, not an inspection of the payload: no I/O, and the
    /// `Artifact` is the only input.
    ///
    /// Default [`ArtifactKind::Other`] — the honest answer for a format
    /// whose payload is opaque. It does **not** mean "scan it
    /// generically": `Other` has a layout only where the format declares
    /// one for it — no compiled-in format does — so a scanner handed such a
    /// row is handed none and reports that it had nothing to analyse
    /// rather than an empty (clean-looking) finding list.
    fn scan_kind(&self, artifact: &Artifact) -> ArtifactKind {
        let _ = artifact;
        ArtifactKind::Other
    }

    /// `Some` iff this format has the [`CompositeFormat`] capability — its
    /// artifacts are composed before they are assessed. Default `None`.
    ///
    /// The same accessor shape as [`version_discovery`](Self::version_discovery),
    /// and for the reason recorded there: the accessor makes the declaration
    /// and the implementation the same fact, so `None` is not a default that
    /// lies, it is the honest answer. Here it carries more than a
    /// participation flag would. A row's composition role is reachable only
    /// through this accessor
    /// ([`CompositionRole::of`](crate::types::CompositionRole::of)), so
    /// `None` means **no composition roles at all** — not a format that
    /// declared *neither*, but one with nothing to declare — and a filesystem
    /// finding on any of its rows decides that row.
    ///
    /// There is deliberately no boolean beside this accessor and no role a
    /// format can return on its own: a role declared apart from the
    /// capability is how a format would make a row a constituent with no
    /// composition for its obligation to move to (see [`CompositeFormat`]).
    ///
    /// OCI returns `Some(self)`. Every other format inherits this default.
    /// `hort-formats/tests/composite_format_participation.rs` pins the
    /// participating set against an exhaustive `RepositoryFormat` match, so
    /// "only OCI today" is measured rather than remembered.
    fn composite_format(&self) -> Option<&dyn CompositeFormat> {
        None
    }

    /// `Some` iff this format declares the [`PayloadMaterialisation`]
    /// capability — how its rows' bytes are put on disk for a scanner that
    /// reads the payload. Default `None`.
    ///
    /// The accessor shape of [`version_discovery`](Self::version_discovery),
    /// for the reason recorded there: the declaration and the
    /// implementation are one fact, so `None` cannot claim a
    /// materialisation the format does not have. `None` is the honest
    /// answer for a format whose bytes no scanner can be shown: none of
    /// its rows has a layout ([`payload_layout_of`]), and a payload-reading
    /// backend has nothing of it to analyse.
    ///
    /// cargo, maven, npm, oci and pypi return `Some(self)`, each with its
    /// implementation beside its handler.
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        None
    }

    /// Extract a deterministic SBOM from the ingested payload.
    ///
    /// `format_metadata` is the JSON the handler already extracted at
    /// ingest time (`ArtifactIngested.metadata`). Most formats produce
    /// the SBOM from this without re-reading the payload, which keeps
    /// the worker's IO bill low. Handlers that need raw bytes (Maven JAR
    /// inspection, OCI layer walking) request them via `payload`.
    ///
    /// Default returns `Ok(None)` — opaque formats (raw binary uploads,
    /// Helm charts, Conda packages, Hex, Pub) have no machine-readable
    /// dependency manifest. Formats with extractable manifests override;
    /// today npm, PyPI, and Cargo do.
    ///
    /// Pure function over its inputs. No I/O beyond reading from
    /// `payload` — `PayloadAccess` is a per-call argument rather than a
    /// stored handle so the handler stays a stateless strategy and the
    /// caller controls when (and whether) payload I/O is opened. See
    /// `docs/architecture/explanation/scanning-pipeline.md`.
    fn extract_sbom(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        let _ = (coords, format_metadata, payload);
        Ok(None)
    }

    /// Whether this format's payload **carries the code of the
    /// components its SBOM lists** — the fact that decides whether a
    /// finding against a non-subject component is about this artifact.
    ///
    /// The two shapes a format can have:
    ///
    /// - A **source or single-unit distribution** answers `false`. A
    ///   cargo `.crate` embeds the publishing maintainer's own
    ///   `Cargo.lock`, a wheel embeds `Requires-Dist`, a packument lists
    ///   `dependencies`, a POM lists `<dependencies>` — every one of those
    ///   *names* a component without shipping a byte of it, and a
    ///   consumer's build resolves its own versions anyway. An advisory
    ///   against such a component is true information about the
    ///   dependency and no evidence at all about this artifact.
    /// - A **self-contained distribution** answers `true`. An OCI image
    ///   carries its layers, so a component in its BOM is code in the
    ///   artifact and a finding against it is a finding against the
    ///   artifact.
    ///
    /// # Why the declaration lives here
    ///
    /// Containment is a property of the *format*, not of the repository,
    /// the operator's configuration or the scanner that happened to run.
    /// The alternative — a list of format keys held by the consumer —
    /// ages silently: the entry a new format never got is invisible until
    /// one of its artifacts is wrongly condemned, or wrongly spared.
    /// Declaring it on the handler (ADR 0005) makes a new format answer
    /// the question by construction.
    ///
    /// # Why the default is `true`
    ///
    /// `true` is the fail-closed answer: it keeps every finding's release
    /// authority exactly as it is today, so a format that has not thought
    /// about the question cannot lose a verdict by inheriting one. A
    /// `false` default would strip authority from the component findings
    /// of every format that never overrode it, which is a fail-open
    /// regression against ADR 0007 of the same shape
    /// [`crate::types::ComponentRelation`]'s `NotEstablished` default
    /// avoids. The four formats whose BOM is a *declaration* rather than
    /// a shipped closure override it.
    fn payload_contains_components(&self) -> bool {
        true
    }

    /// `Some` iff this format declares the [`PayloadSbom`] capability
    /// group — deriving the SBOM's components from the artifact's own
    /// stored bytes rather than from `format_metadata`. Default `None`.
    ///
    /// Same accessor shape, and the same reasoning, as
    /// [`version_discovery`](Self::version_discovery): the declaration
    /// and the implementation are one fact, so `None` cannot lie about
    /// participation. Here the accessor carries a second, operational
    /// duty — the scan orchestrator asks it **before** opening any
    /// storage I/O, so a format that does not consume the payload never
    /// costs a CAS read per scan.
    ///
    /// cargo, maven and pypi return `Some(self)` — a `.crate`'s embedded
    /// `Cargo.lock`, a POM's `<dependencies>`, a wheel's
    /// `<dist-info>/METADATA` / an sdist's `PKG-INFO`. Every other format
    /// inherits this default.
    fn payload_sbom(&self) -> Option<&dyn PayloadSbom> {
        None
    }

    /// Extract the wheel's `<dist-info>/METADATA` file bytes
    /// from an ingested wheel artifact's content, for the PEP 658
    /// metadata-files endpoint.
    ///
    /// **Wheels only.** Returns `Ok(None)` for sdists, non-PyPI
    /// artifacts, and any artifact whose content is not a recognisable
    /// wheel ZIP. Per PEP 658 sdists do not serve PEP 658 metadata —
    /// the caller treats `None` as "no PEP 658 advertisement; the
    /// `.metadata` endpoint returns 404 for this artifact."
    ///
    /// Bounded by an internal cap (default 1 MiB — a wheel METADATA
    /// file above 100 KiB is already pathological; 1 MiB is a generous
    /// safety net). Bodies above the cap are rejected as
    /// [`DomainError::Validation`] rather than silently truncated;
    /// implementations enforce the cap on the entry's reported
    /// uncompressed size BEFORE reading bytes (so a maliciously-crafted
    /// ZIP that claims 1 KB but expands to 1 GB is rejected on the
    /// header, not after the OOM).
    ///
    /// Pure (I/O-free at the trait level — the handler receives the
    /// already-opened payload stream via [`PayloadAccess`]). Same
    /// sibling pattern as [`extract_sbom`](Self::extract_sbom)
    /// and [`extract_dependency_specs`](Self::extract_dependency_specs):
    /// same trait, same input shape, different return shape.
    ///
    /// **The payload must not be read whole.** A wheel is a ZIP, which
    /// is indexed at its tail, so the member this method wants is
    /// reachable with `Seek` — and
    /// [`PayloadAccess::ReadSeek`](PayloadAccess::ReadSeek) is what the
    /// production callers hand over, precisely so the cost of reading a
    /// capped member does not become the cost of the archive holding it.
    /// Nothing bounds that archive: there is no per-format ingest size
    /// ceiling, and the inbound body limit that bounds a publish request
    /// has no counterpart on the pull-through path. An implementation
    /// that buffers the seekable variant to get at the member gives that
    /// bound back.
    ///
    /// Default returns `Ok(None)` — opaque formats (npm, cargo, OCI,
    /// generic, raw uploads, helm, conda, …) have no wheel concept and
    /// inherit the inert default. Only PyPI overrides today; the
    /// trait's other implementers are expected to keep the default
    /// indefinitely (PEP 658 is a PyPI-only feature).
    fn extract_wheel_metadata_bytes(
        &self,
        coords: &ArtifactCoords,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Bytes>> {
        let _ = (coords, payload);
        Ok(None)
    }

    /// Re-derive an already-ingested OCI **single-image manifest**'s
    /// `config`/`layers[*]` blob references from its stored bytes, for the
    /// `oci-membership-edge-backfill` admin task — the retrofit that writes
    /// the `content_references` membership edges a legacy manifest row (one
    /// minted before the write path registered them on every PUT/pull) is
    /// permanently missing.
    ///
    /// **Image manifests only.** The caller (the backfill's candidacy query)
    /// already filters to image-manifest rows — an index has no
    /// `config`/`layers` to derive and is never handed to this method.
    ///
    /// `content` streams the manifest's own stored bytes (read from CAS by
    /// the caller); implementations read it under an internal bound (OCI
    /// manifests are capped at push time — see
    /// `hort-http-oci::manifests_write::MANIFEST_BODY_MAX_BYTES` — so
    /// re-reading an already-stored manifest is bounded work, not an
    /// unbounded buffer).
    ///
    /// Returns [`DomainError::Validation`] for a manifest that no longer
    /// parses as a well-formed single-image manifest (corrupt CAS content,
    /// or a row whose stored bytes turn out to be an index despite the
    /// candidacy filter) — the caller treats this as a non-fatal per-row
    /// skip, not a batch abort.
    ///
    /// Default returns `Ok(Vec::new())` — every non-OCI format has no
    /// manifest concept and inherits the inert default; only OCI overrides.
    fn extract_oci_manifest_blob_refs(
        &self,
        coords: &ArtifactCoords,
        content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<crate::oci::ManifestBlobRef>> {
        let _ = (coords, content);
        Ok(Vec::new())
    }

    /// Resolve a mutable (re-deployable) version request to the concrete,
    /// immutable stored path among `available_paths`. Maven SNAPSHOT is the
    /// only v1 implementer: a request for the base
    /// `…/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar` resolves to the highest
    /// timestamped build `foo-1.0-20231201.120000-3.jar` for the matching
    /// (classifier, extension). `available_paths` are the stored logical
    /// paths under the same (group, artifact, base-version) the use case
    /// loaded from the artifact group.
    ///
    /// Default `Ok(None)` — immutable-version formats never resolve, and a
    /// non-mutable request also returns `None` (caller treats the requested
    /// path as already concrete). This is the MultiFileArtifact capability's
    /// `resolve_mutable_version` member, realised on the flat trait.
    ///
    /// WIT-mappable as written (strings + `list<string>` only — no format
    /// structs cross the boundary): `func(requested-path: string,
    /// available-paths: list<string>) -> result<option<string>, string>`.
    /// See ADR 0005 (MultiFileArtifact capability group).
    fn resolve_mutable_version(
        &self,
        requested_path: &str,
        available_paths: &[&str],
    ) -> DomainResult<Option<String>> {
        let _ = (requested_path, available_paths);
        Ok(None)
    }
}

/// One declared runtime dependency from an
/// ingested artifact's manifest.
///
/// Carries the package name as the manifest declares it and the
/// version-range string in the format's native syntax. The struct
/// stays format-neutral — `range` is opaque; parsing it is the
/// per-format
/// [`FormatHandler::resolve_range_max`] implementation's concern.
///
/// Produced by [`FormatHandler::extract_dependency_specs`]; consumed
/// by the transitive prefetch cascade
/// (`docs/architecture/explanation/prefetch-pipeline.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencySpec {
    /// Package name as the manifest declares it. The cascade re-applies
    /// per-format
    /// [`normalize_name`](FormatHandler::normalize_name) before
    /// any lookup; the unnormalised form is preserved here so the
    /// origin can be reproduced verbatim in diagnostic events.
    pub name: String,
    /// Version range in the format's native syntax — `"^1.2"` for
    /// npm-style caret, `">=2,<3"` for PEP 440 specifier, `"2.x"`
    /// for cargo-style wildcard, `"[1.0,2.0)"` for Maven bracketed
    /// range. Opaque to the caller; only
    /// [`FormatHandler::resolve_range_max`] knows the grammar.
    pub range: String,
}

/// Return value of [`FormatHandler::classify_group_member`].
///
/// Produced by format handlers that group multiple uploaded files
/// under a single logical identity (Maven GAV, OCI image, etc.). See
/// the trait method docstring for the canonicalisation contract on
/// [`GroupMembership::group_coords`].
#[derive(Debug, Clone, PartialEq)]
pub struct GroupMembership {
    /// Canonical coordinates identifying the group. Carries ONLY
    /// identity fields — `name`, `name_as_published`, `version`,
    /// `format`. Per-file fields (`path`, `metadata`) MUST be their
    /// type defaults (empty string / `Value::Null`).
    pub group_coords: ArtifactCoords,
    /// Role of the uploaded file within the group (format-defined —
    /// `"pom"`, `"jar"`, `"layer"`, etc.).
    pub role: String,
    /// `true` if the handler treats this role as the group's primary
    /// file. The first member added with `is_primary = true` fixes
    /// the group's `primary_role`. Subsequent members with
    /// `is_primary = true` that disagree surface as
    /// [`crate::error::DomainError::Conflict`].
    pub is_primary: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::MAX_EVENT_JSON_BYTES;
    use crate::types::ArtifactCoords;

    // -- MetadataStrategy::inline_event_budget_bytes ------------------------

    /// A handler declaring a threshold **above** the event cap gets the
    /// cap. This is the whole point of the clamp: npm declared 256 KB
    /// against a 64 KB cap, so the band between them was "small enough
    /// to inline" and "too big for an event" at once, and a package
    /// whose metadata landed there could not be published at all.
    #[test]
    fn a_threshold_above_the_event_cap_is_clamped_to_it() {
        let strategy = MetadataStrategy::HashReference {
            inline_threshold_bytes: 4 * MAX_EVENT_JSON_BYTES,
        };
        assert_eq!(strategy.inline_event_budget_bytes(), MAX_EVENT_JSON_BYTES);
    }

    /// A handler declaring **less** keeps its own value: the threshold
    /// is a read-path statement ("do not pay a CAS round-trip below
    /// this") and a format is free to spill earlier than the cap
    /// forces it to.
    #[test]
    fn a_threshold_below_the_event_cap_is_kept() {
        let strategy = MetadataStrategy::HashReference {
            inline_threshold_bytes: 4096,
        };
        assert_eq!(strategy.inline_event_budget_bytes(), 4096);
    }

    /// At the cap exactly, the clamp is a no-op — `min` has no
    /// off-by-one to get wrong, and this pins which side of it the
    /// equal case lands on.
    #[test]
    fn a_threshold_equal_to_the_event_cap_is_the_cap() {
        let strategy = MetadataStrategy::HashReference {
            inline_threshold_bytes: MAX_EVENT_JSON_BYTES,
        };
        assert_eq!(strategy.inline_event_budget_bytes(), MAX_EVENT_JSON_BYTES);
    }

    /// `Inline` declares no threshold, so the cap is the whole of its
    /// budget. Not a special case — it is the general rule with nothing
    /// to clamp against, which is what keeps a handler whose declared
    /// `metadata_expected_max_bytes` exceeds the cap (pypi's 128 KB,
    /// cargo's 8 MB) from inlining a payload no event can hold.
    #[test]
    fn the_inline_strategy_budget_is_the_event_cap() {
        assert_eq!(
            MetadataStrategy::Inline.inline_event_budget_bytes(),
            MAX_EVENT_JSON_BYTES
        );
    }

    /// No strategy's budget can exceed the cap. Stated over the arms
    /// rather than per arm, so a third variant added without a budget
    /// rule fails here instead of silently declaring one.
    #[test]
    fn no_strategy_budget_exceeds_the_event_cap() {
        for strategy in [
            MetadataStrategy::Inline,
            MetadataStrategy::HashReference {
                inline_threshold_bytes: 0,
            },
            MetadataStrategy::HashReference {
                inline_threshold_bytes: usize::MAX,
            },
        ] {
            assert!(
                strategy.inline_event_budget_bytes() <= MAX_EVENT_JSON_BYTES,
                "{strategy:?} declares a budget an event cannot carry"
            );
        }
    }

    // -- require_https_metadata_url -----------------------------------------

    /// A subject the domain's own tests report under. Deliberately no
    /// format's clause: those are the formats' to define and to pin, and a
    /// domain test re-typing one would be a copy agreeing with itself.
    const TEST_SUBJECT: MetadataUrlSubject =
        MetadataUrlSubject::new("test upstream returned non-https URL");

    /// An `https://` URL passes whatever the subject. The rule is about the
    /// scheme and nothing else — host, port, path and query are the
    /// upstream's business, and the subject only names a refusal.
    #[test]
    fn https_metadata_url_is_accepted_whatever_the_subject() {
        for subject in [TEST_SUBJECT, MetadataUrlSubject::new("")] {
            assert!(require_https_metadata_url(
                "https://files.pythonhosted.org/packages/ab/x-1.0.tar.gz",
                subject
            )
            .is_ok());
            assert!(require_https_metadata_url("https://h:8443/a?b=c#d", subject).is_ok());
        }
    }

    /// A refusal is a `Validation` rendered as `upstream {clause}: {url}`,
    /// with the caller's clause reproduced byte for byte — the domain adds
    /// the frame and nothing else, so the wording a format pins in its own
    /// tests is the wording an operator searches for.
    #[test]
    fn a_refusal_renders_the_caller_s_clause_verbatim() {
        let err =
            require_https_metadata_url("http://insecure/x-1.0.tar.gz", TEST_SUBJECT).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert_eq!(
            err.to_string(),
            DomainError::Validation(
                "upstream test upstream returned non-https URL: http://insecure/x-1.0.tar.gz"
                    .to_string()
            )
            .to_string()
        );
    }

    /// Not just `http://`: a missing scheme, a protocol-relative URL, a
    /// non-web scheme and the empty string are all refused. A prefix test
    /// is only safe if "anything that is not https" is the refused set —
    /// `//evil/x` and `x.tgz` resolve against whatever base the fetching
    /// client happens to hold.
    #[test]
    fn every_non_https_shape_is_refused_not_only_http() {
        for url in [
            "",
            "x-1.0.tar.gz",
            "//files.example/x-1.0.tar.gz",
            "ftp://files.example/x-1.0.tar.gz",
            "file:///etc/passwd",
            "HTTPS://files.example/x-1.0.tar.gz",
            " https://files.example/x-1.0.tar.gz",
        ] {
            assert!(
                require_https_metadata_url(url, TEST_SUBJECT).is_err(),
                "{url:?} must be refused"
            );
        }
    }

    /// A subject is its clause: two subjects are equal exactly when their
    /// clauses are, which is what lets a [`DownloadLeg`] carrying one be
    /// compared in a test. `const`, so a format's clause is a `pub const`.
    #[test]
    fn a_subject_is_its_clause() {
        const OTHER: MetadataUrlSubject = MetadataUrlSubject::new("other returned non-https URL");
        assert_eq!(
            TEST_SUBJECT.refusal_clause(),
            "test upstream returned non-https URL"
        );
        assert_ne!(TEST_SUBJECT, OTHER);
        assert_eq!(
            TEST_SUBJECT,
            MetadataUrlSubject::new("test upstream returned non-https URL")
        );
        let copied = OTHER;
        assert_eq!(copied, OTHER);
        assert!(format!("{copied:?}").contains("other returned non-https URL"));
    }

    // -- split_metadata_files_per_version -----------------------------------

    /// The split accounts for every entry — `admitted + refused` is the
    /// input — and admits nothing past the ceiling.
    #[test]
    fn metadata_file_split_accounts_for_every_entry() {
        for total in [
            0,
            1,
            MAX_METADATA_FILES_PER_VERSION - 1,
            MAX_METADATA_FILES_PER_VERSION,
            MAX_METADATA_FILES_PER_VERSION + 1,
            937,
            2_500_000,
        ] {
            let (admitted, refused) = split_metadata_files_per_version(total);
            assert_eq!(admitted + refused, total, "total {total} must be accounted");
            assert!(
                admitted <= MAX_METADATA_FILES_PER_VERSION,
                "total {total} admitted {admitted} past the ceiling",
            );
        }
    }

    /// A cohort at or under the ceiling is admitted whole — the ceiling
    /// must not clip an ordinary publisher.
    #[test]
    fn metadata_file_split_admits_an_ordinary_cohort_whole() {
        // A full CPython-matrix release, the widest shape observed in
        // practice.
        assert_eq!(split_metadata_files_per_version(52), (52, 0));
        assert_eq!(
            split_metadata_files_per_version(MAX_METADATA_FILES_PER_VERSION),
            (MAX_METADATA_FILES_PER_VERSION, 0),
        );
        assert_eq!(
            split_metadata_files_per_version(MAX_METADATA_FILES_PER_VERSION + 3),
            (MAX_METADATA_FILES_PER_VERSION, 3),
        );
    }

    // -- the prefetch download leg's document port -------------------------

    /// A `FetchedMetadata` over in-memory bodies, recording how often `op`
    /// was entered so a test can tell "read once" from "never opened".
    struct InMemoryDocuments {
        bodies: Vec<&'static [u8]>,
        /// How many times to call `op` per `with_document` — `1` is an
        /// honest implementation; `0` and `2` are the two ways one can lie.
        calls_per_read: usize,
    }

    impl FetchedMetadata for InMemoryDocuments {
        fn with_document(
            &self,
            index: usize,
            op: &mut dyn FnMut(&mut dyn std::io::Read) -> DomainResult<()>,
        ) -> DomainResult<()> {
            let body = self
                .bodies
                .get(index)
                .ok_or_else(|| DomainError::Validation(format!("no fetched document {index}")))?;
            for _ in 0..self.calls_per_read {
                op(&mut std::io::Cursor::new(*body))?;
            }
            Ok(())
        }
    }

    fn read_all(body: &mut dyn std::io::Read) -> String {
        let mut s = String::new();
        body.read_to_string(&mut s).expect("in-memory read");
        s
    }

    #[test]
    fn read_fetched_document_returns_what_the_read_returned() {
        let docs = InMemoryDocuments {
            bodies: vec![b"first", b"second"],
            calls_per_read: 1,
        };
        assert_eq!(read_fetched_document(&docs, 1, read_all).unwrap(), "second");
        // Re-openable: the same document reads again, whole.
        assert_eq!(read_fetched_document(&docs, 0, read_all).unwrap(), "first");
        assert_eq!(read_fetched_document(&docs, 0, read_all).unwrap(), "first");
    }

    #[test]
    fn read_fetched_document_surfaces_a_delivery_failure_as_the_outer_err() {
        let docs = InMemoryDocuments {
            bodies: vec![b"only"],
            calls_per_read: 1,
        };
        let err = read_fetched_document(&docs, 3, read_all).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
    }

    #[test]
    fn read_fetched_document_refuses_a_port_that_never_opened_the_document() {
        let docs = InMemoryDocuments {
            bodies: vec![b"body"],
            calls_per_read: 0,
        };
        let err = read_fetched_document(&docs, 0, read_all).unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)), "{err:?}");
    }

    #[test]
    fn read_fetched_document_runs_the_read_once_however_often_op_is_entered() {
        let docs = InMemoryDocuments {
            bodies: vec![b"body"],
            calls_per_read: 2,
        };
        let mut runs = 0;
        let out = read_fetched_document(&docs, 0, |body| {
            runs += 1;
            read_all(body)
        })
        .unwrap();
        assert_eq!((out.as_str(), runs), ("body", 1));
    }

    /// Compile-time assertion that `FormatHandler` is dyn-compatible.
    #[test]
    fn port_is_dyn_compatible() {
        // Compile-time: resolves only if the trait is dyn-compatible.
        // Runtime: size_of call executes in the test body for coverage.
        let _ = size_of::<&dyn FormatHandler>();
    }

    /// A handler that does not override `metadata_expected_max_bytes`
    /// inherits the conservative 64 KB default. Regression guard:
    /// shrinking or growing the default without updating the docstring
    /// and its override table must fail this test.
    struct DefaultsOnlyHandler;

    impl FormatHandler for DefaultsOnlyHandler {
        fn format_key(&self) -> &str {
            "defaults"
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            Ok(ArtifactCoords {
                name: "x".into(),
                name_as_published: "x".into(),
                version: None,
                path: "x".into(),
                format: RepositoryFormat::Generic,
                metadata: serde_json::Value::Null,
            })
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
    }

    #[test]
    fn default_metadata_expected_max_bytes_is_64_kb() {
        assert_eq!(DefaultsOnlyHandler.metadata_expected_max_bytes(), 64 * 1024);
    }

    /// A handler's protocol is its own key, whatever repository format it
    /// was looked up under; a key no variant names stays an `Other`. The
    /// shipped handlers' keys are asserted against their variants in
    /// `hort-formats`, beside the handlers.
    #[test]
    fn protocol_format_is_the_handler_s_own_key() {
        assert_eq!(
            protocol_format(&DefaultsOnlyHandler),
            RepositoryFormat::Other("defaults".into())
        );
    }

    /// A handler that names no alias is registered under its own key and
    /// nothing else. A non-empty default would hand every format a second
    /// repository format it never claimed to speak.
    #[test]
    fn default_alias_formats_is_empty() {
        assert!(DefaultsOnlyHandler.alias_formats().is_empty());
    }

    /// A handler that keeps no upstream-index cache owns no projection
    /// key. Anything but `None` would make the invalidator evict rows for
    /// a format that never wrote one.
    #[test]
    fn default_upstream_index_projection_key_is_none() {
        assert_eq!(
            DefaultsOnlyHandler.upstream_index_projection_key(uuid::Uuid::nil(), "any"),
            None
        );
    }

    /// A handler that names no request of its own protocol for a
    /// package's versions leaves the refusal naming the format alone. Any
    /// other default would point every such refusal at a request some
    /// other format's protocol answers.
    #[test]
    fn default_native_version_listing_is_none() {
        assert_eq!(
            DefaultsOnlyHandler.native_version_listing("repo", "pkg"),
            None
        );
    }

    /// A handler that has not thought about containment inherits "my
    /// payload carries what my BOM lists" — the answer under which every
    /// finding keeps the release authority it has today. Flipping this
    /// default to `false` would silently disarm the component findings of
    /// every format that never overrode it, which is the fail-open
    /// direction (ADR 0007); nothing else in the suite would notice.
    #[test]
    fn default_payload_contains_components_is_true() {
        assert!(DefaultsOnlyHandler.payload_contains_components());
    }

    use crate::types::composition_role::doubles::artifact_at as scan_kind_artifact;

    /// A format that declares no materialisation gives no row a layout,
    /// whatever shape the row has: a scanner that reads the payload has
    /// nothing of this format to read, and is told so rather than handed a
    /// guess.
    #[test]
    fn a_format_without_the_capability_gives_no_row_a_layout() {
        assert!(DefaultsOnlyHandler.payload_materialisation().is_none());
        let row = scan_kind_artifact("whatever/1.0.0/thing.jar");
        for kind in ArtifactKind::ALL {
            assert_eq!(
                payload_layout_of(&DefaultsOnlyHandler, kind, &row),
                None,
                "{kind}"
            );
        }
    }

    /// A format with the capability is asked for the shape its own
    /// classification gave the row, and its answer — a layout, or none for
    /// a shape that carries nothing to read — is what the resolver returns.
    #[test]
    fn the_layout_resolver_returns_the_formats_answer_for_the_rows_shape() {
        use crate::types::{
            EvidenceClass, EvidenceClasses, LayoutKey, LayoutRule, PathSegment, PayloadShape,
            ShapeKey, ShapeRule,
        };

        fn named_after(artifact: &Artifact) -> PathSegment {
            PathSegment::new(&artifact.name).expect("a contained name")
        }

        struct NamesItsLeaf;
        impl FormatHandler for NamesItsLeaf {
            fn format_key(&self) -> &str {
                "names-its-leaf"
            }
            fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords> {
                DefaultsOnlyHandler.parse_download_path(path)
            }
            fn normalize_name(&self, name: &str) -> String {
                name.to_owned()
            }
            fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
                Some(self)
            }
        }
        impl PayloadMaterialisation for NamesItsLeaf {
            fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
                (kind == ArtifactKind::MavenPom).then(|| {
                    LayoutRule::new(
                        ShapeRule::SingleFile { leaf: named_after },
                        EvidenceClasses::only(EvidenceClass::Declaration),
                    )
                })
            }
        }

        assert_eq!(NamesItsLeaf.format_key(), "names-its-leaf");
        assert_eq!(NamesItsLeaf.normalize_name("n"), "n");
        assert!(NamesItsLeaf.parse_download_path("p").is_ok());

        let row = scan_kind_artifact("a/1.0.0/a-1.0.0.pom");
        let layout =
            payload_layout_of(&NamesItsLeaf, ArtifactKind::MavenPom, &row).expect("a layout");
        assert_eq!(
            layout.shape(),
            &PayloadShape::SingleFile {
                leaf: PathSegment::literal("x")
            },
            "the leaf comes from the row the format was handed"
        );
        assert_eq!(
            layout_rule_of(&NamesItsLeaf, ArtifactKind::MavenPom).map(|rule| rule.key()),
            Some(LayoutKey {
                shape: ShapeKey::SingleFile,
                evidence: EvidenceClasses::only(EvidenceClass::Declaration),
            }),
            "and the same declaration answers with no row at all"
        );
        assert_eq!(
            payload_layout_of(&NamesItsLeaf, ArtifactKind::Other, &row),
            None,
            "a shape the format gives no layout has none"
        );
        assert!(layout_rule_of(&NamesItsLeaf, ArtifactKind::Other).is_none());
        assert!(layout_rule_of(&DefaultsOnlyHandler, ArtifactKind::MavenPom).is_none());
    }

    /// **A rule's key is what any row resolved under it is**, for every
    /// arm and whatever the row is called — the property that lets the
    /// per-format coverage question read the key while the scan run reads
    /// the resolved layout, without the two being able to disagree.
    #[test]
    fn a_layout_rules_key_is_the_key_of_every_layout_it_resolves_to() {
        use crate::types::{
            ArchiveContainer, EvidenceClass, EvidenceClasses, LayoutKey, LayoutRule, PathSegment,
            PayloadShape, Placement, PlacementRule, RelativePath, ShapeRule,
        };

        fn leaf(artifact: &Artifact) -> PathSegment {
            PathSegment::new(&artifact.name).unwrap_or(PathSegment::literal("unnamed"))
        }
        fn directory(artifact: &Artifact) -> RelativePath {
            RelativePath::new(vec![PathSegment::literal("under"), leaf(artifact)]).expect("two")
        }

        let installed = EvidenceClasses::only(EvidenceClass::Installed);
        let rules = [
            LayoutRule::new(ShapeRule::SingleFile { leaf }, installed),
            LayoutRule::new(
                ShapeRule::Tree {
                    container: ArchiveContainer::GzipTar,
                    placement: PlacementRule::AtRoot,
                },
                installed,
            ),
            LayoutRule::new(
                ShapeRule::Tree {
                    container: ArchiveContainer::Zip,
                    placement: PlacementRule::Under(directory),
                },
                EvidenceClasses::only(EvidenceClass::Declaration),
            ),
            LayoutRule::new(ShapeRule::Opaque, installed),
        ];
        let mut named = scan_kind_artifact("a/1.0.0/a-1.0.0.jar");
        named.name = "a".into();
        let mut unnamable = scan_kind_artifact("b/1.0.0/b-1.0.0.jar");
        unnamable.name = "../b".into();
        for rule in rules {
            for row in [&named, &unnamable] {
                assert_eq!(LayoutKey::of(&rule.resolve(row)), rule.key(), "{rule:?}");
            }
        }

        // And each name is the row's own, read through the arm that needs it.
        assert_eq!(
            rules[0].resolve(&named).shape(),
            &PayloadShape::SingleFile {
                leaf: PathSegment::literal("a")
            }
        );
        assert_eq!(
            rules[2].resolve(&unnamable).shape(),
            &PayloadShape::Tree {
                container: ArchiveContainer::Zip,
                placement: Placement::Under(
                    RelativePath::new(vec![
                        PathSegment::literal("under"),
                        PathSegment::literal("unnamed"),
                    ])
                    .expect("two")
                ),
            }
        );
        assert_eq!(rules[3].resolve(&named).evidence(), installed);
    }

    /// A handler that does not classify its payload inherits `Other` —
    /// "no materialisation makes these bytes analysable" — and never the
    /// optimistic guess that would let an unexamined artifact look clean.
    #[test]
    fn default_scan_kind_is_other() {
        assert_eq!(
            DefaultsOnlyHandler.scan_kind(&scan_kind_artifact("whatever/1.0.0/thing.jar")),
            ArtifactKind::Other
        );
    }

    /// The default ignores every field of the row: it is a declaration of
    /// non-participation, not a heuristic that happens to look at paths.
    #[test]
    fn default_scan_kind_ignores_the_artifact_row() {
        let jar = scan_kind_artifact("g/a/1.0/a-1.0.jar");
        let pom = scan_kind_artifact("g/a/1.0/a-1.0.pom");
        assert_eq!(
            DefaultsOnlyHandler.scan_kind(&jar),
            DefaultsOnlyHandler.scan_kind(&pom)
        );
    }

    #[test]
    fn default_build_artifact_logical_path_returns_validation_error() {
        // A format without a logical-path projection
        // (OCI is digest/descriptor-based) inherits the fail-safe default:
        // a `Validation` error rather than a silently-wrong path. Regression
        // guard: changing the default to a `Ok` would let any non-overriding
        // format write a bogus projection path and re-open the
        // unreachable-row bug class.
        let err = DefaultsOnlyHandler
            .build_artifact_logical_path("pkg", "1.0", None)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn default_build_artifact_logical_path_ignores_all_inputs() {
        // The default does not inspect name/version/filename — every input
        // shape (with or without a filename) yields the same `Validation`
        // error. Pins the no-inspection contract for reviewers.
        for filename in [None, Some("x-1.0.tar.gz")] {
            let r = DefaultsOnlyHandler.build_artifact_logical_path("anything", "9.9", filename);
            assert!(matches!(r, Err(DomainError::Validation(_))));
        }
    }

    #[test]
    fn default_collision_key_is_none() {
        // The default opts OUT of the registration-collision
        // check; only a format whose registry folds beyond its lookup key
        // (cargo) overrides this. A format inheriting the default never
        // engages the publish-time gate.
        assert_eq!(DefaultsOnlyHandler.collision_key("anything"), None);
    }

    #[test]
    fn default_metadata_strategy_is_inline() {
        assert_eq!(
            DefaultsOnlyHandler.metadata_strategy(),
            MetadataStrategy::Inline
        );
    }

    #[test]
    fn default_extract_metadata_summary_is_identity() {
        // Default never runs on the Inline path (the dispatch short-circuits
        // before calling it), but the identity contract must hold for any
        // handler that overrides `metadata_strategy` to HashReference without
        // also overriding this method. Regression guard.
        let full = serde_json::json!({ "a": 1, "nested": { "b": 2 } });
        assert_eq!(DefaultsOnlyHandler.extract_metadata_summary(&full), full);
    }

    // -------------------------------------------------------------------
    // Upstream-verification trait extensions (ADR 0006)
    // -------------------------------------------------------------------

    #[test]
    fn default_protocol_native_integrity_is_false() {
        // Every format except OCI inherits the false default; OCI alone
        // overrides to `true`. Regression guard.
        assert!(!DefaultsOnlyHandler.protocol_native_integrity());
    }

    /// Every format except OCI inherits `false` — "every row is its own
    /// provenance subject". A defaulted `true` would silently suppress the
    /// unsigned-at-expiry rejection `provenance_mode: required` exists to
    /// enforce, for every format at once.
    #[test]
    fn default_is_provenance_constituent_is_false() {
        let artifact = Artifact {
            id: uuid::Uuid::nil(),
            repository_id: uuid::Uuid::nil(),
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0".into()),
            path: "blobs/sha256:deadbeef".into(),
            size_bytes: 1,
            sha256_checksum: "a".repeat(64).parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: crate::entities::artifact::QuarantineStatus::Quarantined,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            deleted_at: None,
        };
        // Even a path that an OCI handler WOULD classify as a blob row is
        // `false` here: the classification is the format's to make, not
        // the path string's.
        assert!(!DefaultsOnlyHandler.is_provenance_constituent(&artifact));
    }

    #[test]
    fn default_upstream_checksum_metadata_path_returns_none() {
        // The default communicates "this format does not publish a
        // per-artifact checksum at a separate metadata path" — used by
        // OCI (uses protocol_native_integrity) and by handlers that have
        // not yet implemented pull-through.
        let coords = ArtifactCoords {
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0".into()),
            path: "pkg/1.0/pkg-1.0.tar.gz".into(),
            format: RepositoryFormat::Generic,
            metadata: serde_json::Value::Null,
        };
        assert_eq!(
            DefaultsOnlyHandler.upstream_checksum_metadata_path(&coords),
            None
        );
    }

    #[test]
    fn default_parse_upstream_checksum_returns_invariant_error() {
        // The "soft-fail" path is deliberately rejected (ADR 0006):
        // a handler that overrides `upstream_checksum_metadata_path` to
        // `Some(_)` MUST also override the parser. The default produces
        // a clear runtime failure, not silently-skipped verification.
        let coords = ArtifactCoords {
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0".into()),
            path: "pkg/1.0/pkg-1.0.tar.gz".into(),
            format: RepositoryFormat::Generic,
            metadata: serde_json::Value::Null,
        };
        let err = DefaultsOnlyHandler
            .parse_upstream_checksum(&mut std::io::Cursor::new(&[]), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Invariant(_)));
    }

    #[test]
    fn default_classify_group_member_returns_none() {
        // Default for every format without an explicit override — preserves
        // single-file artifact behaviour bit-for-bit. Regression guard:
        // changing the default to return `Some` would silently start
        // creating groups for every upload across all handlers that rely
        // on the default.
        let coords = ArtifactCoords {
            name: "x".into(),
            name_as_published: "x".into(),
            version: Some("1.0".into()),
            path: "x/1.0/x-1.0.tar.gz".into(),
            format: RepositoryFormat::Generic,
            metadata: serde_json::Value::Null,
        };
        assert!(DefaultsOnlyHandler
            .classify_group_member(&coords, &coords.path)
            .is_none());
    }

    // -------------------------------------------------------------------
    // `resolve_mutable_version` default impl
    // -------------------------------------------------------------------

    #[test]
    fn default_resolve_mutable_version_returns_none() {
        // Default for every format without an explicit override — immutable
        // formats never resolve a mutable request, and a non-mutable request
        // also yields `None` (the caller treats the requested path as already
        // concrete). Maven SNAPSHOT is the only v1 implementer. Regression
        // guard: changing the default to return `Some` would silently start
        // rewriting requested paths for every handler that inherits it.
        let r = DefaultsOnlyHandler.resolve_mutable_version(
            "com/x/x/1.0-SNAPSHOT/x-1.0-SNAPSHOT.jar",
            &["com/x/x/1.0-SNAPSHOT/x-1.0-20231201.120000-1.jar"],
        );
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn default_resolve_mutable_version_ignores_inputs() {
        // The default does not inspect requested_path or available_paths —
        // an empty set, a populated set, and a non-snapshot request all
        // yield `Ok(None)`. Pins the no-inspection contract for reviewers.
        for available in [
            &[][..],
            &["a/b/1.0/b-1.0.jar"][..],
            &["x-20231201.120000-1.jar", "x-20231201.120000-2.jar"][..],
        ] {
            let r = DefaultsOnlyHandler.resolve_mutable_version("anything", available);
            assert!(matches!(r, Ok(None)));
        }
    }

    // -------------------------------------------------------------------
    // `extract_sbom` default impl
    // -------------------------------------------------------------------

    fn sbom_test_coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0".into()),
            path: "pkg/1.0/pkg-1.0.tar.gz".into(),
            format: RepositoryFormat::Generic,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn default_extract_sbom_returns_none_for_bytes_payload() {
        // Opaque-format default: a handler that does not override
        // `extract_sbom` returns `Ok(None)` regardless of payload shape.
        // Most opaque formats (raw uploads, Helm, Conda, Hex, Pub) keep
        // this default; npm/PyPI/Cargo override per format.
        let coords = sbom_test_coords();
        let metadata = serde_json::Value::Null;
        let payload = PayloadAccess::Bytes(b"");
        let result = DefaultsOnlyHandler.extract_sbom(&coords, &metadata, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_extract_sbom_returns_none_for_read_stream_payload() {
        // Same default contract over the streaming variant. The handler
        // must not consume the stream — verified indirectly by the
        // `does_not_consume_payload_bytes` test below.
        let coords = sbom_test_coords();
        let metadata = serde_json::Value::Null;
        let stream: Box<dyn std::io::Read + Send + '_> = Box::new(&b""[..]);
        let payload = PayloadAccess::ReadStream(stream);
        let result = DefaultsOnlyHandler.extract_sbom(&coords, &metadata, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_extract_sbom_does_not_consume_payload_bytes() {
        // Documents the contract: the default impl does not read `payload`.
        // We can't directly observe "didn't read" without instrumenting
        // the byte source; passing a sentinel slice and asserting the
        // call returns `Ok(None)` without panicking is the structural
        // guard. If a future change made the default eagerly consume
        // bytes, the rest of the suite would still pass — this test
        // pins the no-consume contract for reviewers.
        let coords = sbom_test_coords();
        let metadata = serde_json::Value::Null;
        let payload = PayloadAccess::Bytes(b"sentinel");
        let result = DefaultsOnlyHandler.extract_sbom(&coords, &metadata, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_payload_sbom_declares_non_participation() {
        // `None` is the honest answer, not a placeholder: a handler that
        // does not derive its SBOM from the payload must be
        // distinguishable from one whose payload support is unwritten.
        // The scan orchestrator reads this BEFORE opening any storage
        // I/O, so a wrong `Some` here would cost a CAS read per scan for
        // every format that inherits the default.
        assert!(DefaultsOnlyHandler.payload_sbom().is_none());
    }

    #[test]
    fn sbom_resolution_arms_are_distinct() {
        // The four arms exist precisely so a caller can tell them apart;
        // an accidental collapse (e.g. deriving `PartialEq` on a
        // future single-field wrapper) would silently merge "no lockfile"
        // into "unusable lockfile" at the metric.
        assert_ne!(SbomResolution::Resolved, SbomResolution::NoLockfile);
        assert_ne!(SbomResolution::NoLockfile, SbomResolution::UnusableLockfile);
        assert_ne!(SbomResolution::UnusableLockfile, SbomResolution::Resolved);
        // `Declared` is the arm an exact-pinned declaration must NOT be
        // reported as `Resolved` under: a direct-edge read is not a
        // closure walk, whatever the versions look like.
        assert_ne!(SbomResolution::Declared, SbomResolution::Resolved);
        assert_ne!(SbomResolution::Declared, SbomResolution::NoLockfile);
        assert_ne!(SbomResolution::Declared, SbomResolution::UnusableLockfile);
    }

    #[test]
    fn payload_sbom_extraction_debug_does_not_leak_component_data() {
        // `Debug` on the extraction is logged on the degradation paths;
        // it must stay safe to print. The arms and the skip count are the
        // operator-relevant facts.
        let extraction = PayloadSbomExtraction {
            sbom: None,
            resolution: SbomResolution::NoLockfile,
            skipped_non_registry: 3,
        };
        let rendered = format!("{extraction:?}");
        assert!(rendered.contains("NoLockfile"), "{rendered}");
        assert!(rendered.contains('3'), "{rendered}");
    }

    // -------------------------------------------------------------------
    // `extract_wheel_metadata_bytes` default impl
    // -------------------------------------------------------------------

    #[test]
    fn default_extract_wheel_metadata_bytes_returns_none_for_bytes_payload() {
        // Opaque-format default: a handler that does not override
        // `extract_wheel_metadata_bytes` returns `Ok(None)` regardless
        // of payload shape. Only PyPI overrides; every
        // other handler keeps the inert default. Regression guard:
        // changing the default to a non-None value would silently
        // start producing PEP 658 ContentReference rows for every
        // format that inherits it (which is every format except PyPI).
        let coords = sbom_test_coords();
        let payload = PayloadAccess::Bytes(b"");
        let result = DefaultsOnlyHandler.extract_wheel_metadata_bytes(&coords, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_extract_wheel_metadata_bytes_returns_none_for_read_stream_payload() {
        // Same default contract over the streaming variant. The handler
        // must not consume the stream — mirrors the
        // `extract_sbom` no-consume contract documented above.
        let coords = sbom_test_coords();
        let stream: Box<dyn std::io::Read + Send + '_> = Box::new(&b""[..]);
        let payload = PayloadAccess::ReadStream(stream);
        let result = DefaultsOnlyHandler.extract_wheel_metadata_bytes(&coords, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_extract_wheel_metadata_bytes_returns_none_for_read_seek_payload() {
        // Same default contract over the seekable variant — the one the
        // production wheel callers hand over. An inheriting handler must
        // neither read nor seek it: every format except PyPI reaches
        // this default, and a default that touched the payload would
        // spend a CAS round-trip per non-wheel artifact to answer
        // `None`.
        let coords = sbom_test_coords();
        let seekable: Box<dyn crate::types::SeekableRead + Send + '_> =
            Box::new(std::io::Cursor::new(Vec::<u8>::new()));
        let payload = PayloadAccess::ReadSeek(seekable);
        let result = DefaultsOnlyHandler.extract_wheel_metadata_bytes(&coords, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn default_extract_wheel_metadata_bytes_ignores_payload_bytes() {
        // The default does not inspect `payload` — passing
        // wheel-shaped sentinel bytes (the PK ZIP magic) still yields
        // `Ok(None)`. Pins the no-inspection contract for reviewers.
        let coords = sbom_test_coords();
        // ZIP magic prefix `PK\x03\x04` followed by sentinel bytes —
        // the default impl must not interpret it.
        let payload = PayloadAccess::Bytes(b"PK\x03\x04sentinel");
        let result = DefaultsOnlyHandler.extract_wheel_metadata_bytes(&coords, payload);
        assert!(matches!(result, Ok(None)));
    }

    // -------------------------------------------------------------------
    // `extract_oci_manifest_blob_refs` default impl
    // -------------------------------------------------------------------

    #[test]
    fn default_extract_oci_manifest_blob_refs_returns_empty_vec() {
        // Opaque-format default: a handler that does not override
        // `extract_oci_manifest_blob_refs` returns `Ok(vec![])` — only
        // OCI overrides; every other format inherits the inert default.
        // Regression guard: changing the default to a non-empty value or
        // an `Err` would silently start producing (or blocking)
        // `oci-membership-edge-backfill` behaviour for non-OCI formats,
        // which never reach this method in production (the candidacy
        // query is OCI-manifest-path-shaped).
        let coords = sbom_test_coords();
        let mut reader: &[u8] = b"";
        let result = DefaultsOnlyHandler.extract_oci_manifest_blob_refs(&coords, &mut reader);
        assert!(matches!(result, Ok(refs) if refs.is_empty()));
    }

    #[test]
    fn default_extract_oci_manifest_blob_refs_ignores_content() {
        // The default does not inspect `content` — well-formed-looking
        // manifest JSON still yields `Ok(vec![])`. Pins the
        // no-inspection contract for reviewers.
        let coords = sbom_test_coords();
        let body = br#"{"config":{"digest":"sha256:aa"},"layers":[]}"#;
        let mut reader: &[u8] = body;
        let result = DefaultsOnlyHandler.extract_oci_manifest_blob_refs(&coords, &mut reader);
        assert!(matches!(result, Ok(refs) if refs.is_empty()));
    }

    // -------------------------------------------------------------------
    // `version_discovery` accessor default (VersionDiscovery capability
    // group extraction, issue #58) — replaces the former per-method
    // `extract_upstream_versions` / `upstream_metadata_path` /
    // `upstream_metadata_accept` default-impl tests. Those methods no
    // longer live on `FormatHandler` at all; `DefaultsOnlyHandler` (which
    // implements nothing beyond the three required methods) is exactly
    // the "does not participate" case the accessor exists to express.
    // -------------------------------------------------------------------

    #[test]
    fn default_version_discovery_is_none() {
        // A handler that does not implement `VersionDiscovery` inherits
        // the accessor's `None` default. The prefetch consumers
        // (prefetch_tick / prefetch_dependencies / prefetch_ingest /
        // hort-formats-upstream) early-return on `None` — exactly the
        // outcome the eight now-removed per-method defaults used to
        // produce (empty Vec / None / Validation error), but declared
        // structurally instead of by inheritance. Regression guard:
        // returning `Some` here would silently opt every non-
        // participating handler into the whole capability group.
        assert!(DefaultsOnlyHandler.version_discovery().is_none());
    }

    /// An ordering that does not override `is_prerelease` treats every
    /// version as a release: the default withholds nothing from a
    /// served-set "latest".
    #[test]
    fn version_ordering_default_is_prerelease_is_false() {
        struct NoOverrideOrdering;
        impl VersionOrdering for NoOverrideOrdering {
            fn compare(&self, a: &str, b: &str) -> std::cmp::Ordering {
                a.cmp(b)
            }
        }
        assert!(!NoOverrideOrdering.is_prerelease("1.2.3-rc.1"));
        assert_eq!(
            NoOverrideOrdering.compare("a", "b"),
            std::cmp::Ordering::Less
        );
    }

    /// A handler that does not compose inherits `None`, and with it no
    /// composition role for any row: every shape it could report resolves
    /// to `Neither`, so a filesystem finding on any of its rows decides that
    /// row. `Some` as a default would hand every format a composition it
    /// cannot assess.
    #[test]
    fn default_composite_format_is_none_and_leaves_no_role() {
        use crate::types::CompositionRole;
        assert!(DefaultsOnlyHandler.composite_format().is_none());
        for kind in ArtifactKind::ALL {
            assert_eq!(
                CompositionRole::of(&DefaultsOnlyHandler, kind),
                CompositionRole::Neither
            );
        }
    }

    #[test]
    fn default_extract_sbom_ignores_format_metadata_shape() {
        // The default returns `None` regardless of the metadata JSON
        // shape — opaque formats have no manifest, so even a non-null
        // value should be ignored. Regression guard: the per-format
        // overrides (npm/PyPI/Cargo) parse this argument; the default
        // must not start interpreting it.
        let coords = sbom_test_coords();
        let metadata = serde_json::json!({ "name": "lodash", "version": "4.17.21" });
        let payload = PayloadAccess::Bytes(b"");
        let result = DefaultsOnlyHandler.extract_sbom(&coords, &metadata, payload);
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn dependency_spec_carries_opaque_range_string() {
        // The struct is format-neutral: `range` is a plain `String`
        // and `DependencySpec` is constructible without any range
        // grammar dependency. Regression guard: adding a typed
        // `Range` enum to the struct would force every caller to
        // bind the type at the trait boundary, defeating the
        // deliberately-chosen format-neutrality.
        let spec = DependencySpec {
            name: "lodash".into(),
            range: "^4.17.0".into(),
        };
        assert_eq!(spec.name, "lodash");
        assert_eq!(spec.range, "^4.17.0");
        // Equality on the struct is value-equality.
        assert_eq!(
            spec,
            DependencySpec {
                name: "lodash".into(),
                range: "^4.17.0".into(),
            }
        );
    }
}
