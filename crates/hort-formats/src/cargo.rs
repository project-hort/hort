pub mod config;
// Cargo `IndexBuilder` impl (emits the sparse-index NDJSON document from
// a `Vec<VersionEntry>`). The matching `CargoVersionPayload` lives in
// `hort_app::use_cases::index_serve` and is re-exported through
// `index::CargoVersionPayload`. See explanation/index-construction.md.
pub mod index;
// Streaming `Cargo.lock` extraction from a `.crate` plus the pure
// per-crate resolved-dependency closure walk that turns the lockfile into
// exact-version SBOM components.
pub mod lockfile;
// Cargo sparse-index NDJSON streaming projector (see ADR 0026).
pub mod projection;

use std::io::BufRead as _;

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::format_handler::{
    read_fetched_document, ChecksumSource, DependencySpec, DownloadLeg, DownloadMetadataRequest,
    DownloadRef, DownloadResolution, FetchedMetadata, FormatHandler, MetadataHost,
    PayloadMaterialisation, PayloadSbom, PayloadSbomExtraction, SbomResolution, UrlSchemeRule,
    VersionDiscovery, VersionOrdering,
};
use hort_domain::ports::upstream_proxy::CountingReader;
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::{
    ArchiveContainer, ArtifactCoords, ArtifactKind, Ecosystem, EvidenceClass, EvidenceClasses,
    LayoutRule, PayloadAccess, PlacementRule, Sbom, SbomComponent, ShapeRule,
};

use crate::npm::NpmSemverOrdering;
use crate::publish_identity::IdentityCheck;
use crate::range_resolvers::resolve_semver_range_max;
use crate::sbom_helpers::{build_subject_component, strip_version_constraint, subject_only};

/// Cargo sparse-index version ordering. Cargo's version grammar is
/// SemVer 2.0 ([Cargo Book §SemVer compatibility][cargo-semver]) — the
/// same `MAJOR.MINOR.PATCH(-prerelease)?(+build)?` shape and the same
/// §11 precedence rules npm follows. The [`NpmSemverOrdering`]
/// implementation is therefore correct for Cargo too; this alias spells
/// the format at the call site without duplicating logic.
///
/// The implementation is general (semver §11, no
/// npm-specific quirks except the tolerated `v` / `V` prefix, which
/// Cargo upstream NDJSON `vers` keys never carry — degrades to a no-op
/// when absent); the name is npm-flavoured, so the alias makes the
/// per-format intent explicit at the call site.
///
/// [cargo-semver]: https://doc.rust-lang.org/cargo/reference/semver.html
pub type CargoSemverOrdering = NpmSemverOrdering;

/// Cargo format handler (RFC 2789 sparse registry).
///
/// Compiled-in Rust struct behind the `FormatHandler` trait boundary.
/// See explanation/format-handlers.md + ADR 0005.
pub struct CargoFormatHandler;

/// Maximum length of a cargo crate name in bytes.
///
/// Mirrors the upstream cargo grammar (`rust-lang/cargo`'s
/// `valid_package_name`): `[a-zA-Z0-9_-]{1,64}`. Values above 64 are
/// rejected at the path-parser boundary.
const CARGO_NAME_MAX: usize = 64;

/// Maximum length of a cargo version string accepted by the path
/// parser. Real semver values are well under this; the cap is a
/// belt-and-braces guard against attacker-controlled bytes flowing
/// into log lines and downstream URL composition.
const CARGO_VERSION_MAX: usize = 64;

/// Compressed-input cap for the whole stored cargo `.crate` artifact fed to
/// [`CargoFormatHandler::extract_dependency_specs`].
///
/// The cascade caller reads the artifact from CAS under a 32 MiB
/// **compressed** bound (`prefetch_dependencies::read_artifact_bytes`) before
/// handing it here, so this cap is set to that same 32 MiB to admit every
/// artifact the cascade can present while still bounding the buffer if a
/// future caller streams an unbounded reader in. It is a *compressed* cap (a
/// plausibility/storage bound, large — feedback_cap_taxonomy_streaming_vs_buffered);
/// the decompressed-output / compression-ratio / entry-count bomb guards live
/// in [`crate::archive_bounds::read_tar_gz_entry`], not here.
/// Deliberately mirrors npm's `NPM_TARBALL_MAX_BYTES`.
const CARGO_CRATE_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Parser-input sanity cap for a single `Cargo.toml` manifest EXTRACTED
/// from a `.crate` (the body [`parse_cargo_toml_runtime_dependencies`]
/// parses — NOT the `.crate`, NOT the sparse-index page). A memory-safety
/// bound generous over real manifests (typically < 16 KiB) but tight enough
/// to reject a pathological manifest. The Cargo publish JSON segment has a
/// separate parse-input limit in `hort-http-core::limits`; it does not bound
/// this extracted manifest. The archive-level decompression-bomb guard is
/// `archive_bounds`' job, not this cap.
const CARGO_MANIFEST_MAX_BYTES: usize = 1024 * 1024;

/// Parser-input sanity cap for the sparse-registry index `config.json`
/// (`CargoFormatHandler::compose_download_url_from_config` reads it). The
/// document is a tiny fixed object (`{"dl":…,"api":…}`, typically < 256 B);
/// 64 KiB is generous defence-in-depth above the fetch-time storage
/// backstop while tight enough to reject a pathological body without an
/// unbounded read. Far below `CARGO_MANIFEST_MAX_BYTES` — `config.json` is
/// structurally smaller than a manifest.
const CARGO_CONFIG_MAX_BYTES: usize = 64 * 1024;

/// The sparse-registry index configuration document, relative to the index
/// host. Its `dl` field is the authoritative download-URL template
/// (<https://doc.rust-lang.org/cargo/reference/registry-index.html#index-configuration>),
/// so the download leg asks for it beside the version's index entry.
const CARGO_INDEX_CONFIG_PATH: &str = "/config.json";

/// Validate that `name` is a legal cargo crate name per the upstream
/// grammar (`[a-zA-Z0-9_-]{1,64}`).
///
/// Returns [`DomainError::Validation`] tagged with the structured
/// field name `cargo.name`. Error messages **never** include the
/// rejected input (it can be megabytes of attacker-controlled bytes
/// — log-pollution risk).
///
/// Visibility: `pub` so the cargo HTTP adapter (`hort-http-cargo`) can
/// reuse the same validator on the publish path before any storage
/// write. The download path (`parse_download_path`) was the original call
/// site; the publish path now shares it so the rejection grammar is
/// single-sourced.
pub fn validate_cargo_name(name: &str) -> DomainResult<()> {
    if name.is_empty() {
        return Err(DomainError::Validation(
            "cargo.name: empty crate name is not permitted".to_string(),
        ));
    }
    if name.len() > CARGO_NAME_MAX {
        return Err(DomainError::Validation(format!(
            "cargo.name: exceeds {CARGO_NAME_MAX}-byte cap"
        )));
    }
    for b in name.as_bytes() {
        let ok = b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-';
        if !ok {
            return Err(DomainError::Validation(
                "cargo.name: contains a byte outside [a-zA-Z0-9_-]".to_string(),
            ));
        }
    }
    Ok(())
}

/// crates.io registration-uniqueness key: lowercase AND fold `-`/`_` to a
/// single canonical separator (`-`). Spec 075.
///
/// DISTINCT from [`CargoFormatHandler::normalize_name`] (lowercase only,
/// separators PRESERVED — the index *lookup* key). This is used ONLY to
/// detect registration collisions at publish time:
///
/// ```text
///   normalize_name("Foo_Bar") = "foo_bar"   (lookup / storage / path)
///   cargo_collision_key("Foo_Bar") = "foo-bar"   (registration uniqueness)
/// ```
///
/// The canonical separator is `-` (not `_`), matching PEP 503's hyphen
/// canonical so the two formats' folds read consistently; the direction is
/// internal — it never reaches an upstream URL or the served index, only
/// the publish-time collision probe.
#[must_use]
pub fn cargo_collision_key(name: &str) -> String {
    name.to_lowercase().replace('_', "-")
}

/// Validate that `version` matches a semver-ish allowlist:
/// `[0-9]+(\.[0-9]+){0,2}(-[a-zA-Z0-9.]+)?(\+[a-zA-Z0-9.]+)?`.
///
/// The check is intentionally permissive enough to accept the shapes
/// cargo emits in the wild (`1.2.3`, `1.2.3-rc.1`, `1.2.3+sha.abc`)
/// while rejecting anything carrying path separators, control bytes,
/// or wildcards. Returns [`DomainError::Validation`] tagged with
/// `cargo.version`.
///
/// Prerelease and build-metadata identifiers follow SemVer §9/§10:
/// ASCII alphanumerics, `.`, and `-`. crates.io ships hyphenated build
/// metadata (e.g. `0.11.1+wasi-snapshot-preview1`), so the hyphen is
/// load-bearing for pull-through of real crates.
///
/// Visibility: `pub` so the cargo HTTP adapter (`hort-http-cargo`) can
/// reuse the same validator on the publish path before any storage write.
pub fn validate_cargo_version(version: &str) -> DomainResult<()> {
    if version.is_empty() {
        return Err(DomainError::Validation(
            "cargo.version: empty version is not permitted".to_string(),
        ));
    }
    if version.len() > CARGO_VERSION_MAX {
        return Err(DomainError::Validation(format!(
            "cargo.version: exceeds {CARGO_VERSION_MAX}-byte cap"
        )));
    }

    // Split on optional `+<build>` suffix first.
    let (core_and_pre, build) = match version.split_once('+') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (version, None),
    };
    // Split the remainder on optional `-<prerelease>` suffix.
    let (core, prerelease) = match core_and_pre.split_once('-') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (core_and_pre, None),
    };

    // Core must be 1..=3 dot-separated numeric components, each
    // non-empty and digit-only.
    if core.is_empty() {
        return Err(DomainError::Validation(
            "cargo.version: core component is empty".to_string(),
        ));
    }
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(DomainError::Validation(
            "cargo.version: core must be MAJOR[.MINOR[.PATCH]]".to_string(),
        ));
    }
    for p in &parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::Validation(
                "cargo.version: core components must be numeric".to_string(),
            ));
        }
    }

    // Prerelease and build, when present, are non-empty and limited to
    // the SemVer §9/§10 identifier charset [a-zA-Z0-9.-].
    for (label, suffix) in [("prerelease", prerelease), ("build", build)] {
        if let Some(s) = suffix {
            if s.is_empty() {
                return Err(DomainError::Validation(format!(
                    "cargo.version: {label} segment is empty"
                )));
            }
            if !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Err(DomainError::Validation(format!(
                    "cargo.version: {label} segment contains a byte outside [a-zA-Z0-9.-]"
                )));
            }
        }
    }

    Ok(())
}

/// The one definition of "is this sparse-index `cksum` a checksum hort can
/// verify a download against".
///
/// Lower-cases first — the download leg has always accepted an upper-case
/// hex digest — and then hands the shape verdict to
/// [`UpstreamPublishedChecksum::new`], the workspace's single SHA-256
/// length-and-charset rule. A `cksum` the upstream line omitted arrives here
/// as [`CargoVersionLine`](crate::cargo::projection::CargoVersionLine)'s
/// empty-string default and fails that length check, so no caller needs a
/// blankness test of its own.
///
/// Two consumers share it on purpose, one per direction of the same
/// guarantee: `parse_upstream_checksum` below refuses a **download** whose
/// upstream checksum this rejects (ADR 0006), and the cargo proxy index
/// source's serve mapping withholds the **advertisement** of that same
/// version (ADR 0062 — hort advertises nothing it will not serve). Re-typing
/// the rule on either side is how the two come to disagree, and the
/// disagreement is silent: the served index resolves a client onto a version
/// whose bytes the download leg will never hand back.
pub fn parse_index_cksum(cksum: &str) -> DomainResult<UpstreamPublishedChecksum> {
    UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, cksum.to_lowercase())
}

impl FormatHandler for CargoFormatHandler {
    fn format_key(&self) -> &str {
        "cargo"
    }

    /// cargo publishes exactly one payload shape: the gzip-tar `.crate`
    /// file. Anything else under a cargo repository is index or API
    /// metadata rather than an artifact row with scannable bytes.
    ///
    /// A `.crate` for a library carries `Cargo.toml` (dependency
    /// *requirements*) and no `Cargo.lock`, so a scanner reading the
    /// extracted tree finds licence and package identity but no resolved
    /// versions to match advisories against. Binary crates published with
    /// a lockfile are the exception, and there the scanner reads it.
    fn scan_kind(&self, artifact: &hort_domain::entities::artifact::Artifact) -> ArtifactKind {
        if artifact.path.to_ascii_lowercase().ends_with(".crate") {
            ArtifactKind::CargoCrate
        } else {
            ArtifactKind::Other
        }
    }

    /// A `.crate` is a **source** distribution: it carries the crate's
    /// own sources plus, for a binary crate, the maintainer's
    /// `Cargo.lock` — and none of the code that lockfile pins. The
    /// `PayloadSbom` walk below turns those pins into components, so the
    /// BOM names versions the artifact does not ship and a consumer's
    /// build does not resolve (only the top-level package's lock decides
    /// what is built). A finding against one of them is information
    /// about the dependency, not evidence about this crate.
    fn payload_contains_components(&self) -> bool {
        false
    }

    /// Parse `api/v1/crates/{name}/{version}/download` into coordinates.
    ///
    /// The stored path uses the normalized (lowercased) crate name for
    /// consistent matching via `find_by_path`.
    fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords> {
        let path = path.strip_prefix('/').unwrap_or(path);

        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != 6
            || parts[0] != "api"
            || parts[1] != "v1"
            || parts[2] != "crates"
            || parts[5] != "download"
            || parts[3].is_empty()
            || parts[4].is_empty()
        {
            return Err(DomainError::Validation(format!(
                "invalid Cargo download path: expected api/v1/crates/{{name}}/{{version}}/download, got: {path}"
            )));
        }

        let raw_name = parts[3];
        let version = parts[4];

        // Strict path-component validation BEFORE any further use. The
        // cargo grammar forbids `..`, control bytes, and >64-byte names;
        // the version allowlist forbids wildcards and path separators.
        // Both validators emit structured `cargo.<field>` error messages
        // without echoing the rejected input.
        validate_cargo_name(raw_name)?;
        validate_cargo_version(version)?;

        let name = self.normalize_name(raw_name);

        // The read path uses the SSOT constructor so it can never diverge
        // from the write-sites. `build` re-normalizes (same lowercase result),
        // so passing `raw_name` is equivalent to passing the already-normalized
        // `name`. cargo derives the filename from name+version, so `filename = None`.
        let path = self.build_artifact_logical_path(raw_name, version, None)?;

        Ok(ArtifactCoords {
            name,
            name_as_published: raw_name.to_string(),
            version: Some(version.to_string()),
            path,
            format: RepositoryFormat::Cargo,
            metadata: serde_json::Value::Null,
        })
    }

    /// The single logical-projection-path constructor for cargo.
    /// `crates/{n}/{version}/{n}-{version}.crate` with
    /// `n = normalize_name(name)` (lowercase, separators preserved per the
    /// registry-index spec). `filename` is ignored — cargo derives the
    /// canonical `.crate` filename from name+version.
    fn build_artifact_logical_path(
        &self,
        name: &str,
        version: &str,
        filename: Option<&str>,
    ) -> DomainResult<String> {
        let _ = filename;
        let n = self.normalize_name(name);
        Ok(format!("crates/{n}/{version}/{n}-{version}.crate"))
    }

    /// Lowercase the crate name. Cargo is effectively case-insensitive
    /// (crates.io reserves all case variants at registration), and the
    /// index path MUST use the lowercased form per RFC 2789.
    fn normalize_name(&self, name: &str) -> String {
        name.to_lowercase()
    }

    /// Cargo's registration-uniqueness key. crates.io forbids
    /// publishing a crate whose name collides under case AND `-`/`_`
    /// folding (`error-def` ≡ `error_def`), even though the index *lookup*
    /// path (`normalize_name`) preserves separators. So the collision key
    /// folds BOTH — distinct from `normalize_name`, which folds case only.
    fn collision_key(&self, name: &str) -> Option<String> {
        Some(cargo_collision_key(name))
    }

    /// Cap serialised upload-payload metadata at 8 MiB after projection.
    /// `IngestUseCase::effective_metadata_cap` uses this as the fallback for
    /// `payload_metadata` on Cargo upstream-pull ingest paths; its current
    /// `{source, upstream_url}` payload is small. Removing the override would
    /// select the trait's 64 KiB default for that output instead.
    ///
    /// The streamed upstream body has a separate 64 MiB plausibility cap in
    /// `stream_helpers`. Cargo publish JSON has its own 1 MiB parse-input
    /// limit in `hort-http-core::limits`; neither is this output cap.
    fn metadata_expected_max_bytes(&self) -> usize {
        8 * 1024 * 1024
    }

    /// Return the sparse-index path for `coords.name` so the upstream
    /// adapter knows where to fetch the NDJSON index file.
    ///
    /// Path is absolute (prefixed `/`) as required by
    /// `FormatHandler::upstream_checksum_metadata_path` callers.
    fn upstream_checksum_metadata_path(&self, coords: &ArtifactCoords) -> Option<String> {
        Some(format!("/{}", index_path_for(&coords.name)))
    }

    /// `cargo_index_proj:{mapping_id}:{index_path}` where the path is the
    /// RFC 2789 sparse-index path (lowercased, sharded); `hort-http-cargo`
    /// writes the row. The per-mapping `cargo_index_config:` row is not
    /// this key.
    ///
    /// `None` for an empty name: [`index_path_for`] panics on one, and an
    /// evictor called from a post-commit hook must not. No crate has an
    /// empty name, so there is no row to address.
    fn upstream_index_projection_key(
        &self,
        mapping_id: uuid::Uuid,
        package_raw_name: &str,
    ) -> Option<String> {
        if package_raw_name.is_empty() {
            return None;
        }
        Some(format!(
            "cargo_index_proj:{mapping_id}:{}",
            index_path_for(package_raw_name)
        ))
    }

    /// Parse the NDJSON body returned from the sparse index, find the line
    /// whose `vers` matches `coords.version`, and return the `cksum` value
    /// as an [`UpstreamPublishedChecksum`] with SHA-256.
    ///
    /// Each non-empty line must be a valid JSON object. The first matching
    /// line wins; all other fields are ignored.
    ///
    /// **Streaming.** `body` is a streaming reader over the sparse-index
    /// NDJSON. The walk is line-by-line via [`std::io::BufRead`] — one
    /// NDJSON line in memory at a time, never the whole page — preserving
    /// the error taxonomy byte-identically (requires-a-version,
    /// not-valid-NDJSON, no-entry-for-version, has-no-cksum, input-size
    /// cap, and the skip-line-without-`vers` policy). The shared
    /// [`CargoSparseIndexProjector`](crate::cargo::projection::CargoSparseIndexProjector)
    /// is NOT used here: it is fail-closed on a missing-`vers` line, but
    /// this method's contract is to SKIP such lines, so the streaming line
    /// walk reproduces the exact behaviour.
    fn parse_upstream_checksum(
        &self,
        body: &mut dyn std::io::Read,
        coords: &ArtifactCoords,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        let version = coords.version.as_deref().ok_or_else(|| {
            DomainError::Validation(
                "upstream Cargo index parser requires a version in coords".to_string(),
            )
        })?;

        // Streaming plausibility size cap — defence in depth above the
        // fetch-time streaming cap. Because this method STREAMS the body
        // line-by-line, the ceiling is the plausibility / storage bound
        // (`STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES`, aligned with
        // `HORT_UPSTREAM_METADATA_CACHE_MAX_SIZE`), NOT a small in-memory
        // ceiling. The retired byte-slice impl checked `body.len() > max`
        // BEFORE parsing, so an over-cap body was always rejected regardless
        // of where the matching line sat. To preserve that, the walk reads
        // the WHOLE body (counted, one NDJSON line in memory at a time —
        // never the whole page), then applies the cap on the true total
        // before returning the captured first-match. Diagnostic names cap
        // and observed length but never echoes the body bytes.
        let max = crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES;
        let mut reader = std::io::BufReader::new(CountingReader::new(body));
        let counter = {
            // Recover the shared counter from the BufReader's inner.
            reader.get_ref().counter()
        };

        let mut matched: Option<DomainResult<UpstreamPublishedChecksum>> = None;
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| DomainError::Validation(format!("cargo index read error: {e}")))?;
            if n == 0 {
                break;
            }
            // Skip empty / whitespace-only lines.
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_slice(&line).map_err(|e| {
                DomainError::Validation(format!(
                    "upstream Cargo index body is not valid NDJSON: {e}"
                ))
            })?;
            let Some(vers) = entry.get("vers").and_then(|v| v.as_str()) else {
                continue;
            };
            if vers != version || matched.is_some() {
                continue;
            }
            // First matching line — extract cksum (captured; the loop
            // continues to EOF so the size cap sees the full body).
            matched = Some(match entry.get("cksum").and_then(|v| v.as_str()) {
                Some(cksum) => parse_index_cksum(cksum),
                None => Err(DomainError::Validation(format!(
                    "upstream Cargo index entry for {}@{} has no cksum",
                    coords.name, version
                ))),
            });
        }

        let total = counter.load(std::sync::atomic::Ordering::Relaxed);
        if total > max as u64 {
            return Err(DomainError::Validation(format!(
                "upstream cargo metadata body is {total} bytes; streaming plausibility max is {max}"
            )));
        }

        matched.unwrap_or_else(|| {
            Err(DomainError::Validation(format!(
                "upstream Cargo index has no entry for {}@{}",
                coords.name, version
            )))
        })
    }

    /// `Some(self)` — cargo implements [`VersionDiscovery`]. See that impl
    /// block below for which members it participates in.
    fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
        Some(self)
    }

    /// `Some(self)` — cargo implements [`PayloadSbom`]. A published
    /// `.crate` embeds its own `Cargo.lock`, so the scan path can name
    /// every dependency at the exact version that was built instead of
    /// at the declared range's floor. See the impl block below.
    fn payload_sbom(&self) -> Option<&dyn PayloadSbom> {
        Some(self)
    }

    /// `Some(self)` — the `.crate` file has a layout a content scanner
    /// reads; see the [`PayloadMaterialisation`] impl below.
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        Some(self)
    }

    /// Extract a deterministic SBOM from the cargo metadata the handler
    /// captured at ingest. Pure function — does not read `payload`.
    ///
    /// **Declared ranges, not resolved versions.** The components this
    /// produces carry the *floor* of each declared range (`serde = "1"`
    /// becomes version `1`), which is the right answer for the callers
    /// that have only metadata to work with — the index/publish paths —
    /// and the wrong one for a vulnerability verdict. The scan path does
    /// not use this method: it goes through
    /// [`PayloadSbom::extract_sbom_from_payload`] below, which reads the
    /// artifact's embedded lockfile.
    ///
    /// Recognises both shapes:
    /// - **Registry-index / publish-body shape:** the JSON object with a
    ///   top-level `deps: [{name, req, optional, ...}]` array. This is
    ///   what `parse_publish_body` produces and what the sparse index
    ///   stores per version.
    /// - **Cargo.toml-as-JSON shape:** an object with `dependencies`,
    ///   `dev-dependencies`, and `build-dependencies` tables (each an
    ///   object mapping crate name → `string` or `{version, ...}`).
    ///
    /// PURL form is `pkg:cargo/{name}@{version}` (cargo names are
    /// case-insensitive lowercase ASCII, no escaping needed). Licenses
    /// come from `package.license` (string SPDX expression). The
    /// `license-file` form is intentionally ignored — it points to a
    /// path on disk, not an SPDX identifier.
    ///
    /// `direct_dependency`:
    /// - Index-shape: `true` unless `optional=true`.
    /// - Cargo.toml-shape: `true` for `dependencies`, `false` for
    ///   `dev-dependencies` and `build-dependencies`.
    ///
    /// See explanation/scanning-pipeline.md for the SBOM extraction design.
    fn extract_sbom(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        let licenses = extract_cargo_license_list(format_metadata);

        // Build the subject from coords so the crate itself appears in
        // the BOM — required for osv-scanner to detect vulnerabilities
        // on the crate (not just its declared deps).
        let subject = build_subject_component(
            coords,
            Ecosystem::Cargo,
            "pkg:cargo/",
            &coords.name,
            licenses.clone(),
        );

        let mut components = Vec::new();

        // Registry-index / publish-body shape.
        if let Some(deps) = format_metadata.get("deps").and_then(|v| v.as_array()) {
            for dep in deps {
                let Some(name) = dep.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let version = dep
                    .get("req")
                    .and_then(|v| v.as_str())
                    .map(strip_version_constraint)
                    .filter(|v| !v.is_empty());
                let purl = match version.as_deref() {
                    Some(v) => format!("pkg:cargo/{name}@{v}"),
                    None => format!("pkg:cargo/{name}"),
                };
                let optional = dep
                    .get("optional")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                components.push(SbomComponent {
                    purl,
                    name: name.to_string(),
                    version,
                    ecosystem: Ecosystem::Cargo,
                    licenses: licenses.clone(),
                    direct_dependency: !optional,
                });
            }
            return Ok(Some(Sbom {
                subject: Some(subject),
                components,
            }));
        }

        // Cargo.toml-shape fallback (top-level dependency tables).
        let sections: &[(&str, bool)] = &[
            ("dependencies", true),
            ("dev-dependencies", false),
            ("build-dependencies", false),
        ];
        for (section, direct) in sections {
            let Some(table) = format_metadata.get(*section).and_then(|v| v.as_object()) else {
                continue;
            };
            for (name, value) in table {
                let version = cargo_toml_version_from_value(value);
                let purl = match version.as_deref() {
                    Some(v) => format!("pkg:cargo/{name}@{v}"),
                    None => format!("pkg:cargo/{name}"),
                };
                components.push(SbomComponent {
                    purl,
                    name: name.clone(),
                    version,
                    ecosystem: Ecosystem::Cargo,
                    licenses: licenses.clone(),
                    direct_dependency: *direct,
                });
            }
        }

        Ok(Some(Sbom {
            subject: Some(subject),
            components,
        }))
    }
}

/// How a cargo row's bytes are laid out for a content scanner, over the
/// shapes [`FormatHandler::scan_kind`] above gives those rows.
impl PayloadMaterialisation for CargoFormatHandler {
    /// **The `.crate` file** is a gzip tar, unpacked as it is named — its
    /// `<name>-<version>/` root kept, because nothing installs a crate
    /// anywhere: cargo builds it from source. What a scanner reads out of
    /// it is `Cargo.toml` and, for a binary crate, the maintainer's
    /// `Cargo.lock` — the **declaration** of what a build resolves, not
    /// an installed set — so its evidence is
    /// [`EvidenceClass::Declaration`]. Anything else a cargo repository
    /// stores is index or API metadata, which has no layout.
    ///
    /// Exhaustive with no wildcard arm. A layout answered `None` by
    /// default is a row no scanner reads, and the abstention that follows
    /// does not hold it — so a new shape has to say here, where its format
    /// decides, whether it has one.
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
        match kind {
            ArtifactKind::CargoCrate => Some(LayoutRule::new(
                ShapeRule::Tree {
                    container: ArchiveContainer::GzipTar,
                    placement: PlacementRule::AtRoot,
                },
                EvidenceClasses::only(EvidenceClass::Declaration),
            )),
            ArtifactKind::MavenJar
            | ArtifactKind::MavenPom
            | ArtifactKind::NpmTarball
            | ArtifactKind::PyWheel
            | ArtifactKind::PySdist
            | ArtifactKind::OciBlob
            | ArtifactKind::OciManifest
            | ArtifactKind::Other => None,
        }
    }
}

/// cargo's [`PayloadSbom`] participation — the SBOM the **scan** path
/// uses.
///
/// A published `.crate` embeds a `Cargo.lock` recording the exact
/// version cargo resolved every dependency to. Walking the published
/// crate's closure in that file yields components a vulnerability
/// scanner can match honestly; the declared-range components
/// [`FormatHandler::extract_sbom`] produces cannot be matched honestly at
/// all, because a range floor is not a version anything was ever built
/// with.
///
/// **Three outcomes, three postures.** The lockfile is either usable, or
/// absent, or present-and-broken, and the extraction never conflates
/// them:
///
/// | Payload | Components | [`SbomResolution`] |
/// |---|---|---|
/// | lockfile walks cleanly | resolved, exact versions | `Resolved` |
/// | no lockfile in the archive | none — subject only | `NoLockfile` |
/// | lockfile unreadable/inconsistent, or the archive is | none — subject only | `UnusableLockfile` |
///
/// **The absent-lockfile arm is subject-only, never declared-deps.**
/// Falling back to the range-floor component list would put components
/// into a BOM that feed a release verdict while naming versions nothing
/// was built with — the false-positive source this whole path exists to
/// remove. A subject-only BOM still scans the crate itself, which is the
/// honest floor when its dependency resolve is unknown.
///
/// **Every failure is soft.** No arm returns `Err`: a corrupt or hostile
/// archive degrades to subject-only with `UnusableLockfile` and a
/// `warn`, because SBOM enrichment is not release authority and a
/// publisher-controlled byte sequence must not be able to abort a scan.
impl PayloadSbom for CargoFormatHandler {
    fn extract_sbom_from_payload(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<PayloadSbomExtraction> {
        let licenses = extract_cargo_license_list(format_metadata);
        let subject = build_subject_component(
            coords,
            Ecosystem::Cargo,
            "pkg:cargo/",
            &coords.name,
            licenses,
        );

        // The lockfile walk starts at the published crate's own
        // `[[package]]` node, which is identified by name AND exact
        // version. Without a version there is no way to pick the right
        // node, so a lockfile that is present is still unusable *to us* —
        // reported as such rather than silently walking the wrong resolve.
        let Some(version) = coords.version.clone() else {
            tracing::warn!(
                crate_name = %coords.name,
                "cargo SBOM: coords carry no version; cannot anchor the lockfile resolve root",
            );
            return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
        };

        let mut stream;
        let mut slice;
        let mut seekable;
        let content: &mut dyn std::io::Read = match payload {
            PayloadAccess::Bytes(b) => {
                slice = b;
                &mut slice
            }
            PayloadAccess::ReadStream(r) => {
                stream = r;
                &mut stream
            }
            // A `.crate` is a gzip stream read front-to-back, so the
            // seek this variant offers buys nothing here — it is read
            // as the plain stream it also is.
            PayloadAccess::ReadSeek(r) => {
                seekable = r;
                &mut seekable
            }
        };

        let lockfile_bytes = match lockfile::extract_lockfile_bytes(content) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(subject_only(subject, SbomResolution::NoLockfile)),
            Err(e) => {
                tracing::warn!(
                    crate_name = %coords.name,
                    version = %version,
                    error = %e,
                    "cargo SBOM: lockfile extraction failed; falling back to a subject-only BOM",
                );
                return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
            }
        };

        let parsed = match lockfile::CargoLockfile::parse(&lockfile_bytes) {
            Ok(parsed) => parsed,
            Err(e) => {
                tracing::warn!(
                    crate_name = %coords.name,
                    version = %version,
                    error = %e,
                    "cargo SBOM: embedded Cargo.lock is unparseable; falling back to a subject-only BOM",
                );
                return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
            }
        };

        // Lockfile edges carry no dependency kind, so the root's dev-only
        // subtree is indistinguishable from the rest inside the file. The
        // stored registry-index metadata does carry `kind`, and
        // `non_dev_first_hop` projects it into the set of first-hop names
        // worth walking. `None` (no index metadata stored) keeps the
        // unfiltered over-approximation — wider than the truth, never
        // narrower.
        let first_hop = lockfile::non_dev_first_hop(format_metadata);
        let closure = match parsed.resolve_closure(&coords.name, &version, first_hop.as_ref()) {
            Ok(closure) => closure,
            Err(e) => {
                tracing::warn!(
                    crate_name = %coords.name,
                    version = %version,
                    error = %e,
                    "cargo SBOM: embedded Cargo.lock is not a self-consistent resolve; \
                     falling back to a subject-only BOM",
                );
                return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
            }
        };

        let components = closure
            .components
            .into_iter()
            .map(|resolved| SbomComponent {
                purl: format!("pkg:cargo/{}@{}", resolved.name, resolved.version),
                // A first-hop edge the published crate declares itself is
                // direct; everything the walk reached through another
                // package is not. Without index metadata there is no
                // declaration to compare against and nothing is claimed.
                direct_dependency: first_hop
                    .as_ref()
                    .is_some_and(|declared| declared.contains(&resolved.name)),
                name: resolved.name,
                version: Some(resolved.version),
                ecosystem: Ecosystem::Cargo,
                // Deliberately empty: the lockfile records no license, and
                // the subject's own SPDX expression describes the
                // published crate, not the third-party code it resolves.
                // Copying it onto every dependency would assert a licence
                // fact nothing in the payload supports.
                licenses: Vec::new(),
            })
            .collect();

        Ok(PayloadSbomExtraction {
            sbom: Some(Sbom {
                subject: Some(subject),
                components,
            }),
            resolution: SbomResolution::Resolved,
            skipped_non_registry: closure.skipped_non_registry,
        })
    }
}

/// Why cargo's download reference is not governed by the https rule.
///
/// The index `config.json` `dl` field admits `http://` on purpose: cargo
/// plaintext is the operator-tracked `insecure_upstream_url` opt-in, and
/// promoting it to https-only would be a new operator contract. Every other
/// scheme is still refused, by the http(s) floor in
/// `CargoFormatHandler::compose_download_url_from_config`.
pub const CARGO_DL_SCHEME_REASON: &str =
    "cargo's index `dl` field admits http:// as the operator-tracked insecure_upstream_url \
     opt-in; the handler's own http(s) floor refuses every other scheme";

/// cargo's [`VersionDiscovery`] participation. `upstream_metadata_accept`
/// is the one inert member — the sparse index has no content negotiation,
/// so it returns the empty list the `FormatHandler` trait-level default
/// used to supply before the VersionDiscovery extraction. The download leg
/// composes its URL from the index `config.json` (`dl` field) rather than
/// from the upstream metadata body.
impl VersionDiscovery for CargoFormatHandler {
    /// [`CargoSemverOrdering`] — semver §11, the same rules npm orders by.
    fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
        const ORDERING: CargoSemverOrdering = NpmSemverOrdering;
        &ORDERING
    }

    /// Extract the upstream-published version-string set from a cargo
    /// sparse-index NDJSON body.
    ///
    /// One non-blank line per published version; each line is a JSON
    /// object with a `vers` field. Same shape as the hot-path trigger
    /// reader in `crates/hort-http-cargo/src/index_cache.rs::parse_upstream_versions`
    /// (lifted verbatim) so the cron-tier and serve-site readers
    /// stay in lock-step. Lines that fail to parse / lack `vers` are
    /// skipped per the hot-path policy (a single malformed line on
    /// `crates.io` must not starve the rest of the catalog).
    ///
    /// Bounded by the streaming plausibility ceiling
    /// ([`STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES`](crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES)
    /// = 64 MiB) — this method STREAMS the body line-by-line, so per the
    /// cap taxonomy its ceiling is the plausibility / storage bound
    /// (aligned with the `HORT_UPSTREAM_METADATA_CACHE_MAX_SIZE` fetch
    /// backstop), NOT a small in-memory ceiling. Bodies above that are
    /// rejected as `Validation`.
    ///
    /// **Streaming.** `body` is a streaming reader over the NDJSON page;
    /// the walk is line-by-line via [`std::io::BufRead`] (one line in
    /// memory at a time, never the whole page) and SKIPS lines that fail
    /// to parse or lack `vers`. The size cap is enforced mid-stream. The
    /// fail-closed shared projector is not used (it would reject a
    /// missing-`vers` line that this method skips).
    fn extract_upstream_versions(&self, body: &mut dyn std::io::Read) -> DomainResult<Vec<String>> {
        let max = crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES;
        let mut reader = std::io::BufReader::new(CountingReader::new(body));
        let counter = reader.get_ref().counter();
        let mut out: Vec<String> = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| DomainError::Validation(format!("cargo index read error: {e}")))?;
            if n == 0 {
                break;
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if let Some(v) = serde_json::from_slice::<serde_json::Value>(&line)
                .ok()
                .and_then(|v| v.get("vers").and_then(|x| x.as_str()).map(str::to_string))
            {
                out.push(v);
            }
        }
        let total = counter.load(std::sync::atomic::Ordering::Relaxed);
        if total > max as u64 {
            return Err(DomainError::Validation(format!(
                "cargo upstream metadata body is {total} bytes; streaming plausibility max is {max}"
            )));
        }
        Ok(out)
    }

    /// Cargo sparse-index path — version-agnostic. Coincides with the
    /// per-crate checksum-metadata path
    /// ([`FormatHandler::upstream_checksum_metadata_path`])
    /// because the sparse-index entry is one NDJSON document carrying
    /// every version + its `cksum`. The path layout (1-char, 2-char,
    /// 3-char prefix buckets) is encoded in [`index_path_for`].
    fn upstream_metadata_path(&self, package: &str) -> Option<String> {
        Some(format!("/{}", index_path_for(package)))
    }

    /// cargo has no content-negotiation — the upstream's default
    /// representation is fine. Same inert value the `FormatHandler`
    /// trait-level default used to supply.
    fn upstream_metadata_accept(&self) -> Vec<String> {
        Vec::new()
    }

    /// The `.crate` tarball, which for cargo IS the dependency document:
    /// [`extract_dependency_specs`](VersionDiscovery::extract_dependency_specs)
    /// opens it and reads the top-level `Cargo.toml` out of it, so the
    /// artifact a client pulls and the manifest a cascade reads are the
    /// same bytes.
    ///
    /// A cargo repository stores nothing else as an artifact row — the
    /// sparse index is served from upstream metadata and a cached index
    /// page is not an artifact — so the suffix is the whole test. The
    /// same signal [`CargoFormatHandler::scan_kind`] reads, answered
    /// independently because the two decisions are independent: that one
    /// picks a scanner's analyzer, this one decides whether there is a
    /// manifest to walk.
    fn path_carries_dependency_specs(&self, path: &str) -> bool {
        path.to_ascii_lowercase().ends_with(".crate")
    }

    /// Extract the *declared runtime* dependency specs from the **stored
    /// cargo `.crate` artifact stream**.
    ///
    /// **Input is the gzip-tar `.crate` artifact, NOT a sparse-index entry.**
    /// The transitive prefetch cascade hands this method the raw stored
    /// artifact it read from CAS (`read_artifact_bytes`), which for cargo is
    /// the `.crate` — a gzip-tarball with a single top-level
    /// `{name}-{version}/` directory containing `Cargo.toml`. The declared
    /// runtime dependencies live in that `Cargo.toml`'s `[dependencies]`
    /// table, so this method locates and reads that entry, then parses it.
    ///
    /// **The sparse-index NDJSON parser is unchanged and still in use.**
    /// [`extract_upstream_versions`](Self::extract_upstream_versions) and
    /// [`FormatHandler::parse_upstream_checksum`] legitimately
    /// read the sparse index (that is what the registry serves them); only
    /// THIS method switched to `Cargo.toml`. The two paths read different
    /// bytes for different purposes and do not share a parser.
    ///
    /// **Runtime classes only.** The extracted manifest is parsed by
    /// [`parse_cargo_toml_runtime_dependencies`], which reads ONLY the
    /// `[dependencies]` table. `[dev-dependencies]` (test-only) and
    /// `[build-dependencies]` (`build.rs`-only) are intentionally dropped.
    /// **`[target.*.dependencies]` are out of scope for v1** (best-effort,
    /// consistent with cascade warming — a platform-gated dep is not on the
    /// universal run path); this limitation is explicit, not silent.
    ///
    /// **Renamed deps.** `foo = { package = "bar", version = "1" }`
    /// declares a dep on crate `bar`; the parser uses the `package` value as
    /// the spec name, never the TOML key (see
    /// [`parse_cargo_toml_runtime_dependencies`]).
    ///
    /// **Archive bounds.** Extraction routes through the audited
    /// [`crate::archive_bounds::read_tar_gz_entry`]: the gzip decompressor is
    /// wrapped in a `BoundedReader` (compression-ratio + cumulative-output
    /// cap), entry count is bounded, and nested archives are rejected. The cap
    /// is *cumulative* across the sequential tar scan, so `Cargo.toml`
    /// MUST be an early entry — which every real `.crate` satisfies (cargo
    /// writes the manifest near the front).
    ///
    /// **Caps.** The compressed `.crate` stream is read into a capped buffer
    /// bounded by [`CARGO_CRATE_MAX_BYTES`] (32 MiB compressed, matching the
    /// cascade's own artifact bound); the *extracted* `Cargo.toml` entry is
    /// then bounded by [`CARGO_MANIFEST_MAX_BYTES`] as a parser-input sanity
    /// cap. The decompression-bomb guard is `archive_bounds`' job, not a cap
    /// here.
    ///
    /// **Errors.**
    /// - Input not a gzip-tar → `Validation` — reported honestly, not as a
    ///   JSON/TOML parse error.
    /// - No top-level `{dir}/Cargo.toml` in the archive → `Validation`
    ///   (a well-formed `.crate` always has it; absence is corruption).
    /// - Manifest present but unparseable TOML → `Validation` (non-retry).
    /// - Any `archive_bounds` guard trip → `Validation` (non-retry).
    /// - A well-formed manifest with zero declared runtime deps →
    ///   `Ok(vec![])`, never `Err`.
    ///
    /// **Streaming.** `content` stays a `&mut dyn Read` (the streaming-port
    /// signature is unchanged). The compressed bytes are read into a capped
    /// `Vec` to obtain the length the gzip ratio-bound needs (gzip carries no
    /// reliable size header) — the cascade already buffers the compressed
    /// artifact, so this adds no second fetch.
    fn extract_dependency_specs(
        &self,
        content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<DependencySpec>> {
        // Read the compressed .crate into a capped buffer to obtain its
        // length (gzip has no reliable decompressed-size header, so the
        // ratio bound needs the compressed length passed explicitly).
        let buf = crate::stream_helpers::read_to_capped_vec(
            content,
            CARGO_CRATE_MAX_BYTES,
            |len, max| format!("cargo artifact is {len} bytes; cargo crate max is {max}"),
        )?;
        // Locate the single top-level `{dir}/Cargo.toml` inside the gzip-tar
        // under the audited archive_bounds caps. Cargo.toml must be an early
        // entry. The predicate matches an entry path with exactly one segment
        // before `/Cargo.toml` (the `{name}-{version}/` dir) without
        // hardcoding the crate name or version.
        let manifest = crate::archive_bounds::read_tar_gz_entry(
            &buf[..],
            buf.len() as u64,
            crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
            is_top_level_cargo_toml,
        )?
        .ok_or_else(|| {
            DomainError::Validation(
                "cargo .crate is missing a top-level {name}-{version}/Cargo.toml (corrupt artifact)"
                    .to_string(),
            )
        })?;
        parse_cargo_toml_runtime_dependencies(&manifest)
    }

    /// Resolve a cargo semver range against an `available` set,
    /// returning the highest matching version string.
    ///
    /// Cargo's range grammar IS the `semver` crate's default
    /// interpretation (caret, tilde, wildcards, comparison
    /// operators, AND-combined comma-separated clauses); the
    /// resolver is identical to npm's. See
    /// [`resolve_semver_range_max`] for the pre-release inclusion
    /// policy and best-effort contract.
    ///
    /// Returns the matching version's original string from
    /// `available` (NOT a re-serialised form), so the caller can
    /// feed it back into the sparse-index lookup verbatim.
    fn resolve_range_max(&self, range: &str, available: &[&str]) -> DomainResult<Option<String>> {
        Ok(resolve_semver_range_max(range, available))
    }

    /// The sparse-index entry, which publishes the version's `cksum`, then
    /// the index `config.json`, whose `dl` field is the authoritative
    /// download-URL template
    /// (<https://doc.rust-lang.org/cargo/reference/registry-index.html#index-configuration>).
    ///
    /// Both live on the **index** host, so both ask for
    /// [`MetadataHost::IndexOverride`]: a registry that separates its
    /// index host from its download host does so here, and the `.crate`
    /// itself is fetched from wherever `dl` points.
    fn download_metadata_requests(&self, coords: &ArtifactCoords) -> Vec<DownloadMetadataRequest> {
        self.upstream_checksum_metadata_path(coords)
            .into_iter()
            .chain(Some(CARGO_INDEX_CONFIG_PATH.to_string()))
            .map(|path| DownloadMetadataRequest {
                path,
                host: MetadataHost::IndexOverride,
            })
            .collect()
    }

    /// One leg: the `.crate` at the URL `config.json`'s `dl` composes,
    /// verified against the sparse index's `cksum`.
    ///
    /// Both documents are read in this one call because the composition
    /// needs the checksum in hand — `dl` may template on
    /// `{sha256-checksum}`. A version the index does not list, an entry
    /// without a `cksum`, and a `config.json` without a usable `dl` are
    /// upstream conditions, so each is [`DownloadResolution::NoLegs`].
    ///
    /// The reference is [`UrlSchemeRule::PlaintextTolerated`]: a `dl` on
    /// `http://` is admitted on purpose, see [`CARGO_DL_SCHEME_REASON`].
    fn download_legs(
        &self,
        coords: &ArtifactCoords,
        documents: &dyn FetchedMetadata,
    ) -> DomainResult<DownloadResolution> {
        let version = coords.version.as_deref().ok_or_else(|| {
            DomainError::Validation("a cargo download leg needs a version".to_string())
        })?;
        let logical_path = self.build_artifact_logical_path(&coords.name, version, None)?;
        let checksum = match read_fetched_document(documents, 0, |body| {
            self.parse_upstream_checksum(body, coords)
        })? {
            Ok(checksum) => checksum,
            Err(e) => {
                return Ok(DownloadResolution::NoLegs {
                    reason: e.to_string(),
                })
            }
        };
        let url = match read_fetched_document(documents, 1, |body| {
            self.compose_download_url_from_config(body, &coords.name, version, Some(checksum.hex()))
        })? {
            Ok(url) => url,
            Err(e) => {
                return Ok(DownloadResolution::NoLegs {
                    reason: e.to_string(),
                })
            }
        };
        Ok(DownloadResolution::Legs(vec![Ok(DownloadLeg {
            logical_path,
            filename: None,
            reference: DownloadRef::AbsoluteUrl {
                url,
                scheme: UrlSchemeRule::PlaintextTolerated {
                    reason: CARGO_DL_SCHEME_REASON,
                },
            },
            checksum: ChecksumSource::Published(checksum),
            gates_the_remaining_legs: false,
        })]))
    }

    /// cargo never probes: its checksum is the sparse index's `cksum`,
    /// which [`download_legs`](VersionDiscovery::download_legs) hands over
    /// as [`ChecksumSource::Published`].
    fn parse_probed_checksum(
        &self,
        algorithm: HashAlgorithm,
        body: &mut dyn std::io::Read,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        let _ = (algorithm, body);
        Err(DomainError::Validation(
            "cargo publishes its checksum in the sparse index and probes no sidecar".to_string(),
        ))
    }
}

impl CargoFormatHandler {
    /// Compose the absolute `.crate` download URL for `(package, version)`
    /// from the registry's `config.json` document — the authoritative
    /// resolution the cargo spec prescribes (the `dl` field), identical to
    /// the client-driven pull-through's
    /// [`compose_download_url`](crate::cargo::config::compose_download_url)
    /// path so prefetch and serve-site cannot diverge.
    ///
    /// **Streaming** (ADR 0026): `body` is a `&mut dyn Read` so the document
    /// never lands in a buffer at the port boundary. It is read under a
    /// small bounded cap ([`CARGO_CONFIG_MAX_BYTES`] = 64 KiB — `config.json`
    /// is a tiny fixed object) via
    /// [`read_to_capped_vec`](crate::stream_helpers::read_to_capped_vec); a
    /// body over the cap is rejected as `Validation` before parsing.
    ///
    /// Parses the bytes via
    /// [`parse_registry_config`](crate::cargo::config::parse_registry_config)
    /// (a malformed body / missing `dl` is `Validation`), then substitutes
    /// the spec's five `dl` placeholders — or appends the spec-default
    /// `/{crate}/{version}/download` suffix when the template has none
    /// (crates.io's shape). `cksum_hex` feeds the `{sha256-checksum}`
    /// placeholder for registries that template on it.
    fn compose_download_url_from_config(
        &self,
        body: &mut dyn std::io::Read,
        package: &str,
        version: &str,
        cksum_hex: Option<&str>,
    ) -> DomainResult<String> {
        let buf =
            crate::stream_helpers::read_to_capped_vec(body, CARGO_CONFIG_MAX_BYTES, |len, max| {
                format!("cargo config.json body is {len} bytes; cargo config max is {max}")
            })?;
        let config = config::parse_registry_config(&buf)?;
        let url = config::compose_download_url(&config, package, version, cksum_hex);
        // Defense-in-depth, symmetric with npm's
        // `resolve_download_url_from_metadata` scheme reject: the `dl` value is
        // asserted by the upstream registry's `config.json`, so a hostile or
        // compromised registry could point it at a non-http(s) target
        // (`file://`, `ftp://`, a schemeless string, …). Reject a non-http(s)
        // scheme at resolution so it never reaches the fetch layer. `http` is
        // permitted — cargo plaintext is the operator-tracked
        // `insecure_upstream_url` opt-in (unlike npm's stricter https-only).
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(DomainError::Validation(format!(
                "cargo registry config `dl` composed a non-http(s) download URL: {url}"
            )));
        }
        Ok(url)
    }
}

/// Extract a version string from a Cargo.toml-shape dependency value.
///
/// Cargo accepts either:
/// - `"1.0"` — bare semver-range string.
/// - `{ "version": "1.0", "features": [...] }` — table form.
///
/// The version is stripped of `^`/`~`/`=` prefixes the same way npm
/// strips them. Path-only or git-only deps (no `version` key) yield
/// `None`.
fn cargo_toml_version_from_value(value: &serde_json::Value) -> Option<String> {
    let raw = match value {
        serde_json::Value::String(s) => Some(s.as_str()),
        serde_json::Value::Object(map) => map.get("version").and_then(|v| v.as_str()),
        _ => None,
    }?;
    let stripped = strip_version_constraint(raw);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped)
    }
}

/// Whether `path` is the single top-level `Cargo.toml` of a `.crate`
/// archive.
///
/// A real `.crate` lays out a single top-level `{name}-{version}/`
/// directory; the manifest is at `{name}-{version}/Cargo.toml`. This
/// predicate matches an entry path with EXACTLY one path segment before
/// `/Cargo.toml` — robust to any `{name}-{version}` spelling, without
/// hardcoding the crate name or version. Nested manifests
/// (`{dir}/vendor/x/Cargo.toml`, `{dir}/Cargo.toml.orig`, …) are NOT
/// matched. A leading `./` (some tar writers prefix paths) is tolerated.
fn is_top_level_cargo_toml(path: &str) -> bool {
    is_top_level_entry(path, "Cargo.toml")
}

/// Whether `path` names `file_name` directly inside the archive's single
/// top-level directory — the shape every `.crate` member shares.
///
/// Generalised out of the manifest predicate so the lockfile walk
/// ([`lockfile::extract_lockfile_bytes`]) matches its own entry by the
/// same rule. A trailing-name match alone would also accept
/// `{dir}/Cargo.toml.orig`; requiring the `/` boundary and a single
/// segment before it rejects that, and rejects nested copies
/// (`{dir}/vendor/x/Cargo.toml`) and a bare root-level file. A leading
/// `./` (some tar writers prefix paths) is tolerated.
fn is_top_level_entry(path: &str, file_name: &str) -> bool {
    let path = path.strip_prefix("./").unwrap_or(path);
    let Some(dir) = path
        .strip_suffix(file_name)
        .and_then(|dir| dir.strip_suffix('/'))
    else {
        return false;
    };
    // Exactly one segment before the file name: a non-empty `{dir}` with
    // no further `/`.
    !dir.is_empty() && !dir.contains('/')
}

// ---------------------------------------------------------------------------
// The identity the `.crate` declares about itself
// ---------------------------------------------------------------------------

/// The `[package]` `name` / `version` a cargo `.crate` declares in its own
/// top-level `Cargo.toml`.
///
/// Both fields are optional because this reader reports what the manifest
/// said rather than what cargo requires it to say: a field the manifest
/// does not carry is `None`, which the publish path treats as
/// [`IdentityCheck::Undeclared`] rather than a refusal. See
/// [`crate::publish_identity`] for why undeclared and divergent are
/// different answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrateIdentity {
    /// `[package] name`, or `None` when absent or not a string.
    pub name: Option<String>,
    /// `[package] version`, or `None` when absent or not a string.
    pub version: Option<String>,
}

/// Read the identity a cargo `.crate` declares in its archive-root
/// `Cargo.toml`.
///
/// `crate_file` is the **gzipped** `.crate` byte stream; `compressed_size`
/// is its length, which the compression-ratio bound needs because gzip
/// carries no reliable decompressed-size header.
///
/// The entry is located by [`is_top_level_cargo_toml`] — exactly one
/// directory segment before `/Cargo.toml`, without hardcoding the crate
/// name or version. That predicate already constrains the *depth* of the
/// manifest; what it does not constrain is the *name* of that segment, and
/// nothing read the manifest inside it, which is the gap this reader
/// closes. `Cargo.toml.orig` (the pre-`cargo package` manifest, which on a
/// workspace member still carries `version.workspace = true` rather than a
/// literal) is deliberately not matched: `cargo package` rewrites
/// `Cargo.toml` to a fully-resolved form, so the resolved one is the only
/// entry whose `version` is a concrete string to compare.
///
/// **Archive bounds.** The read routes through the audited
/// [`crate::archive_bounds::read_tar_gz_entry`] — bounded decompressed
/// output, bounded entry count, nested archives rejected. The output cap is
/// cumulative across the sequential tar scan, so the manifest has to be an
/// early entry; `cargo package` writes it near the front.
///
/// **Streaming.** The caller passes a reader, not a buffer. The cargo
/// publish frame is length-prefixed, so the publish path already holds the
/// `.crate` bytes in memory before this is called — no second pass and no
/// buffering introduced here; only the matched manifest entry, itself
/// capped, is materialised.
///
/// # Errors
///
/// `Validation` when the bytes are not a gzip-tar, when no top-level
/// `{dir}/Cargo.toml` is present, when the manifest is not valid UTF-8 or
/// TOML, or on any `archive_bounds` guard trip. An identity that could not
/// be read is **not** an identity that agreed: a `.crate` whose own
/// manifest is unreachable cannot show that it declares the coordinates it
/// is being published under, and cargo's archive format requires that
/// manifest to be there.
pub fn read_crate_identity(
    crate_file: &mut dyn std::io::Read,
    compressed_size: u64,
) -> DomainResult<CrateIdentity> {
    let manifest = crate::archive_bounds::read_tar_gz_entry(
        crate_file,
        compressed_size,
        crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
        is_top_level_cargo_toml,
    )?
    .ok_or_else(|| {
        DomainError::Validation(
            "cargo .crate is missing a top-level {name}-{version}/Cargo.toml, so the \
             identity it declares cannot be read"
                .to_string(),
        )
    })?;
    parse_crate_identity(&manifest)
}

/// Parse `[package]` `name` / `version` out of a `Cargo.toml` body.
///
/// Bounded by [`CARGO_MANIFEST_MAX_BYTES`] as a parser-input sanity cap,
/// the same bound [`parse_cargo_toml_runtime_dependencies`] applies to the
/// same bytes.
fn parse_crate_identity(manifest: &[u8]) -> DomainResult<CrateIdentity> {
    if manifest.len() > CARGO_MANIFEST_MAX_BYTES {
        return Err(DomainError::Validation(format!(
            "cargo Cargo.toml body is {} bytes; cargo manifest max is {CARGO_MANIFEST_MAX_BYTES}",
            manifest.len()
        )));
    }
    let text = std::str::from_utf8(manifest)
        .map_err(|e| DomainError::Validation(format!("Cargo.toml is not valid UTF-8: {e}")))?;
    let doc: toml::Value = toml::from_str(text)
        .map_err(|e| DomainError::Validation(format!("Cargo.toml is not valid TOML: {e}")))?;
    let Some(package) = doc.get("package").and_then(|v| v.as_table()) else {
        return Ok(CrateIdentity::default());
    };
    let field = |key: &str| {
        package
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::to_string)
    };
    Ok(CrateIdentity {
        name: field("name"),
        version: field("version"),
    })
}

impl CrateIdentity {
    /// Compare this declaration against the coordinates the publish path is
    /// storing the `.crate` under.
    ///
    /// `stored_name` / `stored_version` are the publish frame's `name` and
    /// `vers`, pre-normalisation — the raw spellings cargo took from the
    /// same `Cargo.toml` this reader just read, so the comparison is
    /// byte-exact and a tolerance would only widen what passes.
    #[must_use]
    pub fn check(&self, stored_name: &str, stored_version: &str) -> IdentityCheck {
        IdentityCheck::first_divergence([
            IdentityCheck::compare("name", self.name.as_deref(), stored_name),
            IdentityCheck::compare("version", self.version.as_deref(), stored_version),
        ])
    }
}

/// Parse the *declared runtime* dependency specs from a `Cargo.toml`
/// manifest body.
///
/// **Runtime classes only.** Reads ONLY the top-level `[dependencies]`
/// table. `[dev-dependencies]` (test-only) and `[build-dependencies]`
/// (`build.rs`-only) are intentionally dropped — neither carries into the
/// production artifact, and following them inflates the transitive prefetch
/// cascade for no run-path value (mirrors the npm runtime-only boundary).
/// `[target.*.dependencies]` are out of scope for v1 (best-effort; see the
/// [`CargoFormatHandler::extract_dependency_specs`] doc).
///
/// **Renamed deps.** For `foo = { package = "bar", version = "1" }`
/// the dependency is on crate **`bar`** (the fetch target), not `foo`. The
/// published `.crate` `Cargo.toml` preserves the `package` rename key, so the
/// parser uses it as the [`DependencySpec::name`] when present, else the TOML
/// key. Using the TOML key would enqueue a prefetch for a non-existent crate.
///
/// **Version range.** Comes from the string value (`serde = "1"`) or the
/// table's `version` key (`tokio = { version = "1", .. }`), kept VERBATIM —
/// [`CargoFormatHandler::resolve_range_max`] re-parses it as a semver range,
/// so it must not be pre-stripped here.
///
/// **Best-effort tolerance.** An entry with neither a string value nor a
/// resolvable `version` key (path-only / git-only deps) is skipped rather
/// than surfaced with an empty range — `resolve_range_max("")` would
/// unparseable-fail anyway. This mirrors the pre-076 sparse-index impl's
/// "drop a dep without a `req`" tolerance.
///
/// Bounded by [`CARGO_MANIFEST_MAX_BYTES`] as a parser-input sanity cap;
/// a manifest above that is rejected as `Validation`. Only a body that is
/// not valid TOML at all surfaces a `Validation` error; an absent
/// `[dependencies]` table returns `Ok(vec![])`.
fn parse_cargo_toml_runtime_dependencies(manifest: &[u8]) -> DomainResult<Vec<DependencySpec>> {
    if manifest.len() > CARGO_MANIFEST_MAX_BYTES {
        return Err(DomainError::Validation(format!(
            "cargo Cargo.toml body is {} bytes; cargo manifest max is {CARGO_MANIFEST_MAX_BYTES}",
            manifest.len()
        )));
    }
    let text = std::str::from_utf8(manifest)
        .map_err(|e| DomainError::Validation(format!("Cargo.toml is not valid UTF-8: {e}")))?;
    let doc: toml::Value = toml::from_str(text)
        .map_err(|e| DomainError::Validation(format!("Cargo.toml is not valid TOML: {e}")))?;
    let Some(deps) = doc.get("dependencies").and_then(|v| v.as_table()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(deps.len());
    for (key, value) in deps {
        // Renamed dep: `{ package = "bar", .. }` declares a dep on `bar`,
        // not on the TOML key. Use the `package` value as the name when
        // present, else the TOML key.
        let name = value
            .as_table()
            .and_then(|t| t.get("package"))
            .and_then(|p| p.as_str())
            .unwrap_or(key.as_str())
            .to_string();
        // Range comes from the string value or the table's `version` key,
        // kept verbatim for `resolve_range_max`. A dep with neither
        // (path-only / git-only) is best-effort dropped.
        let Some(range) = cargo_toml_range_from_value(value) else {
            continue;
        };
        out.push(DependencySpec { name, range });
    }
    Ok(out)
}

/// Extract a VERBATIM version range from a `Cargo.toml`-shape dependency
/// value, for [`parse_cargo_toml_runtime_dependencies`].
///
/// Cargo accepts either `serde = "1"` (bare range string) or
/// `tokio = { version = "1", .. }` (table form). Returns the range string
/// unmodified — unlike [`cargo_toml_version_from_value`] (which strips
/// `^`/`~`/`=` for SBOM purl emission), the cascade re-parses this as a
/// semver range, so it must NOT be pre-stripped. A value with neither a
/// string nor a `version` key (path-only / git-only) yields `None`.
fn cargo_toml_range_from_value(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(s) if !s.is_empty() => Some(s.clone()),
        toml::Value::Table(t) => t
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

/// Read a license expression out of a cargo manifest.
///
/// Looks at the top-level `license` first (registry-index shape, which
/// flattens `package.license` into the top), then falls back to
/// `package.license` (Cargo.toml shape). The `license-file` field is
/// deliberately NOT surfaced — it's a path, not an SPDX identifier, and
/// downstream consumers expect identifiers.
fn extract_cargo_license_list(metadata: &serde_json::Value) -> Vec<String> {
    if let Some(s) = metadata.get("license").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            return vec![s.to_string()];
        }
    }
    if let Some(s) = metadata
        .get("package")
        .and_then(|p| p.get("license"))
        .and_then(|v| v.as_str())
    {
        if !s.is_empty() {
            return vec![s.to_string()];
        }
    }
    Vec::new()
}

/// Compute the Cargo index prefix for a crate name per RFC 2789.
///
/// | Name length | Prefix           |
/// |-------------|------------------|
/// | 1           | `1`              |
/// | 2           | `2`              |
/// | 3           | `3/{first}`      |
/// | 4+          | `{aa}/{bb}`      |
///
/// Uses char-aware slicing rather than byte-slicing so non-ASCII input cannot
/// panic. Cargo itself restricts names to ASCII, so this is defensive only.
///
/// # Panics
///
/// Panics on empty input. The caller is expected to have validated crate
/// name length earlier in the pipeline.
pub(crate) fn prefix_for(crate_name: &str) -> String {
    let lower = crate_name.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    match chars.len() {
        0 => panic!("crate name must be non-empty"),
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", chars[0]),
        _ => {
            let aa: String = chars[..2].iter().collect();
            let bb: String = chars[2..4].iter().collect();
            format!("{aa}/{bb}")
        }
    }
}

/// Build the sparse-index path for a crate name per RFC 2789.
///
/// # Panics
///
/// Panics on empty input. The caller is expected to have validated crate
/// name length earlier in the pipeline.
pub fn index_path_for(crate_name: &str) -> String {
    let lower = crate_name.to_lowercase();
    let prefix = prefix_for(crate_name);
    format!("{prefix}/{lower}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::legs_of;
    use hort_domain::ports::format_handler::payload_layout_of;
    use hort_domain::types::{PayloadLayout, PayloadShape, Placement};

    fn handler() -> CargoFormatHandler {
        CargoFormatHandler
    }

    /// Cargo orders its versions with npm's semver comparator.
    #[test]
    fn version_discovery_orders_versions_by_npm_s_semver() {
        let h = handler();
        let ordering = h
            .version_discovery()
            .expect("cargo participates")
            .version_ordering();
        assert_eq!(
            ordering.compare("1.10.0", "1.9.0"),
            std::cmp::Ordering::Greater
        );
        assert!(ordering.is_prerelease("1.0.0-rc.1"));
    }

    // -- the identity the `.crate` declares --------------------------------

    fn crate_identity_of(archive: &[u8]) -> DomainResult<CrateIdentity> {
        read_crate_identity(&mut &archive[..], archive.len() as u64)
    }

    /// The entry order `cargo package` actually writes: `Cargo.toml.orig`
    /// first (the author's manifest, which on a workspace member still
    /// carries `version.workspace = true`), then the resolved `Cargo.toml`,
    /// then sources.
    fn cargo_package_shaped(dir: &str, name: &str, version: &str) -> Vec<u8> {
        let orig = format!("[package]\nname = \"{name}\"\nversion.workspace = true\n");
        let resolved = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n");
        crate::test_support::build_tar_gz_bytes(&[
            (&format!("{dir}/Cargo.toml.orig"), orig.as_bytes()),
            (&format!("{dir}/Cargo.toml"), resolved.as_bytes()),
            (&format!("{dir}/src/lib.rs"), b"pub fn f() {}"),
        ])
    }

    #[test]
    fn reads_the_package_name_and_version_the_manifest_declares() {
        let archive = cargo_package_shaped("mycrate-0.1.0", "mycrate", "0.1.0");
        let identity = crate_identity_of(&archive).expect("reads");
        assert_eq!(identity.name.as_deref(), Some("mycrate"));
        assert_eq!(identity.version.as_deref(), Some("0.1.0"));
        assert_eq!(identity.check("mycrate", "0.1.0"), IdentityCheck::Agrees);
    }

    /// `Cargo.toml.orig` sits BEFORE the resolved manifest in a real
    /// `.crate` and still carries `version.workspace = true`. Reading it
    /// would yield no version at all — the predicate must not match it.
    #[test]
    fn the_unresolved_cargo_toml_orig_is_not_read_as_the_manifest() {
        let archive = cargo_package_shaped("mycrate-0.1.0", "mycrate", "0.1.0");
        let identity = crate_identity_of(&archive).expect("reads");
        assert_eq!(
            identity.version.as_deref(),
            Some("0.1.0"),
            "the resolved manifest is the one with a concrete version"
        );
    }

    /// The gap the directory predicate leaves: `is_top_level_entry`
    /// constrains the DEPTH of the manifest but not the NAME of the
    /// segment, and nothing read the manifest inside it. So a `.crate`
    /// whose directory segment matches the frame while its manifest does
    /// not still diverges.
    #[test]
    fn a_matching_directory_does_not_excuse_a_disagreeing_manifest() {
        let archive = cargo_package_shaped("mycrate-0.1.0", "evilcrate", "0.1.0");
        let identity = crate_identity_of(&archive).expect("reads");
        let check = identity.check("mycrate", "0.1.0");
        let divergence = check.divergence().expect("diverges");
        assert_eq!(divergence.field, "name");
        assert_eq!(divergence.declared, "evilcrate");
        assert_eq!(divergence.stored, "mycrate");
    }

    #[test]
    fn a_declared_version_that_differs_from_the_frame_diverges() {
        let archive = cargo_package_shaped("mycrate-0.1.0", "mycrate", "9.9.9");
        let identity = crate_identity_of(&archive).expect("reads");
        let check = identity.check("mycrate", "0.1.0");
        assert_eq!(check.divergence().expect("diverges").field, "version");
    }

    #[test]
    fn a_manifest_with_no_package_table_declares_nothing() {
        let archive = crate::test_support::build_tar_gz_bytes(&[(
            "mycrate-0.1.0/Cargo.toml",
            b"[dependencies]\nserde = \"1\"\n".as_slice(),
        )]);
        let identity = crate_identity_of(&archive).expect("reads");
        assert_eq!(identity, CrateIdentity::default());
        assert!(identity.check("mycrate", "0.1.0").divergence().is_none());
    }

    #[test]
    fn a_crate_without_a_top_level_manifest_is_an_error_not_an_agreement() {
        // Incompressible filler keeps the whole scan inside the cumulative
        // output cap, so the error reported is the missing manifest and not
        // a bounds trip.
        let filler: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let archive = crate::test_support::build_tar_gz_bytes(&[
            ("mycrate-0.1.0/src/lib.rs", b"pub fn f() {}"),
            ("mycrate-0.1.0/data.bin", &filler),
        ]);
        let err = crate_identity_of(&archive).expect_err("a missing manifest cannot agree");
        assert!(err.to_string().contains("Cargo.toml"), "{err}");
    }

    #[test]
    fn a_nested_manifest_is_not_read_as_the_archive_root_one() {
        let filler: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let archive = crate::test_support::build_tar_gz_bytes(&[
            ("mycrate-0.1.0/data.bin", &filler),
            (
                "mycrate-0.1.0/vendor/evil/Cargo.toml",
                b"[package]\nname = \"evilcrate\"\nversion = \"9.9.9\"\n".as_slice(),
            ),
        ]);
        let err = crate_identity_of(&archive).expect_err("no archive-root manifest");
        assert!(err.to_string().contains("Cargo.toml"), "{err}");
    }

    #[test]
    fn a_payload_that_is_not_a_gzip_tar_is_an_error() {
        let err = crate_identity_of(b"fake crate tarball content").expect_err("not an archive");
        assert!(err.to_string().contains("gzip-tar"), "{err}");
    }

    #[test]
    fn a_manifest_that_is_not_toml_is_an_error() {
        let archive = crate::test_support::build_tar_gz_bytes(&[(
            "mycrate-0.1.0/Cargo.toml",
            b"{{{ not toml".as_slice(),
        )]);
        let err = crate_identity_of(&archive).expect_err("unparseable manifest");
        assert!(err.to_string().contains("not valid TOML"), "{err}");
    }

    #[test]
    fn an_oversized_manifest_trips_the_parser_input_cap() {
        let body = vec![b' '; CARGO_MANIFEST_MAX_BYTES + 1];
        let err = parse_crate_identity(&body).expect_err("over the cap");
        assert!(
            err.to_string()
                .contains(&CARGO_MANIFEST_MAX_BYTES.to_string()),
            "{err}"
        );
    }

    #[test]
    fn a_manifest_that_is_not_utf8_is_an_error() {
        let err = parse_crate_identity(&[0xff, 0xfe, 0xfd]).expect_err("not UTF-8");
        assert!(err.to_string().contains("not valid UTF-8"), "{err}");
    }

    // -- format_key -----------------------------------------------------------

    #[test]
    fn format_key_is_cargo() {
        assert_eq!(handler().format_key(), "cargo");
    }

    // -- normalize_name -------------------------------------------------------

    #[test]
    fn normalize_lowercases_mixed_case() {
        assert_eq!(handler().normalize_name("Serde"), "serde");
    }

    #[test]
    fn normalize_preserves_already_lowercase() {
        assert_eq!(handler().normalize_name("tokio"), "tokio");
    }

    #[test]
    fn normalize_preserves_hyphens_and_underscores() {
        // Unlike PyPI, cargo does NOT fold separators together.
        assert_eq!(handler().normalize_name("rust_decimal"), "rust_decimal");
        assert_eq!(handler().normalize_name("my-crate"), "my-crate");
    }

    // -- parse_download_path --------------------------------------------------

    #[test]
    fn parse_valid_download_path() {
        let coords = handler()
            .parse_download_path("api/v1/crates/serde/1.0.0/download")
            .unwrap();
        assert_eq!(coords.name, "serde");
        assert_eq!(coords.version.as_deref(), Some("1.0.0"));
        assert_eq!(coords.path, "crates/serde/1.0.0/serde-1.0.0.crate");
        assert_eq!(coords.format, RepositoryFormat::Cargo);
    }

    #[test]
    fn parse_download_path_with_leading_slash() {
        let coords = handler()
            .parse_download_path("/api/v1/crates/tokio/1.35.1/download")
            .unwrap();
        assert_eq!(coords.name, "tokio");
        assert_eq!(coords.version.as_deref(), Some("1.35.1"));
        assert_eq!(coords.path, "crates/tokio/1.35.1/tokio-1.35.1.crate");
    }

    #[test]
    fn parse_download_path_lowercases_name() {
        let coords = handler()
            .parse_download_path("api/v1/crates/Serde/1.0.0/download")
            .unwrap();
        assert_eq!(coords.name, "serde");
        // Stored path also uses the lowercased form for consistent lookup.
        assert_eq!(coords.path, "crates/serde/1.0.0/serde-1.0.0.crate");
    }

    #[test]
    fn parse_download_path_preserves_prerelease_version() {
        let coords = handler()
            .parse_download_path("api/v1/crates/my-crate/1.0.0-beta.1/download")
            .unwrap();
        assert_eq!(coords.version.as_deref(), Some("1.0.0-beta.1"));
        assert_eq!(
            coords.path,
            "crates/my-crate/1.0.0-beta.1/my-crate-1.0.0-beta.1.crate"
        );
    }

    #[test]
    fn parse_download_path_preserves_hyphenated_build_metadata() {
        // crates.io ships hyphenated build metadata (wasi, the toml family);
        // the version segment must survive verbatim to the crates.io URL and
        // the sparse-index `vers` match.
        let coords = handler()
            .parse_download_path("api/v1/crates/wasi/0.11.1+wasi-snapshot-preview1/download")
            .unwrap();
        assert_eq!(
            coords.version.as_deref(),
            Some("0.11.1+wasi-snapshot-preview1")
        );
    }

    // -- build_artifact_logical_path ------------------------------------------

    /// `crates/{n}/{version}/{n}-{version}.crate` with `n` lowercased.
    /// `filename` is ignored (cargo derives it from name+version).
    #[test]
    fn build_logical_path_basic() {
        assert_eq!(
            handler()
                .build_artifact_logical_path("serde", "1.0.0", None)
                .unwrap(),
            "crates/serde/1.0.0/serde-1.0.0.crate"
        );
    }

    /// `filename` is ignored for cargo.
    #[test]
    fn build_logical_path_ignores_filename() {
        assert_eq!(
            handler()
                .build_artifact_logical_path("serde", "1.0.0", Some("garbage"))
                .unwrap(),
            "crates/serde/1.0.0/serde-1.0.0.crate"
        );
    }

    /// Round-trip / inverse: the canonical download request parses to the
    /// canonical path, and rebuilding from the parsed (name, version)
    /// yields the same path.
    #[test]
    fn build_logical_path_round_trip() {
        let coords = handler()
            .parse_download_path("api/v1/crates/serde/1.0.0/download")
            .unwrap();
        assert_eq!(coords.path, "crates/serde/1.0.0/serde-1.0.0.crate");
        assert_eq!(
            handler()
                .build_artifact_logical_path(&coords.name, coords.version.as_deref().unwrap(), None)
                .unwrap(),
            coords.path
        );
    }

    /// Case-folds: `Serde` and `serde` collapse to the same path
    /// (`normalize_name` lowercases).
    #[test]
    fn build_logical_path_case_folds() {
        let upper = handler()
            .build_artifact_logical_path("Serde", "1.0.0", None)
            .unwrap();
        let lower = handler()
            .build_artifact_logical_path("serde", "1.0.0", None)
            .unwrap();
        assert_eq!(upper, "crates/serde/1.0.0/serde-1.0.0.crate");
        assert_eq!(upper, lower);
    }

    /// Separators are PRESERVED (NOT folded): `foo-bar` and `foo_bar`
    /// build DISTINCT paths. Pins the cargo registry-index rule — folding
    /// `-`/`_` would silently break the separator invariant.
    #[test]
    fn build_logical_path_preserves_separators_distinct() {
        let hyphen = handler()
            .build_artifact_logical_path("foo-bar", "1.0.0", None)
            .unwrap();
        let underscore = handler()
            .build_artifact_logical_path("foo_bar", "1.0.0", None)
            .unwrap();
        assert_eq!(hyphen, "crates/foo-bar/1.0.0/foo-bar-1.0.0.crate");
        assert_eq!(underscore, "crates/foo_bar/1.0.0/foo_bar-1.0.0.crate");
        assert_ne!(hyphen, underscore);
    }

    // -- cargo_collision_key + collision_key ----------------------------------

    /// The collision key folds BOTH case and `-`/`_` (to `-`) — the
    /// crates.io registration-uniqueness key, DISTINCT from `normalize_name`
    /// (case-only).
    #[test]
    fn cargo_collision_key_folds_case_and_separators() {
        assert_eq!(cargo_collision_key("Foo_Bar"), "foo-bar");
        assert_eq!(cargo_collision_key("foo-bar"), "foo-bar");
        assert_eq!(cargo_collision_key("foo_bar"), "foo-bar");
        assert_eq!(cargo_collision_key("FOO"), "foo");
        assert_eq!(cargo_collision_key("a_b-c"), "a-b-c");
        // Contrast with normalize_name, which preserves separators.
        assert_eq!(handler().normalize_name("foo_bar"), "foo_bar");
        assert_ne!(
            handler().normalize_name("foo_bar"),
            cargo_collision_key("foo_bar")
        );
    }

    /// cargo opts INTO the registration-collision check.
    #[test]
    fn collision_key_is_some_and_matches_helper() {
        assert_eq!(
            handler().collision_key("Foo_Bar"),
            Some("foo-bar".to_string())
        );
    }

    #[test]
    fn parse_invalid_path_wrong_prefix() {
        let err = handler()
            .parse_download_path("crates/serde/1.0.0/download")
            .unwrap_err();
        assert!(err.to_string().contains("invalid Cargo download path"));
    }

    #[test]
    fn parse_invalid_path_missing_download_suffix() {
        let err = handler()
            .parse_download_path("api/v1/crates/serde/1.0.0")
            .unwrap_err();
        assert!(err.to_string().contains("invalid Cargo download path"));
    }

    #[test]
    fn parse_invalid_path_wrong_suffix() {
        let err = handler()
            .parse_download_path("api/v1/crates/serde/1.0.0/sources")
            .unwrap_err();
        assert!(err.to_string().contains("invalid Cargo download path"));
    }

    #[test]
    fn parse_invalid_path_empty_name() {
        let err = handler()
            .parse_download_path("api/v1/crates//1.0.0/download")
            .unwrap_err();
        assert!(err.to_string().contains("invalid Cargo download path"));
    }

    #[test]
    fn parse_invalid_path_empty() {
        let err = handler().parse_download_path("").unwrap_err();
        assert!(err.to_string().contains("invalid Cargo download path"));
    }

    // -- strict path-component validation ------------------------------------
    //
    // The cargo grammar restricts crate names to `[a-zA-Z0-9_-]{1,64}`
    // (rust-lang/cargo `valid_package_name`). Versions are restricted to a
    // semver-ish allowlist. Every deviation surfaces as a
    // `DomainError::Validation` carrying a structured `cargo.<field>` prefix
    // so downstream log scrapers can route on it. Error messages must NOT
    // include the rejected input (it can be megabytes of attacker-controlled
    // bytes).

    #[test]
    fn validate_cargo_name_rejects_dotdot() {
        let err = validate_cargo_name("..").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("cargo.name"),
            "must include structured field name: {err}"
        );
    }

    #[test]
    fn validate_cargo_name_rejects_path_traversal() {
        let err = validate_cargo_name("../etc").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn validate_cargo_name_rejects_crlf() {
        let err = validate_cargo_name("\r\nFoo").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn validate_cargo_name_rejects_control_byte() {
        let err = validate_cargo_name("foo\x00bar").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn validate_cargo_name_rejects_65_chars() {
        let s = "a".repeat(65);
        let err = validate_cargo_name(&s).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn validate_cargo_name_rejects_empty() {
        let err = validate_cargo_name("").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn validate_cargo_name_accepts_64_char_boundary() {
        let s = "a".repeat(64);
        validate_cargo_name(&s).expect("64 chars is the boundary, must accept");
    }

    #[test]
    fn validate_cargo_name_accepts_alnum_with_underscore_and_hyphen() {
        validate_cargo_name("valid_pkg-1").expect("charset OK");
    }

    #[test]
    fn validate_cargo_version_rejects_non_semver() {
        let err = validate_cargo_version("not.semver.*").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.version"));
    }

    #[test]
    fn validate_cargo_version_accepts_release() {
        validate_cargo_version("1.2.3").expect("plain semver triple must pass");
    }

    #[test]
    fn validate_cargo_version_accepts_prerelease() {
        validate_cargo_version("1.2.3-rc.1").expect("prerelease must pass");
    }

    #[test]
    fn validate_cargo_version_accepts_build_metadata() {
        validate_cargo_version("1.2.3+sha.abc").expect("build metadata must pass");
    }

    #[test]
    fn validate_cargo_version_accepts_hyphenated_build_and_prerelease() {
        // SemVer §9/§10 permit `-` in prerelease/build identifiers, and
        // crates.io ships them (wasi, the toml family) — pull-through must
        // accept these to serve real crates.
        for v in [
            "0.11.1+wasi-snapshot-preview1",
            "1.0.3+wasi-0.2.9",
            "0.4.0+wasi-0.3.0-rc-2026-01-06",
            "1.1.2+spec-1.1.0",
            "1.0.0-alpha-1",
        ] {
            validate_cargo_version(v).unwrap_or_else(|e| panic!("{v} must pass: {e}"));
        }
    }

    #[test]
    fn validate_cargo_version_rejects_wildcard() {
        // The wider `[a-zA-Z0-9.-]` charset still excludes wildcards.
        assert!(validate_cargo_version("1.0.0-*").is_err());
    }

    #[test]
    fn validate_cargo_version_rejects_empty() {
        let err = validate_cargo_version("").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.version"));
    }

    #[test]
    fn parse_download_path_rejects_traversal_in_name() {
        let err = handler()
            .parse_download_path("api/v1/crates/../1.0.0/download")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.name"));
    }

    #[test]
    fn parse_download_path_rejects_percent_decoded_traversal_segment() {
        // The literal `%` byte is outside the cargo name charset
        // `[a-zA-Z0-9_-]`, so this is rejected at the validator regardless
        // of whether an upstream layer decoded `%2F` → `/`. The test pins
        // that the validator does not need to know about percent-encoding
        // to defend against the traversal class.
        let err = handler()
            .parse_download_path("api/v1/crates/..%2Fetc/1.0.0/download")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn parse_download_path_rejects_bad_version() {
        let err = handler()
            .parse_download_path("api/v1/crates/serde/not.semver.*/download")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("cargo.version"));
    }

    // -- index_path_for -------------------------------------------------------

    #[test]
    fn index_path_single_char() {
        assert_eq!(index_path_for("a"), "1/a");
    }

    #[test]
    fn index_path_two_chars() {
        assert_eq!(index_path_for("ab"), "2/ab");
    }

    #[test]
    fn index_path_three_chars() {
        assert_eq!(index_path_for("abc"), "3/a/abc");
    }

    #[test]
    fn index_path_four_chars() {
        assert_eq!(index_path_for("serde"), "se/rd/serde");
    }

    #[test]
    fn index_path_long_name() {
        assert_eq!(
            index_path_for("tokio-tungstenite"),
            "to/ki/tokio-tungstenite"
        );
    }

    #[test]
    fn index_path_lowercases_input() {
        assert_eq!(index_path_for("Serde"), "se/rd/serde");
    }

    #[test]
    fn index_path_char_aware_does_not_panic_on_non_ascii() {
        // Cargo enforces ASCII crate names, so this input is purely defensive.
        // Assert only that the helper does not panic on multi-byte chars —
        // exact output shape is unspecified.
        let _ = index_path_for("crate-αβγδ");
    }

    #[test]
    #[should_panic(expected = "crate name must be non-empty")]
    fn index_path_panics_on_empty() {
        let _ = index_path_for("");
    }

    // -- metadata_expected_max_bytes -----------------------------------------

    #[test]
    fn metadata_expected_max_bytes_is_8_mib() {
        assert_eq!(handler().metadata_expected_max_bytes(), 8 * 1024 * 1024);
    }

    // -- upstream_checksum_metadata_path -------------------------------------

    /// The index projection key, byte for byte, across every shard shape
    /// of RFC 2789, and case-folded so `Serde` and `serde` share one row.
    #[test]
    fn upstream_index_projection_key_is_the_sharded_lowercase_path() {
        let id = uuid::Uuid::parse_str("0b9f1c52-6d1e-4a39-8a55-3f1d2c4b5a69").unwrap();
        let h = handler();
        for (raw, path) in [
            ("a", "1/a"),
            ("ab", "2/ab"),
            ("abc", "3/a/abc"),
            ("serde", "se/rd/serde"),
            ("Serde", "se/rd/serde"),
        ] {
            assert_eq!(
                h.upstream_index_projection_key(id, raw),
                Some(format!(
                    "cargo_index_proj:0b9f1c52-6d1e-4a39-8a55-3f1d2c4b5a69:{path}"
                )),
                "{raw}"
            );
        }
    }

    /// The per-mapping config row is not a per-crate key and is never
    /// returned: evicting it on every rejection would re-read the whole
    /// upstream config.
    #[test]
    fn upstream_index_projection_key_is_never_the_config_row() {
        let key = handler()
            .upstream_index_projection_key(uuid::Uuid::nil(), "serde")
            .expect("cargo keeps an index cache");
        assert!(key.starts_with("cargo_index_proj:"));
        assert!(!key.starts_with("cargo_index_config:"));
    }

    /// An empty name addresses no row, and must not reach the panic in
    /// `index_path_for` from a post-commit hook.
    #[test]
    fn upstream_index_projection_key_is_none_for_an_empty_name() {
        assert_eq!(
            handler().upstream_index_projection_key(uuid::Uuid::nil(), ""),
            None
        );
    }

    #[test]
    fn upstream_checksum_metadata_path_returns_sparse_index_path_for_serde() {
        let coords = handler()
            .parse_download_path("api/v1/crates/serde/1.0.214/download")
            .unwrap();
        let path = handler().upstream_checksum_metadata_path(&coords);
        assert_eq!(path, Some("/se/rd/serde".to_string()));
    }

    // -- download legs -------------------------------------------------------

    const SERDE_1_0_214_CKSUM: &str =
        "f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5";

    fn serde_index() -> Vec<u8> {
        include_bytes!("../tests/fixtures/cargo/serde_v1.0.214.ndjson").to_vec()
    }

    fn cargo_legs(
        version: Option<&str>,
        documents: Vec<Vec<u8>>,
    ) -> DomainResult<DownloadResolution> {
        let coords =
            crate::test_support::download_leg_coords("serde", version, RepositoryFormat::Cargo);
        handler().download_legs(&coords, &crate::test_support::InMemoryDocuments(documents))
    }

    #[test]
    fn download_metadata_requests_ask_the_index_host_for_the_entry_then_config_json() {
        let coords = crate::test_support::download_leg_coords(
            "serde",
            Some("1.0.214"),
            RepositoryFormat::Cargo,
        );
        assert_eq!(
            handler().download_metadata_requests(&coords),
            vec![
                DownloadMetadataRequest {
                    path: "/se/rd/serde".to_string(),
                    host: MetadataHost::IndexOverride,
                },
                DownloadMetadataRequest {
                    path: "/config.json".to_string(),
                    host: MetadataHost::IndexOverride,
                },
            ]
        );
    }

    #[test]
    fn download_legs_compose_the_crate_url_from_dl_and_publish_the_index_cksum() {
        let legs = legs_of(cargo_legs(
            Some("1.0.214"),
            vec![
                serde_index(),
                br#"{"dl":"https://static.crates.io/crates"}"#.to_vec(),
            ],
        ));
        assert_eq!(
            legs.into_iter().collect::<DomainResult<Vec<_>>>().unwrap(),
            vec![DownloadLeg {
                logical_path: handler()
                    .build_artifact_logical_path("serde", "1.0.214", None)
                    .unwrap(),
                filename: None,
                reference: DownloadRef::AbsoluteUrl {
                    url: "https://static.crates.io/crates/serde/1.0.214/download".to_string(),
                    scheme: UrlSchemeRule::PlaintextTolerated {
                        reason: CARGO_DL_SCHEME_REASON,
                    },
                },
                checksum: ChecksumSource::Published(
                    parse_index_cksum(SERDE_1_0_214_CKSUM).unwrap()
                ),
                gates_the_remaining_legs: false,
            }]
        );
    }

    #[test]
    fn download_legs_template_dl_on_the_index_cksum() {
        let legs = legs_of(cargo_legs(
            Some("1.0.214"),
            vec![
                serde_index(),
                br#"{"dl":"https://r.example/{sha256-checksum}"}"#.to_vec(),
            ],
        ));
        let expected = format!("https://r.example/{SERDE_1_0_214_CKSUM}");
        assert!(
            matches!(
                &legs[0].as_ref().unwrap().reference,
                DownloadRef::AbsoluteUrl { url, .. } if *url == expected
            ),
            "{legs:?}"
        );
    }

    #[test]
    fn download_legs_admit_a_plaintext_dl_and_say_why() {
        let legs = legs_of(cargo_legs(
            Some("1.0.214"),
            vec![
                serde_index(),
                br#"{"dl":"http://r.example/crates"}"#.to_vec(),
            ],
        ));
        assert_eq!(
            legs[0].as_ref().unwrap().reference,
            DownloadRef::AbsoluteUrl {
                url: "http://r.example/crates/serde/1.0.214/download".to_string(),
                scheme: UrlSchemeRule::PlaintextTolerated {
                    reason: CARGO_DL_SCHEME_REASON,
                },
            }
        );
    }

    #[test]
    fn download_legs_are_none_for_a_version_the_index_does_not_list() {
        let resolution = cargo_legs(
            Some("9.9.9"),
            vec![
                serde_index(),
                br#"{"dl":"https://static.crates.io/crates"}"#.to_vec(),
            ],
        )
        .unwrap();
        assert!(
            matches!(&resolution, DownloadResolution::NoLegs { reason } if reason.contains("9.9.9")),
            "got {resolution:?}"
        );
    }

    #[test]
    fn download_legs_are_none_when_config_json_composes_no_usable_url() {
        for config in [&br#"{}"#[..], br#"{"dl":"ftp://r.example/crates"}"#] {
            let resolution =
                cargo_legs(Some("1.0.214"), vec![serde_index(), config.to_vec()]).unwrap();
            assert!(
                matches!(resolution, DownloadResolution::NoLegs { .. }),
                "config {:?}: got {resolution:?}",
                String::from_utf8_lossy(config)
            );
        }
    }

    #[test]
    fn download_legs_refuse_coords_without_a_version() {
        let err = cargo_legs(None, vec![]).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn download_legs_pass_a_delivery_failure_through() {
        let err = cargo_legs(Some("1.0.214"), vec![serde_index()]).unwrap_err();
        assert!(err.to_string().contains("not delivered"), "got {err:?}");
    }

    #[test]
    fn parse_probed_checksum_is_refused_because_cargo_never_probes() {
        let err = handler()
            .parse_probed_checksum(HashAlgorithm::Sha256, &mut &b"00"[..])
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    // -- parse_index_cksum ---------------------------------------------------

    #[test]
    fn parse_index_cksum_accepts_a_lower_case_sha256_and_lower_cases_an_upper_case_one() {
        let hex = "f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5";
        assert_eq!(parse_index_cksum(hex).unwrap().hex(), hex);
        assert_eq!(
            parse_index_cksum(&hex.to_uppercase()).unwrap().hex(),
            hex,
            "the download leg accepts an upper-case digest, so the rule must"
        );
    }

    #[test]
    fn parse_index_cksum_rejects_the_shapes_no_download_can_be_verified_against() {
        // The empty string is what a line that omitted `cksum` projects
        // to, which is why neither consumer needs a blankness test.
        for bad in ["", "deadbeef", &"a".repeat(63), &"g".repeat(64)] {
            let err = parse_index_cksum(bad).unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "cksum {bad:?}: expected Validation, got {err:?}"
            );
        }
    }

    // -- parse_upstream_checksum ---------------------------------------------

    fn serde_coords(version: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: "serde".to_string(),
            name_as_published: "serde".to_string(),
            version: Some(version.to_string()),
            path: format!("crates/serde/{version}/serde-{version}.crate"),
            format: RepositoryFormat::Cargo,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn parse_upstream_checksum_happy_path_returns_correct_hex() {
        let body = include_bytes!("../tests/fixtures/cargo/serde_v1.0.214.ndjson");
        let coords = serde_coords("1.0.214");
        let cs = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap();
        assert_eq!(
            cs.hex(),
            "f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5"
        );
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
    }

    #[test]
    fn parse_upstream_checksum_version_not_found_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/cargo/version_not_found.ndjson");
        let coords = serde_coords("0.0.0-not-real");
        let err = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("no entry for serde@0.0.0-not-real"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_cksum_missing_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/cargo/cksum_missing.ndjson");
        let coords = serde_coords("1.0.214");
        let err = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("has no cksum"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_malformed_body_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/cargo/malformed.txt");
        let coords = serde_coords("1.0.214");
        let err = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("not valid NDJSON"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_none_version_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/cargo/serde_v1.0.214.ndjson");
        let coords = ArtifactCoords {
            name: "serde".to_string(),
            name_as_published: "serde".to_string(),
            version: None,
            path: String::new(),
            format: RepositoryFormat::Cargo,
            metadata: serde_json::Value::Null,
        };
        let err = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("requires a version in coords"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_wrong_length_cksum_propagates_validation_error() {
        // A synthesised NDJSON line with a 63-char cksum (one char short of SHA-256).
        let body = br#"{"name":"serde","vers":"1.0.214","deps":[],"features":{},"cksum":"f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b"}"#;
        let coords = serde_coords("1.0.214");
        let err = handler()
            .parse_upstream_checksum(&mut std::io::Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- parse_upstream_checksum body cap (streaming cap taxonomy) -----------
    //
    // `parse_upstream_checksum` STREAMS the sparse-index page line-by-line,
    // so per the cap taxonomy its ceiling is the streaming plausibility
    // bound (`STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES` = 64 MiB), NOT the
    // small in-memory `metadata_expected_max_bytes()` (now the
    // upload-payload cap only). The cap-check rejects with a diagnostic
    // that names cap and observed length but never echoes the body bytes.
    //
    // The cap is 64 MiB, so a materialised over-cap `Vec` would be a
    // 64 MiB allocation. The tests use a LAZY reader instead: a small
    // valid NDJSON line chained with `std::io::repeat(b' ')` whitespace
    // padding (the parser skips lines where every byte is ASCII
    // whitespace), so no large buffer is ever held.

    /// A small valid cargo NDJSON line (entry + newline) for
    /// `vers="1.0.214"`, used as the head of the lazily-padded cap-test
    /// readers.
    fn cargo_entry_line() -> Vec<u8> {
        let entry = br#"{"name":"serde","vers":"1.0.214","deps":[],"features":{},"cksum":"f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5"}"#;
        let mut out = Vec::with_capacity(entry.len() + 1);
        out.extend_from_slice(entry);
        out.push(b'\n');
        out
    }

    /// Lazy reader: the valid NDJSON entry line followed by `pad` bytes of
    /// whitespace, for a total length of `entry_line.len() + pad`. No
    /// large buffer is allocated — the whitespace streams from
    /// [`std::io::repeat`].
    fn cargo_lazy_padded_reader(target_len: usize) -> impl std::io::Read {
        let head = cargo_entry_line();
        let pad = (target_len - head.len()) as u64;
        std::io::Read::chain(
            std::io::Cursor::new(head),
            std::io::Read::take(std::io::repeat(b' '), pad),
        )
    }

    #[test]
    fn parse_upstream_checksum_accepts_body_one_byte_under_cap() {
        // Just-under-cap body parses normally — boundary admits below the
        // streaming plausibility ceiling. Streamed via a lazy reader to
        // avoid a ~64 MiB allocation.
        let max = crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES;
        let mut body = cargo_lazy_padded_reader(max - 1);
        let coords = serde_coords("1.0.214");
        let cs = handler()
            .parse_upstream_checksum(&mut body, &coords)
            .expect("just-under-cap body must parse");
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(
            cs.hex(),
            "f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5"
        );
    }

    #[test]
    fn parse_upstream_checksum_rejects_body_one_byte_over_cap() {
        // Just-over-cap body must be rejected with a Validation error
        // naming cap and observed length but never echoing input bytes.
        // The matching line is at the top of the body so the parser
        // would short-circuit success WITHOUT the cap check — this test
        // proves the cap fires first. Streamed via a lazy reader to avoid
        // a ~64 MiB allocation.
        let max = crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES;
        let mut body = cargo_lazy_padded_reader(max + 1);
        // The body carries the sentinel `cksum` / `serde` tokens; assert
        // the error message does not echo them (error messages MUST NOT
        // echo offending input verbatim).
        let coords = serde_coords("1.0.214");
        let err = handler()
            .parse_upstream_checksum(&mut body, &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("upstream cargo metadata body is")
                && msg.contains(&(max + 1).to_string())
                && msg.contains(&max.to_string())
                && msg.contains("streaming plausibility max is"),
            "size diagnostic missing: {msg}"
        );
        // No body bytes echoed — `cksum` is the canonical sentinel
        // present in the body, and the cargo-grammar tokens such as the
        // crate name `serde` must not appear in the error message.
        assert!(
            !msg.contains("cksum"),
            "error must not echo body bytes (sentinel `cksum` leaked): {msg}"
        );
        assert!(
            !msg.contains("serde"),
            "error must not echo body bytes (sentinel `serde` leaked): {msg}"
        );
    }

    // -- extract_sbom ---------------------------------------------------------

    use hort_domain::types::{Ecosystem, PayloadAccess};

    fn sbom_coords(name: &str, version: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.to_string(),
            name_as_published: name.to_string(),
            version: Some(version.to_string()),
            path: format!("crates/{name}/{version}/{name}-{version}.crate"),
            format: RepositoryFormat::Cargo,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn extract_sbom_cargo_registry_index_shape_happy_path() {
        // The cargo publish body / sparse-index entry shape:
        //   {"name": ..., "vers": ..., "deps": [{"name": ..., "req": ...}], ...}
        // This is the shape the cargo handler stores at ingest.
        let metadata = serde_json::json!({
            "name": "myapp",
            "vers": "1.0.0",
            "license": "MIT OR Apache-2.0",
            "deps": [
                { "name": "serde", "req": "^1.0", "optional": false },
                { "name": "tokio", "req": "1.40.0", "optional": false },
                { "name": "criterion", "req": "0.5", "optional": true },
            ],
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 3);

        let serde = sbom
            .components
            .iter()
            .find(|c| c.name == "serde")
            .expect("serde present");
        assert_eq!(serde.purl, "pkg:cargo/serde@1.0");
        assert_eq!(serde.version.as_deref(), Some("1.0"));
        assert_eq!(serde.ecosystem, Ecosystem::Cargo);
        assert!(serde.direct_dependency);
        assert_eq!(serde.licenses, vec!["MIT OR Apache-2.0".to_string()]);

        let tokio = sbom
            .components
            .iter()
            .find(|c| c.name == "tokio")
            .expect("tokio present");
        assert_eq!(tokio.purl, "pkg:cargo/tokio@1.40.0");
        assert!(tokio.direct_dependency);

        // optional=true → direct_dependency=false
        let criterion = sbom
            .components
            .iter()
            .find(|c| c.name == "criterion")
            .expect("criterion present");
        assert!(!criterion.direct_dependency);
    }

    #[test]
    fn extract_sbom_cargo_toml_shape_happy_path() {
        // Cargo.toml-style JSON (e.g. via toml→serde_json conversion).
        let metadata = serde_json::json!({
            "package": {
                "name": "myapp",
                "version": "1.0.0",
                "license": "MIT",
            },
            "dependencies": {
                "serde": "1.0",
                "tokio": { "version": "1.40", "features": ["full"] },
            },
            "dev-dependencies": {
                "proptest": "1.0",
            },
            "build-dependencies": {
                "cc": "^1.0",
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 4);

        let serde = sbom
            .components
            .iter()
            .find(|c| c.name == "serde")
            .expect("serde present");
        assert_eq!(serde.purl, "pkg:cargo/serde@1.0");
        assert!(serde.direct_dependency);

        let tokio = sbom
            .components
            .iter()
            .find(|c| c.name == "tokio")
            .expect("tokio present");
        assert_eq!(tokio.purl, "pkg:cargo/tokio@1.40");
        assert_eq!(tokio.version.as_deref(), Some("1.40"));
        assert!(tokio.direct_dependency);

        // dev-dependencies → direct=false
        let proptest = sbom
            .components
            .iter()
            .find(|c| c.name == "proptest")
            .expect("proptest present");
        assert!(!proptest.direct_dependency);

        // build-dependencies → direct=false; caret stripped
        let cc = sbom
            .components
            .iter()
            .find(|c| c.name == "cc")
            .expect("cc present");
        assert_eq!(cc.purl, "pkg:cargo/cc@1.0");
        assert!(!cc.direct_dependency);

        // license bubbles up from `package.license`.
        assert_eq!(serde.licenses, vec!["MIT".to_string()]);
    }

    #[test]
    fn extract_sbom_cargo_dep_with_no_req_yields_no_version() {
        let metadata = serde_json::json!({
            "name": "myapp",
            "vers": "1.0.0",
            "deps": [
                { "name": "noreq" },
            ],
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].purl, "pkg:cargo/noreq");
        assert!(sbom.components[0].version.is_none());
    }

    #[test]
    fn extract_sbom_cargo_empty_metadata_returns_some_empty() {
        let metadata = serde_json::json!({});
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components.is_empty());
    }

    #[test]
    fn extract_sbom_cargo_null_metadata_returns_some_empty() {
        let metadata = serde_json::Value::Null;
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components.is_empty());
    }

    /// Leaf cargo crate: subject is populated from coords even when the
    /// manifest is empty/null.
    #[test]
    fn extract_sbom_cargo_leaf_crate_populates_subject_from_coords() {
        let metadata = serde_json::json!({}); // crate with no deps
        let coords = sbom_coords("anyhow", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");

        let subject = sbom.subject.as_ref().expect("subject must be populated");
        assert_eq!(subject.purl, "pkg:cargo/anyhow@1.0.0");
        assert_eq!(subject.name, "anyhow");
        assert_eq!(subject.ecosystem, Ecosystem::Cargo);
        assert!(sbom.components.is_empty());
    }

    #[test]
    fn extract_sbom_cargo_null_metadata_still_populates_subject_from_coords() {
        let coords = sbom_coords("anyhow", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &serde_json::Value::Null, payload)
            .expect("Some")
            .expect("Some");
        let subject = sbom
            .subject
            .as_ref()
            .expect("subject must be populated even when metadata is Null");
        assert_eq!(subject.purl, "pkg:cargo/anyhow@1.0.0");
    }

    #[test]
    fn extract_sbom_cargo_license_file_field_falls_back() {
        // Crates.io accepts either `license` or `license-file`. We only
        // surface `license` (SPDX); `license-file` (path) is left out
        // because it isn't an SPDX identifier and downstream consumers
        // expect identifiers, not paths.
        let metadata = serde_json::json!({
            "package": {
                "license-file": "LICENSE.txt",
            },
            "dependencies": { "serde": "1.0" },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = handler()
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components[0].licenses.is_empty());
    }

    // -- upstream_metadata_path -----------------------------------------------

    #[test]
    fn upstream_metadata_path_cargo_returns_sparse_index_path() {
        // Cargo's metadata-index path is the sparse-index entry —
        // version-agnostic. Coincides with `upstream_checksum_metadata_path`
        // because the NDJSON entry carries both the version-set and
        // per-version `cksum`. Uses the same `index_path_for` helper
        // as the checksum path; the prefix-bucket layout (1/2/3-char
        // buckets) is the cargo registry convention.
        let handler = handler();
        // Long names use the standard prefix-bucket convention.
        assert_eq!(
            handler.upstream_metadata_path("encoding_rs"),
            Some(format!("/{}", index_path_for("encoding_rs"))),
        );
        // 1-char names use the `1/` bucket.
        assert_eq!(
            handler.upstream_metadata_path("a"),
            Some(format!("/{}", index_path_for("a"))),
        );
    }

    #[test]
    fn upstream_metadata_path_coincides_with_upstream_checksum_metadata_path() {
        // cargo is one of the formats where `VersionDiscovery::upstream_metadata_path`
        // and `FormatHandler::upstream_checksum_metadata_path` happen to
        // answer the identical string — a documented coincidence (the
        // sparse-index NDJSON entry carries both the version set and
        // per-version `cksum`), not a rule the trait enforces. Pinned
        // directly so a change to either method's URL convention that
        // silently breaks the coincidence is caught here, not by a
        // consumer (the prefetch-dependencies cascade) that assumes it.
        let handler = handler();
        for name in ["encoding_rs", "a"] {
            let coords = ArtifactCoords {
                name: name.to_string(),
                name_as_published: name.to_string(),
                version: None,
                path: String::new(),
                format: RepositoryFormat::Cargo,
                metadata: serde_json::Value::Null,
            };
            assert_eq!(
                handler.upstream_metadata_path(name),
                handler.upstream_checksum_metadata_path(&coords),
                "upstream_metadata_path and upstream_checksum_metadata_path diverged for {name}",
            );
        }
    }

    /// For cargo the archive IS the document — the positive control for
    /// the cascade-seed gate, and the reason the gate is a per-format
    /// question rather than "archives cannot be read": every stored
    /// cargo artifact is a `.crate` and every one of them carries a
    /// `Cargo.toml` the extractor reads.
    #[test]
    fn path_carries_dependency_specs_admits_the_crate_tarball() {
        let handler = handler();

        for admitted in [
            "crates/tokio/1.35.1/tokio-1.35.1.crate",
            "crates/tokio/1.35.1/TOKIO-1.35.1.CRATE",
        ] {
            assert!(
                handler.path_carries_dependency_specs(admitted),
                "{admitted}"
            );
        }

        for refused in [
            // The sparse index is served from upstream metadata, never
            // stored as an artifact row — but a cached page written as
            // one would carry no `[dependencies]` for the walk.
            "to/ki/tokio",
            "crates/tokio/1.35.1/tokio-1.35.1.crate.sha256",
            "config.json",
        ] {
            assert!(!handler.path_carries_dependency_specs(refused), "{refused}");
        }
    }

    #[test]
    fn upstream_metadata_accept_cargo_inherits_trait_default_empty() {
        // Cargo sparse-index serves NDJSON only — no content
        // negotiation. Inherits the trait default `Vec::new()`. Same
        // regression-guard intent as the npm test of the same shape.
        assert!(handler().upstream_metadata_accept().is_empty());
    }

    // -- extract_upstream_versions -------------------------------------------

    #[test]
    fn extract_upstream_versions_cargo_reads_vers_field_per_line() {
        let body = br#"{"name":"serde","vers":"1.0.0","cksum":"abc","yanked":false}
{"name":"serde","vers":"1.0.1","cksum":"def","yanked":false}
{"name":"serde","vers":"1.1.0","cksum":"ghi","yanked":false}
"#;
        let vs = handler()
            .extract_upstream_versions(&mut std::io::Cursor::new(body))
            .expect("Ok");
        assert_eq!(
            vs,
            vec![
                "1.0.0".to_string(),
                "1.0.1".to_string(),
                "1.1.0".to_string()
            ]
        );
    }

    #[test]
    fn extract_upstream_versions_cargo_skips_blank_lines() {
        let body = b"\n\n{\"name\":\"x\",\"vers\":\"1.0.0\",\"cksum\":\"a\"}\n\n\n";
        let vs = handler()
            .extract_upstream_versions(&mut std::io::Cursor::new(body))
            .expect("Ok");
        assert_eq!(vs, vec!["1.0.0".to_string()]);
    }

    #[test]
    fn extract_upstream_versions_cargo_drops_lines_without_vers_field() {
        // Mirror of hot-path policy in
        // `index_cache.rs::parse_upstream_versions`: a malformed line
        // is dropped, not error.
        let body = b"{\"name\":\"x\"}\n{\"name\":\"x\",\"vers\":\"1.0.0\",\"cksum\":\"a\"}\nnot json at all\n";
        let vs = handler()
            .extract_upstream_versions(&mut std::io::Cursor::new(body))
            .expect("Ok");
        assert_eq!(vs, vec!["1.0.0".to_string()]);
    }

    #[test]
    fn extract_upstream_versions_cargo_empty_body_is_empty() {
        let vs = handler()
            .extract_upstream_versions(&mut std::io::Cursor::new(b""))
            .expect("Ok");
        assert!(vs.is_empty());
    }

    #[test]
    fn extract_upstream_versions_cargo_over_cap_returns_validation_error() {
        // Streaming method → ceiling is the plausibility bound (64 MiB).
        // Lazy reader of `max + 1` newline bytes (all whitespace lines the
        // parser skips) — no ~64 MiB allocation.
        let max = crate::stream_helpers::STREAMING_METADATA_PLAUSIBILITY_MAX_BYTES;
        let mut body = std::io::Read::take(std::io::repeat(b'\n'), max as u64 + 1);
        let err = handler().extract_upstream_versions(&mut body).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- is_top_level_cargo_toml ------------------------------------------

    #[test]
    fn is_top_level_cargo_toml_matches_single_dir_manifest() {
        assert!(is_top_level_cargo_toml("demo-0.1.0/Cargo.toml"));
        assert!(is_top_level_cargo_toml("serde-1.0.150/Cargo.toml"));
        // Some tar writers prefix paths with `./`.
        assert!(is_top_level_cargo_toml("./demo-0.1.0/Cargo.toml"));
    }

    #[test]
    fn is_top_level_cargo_toml_rejects_nested_and_lookalikes() {
        // Nested manifest (vendored / workspace member).
        assert!(!is_top_level_cargo_toml("demo-0.1.0/vendor/x/Cargo.toml"));
        // Manifest at the archive root with no `{dir}/` segment.
        assert!(!is_top_level_cargo_toml("Cargo.toml"));
        // `Cargo.toml.orig` (cargo also ships this) is not the manifest.
        assert!(!is_top_level_cargo_toml("demo-0.1.0/Cargo.toml.orig"));
        // Other files in the top-level dir.
        assert!(!is_top_level_cargo_toml("demo-0.1.0/src/lib.rs"));
        // Empty dir segment.
        assert!(!is_top_level_cargo_toml("/Cargo.toml"));
    }

    // -- parse_cargo_toml_runtime_dependencies --------------------------------

    #[test]
    fn parse_cargo_toml_runtime_drops_dev_and_build_and_honors_rename() {
        // Plain string dep, table dep, and a RENAMED dep (the `package`
        // key names the real crate); a [dev-dependencies] table that must
        // be excluded; a [build-dependencies] table that must be excluded.
        let manifest = br#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1"
tokio = { version = "1", features = ["full"] }
foo = { package = "bar", version = "1" }

[dev-dependencies]
proptest = "1"

[build-dependencies]
cc = "1"
"#;
        let specs = parse_cargo_toml_runtime_dependencies(manifest).expect("Ok");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();

        // Runtime deps survive. The renamed dep yields the `package`
        // value ("bar"), NOT the TOML key ("foo").
        assert!(names.contains(&"serde"), "missing serde: {names:?}");
        assert!(names.contains(&"tokio"), "missing tokio: {names:?}");
        assert!(
            names.contains(&"bar"),
            "renamed dep must surface its `package` value 'bar': {names:?}"
        );
        assert!(
            !names.contains(&"foo"),
            "renamed dep must NOT surface the TOML key 'foo': {names:?}"
        );

        // dev/build classes excluded — the load-bearing boundary.
        assert!(
            !names.contains(&"proptest"),
            "dev dep proptest leaked: {names:?}"
        );
        assert!(!names.contains(&"cc"), "build dep cc leaked: {names:?}");

        // Version range comes through verbatim (string + table-`version`).
        assert_eq!(specs.iter().find(|s| s.name == "serde").unwrap().range, "1");
        assert_eq!(specs.iter().find(|s| s.name == "tokio").unwrap().range, "1");
        assert_eq!(specs.iter().find(|s| s.name == "bar").unwrap().range, "1");
    }

    #[test]
    fn parse_cargo_toml_runtime_empty_when_no_dependencies_table() {
        let manifest = br#"
[package]
name = "leaf"
version = "1.0.0"
"#;
        assert!(parse_cargo_toml_runtime_dependencies(manifest)
            .expect("Ok")
            .is_empty());
    }

    #[test]
    fn parse_cargo_toml_runtime_drops_path_only_and_git_only_deps() {
        // A dep with neither a string value nor a resolvable `version`
        // (path-only / git-only) is best-effort dropped — mirrors the
        // pre-076 sparse-index impl's tolerance.
        let manifest = br#"
[dependencies]
local = { path = "../local" }
remote = { git = "https://example.invalid/x.git" }
real = "2.3"
"#;
        let specs = parse_cargo_toml_runtime_dependencies(manifest).expect("Ok");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["real"]);
        assert_eq!(specs[0].range, "2.3");
    }

    #[test]
    fn parse_cargo_toml_runtime_malformed_toml_returns_validation_error() {
        let manifest = b"[dependencies\nthis = is = not = toml";
        let err = parse_cargo_toml_runtime_dependencies(manifest).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- extract_dependency_specs (archive-aware) -----------------------------

    /// Build a gzip-tar (`.crate`-shape) archive in memory from
    /// `(path, body)` pairs. Mirrors the npm/archive_bounds fixtures.
    fn make_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (name, body) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).expect("set_path");
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, *body).expect("append entry");
        }
        let gz = builder.into_inner().expect("finish tar");
        gz.finish().expect("finish gzip")
    }

    /// A real `.crate` is a gzip-tar with a single top-level
    /// `{name}-{version}/` dir containing `Cargo.toml` as an EARLY entry
    /// (the manifest must precede the cumulative cap).
    #[test]
    fn extract_dependency_specs_cargo_from_crate_runtime_only_with_rename() {
        let manifest = br#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1"
tokio = { version = "1", features = ["full"] }
foo = { package = "bar", version = "1" }

[dev-dependencies]
proptest = "1"
"#;
        let archive = make_tar_gz(&[
            // Cargo.toml first (early entry) so the cumulative cap is
            // reached after it.
            ("demo-0.1.0/Cargo.toml", manifest),
            ("demo-0.1.0/src/lib.rs", b"// code"),
        ]);
        let specs = handler()
            .extract_dependency_specs(&mut std::io::Cursor::new(archive))
            .expect("Ok");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"serde"), "{names:?}");
        assert!(names.contains(&"tokio"), "{names:?}");
        assert!(names.contains(&"bar"), "rename → bar: {names:?}");
        assert!(!names.contains(&"foo"), "rename key must win: {names:?}");
        assert!(!names.contains(&"proptest"), "dev dep leaked: {names:?}");
    }

    #[test]
    fn extract_dependency_specs_cargo_zero_deps_crate_is_empty_vec() {
        let manifest = br#"
[package]
name = "leaf"
version = "1.0.0"
"#;
        let archive = make_tar_gz(&[
            ("leaf-1.0.0/Cargo.toml", manifest),
            ("leaf-1.0.0/src/lib.rs", b""),
        ]);
        let specs = handler()
            .extract_dependency_specs(&mut std::io::Cursor::new(archive))
            .expect("Ok");
        assert!(specs.is_empty(), "{specs:?}");
    }

    #[test]
    fn extract_dependency_specs_cargo_non_gzip_input_errors() {
        let garbage = b"this is not a gzip-tar .crate archive".to_vec();
        let err = handler()
            .extract_dependency_specs(&mut std::io::Cursor::new(garbage))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn extract_dependency_specs_cargo_absent_cargo_toml_errors() {
        // A gzip-tar with NO top-level Cargo.toml (corrupt .crate).
        let archive = make_tar_gz(&[
            ("demo-0.1.0/src/lib.rs", b"// code"),
            ("demo-0.1.0/README.md", b"hi"),
        ]);
        let err = handler()
            .extract_dependency_specs(&mut std::io::Cursor::new(archive))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn extract_dependency_specs_cargo_corrupt_cargo_toml_errors() {
        let manifest = b"[dependencies\nbroken = = =";
        let archive = make_tar_gz(&[("demo-0.1.0/Cargo.toml", manifest)]);
        let err = handler()
            .extract_dependency_specs(&mut std::io::Cursor::new(archive))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- resolve_range_max ---------------------------------------------------

    #[test]
    fn resolve_range_max_cargo_caret_picks_highest() {
        let avail = ["1.1.0", "1.2.0", "1.2.5", "1.3.0", "2.0.0"];
        let out = handler().resolve_range_max("^1.2", &avail).expect("Ok");
        assert_eq!(out.as_deref(), Some("1.3.0"));
    }

    #[test]
    fn resolve_range_max_cargo_exact_pin() {
        let avail = ["1.0.0", "1.0.150", "2.0.0"];
        // Cargo `=1.0.150` is an exact-pin via the `semver` crate's
        // `=` operator.
        let out = handler().resolve_range_max("=1.0.150", &avail).expect("Ok");
        assert_eq!(out.as_deref(), Some("1.0.150"));
    }

    #[test]
    fn resolve_range_max_cargo_no_match_returns_none() {
        let avail = ["1.0.0"];
        assert_eq!(handler().resolve_range_max("^2", &avail).expect("Ok"), None);
    }

    #[test]
    fn resolve_range_max_cargo_empty_available_returns_none() {
        assert_eq!(handler().resolve_range_max("^1.0", &[]).expect("Ok"), None);
    }

    // -- compose_download_url_from_config ------------------------------------

    #[test]
    fn compose_download_url_from_config_crates_io_uses_dl_field_not_index_host() {
        // crates.io-shaped config.json (placeholder-free `dl`) → the spec
        // default suffix is appended to the `dl` host, NOT the index host.
        // This is the bug fix: the URL must point at static.crates.io
        // (the `dl` value), never index.crates.io.
        let body = include_bytes!("../tests/fixtures/cargo/crates_io_config.json");
        let url = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.214",
                None,
            )
            .expect("Ok");
        assert_eq!(
            url,
            "https://static.crates.io/crates/serde/1.0.214/download"
        );
    }

    #[test]
    fn compose_download_url_from_config_private_registry_templated_dl() {
        // A private registry with a templated `dl`
        // (`{prefix}/{lowerprefix}/{crate}-{version}.crate`) composes via
        // the spec placeholders — the case the old heuristic could never
        // resolve.
        let body = include_bytes!("../tests/fixtures/cargo/private_registry_config.json");
        let url = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.214",
                None,
            )
            .expect("Ok");
        assert_eq!(
            url,
            "https://artifacts.example.com/se/rd/se/rd/serde-1.0.214.crate"
        );
    }

    #[test]
    fn compose_download_url_from_config_checksum_template_substitutes_cksum() {
        let body = include_bytes!("../tests/fixtures/cargo/template_with_checksum.json");
        let cksum = "f55c3193aca71c12ad7890f1785d2b73e1b9f63a0bbc353c08ef26fe03fc56b5";
        let url = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.214",
                Some(cksum),
            )
            .expect("Ok");
        assert_eq!(
            url,
            format!("https://artifacts.example.com/crates/serde/1.0.214/{cksum}.crate")
        );
    }

    #[test]
    fn compose_download_url_from_config_malformed_body_is_validation_error() {
        // A garbage / missing-`dl` config.json fails closed (Validation),
        // never a fabricated URL.
        for body in [&b"not-json"[..], &br#"{"api":"https://x"}"#[..]] {
            let err = handler()
                .compose_download_url_from_config(
                    &mut std::io::Cursor::new(body),
                    "serde",
                    "1.0.0",
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        }
    }

    #[test]
    fn compose_download_url_from_config_body_over_cap_is_validation_error() {
        // A pathological config.json over CARGO_CONFIG_MAX_BYTES is rejected
        // by the bounded read BEFORE parsing — defence-in-depth above the
        // fetch-time storage backstop (never an unbounded read).
        let body = vec![b' '; CARGO_CONFIG_MAX_BYTES + 1];
        let err = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.0",
                None,
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        assert!(
            err.to_string().contains("cargo config max is"),
            "over-cap error must name the cap: {err}"
        );
    }

    #[test]
    fn compose_download_url_from_config_non_http_scheme_is_validation_error() {
        // A hostile / compromised registry `config.json` could assert a
        // non-http(s) `dl` (a downgrade / exfil target). It is rejected at
        // resolution — symmetric with npm's tarball scheme reject — before it
        // can reach the fetch layer.
        let body = br#"{"dl":"ftp://evil.example.com/crates","api":"https://crates.io"}"#;
        let err = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.0",
                None,
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        assert!(
            err.to_string().contains("non-http(s)"),
            "scheme-reject error must name the cause: {err}"
        );
    }

    #[test]
    fn compose_download_url_from_config_allows_http_scheme() {
        // `http` IS permitted (unlike npm's https-only): cargo plaintext is the
        // operator-tracked `insecure_upstream_url` opt-in, so the resolution
        // layer allows it and leaves the plaintext decision to that gate.
        let body = br#"{"dl":"http://internal-mirror.example.com/crates"}"#;
        let url = handler()
            .compose_download_url_from_config(
                &mut std::io::Cursor::new(&body[..]),
                "serde",
                "1.0.0",
                None,
            )
            .expect("http dl is allowed");
        assert_eq!(
            url,
            "http://internal-mirror.example.com/crates/serde/1.0.0/download"
        );
    }

    // -- PayloadSbom: the scan path's resolved-version SBOM -------------------

    /// A minimal but complete resolve for `demo 0.1.0`, covering every
    /// case the closure walk distinguishes: a transitive chain
    /// (`serde → serde_derive`), a build-dependency (`cc`), a
    /// dev-dependency with its own subtree (`proptest → rand`), and a
    /// path-sourced sibling that is skipped but still traversed to reach
    /// the registry package behind it (`sibling → shared`).
    const DEMO_LOCKFILE: &str = r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "cc",
 "proptest",
 "serde",
 "sibling",
]

[[package]]
name = "cc"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ccsum"

[[package]]
name = "proptest"
version = "1.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "propsum"
dependencies = [
 "rand",
]

[[package]]
name = "rand"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "randsum"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "serdesum"
dependencies = [
 "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "sdsum"

[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "sharedsum"

[[package]]
name = "sibling"
version = "0.1.0"
dependencies = [
 "shared",
]
"#;

    /// `demo`'s stored registry-index metadata. Its `deps[].kind` is the
    /// only place the dev/normal boundary exists — the lockfile does not
    /// carry it. `req` values are ranges on purpose: they are what the
    /// metadata-only branch would emit as versions, and what the resolved
    /// branch must never fall back to.
    fn demo_index_metadata() -> serde_json::Value {
        serde_json::json!({
            "name": "demo",
            "vers": "0.1.0",
            "license": "MIT",
            "deps": [
                { "name": "serde",    "req": "^1",   "kind": "normal" },
                { "name": "cc",       "req": "1",    "kind": "build" },
                { "name": "proptest", "req": "1",    "kind": "dev" },
                { "name": "sibling",  "req": "0.1",  "kind": "normal" },
            ],
        })
    }

    /// A `.crate`-shaped archive carrying `lock` as its top-level
    /// `Cargo.lock`, in the position cargo writes it (sorted path order
    /// puts the lockfile ahead of the manifest).
    fn crate_with_lockfile(lock: &str) -> Vec<u8> {
        make_tar_gz(&[
            ("demo-0.1.0/Cargo.lock", lock.as_bytes()),
            ("demo-0.1.0/Cargo.toml", b"[package]\nname = \"demo\"\n"),
        ])
    }

    /// `{name}@{version}` for each emitted component, in emit order.
    fn component_ids(sbom: &Sbom) -> Vec<String> {
        sbom.components
            .iter()
            .map(|c| format!("{}@{}", c.name, c.version.clone().unwrap_or_default()))
            .collect()
    }

    fn resolved_from(payload: &[u8], metadata: &serde_json::Value) -> PayloadSbomExtraction {
        handler()
            .extract_sbom_from_payload(
                &sbom_coords("demo", "0.1.0"),
                metadata,
                PayloadAccess::Bytes(payload),
            )
            .expect("payload SBOM extraction never returns Err")
    }

    #[test]
    fn payload_sbom_emits_the_closure_at_exact_lockfile_versions() {
        let archive = crate_with_lockfile(DEMO_LOCKFILE);
        let extraction = resolved_from(&archive, &demo_index_metadata());

        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        let sbom = extraction.sbom.expect("resolved BOM");

        // The dev-only subtree (`proptest`, `rand`) is gone — the index
        // seed removed it. `cc` (build) stays: consumers compile it.
        assert_eq!(
            component_ids(&sbom),
            vec![
                "cc@1.2.0",
                "serde@1.0.200",
                "serde_derive@1.0.200",
                "shared@1.0.0",
            ],
        );
        // Exact versions, never the `^1` / `0.1` range floors the
        // metadata-only branch would have produced.
        assert!(
            sbom.components
                .iter()
                .all(|c| c.version.as_deref().is_some_and(|v| v.contains('.'))),
            "every resolved component carries an exact version"
        );
        assert_eq!(
            sbom.components[1].purl, "pkg:cargo/serde@1.0.200",
            "purl carries the resolved version"
        );
        // `sibling` is path-sourced: traversed (so `shared` is reached)
        // but not emitted, and counted.
        assert_eq!(extraction.skipped_non_registry, 1);
    }

    #[test]
    fn payload_sbom_marks_declared_first_hop_edges_as_direct() {
        let archive = crate_with_lockfile(DEMO_LOCKFILE);
        let sbom = resolved_from(&archive, &demo_index_metadata())
            .sbom
            .expect("resolved BOM");

        let direct: Vec<&str> = sbom
            .components
            .iter()
            .filter(|c| c.direct_dependency)
            .map(|c| c.name.as_str())
            .collect();
        // `serde` and `cc` are declared by `demo` itself; `serde_derive`
        // and `shared` were only reached through another package.
        assert_eq!(direct, vec!["cc", "serde"]);
    }

    #[test]
    fn payload_sbom_resolved_components_claim_no_licenses() {
        // The lockfile records no licence, and the subject's SPDX
        // expression describes the published crate — not the third-party
        // code it resolves. Copying it down would assert a licence fact
        // nothing in the payload supports.
        let archive = crate_with_lockfile(DEMO_LOCKFILE);
        let sbom = resolved_from(&archive, &demo_index_metadata())
            .sbom
            .expect("resolved BOM");

        assert!(sbom.components.iter().all(|c| c.licenses.is_empty()));
        assert_eq!(
            sbom.subject.expect("subject").licenses,
            vec!["MIT".to_string()],
            "the subject still carries the published crate's own licence"
        );
    }

    #[test]
    fn payload_sbom_without_index_metadata_keeps_the_unfiltered_closure() {
        // No stored index metadata means no `kind` information, so the
        // dev subtree cannot be excluded. The walk over-approximates
        // (wider than the truth, never narrower) rather than guessing,
        // and claims nothing about which edges are direct.
        let archive = crate_with_lockfile(DEMO_LOCKFILE);
        let extraction = resolved_from(&archive, &serde_json::Value::Null);

        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        let sbom = extraction.sbom.expect("resolved BOM");
        assert!(component_ids(&sbom).contains(&"proptest@1.5.0".to_string()));
        assert!(component_ids(&sbom).contains(&"rand@0.8.5".to_string()));
        assert!(
            sbom.components.iter().all(|c| !c.direct_dependency),
            "with no declaration to compare against, directness is not claimed"
        );
    }

    #[test]
    fn payload_sbom_absent_lockfile_is_subject_only_not_declared_deps() {
        // The load-bearing case. `demo`'s metadata declares `serde = "^1"`;
        // the metadata-only branch would turn that into a component at
        // version `1`, which no build ever used and which matches
        // advisories against a version that never shipped. A `.crate`
        // with no lockfile must produce a BOM naming only the artifact
        // under scan.
        let filler = vec![b'\x5a'; 4 * 1024];
        let archive = make_tar_gz(&[
            ("demo-0.1.0/Cargo.toml", b"[package]\nname = \"demo\"\n"),
            ("demo-0.1.0/src/lib.rs", b"// code"),
            ("demo-0.1.0/src/data.bin", &incompressible_bytes(8 * 1024)),
            ("demo-0.1.0/src/more.bin", &filler),
        ]);
        let extraction = resolved_from(&archive, &demo_index_metadata());

        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        assert_eq!(extraction.skipped_non_registry, 0);
        let sbom = extraction.sbom.expect("subject-only BOM");
        assert!(
            sbom.components.is_empty(),
            "no range-floor components may reach a scan verdict, got {:?}",
            component_ids(&sbom)
        );
        assert_eq!(
            sbom.subject.expect("subject").purl,
            "pkg:cargo/demo@0.1.0",
            "the crate itself is still scanned"
        );
    }

    #[test]
    fn payload_sbom_unusable_lockfile_arms_are_distinct_from_absence() {
        // Three different ways the payload can carry a lockfile that
        // cannot be trusted to describe what was built. All degrade to
        // subject-only, and all report `UnusableLockfile` — never
        // `NoLockfile`, which would claim the archive had nothing in it.
        let cases: [(&str, Vec<u8>); 3] = [
            (
                "not valid TOML",
                crate_with_lockfile("[[package]\nthis = is = not = toml"),
            ),
            (
                "no entry for the published crate",
                crate_with_lockfile(
                    "version = 4\n\n[[package]]\nname = \"other\"\nversion = \"9.9.9\"\n",
                ),
            ),
            (
                // A declared edge (so the non-dev seed keeps it) naming a
                // package the file does not contain — cargo never writes
                // such a resolve, so the file cannot describe a build.
                "an edge naming a package the file does not contain",
                crate_with_lockfile(
                    "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\
                     dependencies = [\n \"serde\",\n]\n",
                ),
            ),
        ];

        for (label, archive) in cases {
            let extraction = resolved_from(&archive, &demo_index_metadata());
            assert_eq!(
                extraction.resolution,
                SbomResolution::UnusableLockfile,
                "case: {label}"
            );
            let sbom = extraction.sbom.expect("subject-only BOM");
            assert!(sbom.components.is_empty(), "case: {label}");
            assert!(sbom.subject.is_some(), "case: {label}");
        }
    }

    #[test]
    fn payload_sbom_degrades_softly_when_the_payload_is_not_an_archive() {
        // A publisher-controlled byte sequence must not be able to abort
        // a scan: SBOM enrichment is not release authority, so even a
        // payload that is not a `.crate` at all yields a subject-only BOM
        // rather than an `Err`.
        let extraction = resolved_from(b"this is not a gzip-tar .crate", &demo_index_metadata());
        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        assert!(extraction
            .sbom
            .expect("subject-only BOM")
            .components
            .is_empty());
    }

    #[test]
    fn payload_sbom_versionless_coords_cannot_anchor_the_resolve_root() {
        // The root node is identified by name AND exact version. Without
        // a version any lockfile present is unusable *to us* — reported
        // as such rather than silently walking some other version's
        // resolve.
        let coords = ArtifactCoords {
            version: None,
            ..sbom_coords("demo", "0.1.0")
        };
        let extraction = handler()
            .extract_sbom_from_payload(
                &coords,
                &demo_index_metadata(),
                PayloadAccess::Bytes(&crate_with_lockfile(DEMO_LOCKFILE)),
            )
            .expect("never Err");
        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
    }

    #[test]
    fn payload_sbom_reads_the_streaming_payload_variant() {
        // The scan orchestrator hands over `PayloadAccess::ReadStream`
        // (a bridge over the CAS read), never `Bytes` — pin that the
        // handler consumes it identically.
        let archive = crate_with_lockfile(DEMO_LOCKFILE);
        let stream = std::io::Cursor::new(archive.clone());
        let streamed = handler()
            .extract_sbom_from_payload(
                &sbom_coords("demo", "0.1.0"),
                &demo_index_metadata(),
                PayloadAccess::ReadStream(Box::new(stream)),
            )
            .expect("never Err");
        let buffered = resolved_from(&archive, &demo_index_metadata());

        assert_eq!(streamed.resolution, buffered.resolution);
        assert_eq!(
            component_ids(&streamed.sbom.expect("BOM")),
            component_ids(&buffered.sbom.expect("BOM")),
        );
    }

    #[test]
    fn payload_sbom_capability_matches_each_handlers_own_source() {
        // The declaration is what lets the scan orchestrator skip a CAS
        // read for a format that has no payload dependency document;
        // `None` must stay the honest answer for those handlers, and
        // `Some` for every handler whose declaration is in the artifact.
        assert!(
            handler().payload_sbom().is_some(),
            "cargo derives its scan SBOM from the payload"
        );
        assert!(
            crate::npm::NpmFormatHandler.payload_sbom().is_none(),
            "npm's SBOM comes from stored metadata; it must not cost a CAS read"
        );
        assert!(
            crate::pypi::PyPiFormatHandler.payload_sbom().is_some(),
            "PyPI reads its own METADATA / PKG-INFO; the declaration is in the artifact"
        );
        assert!(
            crate::maven::MavenFormatHandler.payload_sbom().is_some(),
            "maven reads the embedded POM"
        );
    }

    #[test]
    fn metadata_only_extract_sbom_still_emits_declared_range_components() {
        // The proxy / index-metadata callers keep the declared-deps
        // branch: `extract_sbom` is untouched by the payload path, and
        // regressing it would break the SBOM the publish path renders.
        let sbom = handler()
            .extract_sbom(
                &sbom_coords("demo", "0.1.0"),
                &demo_index_metadata(),
                PayloadAccess::Bytes(&crate_with_lockfile(DEMO_LOCKFILE)),
            )
            .expect("Ok")
            .expect("Some");
        assert_eq!(
            component_ids(&sbom),
            vec!["serde@1", "cc@1", "proptest@1", "sibling@0.1"],
            "extract_sbom reads metadata only — it must ignore the payload entirely"
        );
    }

    /// `len` bytes deflate cannot shrink, from a fixed seed so fixtures
    /// are byte-identical run to run. `archive_bounds` caps decompressed
    /// output at ten times the *compressed* input, so a fixture padded
    /// with compressible filler trips the ratio guard long before a real
    /// `.crate` would.
    fn incompressible_bytes(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn extract_dependency_specs_rejects_an_artifact_over_the_compressed_cap() {
        // Sibling of the lockfile walk's cap test: the reader is bounded
        // before anything is decompressed, so an oversized artifact is
        // refused rather than buffered whole. Zeros are fine — the cap is
        // on the compressed input and nothing gets as far as inflating.
        let mut oversized = std::io::Cursor::new(vec![0u8; CARGO_CRATE_MAX_BYTES + 1]);
        let err = handler()
            .extract_dependency_specs(&mut oversized)
            .unwrap_err();
        assert!(
            matches!(err, DomainError::Validation(ref m) if m.contains("cargo crate max is")),
            "{err:?}"
        );
    }

    // -- scan_kind -----------------------------------------------------------

    /// cargo's only scannable payload is the `.crate` gzip-tar; anything
    /// else under a cargo repository is index or API metadata.
    #[test]
    fn scan_kind_claims_only_the_crate_file() {
        let h = CargoFormatHandler;
        for path in [
            "crates/tokio/1.35.1/tokio-1.35.1.crate",
            "crates/tokio/1.35.1/TOKIO-1.35.1.CRATE",
        ] {
            assert_eq!(
                h.scan_kind(&crate::test_support::artifact_row_at(path)),
                ArtifactKind::CargoCrate,
                "{path}"
            );
        }
        for path in ["crates/tokio/1.35.1/index.json", "to/ki/tokio", "tokio.tgz"] {
            assert_eq!(
                h.scan_kind(&crate::test_support::artifact_row_at(path)),
                ArtifactKind::Other,
                "{path}"
            );
        }
    }

    // -- payload materialisation ---------------------------------------

    #[test]
    fn a_crate_is_a_gzip_tree_at_the_root_read_as_a_declaration() {
        let row = crate::test_support::artifact_row_at("crates/c/1.0.0/c-1.0.0.crate");
        assert_eq!(
            payload_layout_of(&CargoFormatHandler, ArtifactKind::CargoCrate, &row),
            Some(PayloadLayout::new(
                PayloadShape::Tree {
                    container: ArchiveContainer::GzipTar,
                    placement: Placement::AtRoot,
                },
                EvidenceClasses::only(EvidenceClass::Declaration)
            ))
        );
        assert!(CargoFormatHandler.payload_materialisation().is_some());
        for kind in [
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::OciBlob,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ] {
            assert_eq!(
                payload_layout_of(&CargoFormatHandler, kind, &row),
                None,
                "{kind}"
            );
        }
    }
}
