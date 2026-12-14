//! Maven / Gradle format handler — pure coordinate/identity/group logic.
//!
//! Compiled-in Rust struct behind the `FormatHandler` trait boundary
//! (design §5–§7, §18; ADR 0005 MultiFileArtifact capability realised via
//! the `classify_group_member`/`ArtifactGroup` push model). Pure domain
//! code: zero I/O, no tracing, no sqlx/reqwest/axum.
//!
//! This module covers the identity + path + group + snapshot-resolution
//! surface (backlog Item 4). The HTTP crate (`hort-http-maven`), metadata
//! XML builder, on-demand sidecars, and pull-through are later items.
//!
//! ## What Maven overrides on the trait
//!
//! - [`FormatHandler::format_key`] → `"maven"`.
//! - [`FormatHandler::normalize_name`] → identity (Maven is case-sensitive;
//!   no folding). `collision_key` stays at the default `None`.
//! - [`FormatHandler::build_artifact_logical_path`] / `parse_download_path`
//!   → the GA:V + filename ⇄ repo-path inverse pair (see [`coords`]).
//! - [`FormatHandler::classify_group_member`] → role assignment for content
//!   files (pom/jar/sources/javadoc/module), `None` for sidecars + metadata.
//! - [`FormatHandler::resolve_mutable_version`] → SNAPSHOT timestamped-build
//!   resolution (see [`snapshot`]).
//! - [`FormatHandler::version_discovery`] → `Some(self)`: Maven declares the
//!   `VersionDiscovery` capability group (ADR 0005). The upstream version
//!   set comes from the A-level `maven-metadata.xml` ([`metadata`]) and the
//!   declared compile- and runtime-scope dependencies from the POM's own
//!   `<dependencies>` ([`pom`]).
//!
//! Everything else (prefetch download-URL composition, SBOM) is inherited at
//! the trait default and wired by later/deferred items.

pub mod coords;
pub mod metadata;
pub mod pom;
pub mod snapshot;
// Maven's version ordering (`ComparableVersion`).
mod version_ordering;
pub(crate) mod xml;

use std::io::{Cursor, Read, Seek};

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::format_handler::{
    ChecksumCandidate, ChecksumSource, DependencySpec, DownloadLeg, DownloadMetadataRequest,
    DownloadRef, DownloadResolution, FetchedMetadata, FormatHandler, GroupMembership,
    PayloadMaterialisation, PayloadSbom, PayloadSbomExtraction, SbomResolution, VersionDiscovery,
    VersionOrdering,
};
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::{
    ArtifactCoords, ArtifactKind, Ecosystem, EvidenceClass, EvidenceClasses, LayoutRule,
    PathSegment, PayloadAccess, Sbom, SbomComponent, ShapeRule,
};

use crate::publish_identity::IdentityCheck;
use crate::sbom_helpers::{build_subject_component, subject_only};

pub use coords::{
    build_logical_path, parse_download_path, parse_sidecar_hex, split_ga,
    validate_maven_coordinate, MAVEN_KIND_FILE, MAVEN_KIND_METADATA_A, MAVEN_KIND_METADATA_V,
    MAVEN_PATH_KIND_KEY,
};
pub use version_ordering::MavenVersionOrdering;

/// The checksum sidecars a Maven artifact is verified against, in
/// strength-preferring order (ADR 0033): `.sha512` (strongest) →
/// `.sha256` → `.sha1`, the floor every Maven layout repository publishes.
/// Each pair is the algorithm the sidecar's digest is checked as and the
/// extension that names the sidecar beside its artifact.
pub const SIDECAR_PREFERENCE: [(HashAlgorithm, &str); 3] = [
    (HashAlgorithm::Sha512, "sha512"),
    (HashAlgorithm::Sha256, "sha256"),
    (HashAlgorithm::Sha1, "sha1"),
];

/// Parse one checksum-sidecar body as `algorithm`'s digest. The body is a
/// bare hex digest; a trailing ` filename` (the GNU coreutils shape) is
/// tolerated, because [`parse_sidecar_hex`] takes the first
/// whitespace-delimited token and lowercases it.
/// `UpstreamPublishedChecksum::new` then enforces the algorithm's length
/// and hex-only shape. A sidecar is one digest line, so reading it to a
/// `String` buffers nothing a stream would have spared.
fn parse_sidecar_body(
    algorithm: HashAlgorithm,
    body: &mut dyn Read,
) -> DomainResult<UpstreamPublishedChecksum> {
    let mut buf = String::new();
    Read::read_to_string(body, &mut buf).map_err(|e| {
        DomainError::Validation(format!("maven.sidecar: failed to read checksum body: {e}"))
    })?;
    let hex = parse_sidecar_hex(&buf)?;
    UpstreamPublishedChecksum::new(algorithm, hex)
}

/// The probe for the artifact at `artifact_path`: one candidate per
/// [`SIDECAR_PREFERENCE`] entry, beside the artifact, strongest first.
fn sidecar_probe(artifact_path: &str) -> ChecksumSource {
    ChecksumSource::Probe(
        SIDECAR_PREFERENCE
            .iter()
            .map(|(algorithm, ext)| ChecksumCandidate {
                path: format!("{artifact_path}.{ext}"),
                algorithm: *algorithm,
            })
            .collect(),
    )
}

/// Maven (and Gradle) format handler.
///
/// One handler serves both `RepositoryFormat::Maven` and
/// `RepositoryFormat::Gradle` — Gradle publishes to Maven-layout repos with
/// the identical wire protocol (the only Gradle-specific addition is the
/// `.module` GMM member, role `module`, handled by [`classify_role`]).
pub struct MavenFormatHandler;

/// Classify a content filename into a group-member role, or `None` if it is
/// not a real content file (checksum sidecar or `maven-metadata.xml`).
///
/// Roles (design §6): `pom`, `jar`, `sources`, `javadoc`, `module` (Gradle
/// GMM). Classification is by the filename's classifier/extension:
/// - `*-sources.jar` → `sources`
/// - `*-javadoc.jar` → `javadoc`
/// - `*.module` → `module`
/// - `*.jar` (no recognised classifier) → `jar`
/// - `*.pom` → `pom`
/// - anything else (other extensions, e.g. `.war`, `.aar`) → `jar`
///   (treated as the primary binary artifact for grouping purposes)
///
/// Returns `None` for checksum sidecars (`.sha1/.md5/.sha256/.sha512`) and
/// for `maven-metadata.xml` — neither is a group member.
fn classify_role(filename: &str) -> Option<&'static str> {
    // Checksum sidecars are not group members.
    let (base, sidecar) = coords::strip_sidecar_ext(filename);
    if sidecar.is_some() {
        return None;
    }
    // maven-metadata.xml (any sidecar already stripped) is not a member.
    if base == coords::MAVEN_METADATA_FILENAME {
        return None;
    }

    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".module") {
        return Some("module");
    }
    if lower.ends_with("-sources.jar") {
        return Some("sources");
    }
    if lower.ends_with("-javadoc.jar") {
        return Some("javadoc");
    }
    if lower.ends_with(".pom") {
        return Some("pom");
    }
    // The main binary artifact: `.jar` and any other packaging
    // (`.war`/`.aar`/`.ear`/…) all classify as the binary role for grouping.
    Some("jar")
}

/// File extensions Trivy's Java-archive analyzer claims. Trivy selects
/// that analyzer by extension alone — it then opens the archive itself and
/// reads the embedded `META-INF/maven/**/pom.properties` coordinates — so
/// an artifact materialised under any other suffix is never inspected.
///
/// Source: Trivy's documented "Java" language coverage, which lists
/// `*.jar`, `*.war`, `*.ear` and `*.par` as the JAR-analyzer targets
/// (<https://trivy.dev/latest/docs/coverage/language/java/>).
const JAVA_ARCHIVE_EXTENSIONS: &[&str] = &["jar", "war", "ear", "par"];

/// Classify a stored Maven path into the payload shape a content scanner
/// has to materialise.
///
/// Extension-driven, because that is the only packaging signal a Maven
/// repository path carries — the POM's `<packaging>` element lives inside
/// the XML this pure path-level module does not parse.
///
/// Everything outside the Java-archive set and `.pom` is
/// [`ArtifactKind::Other`]: checksum sidecars, `maven-metadata.xml`,
/// `.module` descriptors and `.aar`/`.zip`/`.tar.gz` packagings carry no
/// surface any analyzer reads from a Maven layout.
fn classify_scan_kind(path: &str) -> ArtifactKind {
    let filename = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = filename.rsplit_once('.') else {
        return ArtifactKind::Other;
    };
    let ext = ext.to_ascii_lowercase();
    if JAVA_ARCHIVE_EXTENSIONS.contains(&ext.as_str()) {
        ArtifactKind::MavenJar
    } else if ext == "pom" {
        ArtifactKind::MavenPom
    } else {
        ArtifactKind::Other
    }
}

/// Whether `filename` names a Java archive — the packagings whose embedded
/// Maven descriptor (if any) declares the archive's own coordinate.
///
/// Extension-driven, the same signal [`classify_scan_kind`] reads, because
/// a Maven repository path carries no other packaging marker: the POM's
/// `<packaging>` element lives inside XML a path-level predicate does not
/// open.
#[must_use]
pub fn is_java_archive_filename(filename: &str) -> bool {
    let Some((_, ext)) = filename.rsplit_once('.') else {
        return false;
    };
    JAVA_ARCHIVE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Whether `filename` names a POM document.
#[must_use]
pub fn is_pom_filename(filename: &str) -> bool {
    filename
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pom"))
}

// ---------------------------------------------------------------------------
// The identity a Java archive declares about itself
// ---------------------------------------------------------------------------

/// The shape of the Maven build descriptor a Java archive may carry:
/// `META-INF/maven/{groupId}/{artifactId}/pom.properties`.
///
/// Matched by shape rather than by the expected literal path. Building the
/// expected path from the coordinate under which the archive is being
/// stored — which is what the SBOM extractor does, because it is looking up
/// a known artifact's own POM rather than auditing it — makes the lookup
/// tautological for this purpose: an archive carrying a *different*
/// coordinate's descriptor would simply not be found, and the disagreement
/// the check exists to catch would read as "no descriptor".
fn jar_descriptor_entry_path(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("META-INF/maven/") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix("/pom.properties") else {
        return false;
    };
    // Exactly `{groupId}/{artifactId}` between the prefix and the file:
    // two non-empty segments, neither of which may be a traversal marker.
    let mut segments = rest.split('/');
    let (Some(group), Some(artifact), None) = (segments.next(), segments.next(), segments.next())
    else {
        return false;
    };
    !group.is_empty() && !artifact.is_empty() && group != ".." && artifact != ".."
}

/// What reading a Java archive's embedded Maven descriptor concluded.
///
/// The three arms are not three degrees of confidence — they are three
/// different facts, and only the first one is comparable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JarDescriptorIdentity {
    /// The archive carries exactly one Maven build descriptor, and it
    /// declares all three coordinates.
    Declared {
        /// `groupId` from `pom.properties`.
        group_id: String,
        /// `artifactId` from `pom.properties`.
        artifact_id: String,
        /// `version` from `pom.properties`.
        version: String,
    },
    /// The archive declares no coordinate this reader can attribute to the
    /// archive itself. `reason` says which of the ways that happened.
    Undeclared {
        /// A `&'static str` so it is safe in a log field or metric label.
        reason: &'static str,
    },
}

/// Read the coordinate a Java archive declares about itself, from
/// `META-INF/maven/{groupId}/{artifactId}/pom.properties`.
///
/// # Why an absent descriptor is not a refusal
///
/// `maven-archiver` writes `META-INF/maven/**/pom.{xml,properties}` into
/// every jar it builds, but it is governed by the archiver's
/// `addMavenDescriptor` flag (default on, routinely switched off) and
/// nothing outside Maven writes it at all — a Gradle, Bazel, sbt or
/// hand-assembled jar has none. The descriptor is a Maven *convention*, not
/// a requirement of the repository layout, so refusing a jar that lacks one
/// would reject correct artifacts over a fact Maven does not require them
/// to carry.
///
/// # Why more than one descriptor is also not a refusal
///
/// A shaded / uber jar (`maven-shade-plugin`, `maven-assembly-plugin`)
/// carries its own descriptor **plus** one for every bundled dependency,
/// and nothing in the archive distinguishes them. With two or more present
/// the descriptor set does not identify the archive, so there is no single
/// declaration to agree or disagree with — refusing would reject every
/// correctly-built uber jar in existence.
///
/// # Bounds and streaming
///
/// Routed through the audited
/// [`crate::archive_bounds::iter_zip_entries`] under
/// [`BoundsConfig::default_for_metadata_extraction`](crate::archive_bounds::BoundsConfig::default_for_metadata_extraction)
/// — bounded entry count, per-entry bounded decompressed output. `jar` is
/// a `&[u8]` because ZIP needs `Read + Seek` and the Maven PUT path already
/// holds the whole body as an owned `Bytes` (a single PUT of one file, not
/// a stream being spooled to CAS in parallel) — this read introduces no
/// buffering that was not already paid for.
///
/// A ZIP this reader cannot open, or a descriptor it cannot read, is
/// [`JarDescriptorIdentity::Undeclared`] rather than an error: the Maven
/// repository layout says nothing about a deployed file's contents, so a
/// `.jar` that is not a ZIP is a file the operator chose to deploy under
/// that name and not a malformed publish this path gets to adjudicate.
///
/// # How far this reaches, and where it stops
///
/// `BoundsConfig::default_for_metadata_extraction`'s `max_entries` is
/// **1024**, which an ordinary application jar exceeds — a Spring-Boot-shaped
/// fat jar runs to thousands of entries. When the walk trips that cap the
/// result is `Undeclared`, *even if a descriptor was already read*: an
/// incomplete walk cannot report one descriptor as "exactly one", because the
/// entry it stopped before might have been a second (the shaded-jar case).
/// So the comparison is decidable on jars **under** the audited entry cap and
/// declines on the rest, which is the same answer it gives a jar with no
/// descriptor at all and is consistent with refusing only on a disagreement
/// it can actually establish. Raising the cap for this read is a change to
/// the audited bounds and belongs in a reviewed change to
/// [`crate::archive_bounds`], not here. Pinned by
/// `tests::a_jar_above_the_entry_cap_is_undeclared_rather_than_half_read`.
#[must_use]
pub fn read_jar_descriptor_identity(jar: &[u8]) -> JarDescriptorIdentity {
    let mut found: Vec<Vec<u8>> = Vec::new();
    let mut read_failed = false;
    let iter_result = crate::archive_bounds::iter_zip_entries(
        Cursor::new(jar),
        crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
        |name, reader| {
            // Stop collecting once a second descriptor proves the set is
            // not attributable to this archive — the outcome is already
            // decided and reading more buys nothing.
            if found.len() > 1 || !jar_descriptor_entry_path(name) {
                return;
            }
            let mut out = Vec::new();
            match reader.read_to_end(&mut out) {
                Ok(_) => found.push(out),
                Err(_) => read_failed = true,
            }
        },
    );
    // An incomplete walk cannot report `found.len() == 1` as "exactly one":
    // the entry it stopped before might have been a second descriptor, which
    // is precisely the shaded-jar case. So a trip discards what was read.
    match iter_result {
        Ok(_) => {}
        Err(crate::archive_bounds::ZipIterError::Open(_)) => {
            return JarDescriptorIdentity::Undeclared {
                reason: "jar is not a readable zip archive",
            }
        }
        Err(e) => {
            // A readable zip the audited bounds stopped walking — in
            // practice the `max_entries` cap, which any application jar
            // exceeds. Logged because this is the one arm where the archive
            // may well have carried a comparable coordinate and the check
            // declined to read it, and an operator asking "why was this
            // not checked" has no other way to find out.
            tracing::warn!(
                error = %e,
                "maven identity: jar zip walk stopped by the archive bounds;                  the embedded coordinate was not compared"
            );
            return JarDescriptorIdentity::Undeclared {
                reason: "jar zip walk stopped by the archive bounds",
            };
        }
    }
    if read_failed {
        return JarDescriptorIdentity::Undeclared {
            reason: "embedded pom.properties could not be read",
        };
    }
    match found.len() {
        0 => JarDescriptorIdentity::Undeclared {
            reason: "jar carries no META-INF/maven/**/pom.properties",
        },
        1 => parse_jar_descriptor(&found[0]),
        // Shaded / uber jar: its own descriptor plus the bundled
        // dependencies', indistinguishable from each other.
        _ => JarDescriptorIdentity::Undeclared {
            reason: "jar carries more than one META-INF/maven/**/pom.properties",
        },
    }
}

/// Parse the three coordinates out of a `pom.properties` body.
///
/// `pom.properties` is a `java.util.Properties` text file; the three keys
/// `groupId` / `artifactId` / `version` are the ones `maven-archiver`
/// writes. Only `key=value` lines are read — `:` as a separator and
/// backslash line continuations are Properties features `maven-archiver`
/// does not emit, and reading a coordinate out of a shape the writer never
/// produces would be inventing a declaration rather than reading one.
fn parse_jar_descriptor(body: &[u8]) -> JarDescriptorIdentity {
    let Ok(text) = std::str::from_utf8(body) else {
        return JarDescriptorIdentity::Undeclared {
            reason: "embedded pom.properties is not valid UTF-8",
        };
    };
    let mut group_id: Option<&str> = None;
    let mut artifact_id: Option<&str> = None;
    let mut version: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        // First occurrence wins, matching `java.util.Properties` only in
        // the shape `maven-archiver` writes (one line per key). A repeated
        // key is a descriptor that says two things; taking the first is the
        // conservative read and the duplicate cannot widen what passes.
        let slot = match key.trim() {
            "groupId" => &mut group_id,
            "artifactId" => &mut artifact_id,
            "version" => &mut version,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
    }
    match (group_id, artifact_id, version) {
        (Some(group_id), Some(artifact_id), Some(version)) => JarDescriptorIdentity::Declared {
            group_id: group_id.to_string(),
            artifact_id: artifact_id.to_string(),
            version: version.to_string(),
        },
        // A descriptor missing any of the three does not name a coordinate
        // to compare: two matching fields beside an absent third says
        // nothing about whether this archive is the one it is stored as.
        _ => JarDescriptorIdentity::Undeclared {
            reason: "embedded pom.properties does not declare groupId, artifactId and version",
        },
    }
}

impl JarDescriptorIdentity {
    /// Compare this declaration against the coordinate the PUT path is
    /// storing the archive under.
    ///
    /// `stored_version` is the **version directory segment** of the request
    /// path, which is what makes the comparison SNAPSHOT-safe — see
    /// [`pom::PomIdentity::check`] for the same reasoning on the POM side.
    #[must_use]
    pub fn check(
        &self,
        stored_group_id: &str,
        stored_artifact_id: &str,
        stored_version: &str,
    ) -> IdentityCheck {
        match self {
            Self::Undeclared { reason } => IdentityCheck::Undeclared { reason },
            Self::Declared {
                group_id,
                artifact_id,
                version,
            } => IdentityCheck::first_divergence([
                IdentityCheck::compare("groupId", Some(group_id), stored_group_id),
                IdentityCheck::compare("artifactId", Some(artifact_id), stored_artifact_id),
                IdentityCheck::compare("version", Some(version), stored_version),
            ]),
        }
    }
}

impl MavenFormatHandler {
    /// The group's primary role is the binary `jar`.
    ///
    /// **is_primary choice (design §6):** `is_primary = true` ONLY for the
    /// `jar` role. The design permits marking `pom` primary "when packaging
    /// is pom", but packaging is NOT knowable from the path alone — it lives
    /// inside the POM XML, which this pure path-level handler does not parse.
    /// So for v1 a `pom` is never primary from the path; a pom-only artifact
    /// (parent POM, BOM) simply has no primary member set on its group,
    /// which the `ArtifactGroup` aggregate tolerates (`primary_role` stays
    /// unset until a `jar` arrives). Marking pom primary unconditionally
    /// would mis-set `primary_role = "pom"` for the common jar+pom artifact
    /// whenever the pom is ingested first (PUT order is not guaranteed,
    /// design §5), then conflict when the jar arrives also claiming primary.
    /// Path-driven packaging detection is deferred to a POM-parsing item.
    fn is_primary_role(role: &str) -> bool {
        role == "jar"
    }
}

impl FormatHandler for MavenFormatHandler {
    fn format_key(&self) -> &str {
        "maven"
    }

    /// Gradle publishes to and resolves from Maven-layout repositories over
    /// the Maven wire protocol; its one addition, the `.module` GMM member,
    /// is classified here ([`classify_role`]).
    fn alias_formats(&self) -> &[RepositoryFormat] {
        &[RepositoryFormat::Gradle]
    }

    /// Parse a repo-relative Maven path (the `:repo_key` prefix already
    /// stripped by the HTTP layer) into coordinates, tagging the path shape
    /// on `metadata` (`maven_path_kind`). See [`coords::parse_download_path`].
    fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords> {
        parse_download_path(path)
    }

    /// A Maven row's own path names its packaging, so the classification
    /// is the extension: the Java-archive set
    /// ([`JAVA_ARCHIVE_EXTENSIONS`]) is analysed as a single file that
    /// must keep its suffix, a `.pom` is analysed as `pom.xml`, and
    /// anything else (sidecars, `maven-metadata.xml`, `.module`, `.aar`)
    /// has no analyser.
    fn scan_kind(&self, artifact: &hort_domain::entities::artifact::Artifact) -> ArtifactKind {
        classify_scan_kind(&artifact.path)
    }

    /// A POM's `<dependencies>` — the component list this handler
    /// derives — are coordinates Maven resolves from the repository at
    /// build time, and a plain `.jar` carries only its own classes, so
    /// the artifact ships none of the components its BOM lists.
    ///
    /// The declaration is per **format**, and a shaded uber-jar is the
    /// case that approximates: such a jar does carry its dependencies'
    /// classes. The shade plugin publishes a dependency-reduced POM by
    /// default, so the BOM derived from it normally lists nothing to
    /// mis-attribute — but an unreduced POM beside a shaded jar would
    /// have its bundled components read as not-carried. Telling the two
    /// apart needs a per-artifact answer, which this is deliberately
    /// not.
    fn payload_contains_components(&self) -> bool {
        false
    }

    /// Build the stored logical path for a Maven file. `filename` is
    /// REQUIRED — a Maven path is always file-addressed. See
    /// [`coords::build_logical_path`].
    fn build_artifact_logical_path(
        &self,
        name: &str,
        version: &str,
        filename: Option<&str>,
    ) -> DomainResult<String> {
        build_logical_path(name, version, filename)
    }

    /// Identity normalisation — Maven is case-sensitive, so this is the
    /// identity function (no case folding, no separator folding). The
    /// `groupId:artifactId` name is the wire contract verbatim.
    fn normalize_name(&self, name: &str) -> String {
        name.to_string()
    }

    /// Classify an uploaded Maven file as a group member.
    ///
    /// Returns `Some(GroupMembership)` for content files (pom/jar/sources/
    /// javadoc/module), `None` for checksum sidecars and `maven-metadata.xml`.
    ///
    /// **Canonicalisation contract:** the returned `group_coords` carry ONLY
    /// the identity fields (`name`, `name_as_published`, `version`,
    /// `format`) with `path` empty and `metadata` Null. For a SNAPSHOT the
    /// group's version is the **base** `X-SNAPSHOT` (NOT the timestamped
    /// form) even though the file path uses the timestamped filename — so all
    /// timestamped builds of one snapshot collapse into one group.
    fn classify_group_member(
        &self,
        coords: &ArtifactCoords,
        path: &str,
    ) -> Option<GroupMembership> {
        // Only file-shaped requests can be group members. A metadata path
        // (A- or V-level) is never a member; its marker says so.
        if let Some(kind) = coords::path_kind(coords) {
            if kind != MAVEN_KIND_FILE {
                return None;
            }
        }
        // The role classification is driven by the filename (last segment of
        // the stored path). Prefer the explicit `path` argument (the stored
        // logical path) over `coords.path`.
        let filename = path.rsplit('/').next().unwrap_or(path);
        let role = classify_role(filename)?;

        // Group version = the coords version, canonicalised to the SNAPSHOT
        // base. coords.version for a file is the directory's version segment,
        // which is already the base `X-SNAPSHOT` for snapshots (the stored
        // path is `.../X-SNAPSHOT/foo-X-{ts}-N.jar`), so it is already the
        // base. Carry it through unchanged.
        let group_version = coords.version.clone();

        let group_coords = ArtifactCoords {
            name: coords.name.clone(),
            name_as_published: coords.name_as_published.clone(),
            version: group_version,
            path: String::new(),
            format: coords.format.clone(),
            metadata: serde_json::Value::Null,
        };

        Some(GroupMembership {
            group_coords,
            role: role.to_string(),
            is_primary: Self::is_primary_role(role),
        })
    }

    /// Resolve an unresolved SNAPSHOT request path to the highest
    /// timestamped build matching the requested `(classifier, extension)`.
    /// `Ok(None)` for a non-mutable request or no match. See
    /// [`snapshot::resolve_mutable_version`].
    fn resolve_mutable_version(
        &self,
        requested_path: &str,
        available_paths: &[&str],
    ) -> DomainResult<Option<String>> {
        Ok(snapshot::resolve_mutable_version(
            requested_path,
            available_paths,
        ))
    }

    /// The SHA-1 **floor** sidecar path for a Maven artifact — the single
    /// path the generic prefetch-leaf consumer fetches (design §8, ADR 0033).
    ///
    /// Returns `Some("{coords.path}.sha1")`: Maven Central (and every Maven
    /// layout repo) guarantees a `.sha1` sidecar on every artifact, so the
    /// floor is always present where `.sha256`/`.sha512` may not be. The
    /// returned path is the stored logical path (= the request tail) with the
    /// `.sha1` suffix appended, which the upstream proxy composes onto the
    /// mapping base (the Maven path maps 1:1 to the upstream Maven layout).
    ///
    /// **Asymmetry (intentional, design §8/§15).** This single-path floor
    /// backs the **DEFERRED** Maven scheduled-prefetch consumer
    /// (`upstream_checksum_metadata_path` → fetch → `parse_upstream_checksum`).
    /// The **serve-path** pull-through (`hort-http-maven/src/upstream_pull.rs`)
    /// does NOT use these methods — it runs its own `.sha512`→`.sha256`→`.sha1`
    /// strength-preferring negotiation. Both satisfy ADR 0006 (every
    /// pull-through verifies); the floor is the conservative single-path form a
    /// generic consumer can rely on, the serve-path opportunistically upgrades.
    ///
    /// Returns `None` for a path with no version (an A-level metadata coords)
    /// or an empty path — there is no per-artifact checksum to fetch for a
    /// catalog-level request.
    fn upstream_checksum_metadata_path(&self, coords: &ArtifactCoords) -> Option<String> {
        if coords.version.is_none() || coords.path.is_empty() {
            return None;
        }
        Some(format!("{}.sha1", coords.path))
    }

    /// Parse a Maven `.sha1` sidecar body into the floor
    /// [`UpstreamPublishedChecksum`] (`HashAlgorithm::Sha1`).
    ///
    /// Backs the DEFERRED prefetch consumer (see
    /// [`upstream_checksum_metadata_path`](Self::upstream_checksum_metadata_path)).
    /// The body is a bare lowercase hex digest; a trailing ` filename` suffix
    /// (GNU coreutils shape) is tolerated — the shared
    /// [`coords::parse_sidecar_hex`] isolates the first whitespace-delimited
    /// token and lowercases it. `UpstreamPublishedChecksum::new` then enforces
    /// the 40-char SHA-1 length + hex-only shape.
    ///
    /// `Err(DomainError::Validation)` on a malformed / empty body — there is
    /// no soft-fail (ADR 0006). The whole sidecar body is tiny (one digest
    /// line), so reading it to a `String` honours the streaming-contract
    /// intent (no multi-MB buffering — a sidecar is bounded by construction).
    fn parse_upstream_checksum(
        &self,
        body: &mut dyn Read,
        _coords: &ArtifactCoords,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        parse_sidecar_body(HashAlgorithm::Sha1, body)
    }

    /// Maven declares the `VersionDiscovery` capability group (ADR 0005).
    ///
    /// The two members that carry the group for Maven are
    /// [`VersionDiscovery::extract_upstream_versions`] (the A-level
    /// `maven-metadata.xml` version list) and
    /// [`VersionDiscovery::extract_dependency_specs`] (the POM's own
    /// compile- and runtime-scope `<dependencies>`). Together they are what gives a
    /// Maven proxy a warm-up path: unlike npm, PyPI and cargo, nothing
    /// else in the Maven protocol makes a proxy self-warm, so without them
    /// a non-zero quarantine window on a Maven proxy surfaces to a build
    /// as a resolver failure.
    fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
        Some(self)
    }

    /// `Some(self)` — Maven implements [`PayloadSbom`]. Maven's declared
    /// dependencies live in the `.pom` itself (or, for a `.jar`/`.war`, in
    /// its embedded `META-INF/maven/{g}/{a}/pom.xml`) — there is no
    /// separate index/publish-body JSON the way npm and cargo have, so
    /// `format_metadata` carries nothing `FormatHandler::extract_sbom`
    /// could read. The payload IS the manifest; see the impl block below.
    fn payload_sbom(&self) -> Option<&dyn PayloadSbom> {
        Some(self)
    }

    /// `Some(self)` — a Java archive and a POM each have a layout a
    /// content scanner reads; see the [`PayloadMaterialisation`] impl
    /// below.
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        Some(self)
    }
}

/// The name a Java archive is put on disk under when nothing better is
/// available. Any name in [`JAVA_ARCHIVE_EXTENSIONS`] would do — what
/// matters is that the suffix is one the Java-archive analyzer claims.
const FALLBACK_JAVA_ARCHIVE_LEAF: PathSegment = PathSegment::literal("artifact.jar");

/// How a Maven row's bytes are laid out for a content scanner, over the
/// shapes [`FormatHandler::scan_kind`] above gives those rows.
impl PayloadMaterialisation for MavenFormatHandler {
    /// - **A Java archive** is one file, kept whole under a name with its
    ///   own suffix ([`java_archive_leaf`]): an analyzer selects it by that
    ///   suffix and opens the archive itself. It is a **built** artifact,
    ///   read for what it carries — the classes and embedded
    ///   `pom.properties` coordinates of the code that is installed — so
    ///   its evidence is [`EvidenceClass::Installed`].
    /// - **A POM** is one file, placed as `pom.xml`, the name a Maven
    ///   project's declaration goes under and the only name an analyzer
    ///   reads one by. It is the **declaration** of what a build will
    ///   resolve, not of anything installed, so its evidence is
    ///   [`EvidenceClass::Declaration`].
    /// - **Anything else** a Maven repository stores — checksum and
    ///   signature sidecars, `maven-metadata.xml`, `.module` descriptors,
    ///   packagings outside the Java-archive set — has no layout: no
    ///   analyzer reads a surface out of it.
    ///
    /// Exhaustive with no wildcard arm. A layout answered `None` by
    /// default is a row no scanner reads, and the abstention that follows
    /// does not hold it — so a new shape has to say here, where its format
    /// decides, whether it has one.
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
        match kind {
            ArtifactKind::MavenJar => Some(LayoutRule::new(
                ShapeRule::SingleFile {
                    leaf: java_archive_leaf,
                },
                EvidenceClasses::only(EvidenceClass::Installed),
            )),
            ArtifactKind::MavenPom => Some(LayoutRule::new(
                ShapeRule::SingleFile { leaf: pom_leaf },
                EvidenceClasses::only(EvidenceClass::Declaration),
            )),
            ArtifactKind::NpmTarball
            | ArtifactKind::CargoCrate
            | ArtifactKind::PyWheel
            | ArtifactKind::PySdist
            | ArtifactKind::OciBlob
            | ArtifactKind::OciManifest
            | ArtifactKind::Other => None,
        }
    }
}

/// The file name a POM row is put on disk under, whatever the row is
/// called: `pom.xml`, the name a Maven project's declaration goes under.
fn pom_leaf(_artifact: &hort_domain::entities::artifact::Artifact) -> PathSegment {
    PathSegment::literal("pom.xml")
}

/// The file name a Java archive row is put on disk under.
///
/// The row's own basename when it is a contained name with a Java-archive
/// suffix — which keeps `.war` / `.ear` / `.par` as they are — else one
/// reconstructed from the coordinates (`<artifactId>-<version>.jar`, the
/// group dropped because its dots would read as extensions), else
/// [`FALLBACK_JAVA_ARCHIVE_LEAF`]. Every step goes through
/// [`PathSegment::new`], so repository data can never put a separator or
/// a relative-path token into the name.
fn java_archive_leaf(artifact: &hort_domain::entities::artifact::Artifact) -> PathSegment {
    let basename = artifact.path.rsplit('/').next().unwrap_or(&artifact.path);
    if is_java_archive_filename(basename) {
        if let Some(leaf) = PathSegment::new(basename) {
            return leaf;
        }
    }
    let artifact_id = artifact.name.rsplit(':').next().unwrap_or(&artifact.name);
    let version = artifact.version.as_deref().unwrap_or("unknown");
    PathSegment::new(&format!("{artifact_id}-{version}.jar")).unwrap_or(FALLBACK_JAVA_ARCHIVE_LEAF)
}

impl VersionDiscovery for MavenFormatHandler {
    /// [`MavenVersionOrdering`] — Maven's `ComparableVersion` order. A
    /// Gradle repository resolves this handler, so it orders by this too.
    fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
        &MavenVersionOrdering
    }

    /// Extract the upstream-published version set from an A-level
    /// `maven-metadata.xml` body.
    ///
    /// Delegates to [`metadata::parse_upstream_versions`], which reads
    /// `<versioning><versions><version>` and preserves document order (the
    /// planner owns ordering and de-duplication). Degrades open on a
    /// malformed body — `Ok` with whatever was read — matching the npm and
    /// cargo readers: on the discovery tier a mis-served body is a
    /// transient condition the next tick re-evaluates, not a reason to
    /// surface an error.
    ///
    /// Bounded by [`metadata::UPSTREAM_METADATA_MAX_BYTES`]; a body over
    /// the cap is `Validation`.
    fn extract_upstream_versions(&self, body: &mut dyn Read) -> DomainResult<Vec<String>> {
        let bytes = crate::stream_helpers::read_to_capped_vec(
            body,
            metadata::UPSTREAM_METADATA_MAX_BYTES,
            |len, max| {
                format!("maven upstream metadata body is {len} bytes; per-format max is {max}")
            },
        )?;
        Ok(metadata::parse_upstream_versions(&bytes))
    }

    /// The A-level `maven-metadata.xml` path for a `groupId:artifactId`.
    ///
    /// **Differs** from
    /// [`FormatHandler::upstream_checksum_metadata_path`], which is the
    /// per-FILE `.sha1` floor. Maven is, with PyPI, one of the formats
    /// where the version-set document and the checksum document are
    /// structurally distinct: the version set lives at the artifact level
    /// (`g/a/maven-metadata.xml`) and each checksum lives beside its own
    /// file. Reading the checksum path here would fetch a sidecar and find
    /// no versions in it.
    ///
    /// `None` when `package` is not the colon-joined GA form or fails the
    /// coordinate guard — a caller that cannot name an artifact has no
    /// version list to fetch.
    fn upstream_metadata_path(&self, package: &str) -> Option<String> {
        let (group_id, artifact_id) = split_ga(package).ok()?;
        validate_maven_coordinate(group_id, artifact_id, None).ok()?;
        let group_path = group_id.replace('.', "/");
        Some(format!(
            "/{group_path}/{artifact_id}/{}",
            coords::MAVEN_METADATA_FILENAME
        ))
    }

    /// Maven has no content negotiation — `maven-metadata.xml` is the
    /// upstream's only representation. Same inert value npm and cargo
    /// supply.
    fn upstream_metadata_accept(&self) -> Vec<String> {
        Vec::new()
    }

    /// The `.pom`, and nothing else a Maven repository stores.
    ///
    /// Maven is the one participating format whose declared manifest is
    /// stored BESIDE the binary rather than inside it — the POM is its
    /// own group member — so a `.jar`, a `-sources.jar`, a
    /// `-javadoc.jar`, a `.module`, a `.asc` signature, a checksum
    /// sidecar and `maven-metadata.xml` are all not input to
    /// [`extract_dependency_specs`](VersionDiscovery::extract_dependency_specs)
    /// at all. That method reads the POM's own bytes and reports `Err`
    /// for anything whose root element is not `<project>`, so a walk
    /// pointed at a jar could only fail — and a jar is what a Maven
    /// repository mostly holds.
    ///
    /// A jar's embedded `META-INF/maven/**/pom.xml` is a different
    /// reader's input: [`PayloadSbom`] opens the archive, this method's
    /// consumer does not. Answering `true` for a jar on the strength of
    /// what is inside it would point the cascade at a reader that never
    /// looks there.
    ///
    /// Extension-driven via [`is_pom_filename`], the same signal
    /// [`classify_scan_kind`] reads, because a Maven repository path
    /// carries no other marker: a POM's own `<packaging>` element lives
    /// inside XML that a path-level predicate does not open.
    fn path_carries_dependency_specs(&self, path: &str) -> bool {
        is_pom_filename(path.rsplit('/').next().unwrap_or(path))
    }

    /// Extract the edges a stored POM declares: its `<parent>`
    /// coordinate, then the BOM imports in its `<dependencyManagement>`,
    /// then its compile- and runtime-scope `<dependencies>`.
    ///
    /// The two resolution inputs lead the returned order. A consumer
    /// cannot read this POM's dependency list at all until it has the
    /// parent, nor resolve the versions that list is written against
    /// until it has the imported BOMs, so a caller that truncates in this
    /// order keeps the edges the rest depends on; both are otherwise
    /// ordinary edges and spend the cascade's descendant budget and depth
    /// bound like any other.
    ///
    /// **Input is the POM's own bytes** — unlike npm/cargo/pypi, Maven's
    /// declared dependencies are not inside an archive: the `.pom` IS the
    /// manifest, stored as its own group member, so there is no container
    /// to open and no `archive_bounds` guard in the path.
    ///
    /// Resolution and its ceiling are [`pom::parse_pom_dependencies`]'s;
    /// see that module for what a pure function over one POM can and
    /// cannot see. Everything it could not resolve is counted per
    /// [`pom::PomSkipReason`] and emitted here as one structured `debug!`
    /// per reason that occurred, so an operator can tell a tree the
    /// cascade genuinely warmed from one whose versions all live in a
    /// parent.
    ///
    /// One case the per-reason diagnosis cannot report, and the reason
    /// for the `info!` below: a POM that yields no edge at all while
    /// declaring `<dependencyManagement>` entries. A managed entry that
    /// is not a BOM import is a version-table row rather than an edge
    /// this reader declined, so there is nothing to count and the
    /// diagnosis is silent — leaving a pure BOM indistinguishable from a
    /// leaf artifact in the cascade's own `deps_extracted=0`. The figure
    /// that separates them is how many managed coordinates the POM
    /// declared, and it is reported at a level an operator reads rather
    /// than at `debug`.
    ///
    /// **`Err` versus `Ok`.** `Err` means the bytes are not a POM (not
    /// XML, wrong root element, over the size cap). A well-formed POM
    /// always yields `Ok`, however little of it resolved — a POM whose
    /// every dependency version is inherited returns `Ok` carrying just
    /// the parent edge, with the skips counted. Inverting that would
    /// abort the cascade for every parent-managed POM instead of
    /// partially warming it, which is worse than the no-op this method
    /// replaces.
    fn extract_dependency_specs(
        &self,
        content: &mut dyn Read,
    ) -> DomainResult<Vec<DependencySpec>> {
        let extraction = pom::parse_pom_dependencies(content)?;
        if extraction.specs.is_empty() && extraction.managed_coordinates > 0 {
            tracing::info!(
                managed_coordinates = extraction.managed_coordinates,
                "maven.pom: no edge extracted, but this POM declares managed \
                 coordinates — a <dependencyManagement> entry supplies versions \
                 to the dependency list rather than being an edge of its own, \
                 unless it is a BOM import (type=pom, scope=import), the one \
                 kind this reader follows. The cascade's deps_extracted=0 for \
                 this artifact is therefore not a leaf",
            );
        }
        for (reason, count) in extraction.skip_counts() {
            if count > 0 {
                tracing::debug!(
                    reason = reason.as_str(),
                    count,
                    resolved = extraction.specs.len(),
                    "maven.pom: declared dependencies skipped — this reader sees only the \
                     POM's own bytes, so a version held by a parent POM or an imported BOM \
                     is out of reach",
                );
            }
        }
        Ok(extraction.specs)
    }

    /// Resolve a declared Maven dependency version against an `available`
    /// set.
    ///
    /// Maven's bare `<version>` is a **soft requirement** — "use exactly
    /// this unless something else in the resolve wins" — so the only
    /// version that satisfies it is itself. This resolver is therefore an
    /// exact match against `available`, which is precisely the grammar
    /// [`extract_dependency_specs`](Self::extract_dependency_specs)
    /// produces: a hard range never reaches here, because a range is a
    /// counted [`pom::PomSkipReason::UnsupportedRange`] skip rather than a
    /// spec (ADR 0053 D2 — a range upstream cannot satisfy is skipped and
    /// logged, never guessed at).
    ///
    /// `None` when the declared version is not published upstream, which
    /// the cascade reads as "skip this dep".
    fn resolve_range_max(&self, range: &str, available: &[&str]) -> DomainResult<Option<String>> {
        let wanted = range.trim();
        Ok(available
            .iter()
            .find(|candidate| candidate.trim() == wanted)
            .map(|candidate| (*candidate).to_string()))
    }

    /// None: Maven composes both of a version's paths from the coordinate
    /// itself, so there is no document to read before its legs are known.
    /// `maven-metadata.xml` carries the version list, never per-version
    /// download locations, and each checksum lives beside its own file.
    fn download_metadata_requests(&self, coords: &ArtifactCoords) -> Vec<DownloadMetadataRequest> {
        let _ = coords;
        Vec::new()
    }

    /// The POM, then the jar, each at its layout path relative to the
    /// repository's upstream mapping and each verified against the
    /// strongest checksum sidecar upstream publishes beside it
    /// ([`SIDECAR_PREFERENCE`]).
    ///
    /// The POM gates the jar: a jar is attempted only once its POM
    /// ingested, so a coordinate upstream does not carry costs one probe,
    /// and a BOM or parent POM — which publishes no jar — completes with
    /// the POM alone, the jar leg failing as an absent artifact.
    ///
    /// **`Err` is the coordinate's refusal**, and it is decided before any
    /// upstream call: a package that is not the colon-joined
    /// `groupId:artifactId` form, a version missing from the coordinate,
    /// or a GAV whose layout path the coordinate guard rejects (path
    /// traversal, an absolute path, an empty segment). No retry would
    /// compose a different path.
    fn download_legs(
        &self,
        coords: &ArtifactCoords,
        documents: &dyn FetchedMetadata,
    ) -> DomainResult<DownloadResolution> {
        let _ = documents;
        let (_, artifact_id) = split_ga(&coords.name).map_err(|_| {
            DomainError::Validation(
                "package must be the colon-joined \"groupId:artifactId\" form".to_string(),
            )
        })?;
        let version = coords.version.as_deref().ok_or_else(|| {
            DomainError::Validation("a Maven download leg needs a version".to_string())
        })?;
        let layout_path = |extension: &str| {
            build_logical_path(
                &coords.name,
                version,
                Some(&format!("{artifact_id}-{version}.{extension}")),
            )
            .map_err(|e| DomainError::Validation(format!("invalid GAV coordinate: {e}")))
        };
        let pom_path = layout_path("pom")?;
        let jar_path = layout_path("jar")?;
        let leg = |path: String, gates_the_remaining_legs: bool| DownloadLeg {
            logical_path: path.clone(),
            filename: None,
            checksum: sidecar_probe(&path),
            reference: DownloadRef::MappedPath(path),
            gates_the_remaining_legs,
        };
        Ok(DownloadResolution::Legs(vec![
            Ok(leg(pom_path, true)),
            Ok(leg(jar_path, false)),
        ]))
    }

    /// One sidecar body, as `algorithm`'s digest — see
    /// [`SIDECAR_PREFERENCE`] for the order the caller probes them in.
    fn parse_probed_checksum(
        &self,
        algorithm: HashAlgorithm,
        body: &mut dyn Read,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        parse_sidecar_body(algorithm, body)
    }
}

/// Maven's [`PayloadSbom`] participation — the SBOM the **scan** path
/// uses.
///
/// Only the two roles that carry a Maven manifest produce a non-`None`
/// BOM: a `.pom` payload IS the manifest, and a `.jar`/`.war` payload MAY
/// embed one at `META-INF/maven/{groupId}/{artifactId}/pom.xml`. Every
/// other role — checksum sidecars, `maven-metadata.xml`, `-sources.jar`,
/// `-javadoc.jar`, Gradle `.module` — carries no dependency information
/// this format can extract, so [`classify_role`] (the same classifier
/// [`FormatHandler::classify_group_member`] uses) gates which branch runs.
///
/// **Three outcomes, three postures**, mirroring cargo's
/// [`PayloadSbom`] impl:
///
/// | Payload | Components | [`SbomResolution`] |
/// |---|---|---|
/// | `.pom`/embedded pom.xml parses | resolved, exact versions | `Resolved` |
/// | `.jar`/`.war` with no embedded pom.xml | none — subject only | `NoLockfile` |
/// | pom bytes present but not a well-formed POM, or the jar is not a valid zip | none — subject only | `UnusableLockfile` |
///
/// **Every failure is soft.** No arm returns `Err` for malformed payload
/// bytes — SBOM enrichment is not release authority, and a
/// publisher-controlled byte sequence must not be able to abort a scan.
/// `Err` only propagates from [`coords::split_ga`] on a stored
/// coordinate whose `name` is not the colon-joined GA form, which
/// publish-time validation should never allow through.
impl PayloadSbom for MavenFormatHandler {
    fn extract_sbom_from_payload(
        &self,
        coords: &ArtifactCoords,
        _format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<PayloadSbomExtraction> {
        let filename = coords
            .path
            .rsplit('/')
            .next()
            .unwrap_or(coords.path.as_str());
        match classify_role(filename) {
            Some("pom") => {
                let subject = maven_subject_component(coords)?;
                let mut slice;
                let mut stream;
                let mut seekable;
                let content: &mut dyn Read = match payload {
                    PayloadAccess::Bytes(b) => {
                        slice = b;
                        &mut slice
                    }
                    PayloadAccess::ReadStream(r) => {
                        stream = r;
                        &mut stream
                    }
                    // A POM is XML read front-to-back, so the seek this
                    // variant offers buys nothing here — it is read as
                    // the plain stream it also is.
                    PayloadAccess::ReadSeek(r) => {
                        seekable = r;
                        &mut seekable
                    }
                };
                match pom::parse_pom_dependencies(content) {
                    Ok(deps) => Ok(PayloadSbomExtraction {
                        sbom: Some(Sbom {
                            subject: Some(subject),
                            components: maven_sbom_components(&deps.specs),
                        }),
                        resolution: SbomResolution::Resolved,
                        skipped_non_registry: 0,
                    }),
                    Err(e) => {
                        tracing::warn!(
                            artifact = %coords.name,
                            error = %e,
                            "maven SBOM: stored .pom did not parse; degrading to subject-only",
                        );
                        Ok(subject_only(subject, SbomResolution::UnusableLockfile))
                    }
                }
            }
            Some("jar") => {
                let subject = maven_subject_component(coords)?;
                let (group_id, artifact_id) = split_ga(&coords.name)?;
                extract_jar_embedded_pom_sbom(coords, group_id, artifact_id, subject, payload)
            }
            _ => Ok(PayloadSbomExtraction {
                sbom: None,
                resolution: SbomResolution::NoLockfile,
                skipped_non_registry: 0,
            }),
        }
    }
}

/// Build the [`Sbom::subject`] component for a Maven coordinate:
/// `pkg:maven/{groupId}/{artifactId}@{version}`, `Ecosystem::Maven`.
fn maven_subject_component(coords: &ArtifactCoords) -> DomainResult<SbomComponent> {
    let (group_id, artifact_id) = split_ga(&coords.name)?;
    let purl_name = format!("{group_id}/{artifact_id}");
    Ok(build_subject_component(
        coords,
        Ecosystem::Maven,
        "pkg:maven/",
        &purl_name,
        Vec::new(),
    ))
}

/// Turn resolved POM dependency specs into [`SbomComponent`]s.
///
/// Each [`DependencySpec::name`] is the colon-joined `groupId:artifactId`
/// the POM reader produces; the PURL form needs them slash-joined instead.
/// A spec whose name is not colon-joined cannot happen from this crate's
/// own POM reader, so a malformed one is skipped rather than panicking or
/// aborting the whole SBOM.
fn maven_sbom_components(specs: &[DependencySpec]) -> Vec<SbomComponent> {
    specs
        .iter()
        .filter_map(|spec| {
            let (group_id, artifact_id) = split_ga(&spec.name).ok()?;
            Some(SbomComponent {
                purl: format!("pkg:maven/{group_id}/{artifact_id}@{}", spec.range),
                name: spec.name.clone(),
                version: Some(spec.range.clone()),
                ecosystem: Ecosystem::Maven,
                licenses: Vec::new(),
                direct_dependency: true,
            })
        })
        .collect()
}

/// Whether any `/`-separated segment of a zip entry name is a literal
/// `..` — a path-traversal-shaped entry. The embedded-POM lookup below
/// only ever reads the one entry whose name exactly equals the expected
/// `META-INF/maven/{g}/{a}/pom.xml` path (itself built from validated
/// coordinates, so it can never contain `..`), which already can't match
/// a traversal-shaped name — this check is defense-in-depth so a
/// traversal-named entry is refused explicitly rather than relying
/// solely on the exact-match property.
fn has_traversal_segment(name: &str) -> bool {
    name.split('/').any(|segment| segment == "..")
}

/// Read `META-INF/maven/{group_id}/{artifact_id}/pom.xml` out of a
/// `.jar`/`.war` payload and extract its declared dependencies.
///
/// The named POM's decompressed bytes are bounded by
/// [`crate::archive_bounds::MAX_NAMED_ZIP_OUTPUT_BYTES`] (512 KiB).
/// The archive's other entries are not read. Degrades to [`subject_only`]
/// rather than erroring on every non-fatal outcome: no
/// embedded POM (the common case — most Maven jars don't embed one),
/// a corrupt/non-ZIP jar, or an embedded POM that isn't well-formed XML.
/// A decompression bound trip is treated as hostile input and also degrades softly, logged
/// at `warn` — SBOM enrichment must never abort a scan.
fn extract_jar_embedded_pom_sbom(
    coords: &ArtifactCoords,
    group_id: &str,
    artifact_id: &str,
    subject: SbomComponent,
    payload: PayloadAccess<'_>,
) -> DomainResult<PayloadSbomExtraction> {
    // ZIP parsing needs `Read + Seek`, which each variant supplies
    // differently:
    //
    // - `Bytes` is seekable in place through a `Cursor`.
    // - `ReadSeek` already is what the named lookup wants, and these bytes are
    //   deliberately not in memory — buffering them would spend the
    //   whole archive to read one `pom.xml`.
    // - `ReadStream` is forward-only, so a tail-indexed member table is
    //   out of reach without buffering the whole jar first. This is the
    //   only path that pulls the entire archive into memory.
    match payload {
        PayloadAccess::Bytes(b) => {
            jar_embedded_pom_sbom_from_zip(Cursor::new(b), coords, group_id, artifact_id, subject)
        }
        PayloadAccess::ReadSeek(r) => {
            jar_embedded_pom_sbom_from_zip(r, coords, group_id, artifact_id, subject)
        }
        PayloadAccess::ReadStream(mut r) => {
            let mut v = Vec::new();
            if r.read_to_end(&mut v).is_err() {
                return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
            }
            jar_embedded_pom_sbom_from_zip(Cursor::new(v), coords, group_id, artifact_id, subject)
        }
    }
}

/// The ZIP half of [`extract_jar_embedded_pom_sbom`], over any seekable
/// archive. Generic rather than `&[u8]` for the reason the sibling PyPI
/// kernel is: a ZIP's member table is its central directory, so the named
/// lookup seeks to the one entry it wants and never needs the archive resident.
fn jar_embedded_pom_sbom_from_zip<R: Read + Seek>(
    zip: R,
    coords: &ArtifactCoords,
    group_id: &str,
    artifact_id: &str,
    subject: SbomComponent,
) -> DomainResult<PayloadSbomExtraction> {
    // Unlike the storage/download layout path (where groupId is
    // slash-expanded), the JAR's own internal `META-INF/maven/` convention
    // keeps groupId as a single literal dotted path segment — real-world
    // jars embed e.g. `META-INF/maven/org.springframework.boot/spring-boot/pom.xml`,
    // not a slash-expanded one.
    let expected_path = format!("META-INF/maven/{group_id}/{artifact_id}/pom.xml");

    if has_traversal_segment(&expected_path) {
        return Ok(subject_only(subject, SbomResolution::NoLockfile));
    }

    let pom_bytes = match crate::archive_bounds::read_zip_entry_by_name(
        zip,
        crate::archive_bounds::MAX_NAMED_ZIP_OUTPUT_BYTES,
        &expected_path,
    ) {
        Ok(bytes) => bytes,
        // Not a valid ZIP — non-fatal: the same leaf outcome as a jar
        // with no embedded POM. The primary-content-hash check already
        // verified this artifact at ingest; SBOM extraction just can't
        // say more about it.
        Err(crate::archive_bounds::ZipNamedError::Open(_)) => {
            return Ok(subject_only(subject, SbomResolution::NoLockfile));
        }
        Err(e) => {
            tracing::warn!(
                artifact = %coords.name,
                error = %e,
                "maven SBOM: jar zip rejected during embedded-POM extraction; degrading to subject-only",
            );
            return Ok(subject_only(subject, SbomResolution::UnusableLockfile));
        }
    };

    let Some(pom_bytes) = pom_bytes else {
        // No embedded POM — the leaf case. OSV can still query the
        // artifact's own coordinate via the subject.
        return Ok(subject_only(subject, SbomResolution::NoLockfile));
    };

    match pom::parse_pom_dependencies(&mut Cursor::new(pom_bytes)) {
        Ok(deps) => Ok(PayloadSbomExtraction {
            sbom: Some(Sbom {
                subject: Some(subject),
                components: maven_sbom_components(&deps.specs),
            }),
            resolution: SbomResolution::Resolved,
            skipped_non_registry: 0,
        }),
        Err(e) => {
            tracing::warn!(
                artifact = %coords.name,
                error = %e,
                "maven SBOM: embedded pom.xml did not parse; degrading to subject-only",
            );
            Ok(subject_only(subject, SbomResolution::UnusableLockfile))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::legs_of;
    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::error::DomainError;
    use hort_domain::ports::format_handler::payload_layout_of;
    use hort_domain::types::{PayloadLayout, PayloadShape};

    fn handler() -> MavenFormatHandler {
        MavenFormatHandler
    }

    /// The ordering the handler answers is Maven's `ComparableVersion`:
    /// a service pack sorts above the release.
    #[test]
    fn version_discovery_orders_versions_by_comparable_version() {
        let h = handler();
        let ordering = h
            .version_discovery()
            .expect("maven participates")
            .version_ordering();
        assert_eq!(
            ordering.compare("1.0-sp", "1.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            ordering.compare("1.10.0", "1.9.0"),
            std::cmp::Ordering::Greater
        );
    }

    // -- the identity a Java archive declares about itself -----------------

    #[test]
    fn java_archive_and_pom_filenames_are_classified_by_extension() {
        for name in ["foo-1.0.jar", "foo-1.0.war", "foo-1.0.EAR", "foo-1.0.par"] {
            assert!(is_java_archive_filename(name), "{name}");
            assert!(!is_pom_filename(name), "{name}");
        }
        assert!(is_pom_filename("foo-1.0.pom"));
        assert!(!is_java_archive_filename("foo-1.0.pom"));
        // Neither shape: nothing this check reads a coordinate out of.
        for name in [
            "foo-1.0.module",
            "foo-1.0.aar",
            "foo-1.0.zip",
            "noextension",
        ] {
            assert!(!is_java_archive_filename(name), "{name}");
            assert!(!is_pom_filename(name), "{name}");
        }
    }

    #[test]
    fn reads_the_coordinate_a_single_descriptor_declares() {
        let jar = crate::test_support::build_maven_jar("com.example", "foo", "1.0");
        let identity = read_jar_descriptor_identity(&jar);
        assert_eq!(
            identity,
            JarDescriptorIdentity::Declared {
                group_id: "com.example".into(),
                artifact_id: "foo".into(),
                version: "1.0".into(),
            }
        );
        assert_eq!(
            identity.check("com.example", "foo", "1.0"),
            IdentityCheck::Agrees
        );
    }

    #[test]
    fn a_descriptor_declaring_another_coordinate_diverges() {
        let jar = crate::test_support::build_maven_jar("org.evil", "foo", "1.0");
        let identity = read_jar_descriptor_identity(&jar);
        let check = identity.check("com.example", "foo", "1.0");
        let divergence = check.divergence().expect("diverges");
        assert_eq!(divergence.field, "groupId");
        assert_eq!(divergence.declared, "org.evil");
    }

    /// The decision this check turns on: `maven-archiver`'s descriptor is a
    /// Maven convention governed by `addMavenDescriptor` (default on,
    /// routinely switched off) and absent from every non-Maven build, so an
    /// absent one is not a refusal.
    #[test]
    fn a_jar_without_a_descriptor_is_undeclared() {
        let jar = crate::test_support::build_maven_jar_without_descriptor();
        let identity = read_jar_descriptor_identity(&jar);
        assert!(matches!(identity, JarDescriptorIdentity::Undeclared { .. }));
        assert!(identity
            .check("com.example", "foo", "1.0")
            .divergence()
            .is_none());
    }

    /// A shaded / uber jar carries its own descriptor plus one per bundled
    /// dependency, indistinguishable from each other — so the descriptor
    /// set does not identify the archive and there is nothing to disagree
    /// with. Refusing would reject every correctly-built uber jar.
    #[test]
    fn a_jar_with_several_descriptors_is_undeclared() {
        let jar = crate::test_support::build_wheel_zip(&[
            (
                "META-INF/maven/com.example/foo/pom.properties",
                b"groupId=com.example\nartifactId=foo\nversion=1.0\n",
            ),
            (
                "META-INF/maven/org.third/party/pom.properties",
                b"groupId=org.third\nartifactId=party\nversion=4.2\n",
            ),
        ]);
        assert!(read_jar_descriptor_identity(&jar)
            .check("com.example", "foo", "1.0")
            .divergence()
            .is_none());
    }

    /// The descriptor is matched by SHAPE, not by the path the stored
    /// coordinate would imply. Building the expected path from the
    /// coordinate under which the archive is being stored makes the lookup
    /// tautological: an archive carrying a different coordinate's
    /// descriptor would simply not be found.
    #[test]
    fn the_descriptor_is_found_under_a_coordinate_nobody_expected() {
        let jar = crate::test_support::build_maven_jar("org.totally.other", "thing", "7.7");
        assert!(matches!(
            read_jar_descriptor_identity(&jar),
            JarDescriptorIdentity::Declared { .. }
        ));
    }

    /// The entry cap's reach, measured. A readable jar with more entries
    /// than `BoundsConfig::default_for_metadata_extraction`'s `max_entries`
    /// is `Undeclared` — **even though its descriptor is an early entry and
    /// was read** — because an incomplete walk cannot report one descriptor
    /// as "exactly one". This is the same answer a jar with no descriptor
    /// gets, so it declines rather than mis-refusing; it is pinned because
    /// it bounds how far the comparison reaches, and an ordinary application
    /// jar is on the far side of it.
    #[test]
    fn a_jar_above_the_entry_cap_is_undeclared_rather_than_half_read() {
        let names: Vec<String> = (0..crate::archive_bounds::MAX_ENTRIES + 1)
            .map(|i| format!("com/example/C{i}.class"))
            .collect();
        let mut files: Vec<(&str, &[u8])> = vec![
            // The descriptor is the FIRST entry, so it is read before the
            // counter trips — and discarded anyway.
            (
                "META-INF/maven/com.example/foo/pom.properties",
                b"groupId=com.example\nartifactId=foo\nversion=1.0\n",
            ),
        ];
        files.extend(
            names
                .iter()
                .map(|n| (n.as_str(), b"\xca\xfe\xba\xbe".as_slice())),
        );
        let jar = crate::test_support::build_wheel_zip(&files);
        assert_eq!(
            read_jar_descriptor_identity(&jar),
            JarDescriptorIdentity::Undeclared {
                reason: "jar zip walk stopped by the archive bounds",
            },
            "a walk that could not finish must not claim it saw the whole set"
        );
        // Counter-assertion: the identical archive one entry under the cap
        // DOES declare, so the test is about the cap and not about the
        // fixture being unreadable.
        let under =
            crate::test_support::build_wheel_zip(&files[..crate::archive_bounds::MAX_ENTRIES]);
        assert_eq!(
            read_jar_descriptor_identity(&under),
            JarDescriptorIdentity::Declared {
                group_id: "com.example".into(),
                artifact_id: "foo".into(),
                version: "1.0".into(),
            }
        );
    }

    #[test]
    fn a_jar_that_is_not_a_zip_is_undeclared_not_an_error() {
        // The Maven repository layout says nothing about a deployed file's
        // contents — a `.jar` that is not a ZIP is a file the operator
        // chose to deploy under that name.
        assert!(matches!(
            read_jar_descriptor_identity(b"JARBYTES"),
            JarDescriptorIdentity::Undeclared { .. }
        ));
    }

    #[test]
    fn a_descriptor_missing_one_of_the_three_keys_is_undeclared() {
        let jar = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/com.example/foo/pom.properties",
            b"groupId=com.example\nartifactId=foo\n",
        )]);
        assert!(read_jar_descriptor_identity(&jar)
            .check("com.example", "foo", "1.0")
            .divergence()
            .is_none());
    }

    #[test]
    fn descriptor_comments_and_blank_values_are_skipped() {
        let jar = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/com.example/foo/pom.properties",
            b"#Generated by Maven\n!also a comment\nversion=\ngroupId=com.example\n\
              artifactId=foo\nversion=1.0\nversion=9.9.9\n",
        )]);
        assert_eq!(
            read_jar_descriptor_identity(&jar),
            JarDescriptorIdentity::Declared {
                group_id: "com.example".into(),
                artifact_id: "foo".into(),
                // First non-empty occurrence wins; the duplicate cannot
                // widen what passes.
                version: "1.0".into(),
            }
        );
    }

    #[test]
    fn a_non_utf8_descriptor_is_undeclared() {
        let jar = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/com.example/foo/pom.properties",
            &[0xff, 0xfe, 0xfd],
        )]);
        assert!(matches!(
            read_jar_descriptor_identity(&jar),
            JarDescriptorIdentity::Undeclared { .. }
        ));
    }

    #[test]
    fn only_the_two_segment_descriptor_shape_matches() {
        assert!(jar_descriptor_entry_path(
            "META-INF/maven/com.example/foo/pom.properties"
        ));
        // Wrong depth, wrong file, traversal-shaped, or empty segments.
        for name in [
            "META-INF/maven/com.example/pom.properties",
            "META-INF/maven/a/b/c/pom.properties",
            "META-INF/maven/com.example/foo/pom.xml",
            "META-INF/maven/../foo/pom.properties",
            "META-INF/maven//foo/pom.properties",
            "other/maven/com.example/foo/pom.properties",
        ] {
            assert!(!jar_descriptor_entry_path(name), "{name}");
        }
    }

    #[test]
    fn a_crafted_descriptor_is_sanitised_before_it_reaches_the_refusal() {
        let jar = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/g/a/pom.properties",
            b"groupId=org.evil\nartifactId=foo\nversion=1.0\n",
        )]);
        let identity = read_jar_descriptor_identity(&jar);
        let check = identity.check("com.example", "foo", "1.0");
        assert_eq!(check.divergence().expect("diverges").declared, "org.evil");
    }

    // -- format_key / normalize_name -----------------------------------------

    #[test]
    fn format_key_is_maven() {
        assert_eq!(handler().format_key(), "maven");
    }

    #[test]
    fn normalize_name_is_identity_case_sensitive() {
        // Maven is case-sensitive — no folding of case or separators.
        assert_eq!(
            handler().normalize_name("com.google.guava:guava"),
            "com.google.guava:guava"
        );
        assert_eq!(
            handler().normalize_name("Com.Google.Guava:Guava"),
            "Com.Google.Guava:Guava"
        );
        assert_eq!(handler().normalize_name("a_b:c-d"), "a_b:c-d");
        assert_eq!(handler().normalize_name(""), "");
    }

    #[test]
    fn collision_key_is_none_default() {
        // Maven inherits the trait default — no registration-collision fold.
        assert_eq!(handler().collision_key("com.example:foo"), None);
    }

    // -- build_artifact_logical_path -----------------------------------------

    #[test]
    fn build_logical_path_release_jar() {
        let p = handler()
            .build_artifact_logical_path(
                "com.google.guava:guava",
                "31.1-jre",
                Some("guava-31.1-jre.jar"),
            )
            .unwrap();
        assert_eq!(p, "com/google/guava/guava/31.1-jre/guava-31.1-jre.jar");
    }

    #[test]
    fn build_logical_path_sources_classifier() {
        let p = handler()
            .build_artifact_logical_path(
                "com.google.guava:guava",
                "31.1-jre",
                Some("guava-31.1-jre-sources.jar"),
            )
            .unwrap();
        assert_eq!(
            p,
            "com/google/guava/guava/31.1-jre/guava-31.1-jre-sources.jar"
        );
    }

    #[test]
    fn build_logical_path_requires_filename() {
        let err = handler()
            .build_artifact_logical_path("com.example:foo", "1.0", None)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
    }

    #[test]
    fn build_logical_path_rejects_bad_name() {
        let err = handler()
            .build_artifact_logical_path("no-colon-here", "1.0", Some("x.jar"))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
    }

    // -- build ⇄ parse round-trips -------------------------------------------

    /// Round-trip helper: build a path from (name, version, filename), parse
    /// it back, assert identity + path equality, and assert the path-kind
    /// marker is `file`.
    fn assert_file_round_trip(name: &str, version: &str, filename: &str) {
        let built = handler()
            .build_artifact_logical_path(name, version, Some(filename))
            .unwrap();
        let coords = handler().parse_download_path(&built).unwrap();
        assert_eq!(coords.name, name, "name mismatch for {built}");
        assert_eq!(coords.name_as_published, name);
        assert_eq!(coords.version.as_deref(), Some(version));
        assert_eq!(coords.path, built);
        assert_eq!(coords.format, RepositoryFormat::Maven);
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_FILE));
        // Rebuilding from the parsed coords reproduces the path (symmetry).
        let filename_again = built.rsplit('/').next().unwrap();
        let rebuilt = handler()
            .build_artifact_logical_path(
                &coords.name,
                coords.version.as_deref().unwrap(),
                Some(filename_again),
            )
            .unwrap();
        assert_eq!(rebuilt, built);
    }

    #[test]
    fn round_trip_release_jar() {
        assert_file_round_trip("com.google.guava:guava", "31.1-jre", "guava-31.1-jre.jar");
    }

    #[test]
    fn round_trip_sources_and_javadoc() {
        assert_file_round_trip(
            "com.google.guava:guava",
            "31.1-jre",
            "guava-31.1-jre-sources.jar",
        );
        assert_file_round_trip(
            "com.google.guava:guava",
            "31.1-jre",
            "guava-31.1-jre-javadoc.jar",
        );
    }

    #[test]
    fn round_trip_pom() {
        assert_file_round_trip("com.example:foo", "1.0", "foo-1.0.pom");
    }

    #[test]
    fn round_trip_module_gradle_gmm() {
        assert_file_round_trip("com.example:foo", "1.0", "foo-1.0.module");
    }

    #[test]
    fn round_trip_timestamped_snapshot_jar() {
        // The file path uses the timestamped filename under the base
        // -SNAPSHOT directory; the version segment is the base.
        assert_file_round_trip(
            "com.example:foo",
            "1.0-SNAPSHOT",
            "foo-1.0-20231201.120000-3.jar",
        );
    }

    #[test]
    fn round_trip_deep_group_id() {
        assert_file_round_trip(
            "org.springframework.boot:spring-boot-starter",
            "3.2.0",
            "spring-boot-starter-3.2.0.jar",
        );
    }

    // -- parse: checksum sidecar of a file -----------------------------------

    #[test]
    fn parse_checksum_sidecar_of_file() {
        let coords = handler()
            .parse_download_path("com/google/guava/guava/31.1-jre/guava-31.1-jre.jar.sha1")
            .unwrap();
        assert_eq!(coords.name, "com.google.guava:guava");
        assert_eq!(coords.version.as_deref(), Some("31.1-jre"));
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_FILE));
        // Every sidecar algorithm parses.
        for ext in ["sha1", "md5", "sha256", "sha512"] {
            let path = format!("com/example/foo/1.0/foo-1.0.jar.{ext}");
            let c = handler().parse_download_path(&path).unwrap();
            assert_eq!(c.name, "com.example:foo");
            assert_eq!(coords::path_kind(&c), Some(MAVEN_KIND_FILE));
        }
    }

    // -- parse: A-level metadata ---------------------------------------------

    #[test]
    fn parse_a_level_metadata() {
        let coords = handler()
            .parse_download_path("com/google/guava/guava/maven-metadata.xml")
            .unwrap();
        assert_eq!(coords.name, "com.google.guava:guava");
        // A-level has NO version.
        assert_eq!(coords.version, None);
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_METADATA_A));
    }

    #[test]
    fn parse_a_level_metadata_sidecar() {
        let coords = handler()
            .parse_download_path("com/example/foo/maven-metadata.xml.sha1")
            .unwrap();
        assert_eq!(coords.name, "com.example:foo");
        assert_eq!(coords.version, None);
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_METADATA_A));
    }

    // -- parse: V-level snapshot metadata ------------------------------------

    #[test]
    fn parse_v_level_snapshot_metadata() {
        let coords = handler()
            .parse_download_path("com/example/foo/1.0-SNAPSHOT/maven-metadata.xml")
            .unwrap();
        assert_eq!(coords.name, "com.example:foo");
        // V-level carries the snapshot version.
        assert_eq!(coords.version.as_deref(), Some("1.0-SNAPSHOT"));
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_METADATA_V));
    }

    #[test]
    fn parse_v_level_snapshot_metadata_sidecar() {
        let coords = handler()
            .parse_download_path("com/example/foo/2.3-SNAPSHOT/maven-metadata.xml.md5")
            .unwrap();
        assert_eq!(coords.version.as_deref(), Some("2.3-SNAPSHOT"));
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_METADATA_V));
    }

    #[test]
    fn parse_metadata_disambiguation_non_snapshot_is_a_level() {
        // A non-snapshot segment before maven-metadata.xml is the artifactId,
        // NOT a version → A-level. Here `1.0` is a normal release "version"
        // shape but, sitting before maven-metadata.xml and NOT ending
        // -SNAPSHOT, the disambiguation rule treats it as the artifactId.
        let coords = handler()
            .parse_download_path("com/example/1.0/maven-metadata.xml")
            .unwrap();
        // groupId = com.example, artifactId = "1.0".
        assert_eq!(coords.name, "com.example:1.0");
        assert_eq!(coords.version, None);
        assert_eq!(coords::path_kind(&coords), Some(MAVEN_KIND_METADATA_A));
    }

    // -- parse: rejects -------------------------------------------------------

    #[test]
    fn parse_rejects_empty_and_short() {
        assert!(handler().parse_download_path("").is_err());
        assert!(handler().parse_download_path("a/b").is_err()); // too short
    }

    #[test]
    fn parse_rejects_filename_not_matching_coords() {
        // filename does not start with {artifactId}-{version}.
        let err = handler()
            .parse_download_path("com/example/foo/1.0/totally-unrelated.jar")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
    }

    #[test]
    fn parse_rejects_empty_segment() {
        let err = handler()
            .parse_download_path("com//foo/1.0/foo-1.0.jar")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- validate_maven_coordinate (every reject path) -----------------------

    #[test]
    fn validate_rejects_traversal() {
        let err = validate_maven_coordinate("..", "foo", Some("1.0")).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
        // Embedded traversal inside the dotted groupId.
        let err = validate_maven_coordinate("com...evil", "foo", Some("1.0")).unwrap_err();
        assert!(err.to_string().contains("maven.coordinate"));
        // Traversal in artifactId / version.
        assert!(validate_maven_coordinate("com.example", "..", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some("..")).is_err());
        // The literal `..` in the dotted group as a standalone segment.
        assert!(validate_maven_coordinate("com..example", "foo", Some("1.0")).is_err());
    }

    #[test]
    fn validate_rejects_control_chars() {
        for bad in ["com\rexample", "com\nexample", "com\0example"] {
            let err = validate_maven_coordinate(bad, "foo", Some("1.0")).unwrap_err();
            assert!(matches!(err, DomainError::Validation(_)));
            assert!(err.to_string().contains("maven.coordinate"));
            // Never echo the offending bytes.
            assert!(!err.to_string().contains('\r'));
            assert!(!err.to_string().contains('\n'));
            assert!(!err.to_string().contains('\0'));
        }
        // Control char in artifactId / version too.
        assert!(validate_maven_coordinate("com.example", "fo\no", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some("1.\r0")).is_err());
    }

    #[test]
    fn validate_rejects_path_separator() {
        // A literal slash in any component is traversal/injection.
        assert!(validate_maven_coordinate("com/example", "foo", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "fo/o", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some("1/0")).is_err());
    }

    #[test]
    fn validate_rejects_backslash() {
        // A literal backslash in any coordinate component is rejected
        // (defense-in-depth: Windows-style separator / traversal attempt).
        let err = validate_maven_coordinate("com\\example", "foo", Some("1.0")).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
        // The error must not echo the offending bytes.
        assert!(!err.to_string().contains('\\'));
        assert!(validate_maven_coordinate("com.example", "fo\\o", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some("1\\0")).is_err());

        // A backslash in the filename segment is rejected by `validate_filename`
        // on the public parse path. `foo-1.0\evil.jar` is a single Maven path
        // segment (the splitter only breaks on `/`), so the backslash reaches
        // the filename validator.
        let err = handler()
            .parse_download_path("com/example/foo/1.0/foo-1.0\\evil.jar")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
        assert!(!err.to_string().contains('\\'));
    }

    #[test]
    fn validate_rejects_over_length() {
        let long = "a".repeat(coords::MAVEN_SEGMENT_MAX + 1);
        // Over-long group dot-segment.
        let err = validate_maven_coordinate(&long, "foo", Some("1.0")).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
        // The error must not echo the (huge) input.
        assert!(!err.to_string().contains(&long));
        // Over-long artifactId / version.
        assert!(validate_maven_coordinate("com.example", &long, Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some(&long)).is_err());
        // Boundary: exactly MAX is accepted.
        let at_max = "a".repeat(coords::MAVEN_SEGMENT_MAX);
        validate_maven_coordinate(&at_max, "foo", Some("1.0")).expect("at-cap segment accepted");
    }

    #[test]
    fn validate_rejects_empty() {
        let err = validate_maven_coordinate("", "foo", Some("1.0")).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("maven.coordinate"));
        assert!(validate_maven_coordinate("com.example", "", Some("1.0")).is_err());
        assert!(validate_maven_coordinate("com.example", "foo", Some("")).is_err());
        // An empty version is rejected only when present; None skips it.
        validate_maven_coordinate("com.example", "foo", None).expect("None version is fine");
    }

    #[test]
    fn validate_accepts_real_coordinates() {
        validate_maven_coordinate("com.google.guava", "guava", Some("31.1-jre")).unwrap();
        validate_maven_coordinate(
            "org.springframework.boot",
            "spring-boot-starter",
            Some("3.2.0"),
        )
        .unwrap();
        validate_maven_coordinate("com.example", "foo", Some("1.0-SNAPSHOT")).unwrap();
    }

    // -- classify_group_member -----------------------------------------------

    /// Build a file-shaped coords for a stored path (the shape the ingest
    /// hook hands `classify_group_member`).
    fn file_coords(name: &str, version: &str, path: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.to_string(),
            name_as_published: name.to_string(),
            version: Some(version.to_string()),
            path: path.to_string(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_FILE }),
        }
    }

    #[test]
    fn classify_jar_is_primary() {
        let path = "com/example/foo/1.0/foo-1.0.jar";
        let c = file_coords("com.example:foo", "1.0", path);
        let m = handler().classify_group_member(&c, path).unwrap();
        assert_eq!(m.role, "jar");
        assert!(m.is_primary);
        // Canonicalisation contract: identity-only group coords.
        assert_eq!(m.group_coords.name, "com.example:foo");
        assert_eq!(m.group_coords.name_as_published, "com.example:foo");
        assert_eq!(m.group_coords.version.as_deref(), Some("1.0"));
        assert_eq!(m.group_coords.path, "");
        assert_eq!(m.group_coords.metadata, serde_json::Value::Null);
        assert_eq!(m.group_coords.format, RepositoryFormat::Maven);
    }

    #[test]
    fn classify_pom_is_not_primary() {
        let path = "com/example/foo/1.0/foo-1.0.pom";
        let c = file_coords("com.example:foo", "1.0", path);
        let m = handler().classify_group_member(&c, path).unwrap();
        assert_eq!(m.role, "pom");
        // is_primary=false (packaging not knowable from path — see
        // `is_primary_role` docstring).
        assert!(!m.is_primary);
    }

    #[test]
    fn classify_sources_and_javadoc() {
        let sp = "com/example/foo/1.0/foo-1.0-sources.jar";
        let m = handler()
            .classify_group_member(&file_coords("com.example:foo", "1.0", sp), sp)
            .unwrap();
        assert_eq!(m.role, "sources");
        assert!(!m.is_primary);

        let jp = "com/example/foo/1.0/foo-1.0-javadoc.jar";
        let m = handler()
            .classify_group_member(&file_coords("com.example:foo", "1.0", jp), jp)
            .unwrap();
        assert_eq!(m.role, "javadoc");
        assert!(!m.is_primary);
    }

    #[test]
    fn classify_module_gradle_gmm() {
        let path = "com/example/foo/1.0/foo-1.0.module";
        let m = handler()
            .classify_group_member(&file_coords("com.example:foo", "1.0", path), path)
            .unwrap();
        assert_eq!(m.role, "module");
        assert!(!m.is_primary);
    }

    #[test]
    fn classify_returns_none_for_sidecars() {
        for ext in ["sha1", "md5", "sha256", "sha512"] {
            let path = format!("com/example/foo/1.0/foo-1.0.jar.{ext}");
            let c = file_coords("com.example:foo", "1.0", &path);
            assert!(
                handler().classify_group_member(&c, &path).is_none(),
                ".{ext} sidecar must not be a group member"
            );
        }
    }

    #[test]
    fn classify_returns_none_for_metadata() {
        // A-level metadata coords (version None, marker metadata_a).
        let a = ArtifactCoords {
            name: "com.example:foo".into(),
            name_as_published: "com.example:foo".into(),
            version: None,
            path: "com/example/foo/maven-metadata.xml".into(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_METADATA_A }),
        };
        assert!(handler().classify_group_member(&a, &a.path).is_none());

        // V-level metadata coords.
        let v = ArtifactCoords {
            name: "com.example:foo".into(),
            name_as_published: "com.example:foo".into(),
            version: Some("1.0-SNAPSHOT".into()),
            path: "com/example/foo/1.0-SNAPSHOT/maven-metadata.xml".into(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_METADATA_V }),
        };
        assert!(handler().classify_group_member(&v, &v.path).is_none());

        // Even a file-shaped coords whose filename is maven-metadata.xml
        // returns None (defence in depth on the filename classifier).
        let mp = "com/example/foo/1.0/maven-metadata.xml";
        let c = file_coords("com.example:foo", "1.0", mp);
        assert!(handler().classify_group_member(&c, mp).is_none());
    }

    #[test]
    fn classify_snapshot_group_uses_base_version() {
        // A timestamped snapshot file's stored path sits under the base
        // -SNAPSHOT directory; coords.version is that base. The group's
        // version is therefore the base (NOT the timestamped form).
        let path = "com/example/foo/1.0-SNAPSHOT/foo-1.0-20231201.120000-3.jar";
        let c = file_coords("com.example:foo", "1.0-SNAPSHOT", path);
        let m = handler().classify_group_member(&c, path).unwrap();
        assert_eq!(m.role, "jar");
        assert!(m.is_primary);
        // Group version is the base -SNAPSHOT, not the timestamp.
        assert_eq!(m.group_coords.version.as_deref(), Some("1.0-SNAPSHOT"));
        assert_eq!(m.group_coords.path, "");
        assert_eq!(m.group_coords.metadata, serde_json::Value::Null);
    }

    #[test]
    fn classify_war_and_other_packaging_is_jar_role() {
        // Non-jar binary packaging (.war/.aar/.ear) classifies as the binary
        // `jar` role for grouping purposes.
        for path in [
            "com/example/foo/1.0/foo-1.0.war",
            "com/example/foo/1.0/foo-1.0.aar",
        ] {
            let c = file_coords("com.example:foo", "1.0", path);
            let m = handler().classify_group_member(&c, path).unwrap();
            assert_eq!(m.role, "jar");
            assert!(m.is_primary);
        }
    }

    // -- resolve_mutable_version (trait method) -------------------------------

    #[test]
    fn resolve_mutable_version_picks_highest() {
        let avail = [
            "com/example/foo/1.0-SNAPSHOT/foo-1.0-20231201.120000-1.jar",
            "com/example/foo/1.0-SNAPSHOT/foo-1.0-20231201.120000-3.jar",
        ];
        let refs: Vec<&str> = avail.to_vec();
        let got = handler()
            .resolve_mutable_version("com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar", &refs)
            .unwrap();
        assert_eq!(
            got.as_deref(),
            Some("com/example/foo/1.0-SNAPSHOT/foo-1.0-20231201.120000-3.jar")
        );
    }

    #[test]
    fn resolve_mutable_version_none_for_non_snapshot() {
        let got = handler()
            .resolve_mutable_version(
                "com/example/foo/1.0/foo-1.0.jar",
                &["com/example/foo/1.0/foo-1.0.jar"],
            )
            .unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn resolve_mutable_version_none_for_empty_available() {
        let got = handler()
            .resolve_mutable_version("com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar", &[])
            .unwrap();
        assert_eq!(got, None);
    }

    // -- upstream_checksum_metadata_path (deferred prefetch floor) ------------

    /// Sample file coords for the trait-method floor tests.
    fn sample_file_coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "com.google.guava:guava".into(),
            name_as_published: "com.google.guava:guava".into(),
            version: Some("31.1-jre".into()),
            path: "com/google/guava/guava/31.1-jre/guava-31.1-jre.jar".into(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_FILE }),
        }
    }

    #[test]
    fn upstream_checksum_metadata_path_returns_sha1_floor() {
        let coords = sample_file_coords();
        assert_eq!(
            handler().upstream_checksum_metadata_path(&coords),
            Some("com/google/guava/guava/31.1-jre/guava-31.1-jre.jar.sha1".to_string()),
            "the floor is the artifact path + .sha1 (ADR 0033)"
        );
    }

    #[test]
    fn upstream_checksum_metadata_path_none_without_version() {
        // An A-level metadata coords (version None) has no per-artifact
        // checksum to fetch.
        let coords = ArtifactCoords {
            name: "com.example:foo".into(),
            name_as_published: "com.example:foo".into(),
            version: None,
            path: "com/example/foo/maven-metadata.xml".into(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_METADATA_A }),
        };
        assert_eq!(handler().upstream_checksum_metadata_path(&coords), None);
    }

    #[test]
    fn upstream_checksum_metadata_path_none_for_empty_path() {
        // Group coords (path empty) carry no fetchable sidecar path.
        let coords = ArtifactCoords {
            name: "com.example:foo".into(),
            name_as_published: "com.example:foo".into(),
            version: Some("1.0".into()),
            path: String::new(),
            format: RepositoryFormat::Maven,
            metadata: serde_json::Value::Null,
        };
        assert_eq!(handler().upstream_checksum_metadata_path(&coords), None);
    }

    // -- parse_upstream_checksum (deferred prefetch floor) -------------------

    const SHA1_HEX: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";

    #[test]
    fn parse_upstream_checksum_bare_hex_to_sha1() {
        let coords = sample_file_coords();
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(SHA1_HEX.as_bytes()), &coords)
            .unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha1);
        assert_eq!(cs.hex(), SHA1_HEX);
    }

    #[test]
    fn parse_upstream_checksum_tolerates_trailing_filename() {
        // GNU coreutils shape: `<hex>  <filename>` — take the first token.
        let coords = sample_file_coords();
        let body = format!("{SHA1_HEX}  guava-31.1-jre.jar");
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
            .unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha1);
        assert_eq!(cs.hex(), SHA1_HEX);
    }

    #[test]
    fn parse_upstream_checksum_uppercase_is_lowercased() {
        let coords = sample_file_coords();
        let upper = SHA1_HEX.to_ascii_uppercase();
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(upper.as_bytes()), &coords)
            .unwrap();
        assert_eq!(cs.hex(), SHA1_HEX);
    }

    #[test]
    fn parse_upstream_checksum_empty_body_rejected() {
        let coords = sample_file_coords();
        for body in ["", "   ", "\n\t "] {
            let err = handler()
                .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
                .unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "empty/whitespace body must be Validation, got {err:?}"
            );
        }
    }

    #[test]
    fn parse_upstream_checksum_garbage_body_rejected() {
        // A non-hex / wrong-length token fails the SHA-1 shape check in
        // UpstreamPublishedChecksum::new (no soft-fail, ADR 0006).
        let coords = sample_file_coords();
        for body in ["not-a-digest", "deadbeef", "z".repeat(40).as_str()] {
            let err = handler()
                .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
                .unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "garbage body must be Validation, got {err:?}"
            );
        }
    }

    // -- parse_sidecar_hex (shared bare-hex token parser) --------------------

    #[test]
    fn parse_sidecar_hex_bare_and_suffixed() {
        assert_eq!(parse_sidecar_hex(SHA1_HEX).unwrap(), SHA1_HEX);
        assert_eq!(
            parse_sidecar_hex(&format!("{SHA1_HEX}  foo.jar")).unwrap(),
            SHA1_HEX
        );
        // Leading whitespace + trailing newline are tolerated.
        assert_eq!(
            parse_sidecar_hex(&format!("  {SHA1_HEX}\n")).unwrap(),
            SHA1_HEX
        );
        // Mixed case is lowercased.
        assert_eq!(
            parse_sidecar_hex(&SHA1_HEX.to_ascii_uppercase()).unwrap(),
            SHA1_HEX
        );
    }

    #[test]
    fn parse_sidecar_hex_empty_rejected() {
        assert!(matches!(
            parse_sidecar_hex(""),
            Err(DomainError::Validation(_))
        ));
        assert!(matches!(
            parse_sidecar_hex("   \n\t"),
            Err(DomainError::Validation(_))
        ));
    }

    // -- VersionDiscovery ----------------------------------------------------

    /// The capability group, via the accessor the consumers actually call.
    fn discovery() -> &'static dyn VersionDiscovery {
        static HANDLER: MavenFormatHandler = MavenFormatHandler;
        HANDLER
            .version_discovery()
            .expect("maven declares VersionDiscovery")
    }

    /// The POM is the only stored shape a cascade can read, and the
    /// jar — which is most of what a Maven repository holds — is not
    /// one. Every refused name below is a real member of a published
    /// Maven coordinate's directory, and handing any of them to
    /// `extract_dependency_specs` yields `Err`, because none of them is
    /// XML with a `<project>` root.
    #[test]
    fn path_carries_dependency_specs_admits_the_pom_and_nothing_else() {
        let vd = discovery();

        for admitted in [
            "com/example/lib/1.0.0/lib-1.0.0.pom",
            "com/example/lib/1.0.0/LIB-1.0.0.POM",
            "lib-1.0.0.pom",
        ] {
            assert!(
                vd.path_carries_dependency_specs(admitted),
                "the POM carries the declarations: {admitted}"
            );
        }

        for refused in [
            // The measured failure: the extractor is handed a ZIP and
            // reports its header as the XML root element.
            "com/example/lib/1.0.0/lib-1.0.0.jar",
            "com/example/lib/1.0.0/lib-1.0.0-sources.jar",
            "com/example/lib/1.0.0/lib-1.0.0-javadoc.jar",
            "com/example/lib/1.0.0/lib-1.0.0.war",
            "com/example/lib/1.0.0/lib-1.0.0.aar",
            "com/example/lib/1.0.0/lib-1.0.0.module",
            "com/example/lib/1.0.0/lib-1.0.0.jar.asc",
            // A sidecar beside the POM is still not the POM.
            "com/example/lib/1.0.0/lib-1.0.0.pom.sha1",
            "com/example/lib/maven-metadata.xml",
        ] {
            assert!(
                !vd.path_carries_dependency_specs(refused),
                "not a POM, so nothing declares dependencies here: {refused}"
            );
        }
    }

    /// A directory component that happens to carry a dot does not make
    /// the artifact a POM — the predicate reads the file name, the way
    /// `classify_scan_kind` does, not the longest dotted run in the
    /// path.
    #[test]
    fn path_carries_dependency_specs_reads_the_file_name_not_the_directory() {
        assert!(!discovery().path_carries_dependency_specs("com/example.pom/lib/1.0.0/lib.jar"));
    }

    #[test]
    fn maven_declares_version_discovery() {
        assert!(handler().version_discovery().is_some());
    }

    #[test]
    fn upstream_metadata_path_is_the_a_level_document() {
        assert_eq!(
            discovery().upstream_metadata_path("com.google.guava:guava"),
            Some("/com/google/guava/guava/maven-metadata.xml".to_string()),
        );
    }

    #[test]
    fn upstream_metadata_path_differs_from_the_per_file_checksum_floor() {
        // The two are structurally distinct for Maven: the version set is
        // artifact-level, each checksum sits beside its own file.
        let coords = sample_file_coords();
        assert_ne!(
            discovery().upstream_metadata_path(&coords.name),
            handler().upstream_checksum_metadata_path(&coords),
        );
    }

    #[test]
    fn upstream_metadata_path_rejects_a_non_ga_or_unsafe_package() {
        for package in [
            "no-colon-here",
            ":empty-group",
            "group:",
            "com.example:..",
            "com..example:foo",
            "com/example:foo",
            "com.example:fo\no",
        ] {
            assert_eq!(
                discovery().upstream_metadata_path(package),
                None,
                "{package} must not compose an upstream path"
            );
        }
    }

    #[test]
    fn upstream_metadata_accept_is_empty() {
        assert!(discovery().upstream_metadata_accept().is_empty());
    }

    #[test]
    fn extract_upstream_versions_reads_the_a_level_list() {
        let body = br#"<metadata><versioning><versions>
            <version>31.1-jre</version><version>32.1.3-jre</version>
        </versions></versioning></metadata>"#;
        let got = discovery()
            .extract_upstream_versions(&mut Cursor::new(&body[..]))
            .unwrap();
        assert_eq!(got, ["31.1-jre", "32.1.3-jre"]);
    }

    #[test]
    fn extract_upstream_versions_degrades_open_on_a_malformed_body() {
        let got = discovery()
            .extract_upstream_versions(&mut Cursor::new(b"not xml".as_slice()))
            .expect("a malformed body is no signal, not an error");
        assert!(got.is_empty());
    }

    #[test]
    fn extract_upstream_versions_rejects_an_over_cap_body() {
        let oversized = vec![b'x'; metadata::UPSTREAM_METADATA_MAX_BYTES + 1];
        let err = discovery()
            .extract_upstream_versions(&mut Cursor::new(oversized.as_slice()))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn extract_dependency_specs_reads_the_poms_own_dependencies() {
        let body = br#"<project>
            <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version>
            <dependencies>
              <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>
                <version>31.1-jre</version></dependency>
              <dependency><groupId>org.junit</groupId><artifactId>junit</artifactId>
                <version>5.10.0</version><scope>test</scope></dependency>
            </dependencies>
        </project>"#;
        let specs = discovery()
            .extract_dependency_specs(&mut Cursor::new(&body[..]))
            .unwrap();
        assert_eq!(
            specs,
            [DependencySpec {
                name: "com.google.guava:guava".to_string(),
                range: "31.1-jre".to_string(),
            }]
        );
    }

    #[test]
    fn extract_dependency_specs_is_ok_with_the_parent_when_versions_are_inherited() {
        // The distinction the cascade depends on: a POM this reader cannot
        // fully resolve partially warms the tree, it does not abort it —
        // and what it warms includes the parent, without which the
        // consumer never reaches the dependency list at all.
        let body = br#"<project>
            <parent><groupId>org.springframework.boot</groupId>
              <artifactId>spring-boot-starter-parent</artifactId>
              <version>3.2.0</version></parent>
            <artifactId>demo</artifactId>
            <dependencies><dependency><groupId>org.springframework.boot</groupId>
              <artifactId>spring-boot-starter-web</artifactId></dependency></dependencies>
        </project>"#;
        let specs = discovery()
            .extract_dependency_specs(&mut Cursor::new(&body[..]))
            .expect("a parent-managed POM is valid input");
        assert_eq!(
            specs,
            [DependencySpec {
                name: "org.springframework.boot:spring-boot-starter-parent".to_string(),
                range: "3.2.0".to_string(),
            }]
        );
    }

    /// The two-level cascade a Spring Boot pull produces: the consumer POM
    /// warms its parent and the BOM its `<dependencyManagement>` imports,
    /// and the version-table row beside that import stays a row.
    #[test]
    fn extract_dependency_specs_follows_the_parent_and_the_bom_import() {
        let body = br#"<project>
            <parent><groupId>org.springframework.boot</groupId>
              <artifactId>spring-boot-starter-parent</artifactId>
              <version>3.3.5</version></parent>
            <artifactId>demo</artifactId>
            <dependencyManagement><dependencies>
              <dependency><groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-dependencies</artifactId>
                <version>3.3.5</version><type>pom</type><scope>import</scope></dependency>
              <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>
                <version>2.0.9</version></dependency>
            </dependencies></dependencyManagement>
        </project>"#;
        let specs = discovery()
            .extract_dependency_specs(&mut Cursor::new(&body[..]))
            .expect("a BOM-importing POM is valid input");
        assert_eq!(
            specs,
            [
                DependencySpec {
                    name: "org.springframework.boot:spring-boot-starter-parent".to_string(),
                    range: "3.3.5".to_string(),
                },
                DependencySpec {
                    name: "org.springframework.boot:spring-boot-dependencies".to_string(),
                    range: "3.3.5".to_string(),
                },
            ]
        );
    }

    /// A pure BOM with no imports of its own: `Ok` with no edge, which is
    /// what the cascade's `deps_extracted=0` reports for a leaf too. The
    /// `info!` this exercises is what tells the two apart, carrying the
    /// managed-coordinate count the POM declared.
    #[test]
    fn extract_dependency_specs_is_ok_and_empty_for_a_pure_bom() {
        let body = br#"<project>
            <groupId>org.junit</groupId><artifactId>junit-bom</artifactId>
            <version>5.14.4</version><packaging>pom</packaging>
            <dependencyManagement><dependencies>
              <dependency><groupId>org.junit.jupiter</groupId>
                <artifactId>junit-jupiter-api</artifactId>
                <version>5.14.4</version></dependency>
              <dependency><groupId>org.junit.platform</groupId>
                <artifactId>junit-platform-launcher</artifactId>
                <version>1.14.4</version></dependency>
            </dependencies></dependencyManagement>
        </project>"#;
        let specs = discovery()
            .extract_dependency_specs(&mut Cursor::new(&body[..]))
            .expect("a pure BOM is valid input");
        assert!(specs.is_empty());
    }

    #[test]
    fn extract_dependency_specs_errs_on_non_pom_bytes() {
        let err = discovery()
            .extract_dependency_specs(&mut Cursor::new(b"PK\x03\x04".as_slice()))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn resolve_range_max_pins_the_soft_requirement_exactly() {
        let available = ["31.0-jre", "31.1-jre", "32.1.3-jre"];
        assert_eq!(
            discovery()
                .resolve_range_max("31.1-jre", &available)
                .unwrap()
                .as_deref(),
            Some("31.1-jre"),
            "a bare Maven version is a soft requirement — only itself satisfies it",
        );
    }

    #[test]
    fn resolve_range_max_is_none_when_upstream_lacks_the_version() {
        assert_eq!(
            discovery()
                .resolve_range_max("9.9.9", &["1.0", "2.0"])
                .unwrap(),
            None
        );
        assert_eq!(discovery().resolve_range_max("1.0", &[]).unwrap(), None);
    }

    #[test]
    fn resolve_range_max_ignores_surrounding_whitespace() {
        assert_eq!(
            discovery()
                .resolve_range_max("  1.0  ", &["1.0"])
                .unwrap()
                .as_deref(),
            Some("1.0")
        );
    }

    #[test]
    fn resolve_range_max_returns_the_upstream_spelling_verbatim() {
        // The returned string feeds a pull-through path, so it must be the
        // upstream entry, not a re-serialisation of the declared version.
        let out = discovery()
            .resolve_range_max("1.0", &[" 1.0 "])
            .unwrap()
            .expect("matched");
        assert_eq!(out, " 1.0 ");
    }

    // -- download legs -------------------------------------------------------

    fn maven_legs(name: &str, version: Option<&str>) -> DomainResult<DownloadResolution> {
        let coords =
            crate::test_support::download_leg_coords(name, version, RepositoryFormat::Maven);
        discovery().download_legs(&coords, &crate::test_support::InMemoryDocuments(Vec::new()))
    }

    #[test]
    fn download_metadata_requests_are_none_because_the_coordinate_composes_every_path() {
        let coords = crate::test_support::download_leg_coords(
            "org.example:demo",
            Some("1.0"),
            RepositoryFormat::Maven,
        );
        assert!(discovery().download_metadata_requests(&coords).is_empty());
    }

    #[test]
    fn download_legs_are_the_pom_gating_the_jar_each_probing_its_own_sidecars() {
        let legs = legs_of(maven_legs("org.example:demo", Some("1.0")));
        let leg = |path: &str, gates_the_remaining_legs: bool| DownloadLeg {
            logical_path: path.to_string(),
            filename: None,
            reference: DownloadRef::MappedPath(path.to_string()),
            checksum: ChecksumSource::Probe(
                [
                    (HashAlgorithm::Sha512, "sha512"),
                    (HashAlgorithm::Sha256, "sha256"),
                    (HashAlgorithm::Sha1, "sha1"),
                ]
                .map(|(algorithm, ext)| ChecksumCandidate {
                    path: format!("{path}.{ext}"),
                    algorithm,
                })
                .to_vec(),
            ),
            gates_the_remaining_legs,
        };
        assert_eq!(
            legs.into_iter().collect::<DomainResult<Vec<_>>>().unwrap(),
            vec![
                leg("org/example/demo/1.0/demo-1.0.pom", true),
                leg("org/example/demo/1.0/demo-1.0.jar", false),
            ]
        );
    }

    #[test]
    fn download_legs_refuse_a_package_that_is_not_group_colon_artifact() {
        for name in ["org.example.demo", ":demo", "org.example:"] {
            let err = maven_legs(name, Some("1.0")).unwrap_err();
            assert!(
                err.to_string().contains("\"groupId:artifactId\""),
                "{name}: got {err:?}"
            );
        }
    }

    #[test]
    fn download_legs_refuse_a_gav_the_path_guard_rejects() {
        let err = maven_legs("org.example:demo", Some("..")).unwrap_err();
        assert!(
            err.to_string().contains("invalid GAV coordinate"),
            "got {err:?}"
        );
    }

    #[test]
    fn download_legs_refuse_coords_without_a_version() {
        let err = maven_legs("org.example:demo", None).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn parse_probed_checksum_reads_the_first_token_as_the_probed_algorithm() {
        let sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        let parsed = discovery()
            .parse_probed_checksum(
                HashAlgorithm::Sha256,
                &mut format!("{sha256}  demo-1.0.jar\n").as_bytes(),
            )
            .unwrap();
        assert_eq!(parsed.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(parsed.hex(), sha256.to_ascii_lowercase());
    }

    #[test]
    fn parse_probed_checksum_refuses_a_body_that_is_not_the_probed_digest() {
        let bodies: [&[u8]; 3] = [b"", SHA1_HEX.as_bytes(), b"\xff\xfe"];
        for body in bodies {
            assert!(
                discovery()
                    .parse_probed_checksum(HashAlgorithm::Sha512, &mut &body[..])
                    .is_err(),
                "{body:?}"
            );
        }
    }

    // -- PayloadSbom / extract_sbom_from_payload ------------------------------

    fn payload_sbom() -> &'static dyn PayloadSbom {
        static HANDLER: MavenFormatHandler = MavenFormatHandler;
        HANDLER.payload_sbom().expect("maven declares PayloadSbom")
    }

    /// Wrap a `<dependencies>`/`<dependencyManagement>` fragment in a
    /// minimal well-formed POM, mirroring `pom.rs`'s own `pom_with` test
    /// helper.
    fn pom_wrapped(body: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.2.3</version>
{body}
</project>"#
        )
    }

    #[test]
    fn maven_declares_payload_sbom() {
        assert!(handler().payload_sbom().is_some());
    }

    #[test]
    fn extract_sbom_pom_yields_three_components_and_subject() {
        let xml = pom_wrapped(
            r#"<dependencyManagement>
                 <dependencies>
                   <dependency>
                     <groupId>com.example</groupId><artifactId>managed-lib</artifactId>
                     <version>2.0</version>
                   </dependency>
                 </dependencies>
               </dependencyManagement>
               <dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
                   <version>1.1</version>
                 </dependency>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>runtime-lib</artifactId>
                   <version>1.2</version><scope>runtime</scope>
                 </dependency>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>managed-lib</artifactId>
                 </dependency>
               </dependencies>"#,
        );
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.pom",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(xml.as_bytes()),
            )
            .expect("well-formed pom parses");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        assert_eq!(extraction.skipped_non_registry, 0);
        let sbom = extraction.sbom.expect("sbom present");
        let subject = sbom.subject.expect("subject present");
        assert_eq!(subject.purl, "pkg:maven/com.example/app@1.2.3");
        assert_eq!(subject.ecosystem, Ecosystem::Maven);
        assert!(subject.direct_dependency);
        assert_eq!(sbom.components.len(), 3);
        let purls: Vec<&str> = sbom.components.iter().map(|c| c.purl.as_str()).collect();
        assert!(purls.contains(&"pkg:maven/com.example/compile-lib@1.1"));
        assert!(purls.contains(&"pkg:maven/com.example/runtime-lib@1.2"));
        assert!(
            purls.contains(&"pkg:maven/com.example/managed-lib@2.0"),
            "the dependencyManagement-resolved dependency must carry its managed version"
        );
        for c in &sbom.components {
            assert!(c.direct_dependency);
            assert!(c.licenses.is_empty());
            assert_eq!(c.ecosystem, Ecosystem::Maven);
        }
    }

    #[test]
    fn extract_sbom_pom_omits_property_and_range_dependencies_but_keeps_the_subject() {
        let xml = pom_wrapped(
            r#"<dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>prop-lib</artifactId>
                   <version>${undeclared.version}</version>
                 </dependency>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>range-lib</artifactId>
                   <version>[1.0,2.0)</version>
                 </dependency>
               </dependencies>"#,
        );
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.pom",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(xml.as_bytes()),
            )
            .expect("well-formed pom parses even when every dependency is skipped");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        let sbom = extraction.sbom.expect("sbom present");
        assert!(
            sbom.components.is_empty(),
            "an unresolved property and an unsupported range must not become components"
        );
        assert!(
            sbom.subject.is_some(),
            "subject stays present so osv can still query the artifact's own coordinate"
        );
    }

    #[test]
    fn extract_sbom_pom_reads_from_a_streaming_payload() {
        let xml = pom_wrapped(
            r#"<dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
                   <version>1.1</version>
                 </dependency>
               </dependencies>"#,
        );
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.pom",
        );
        let stream: Box<dyn Read + Send> = Box::new(Cursor::new(xml.into_bytes()));
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::ReadStream(stream),
            )
            .expect("pom parses from a streaming payload");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        assert_eq!(extraction.sbom.expect("sbom present").components.len(), 1);
    }

    #[test]
    fn extract_sbom_pom_degrades_to_unusable_lockfile_on_malformed_xml() {
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.pom",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(b"not xml"),
            )
            .expect("a malformed pom degrades softly rather than erroring");
        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        let sbom = extraction.sbom.expect("subject-only fallback");
        assert!(sbom.components.is_empty());
        assert!(sbom.subject.is_some());
    }

    #[test]
    fn extract_sbom_jar_with_embedded_pom_matches_the_pom_case() {
        let xml = pom_wrapped(
            r#"<dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
                   <version>1.1</version>
                 </dependency>
               </dependencies>"#,
        );
        let jar_bytes = crate::test_support::build_wheel_zip(&[
            ("META-INF/maven/com.example/app/pom.xml", xml.as_bytes()),
            ("com/example/App.class", b"\xCA\xFE\xBA\xBE".as_slice()),
        ]);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("jar zip opens");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        let sbom = extraction.sbom.expect("sbom present");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(
            sbom.components[0].purl,
            "pkg:maven/com.example/compile-lib@1.1"
        );
        let subject = sbom.subject.expect("subject present");
        assert_eq!(subject.purl, "pkg:maven/com.example/app@1.2.3");
    }

    #[test]
    fn extract_sbom_jar_accepts_embedded_pom_above_ten_times_compressed_size() {
        let dependency = r#"<dependency>
            <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
            <version>1.1</version>
        </dependency>"#;
        let xml = pom_wrapped(&format!(
            "<dependencies>{}</dependencies>",
            dependency.repeat(120)
        ));
        let entry_path = "META-INF/maven/com.example/app/pom.xml";
        let jar_bytes = crate::test_support::build_wheel_zip(&[(entry_path, xml.as_bytes())]);
        {
            let mut archive =
                zip::ZipArchive::new(Cursor::new(&jar_bytes)).expect("fixture zip opens");
            let entry = archive.by_name(entry_path).expect("fixture POM exists");
            assert_eq!(entry.size(), xml.len() as u64);
            assert!(
                entry.size()
                    > entry.compressed_size() * crate::archive_bounds::COMPRESSION_RATIO_LIMIT,
                "fixture must compress beyond the walk's ratio limit"
            );
        }

        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("jar zip opens");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        assert!(!extraction.sbom.expect("sbom present").components.is_empty());
    }

    #[test]
    fn extract_sbom_jar_refuses_embedded_pom_above_named_ceiling() {
        let xml = pom_wrapped(&format!(
            "<description>{}</description>",
            "x".repeat(crate::archive_bounds::MAX_NAMED_ZIP_OUTPUT_BYTES as usize)
        ));
        assert!(xml.len() as u64 > crate::archive_bounds::MAX_NAMED_ZIP_OUTPUT_BYTES);
        assert!(pom::parse_pom_dependencies(&mut Cursor::new(xml.as_bytes())).is_ok());
        let entry_path = "META-INF/maven/com.example/app/pom.xml";
        let jar_bytes = crate::test_support::build_wheel_zip(&[(entry_path, xml.as_bytes())]);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("oversized POM degrades softly");
        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        assert!(extraction
            .sbom
            .expect("subject-only fallback")
            .components
            .is_empty());
    }

    #[test]
    fn extract_sbom_jar_with_1030_entries_reads_the_named_pom() {
        const JAR_ENTRIES: usize = 1030;
        const { assert!(JAR_ENTRIES > crate::archive_bounds::MAX_ENTRIES) };
        let xml = pom_wrapped(
            r#"<dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
                   <version>1.1</version>
                 </dependency>
               </dependencies>"#,
        );
        let names: Vec<String> = (0..JAR_ENTRIES - 2)
            .map(|i| format!("com/example/C{i}.class"))
            .collect();
        let mut files: Vec<(&str, &[u8])> = vec![
            (
                "META-INF/maven/com.example/app/pom.properties",
                b"groupId=com.example\nartifactId=app\nversion=1.2.3\n",
            ),
            ("META-INF/maven/com.example/app/pom.xml", xml.as_bytes()),
        ];
        files.extend(
            names
                .iter()
                .map(|name| (name.as_str(), b"class".as_slice())),
        );
        assert_eq!(files.len(), JAR_ENTRIES);
        let jar_bytes = crate::test_support::build_wheel_zip(&files);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("jar zip opens");
        assert_eq!(extraction.resolution, SbomResolution::Resolved);
        let sbom = extraction.sbom.expect("sbom present");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(
            sbom.components[0].purl,
            "pkg:maven/com.example/compile-lib@1.1"
        );
        assert_eq!(
            read_jar_descriptor_identity(&jar_bytes),
            JarDescriptorIdentity::Undeclared {
                reason: "jar zip walk stopped by the archive bounds",
            },
        );
    }

    #[test]
    fn extract_sbom_jar_without_embedded_pom_is_a_subject_only_leaf() {
        let jar_bytes = crate::test_support::build_wheel_zip(&[(
            "com/example/App.class",
            b"\xCA\xFE\xBA\xBE".as_slice(),
        )]);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("jar zip opens");
        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        let sbom = extraction
            .sbom
            .expect("sbom present — the leaf case still lets osv query the artifact");
        assert!(sbom.components.is_empty());
        let subject = sbom.subject.expect("subject present");
        assert_eq!(subject.purl, "pkg:maven/com.example/app@1.2.3");
    }

    #[test]
    fn extract_sbom_jar_ignores_a_traversal_named_entry_without_panicking() {
        let xml = pom_wrapped(
            r#"<dependencies>
                 <dependency>
                   <groupId>com.example</groupId><artifactId>compile-lib</artifactId>
                   <version>1.1</version>
                 </dependency>
               </dependencies>"#,
        );
        // Not the exact expected embedded-POM path — a traversal-shaped
        // entry name must never be treated as the artifact's own POM.
        let jar_bytes = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/../../../../etc/passwd",
            xml.as_bytes(),
        )]);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&jar_bytes),
            )
            .expect("jar zip opens without panicking on a traversal-shaped entry name");
        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        assert!(extraction
            .sbom
            .expect("subject-only leaf")
            .components
            .is_empty());
    }

    #[test]
    fn jar_embedded_pom_lookup_refuses_a_traversal_shaped_expected_path() {
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let subject = maven_subject_component(&coords).expect("valid subject");
        let jar_bytes = crate::test_support::build_wheel_zip(&[(
            "META-INF/maven/../app/pom.xml",
            b"<project/>".as_slice(),
        )]);
        let extraction =
            jar_embedded_pom_sbom_from_zip(Cursor::new(jar_bytes), &coords, "..", "app", subject)
                .expect("traversal path degrades softly");
        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
    }

    #[test]
    fn extract_sbom_jar_degrades_to_subject_only_when_not_a_valid_zip() {
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(b"not a zip"),
            )
            .expect("a non-zip jar degrades softly rather than erroring");
        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        let sbom = extraction.sbom.expect("subject-only fallback");
        assert!(sbom.components.is_empty());
        assert!(sbom.subject.is_some());
    }

    #[test]
    fn extract_sbom_jar_reads_from_a_streaming_payload() {
        let jar_bytes = crate::test_support::build_wheel_zip(&[(
            "com/example/App.class",
            b"\xCA\xFE\xBA\xBE".as_slice(),
        )]);
        let coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.jar",
        );
        let stream: Box<dyn Read + Send> = Box::new(Cursor::new(jar_bytes));
        let extraction = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::ReadStream(stream),
            )
            .expect("jar zip opens from a streaming payload");
        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
    }

    #[test]
    fn extract_sbom_returns_none_for_non_manifest_roles() {
        for path in [
            "com/example/app/1.2.3/app-1.2.3.jar.sha1",
            "com/example/app/maven-metadata.xml",
            "com/example/app/1.2.3/app-1.2.3-sources.jar",
            "com/example/app/1.2.3/app-1.2.3-javadoc.jar",
            "com/example/app/1.2.3/app-1.2.3.module",
        ] {
            let coords = file_coords("com.example:app", "1.2.3", path);
            let extraction = payload_sbom()
                .extract_sbom_from_payload(
                    &coords,
                    &serde_json::Value::Null,
                    PayloadAccess::Bytes(b"<project/>"),
                )
                .unwrap_or_else(|e| panic!("non-manifest role {path} must never error: {e}"));
            assert_eq!(extraction.sbom, None, "role for {path} must yield no SBOM");
            assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
            assert_eq!(extraction.skipped_non_registry, 0);
        }
    }

    #[test]
    fn extract_sbom_errs_when_coords_name_is_not_colon_joined() {
        let mut coords = file_coords(
            "com.example:app",
            "1.2.3",
            "com/example/app/1.2.3/app-1.2.3.pom",
        );
        coords.name = "not-a-ga-name".to_string();
        let err = payload_sbom()
            .extract_sbom_from_payload(
                &coords,
                &serde_json::Value::Null,
                PayloadAccess::Bytes(b"<project/>"),
            )
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- scan_kind -----------------------------------------------------------

    /// Maven's classification is the path extension: the Java-archive set
    /// keeps its suffix for Trivy's JAR analyser, a `.pom` is analysed as
    /// `pom.xml`, and every other Maven row (sidecars, `maven-metadata.xml`,
    /// `.module`, `.aar`) has no analyser at all.
    #[test]
    fn scan_kind_classifies_maven_paths_by_extension() {
        let cases: &[(&str, ArtifactKind)] = &[
            (
                "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/app/1.0.0/app-1.0.0.war",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/app/1.0.0/app-1.0.0.ear",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/app/1.0.0/app-1.0.0.par",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/app/1.0.0/APP-1.0.0.JAR",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/lib/1.0.0/lib-1.0.0-sources.jar",
                ArtifactKind::MavenJar,
            ),
            (
                "com/example/lib/1.0.0/lib-1.0.0.pom",
                ArtifactKind::MavenPom,
            ),
            (
                "com/example/lib/1.0.0/lib-1.0.0.jar.sha1",
                ArtifactKind::Other,
            ),
            (
                "com/example/lib/1.0.0/lib-1.0.0.module",
                ArtifactKind::Other,
            ),
            ("com/example/lib/1.0.0/lib-1.0.0.aar", ArtifactKind::Other),
            ("com/example/lib/maven-metadata.xml", ArtifactKind::Other),
        ];
        for (path, expected) in cases {
            assert_eq!(
                MavenFormatHandler.scan_kind(&crate::test_support::artifact_row_at(path)),
                *expected,
                "{path}"
            );
        }
    }

    /// A filename with no dot at all cannot name a packaging, so it
    /// classifies as `Other` rather than panicking on the missing
    /// extension.
    #[test]
    fn scan_kind_handles_a_path_with_no_extension() {
        assert_eq!(
            MavenFormatHandler.scan_kind(&crate::test_support::artifact_row_at("noextension")),
            ArtifactKind::Other
        );
        assert_eq!(
            MavenFormatHandler.scan_kind(&crate::test_support::artifact_row_at("a/b/c/plain")),
            ArtifactKind::Other
        );
    }

    /// A dot in a *directory* name must not be mistaken for the file's
    /// extension — the classification reads the last path segment only.
    #[test]
    fn scan_kind_reads_the_extension_from_the_last_segment() {
        assert_eq!(
            MavenFormatHandler.scan_kind(&crate::test_support::artifact_row_at(
                "com/example.jar/lib/lib"
            )),
            ArtifactKind::Other
        );
    }

    // -- payload materialisation ---------------------------------------

    /// A Maven row named `name` at `path`, at `version`.
    fn maven_row(
        name: &str,
        version: Option<&str>,
        path: &str,
    ) -> hort_domain::entities::artifact::Artifact {
        let mut row = crate::test_support::artifact_row_at(path);
        row.name = name.to_string();
        row.name_as_published = name.to_string();
        row.version = version.map(str::to_string);
        row
    }

    fn leaf(name: &str, version: Option<&str>, path: &str) -> String {
        java_archive_leaf(&maven_row(name, version, path))
            .as_str()
            .to_string()
    }

    #[test]
    fn a_java_archive_keeps_its_own_name_and_suffix() {
        for (path, expected) in [
            (
                "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar",
                "log4j-core-2.14.1.jar",
            ),
            ("com/example/app/1.0/app-1.0.war", "app-1.0.war"),
            ("com/example/app/1.0/app-1.0.EAR", "app-1.0.EAR"),
        ] {
            assert_eq!(leaf("com.example:app", Some("1.0"), path), expected);
        }
    }

    #[test]
    fn a_java_archive_name_is_reconstructed_from_coordinates_when_the_path_is_unusable() {
        // A path whose last segment is not a Java archive name at all.
        assert_eq!(
            leaf(
                "org.apache.logging.log4j:log4j-core",
                Some("2.14.1"),
                "org/apache/logging/log4j/log4j-core/2.14.1/"
            ),
            "log4j-core-2.14.1.jar"
        );
        // A Java-archive suffix on a name that is not a contained one.
        assert_eq!(leaf("g:a", Some("1.0"), "g/a/1.0/a\\1.0.jar"), "a-1.0.jar");
        // A relative-path token as the last segment.
        assert_eq!(leaf("g:a", Some("1.0"), "g/a/1.0/.."), "a-1.0.jar");
        // No version recorded.
        assert_eq!(leaf("g:a", None, ""), "a-unknown.jar");
    }

    /// The reconstructed name must never smuggle a path separator out of
    /// repository data.
    #[test]
    fn a_java_archive_name_falls_back_when_the_coordinates_are_not_contained() {
        assert_eq!(
            leaf("g:../../evil", Some("1.0"), "no-extension"),
            FALLBACK_JAVA_ARCHIVE_LEAF.as_str()
        );
    }

    #[test]
    fn a_java_archive_and_a_pom_are_each_one_file_read_for_their_own_class() {
        let jar = maven_row("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar");
        assert_eq!(
            payload_layout_of(&MavenFormatHandler, ArtifactKind::MavenJar, &jar),
            Some(PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal("a-1.0.jar")
                },
                EvidenceClasses::only(EvidenceClass::Installed)
            ))
        );
        let pom = maven_row("g:a", Some("1.0"), "g/a/1.0/a-1.0.pom");
        assert_eq!(
            payload_layout_of(&MavenFormatHandler, ArtifactKind::MavenPom, &pom),
            Some(PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal("pom.xml")
                },
                EvidenceClasses::only(EvidenceClass::Declaration)
            ))
        );
        assert!(MavenFormatHandler.payload_materialisation().is_some());
    }

    /// No shape but the two Maven produces is given a layout here — a
    /// sidecar included, and every other format's shape.
    #[test]
    fn no_other_shape_has_a_maven_layout() {
        let row = maven_row("g:a", Some("1.0"), "g/a/1.0/a-1.0.jar.sha1");
        for kind in [
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::OciBlob,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ] {
            assert_eq!(
                payload_layout_of(&MavenFormatHandler, kind, &row),
                None,
                "{kind}"
            );
        }
    }
}
