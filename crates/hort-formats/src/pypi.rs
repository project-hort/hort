use std::borrow::Cow;
use std::io::{Cursor, Read, Seek};

use bytes::Bytes;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::format_handler::{
    read_fetched_document, require_https_metadata_url, ChecksumSource, DependencySpec, DownloadLeg,
    DownloadMetadataRequest, DownloadRef, DownloadResolution, FetchedMetadata, FormatHandler,
    MetadataHost, MetadataUrlSubject, PayloadMaterialisation, PayloadSbom, PayloadSbomExtraction,
    SbomResolution, UrlSchemeRule, VersionDiscovery, VersionOrdering,
};
use hort_domain::ports::upstream_proxy::CountingReader;
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::{
    ArchiveContainer, ArtifactCoords, ArtifactKind, Ecosystem, EvidenceClass, EvidenceClasses,
    LayoutRule, PayloadAccess, PlacementRule, Sbom, SbomComponent, ShapeRule,
};

use crate::range_resolvers::resolve_pep440_range_max;
use crate::sbom_helpers::{build_subject_component, subject_only};

/// Internal cap on the wheel `<dist-info>/METADATA` body extracted by
/// [`PyPiFormatHandler::extract_wheel_metadata_bytes`]. 1 MiB. A
/// real-world wheel METADATA file sits well below 100 KiB even for
/// projects with long descriptions and extensive classifier lists; 1 MiB
/// is a generous safety net that still rejects hostile expansion
/// (zip-bomb METADATA member declaring gigabytes uncompressed). Above
/// this cap the call returns [`DomainError::Validation`] — never
/// silently truncated.
const PYPI_WHEEL_METADATA_MAX_BYTES: u64 = 1024 * 1024;

/// Buffered cap for a single per-version PyPI JSON document
/// (`/pypi/{name}/{version}/json`, the `urls[]` body
/// `parse_upstream_checksum` parses). Memory-safety bound; one version's
/// JSON is small. HARD-CODED + decoupled from `metadata_expected_max_bytes`.
const PYPI_VERSION_JSON_MAX_BYTES: u64 = 128 * 1024;

/// Compressed-input cap for the whole stored PyPI distribution artifact
/// (a wheel zip or an sdist gzip) fed to
/// [`PyPiFormatHandler::extract_dependency_specs`] and to
/// [`PyPiFormatHandler::extract_sbom_from_payload`] — the **archive**
/// bound, which is a different bound from the 1 MiB cap on the METADATA
/// member extracted out of the archive and is not satisfied by it: the
/// scan path is handed a `PayloadAccess::ReadStream` straight off CAS,
/// so without a cap on the way in the member cap would be applied after
/// an unbounded read. The cascade caller reads
/// the artifact from CAS under a 32 MiB **compressed** bound
/// (`prefetch_dependencies::read_artifact_bytes`) before handing it here, so
/// this cap is set to that same 32 MiB to admit every artifact the cascade
/// can present while still bounding the buffer if a future caller streams an
/// unbounded reader in. It is a *compressed* container cap (a plausibility /
/// storage bound, large — mirrors npm's `NPM_TARBALL_MAX_BYTES`; see
/// The decompressed-output /
/// compression-ratio / entry-count bomb guards for the wheel-zip path live in
/// `archive_bounds::iter_zip_entries`, NOT here; the extracted METADATA entry
/// is separately bounded by [`PYPI_WHEEL_METADATA_MAX_BYTES`].
const PYPI_DIST_MAX_BYTES: usize = 32 * 1024 * 1024;

// Per-format unified index builders (see explanation/index-construction.md).
// Houses `PypiHtmlIndexBuilder` + `PypiJsonIndexBuilder` (the two
// `IndexBuilder` impls that emit PEP 503 HTML / PEP 691 JSON
// simple-index documents from `Vec<VersionEntry>`) and re-exports
// `PypiVersionPayload` + `PypiVersionFile` (defined in
// `hort-app::use_cases::index_serve` for dep-graph reasons).
pub mod index;
// PyPI simple-index JSON streaming projector (see ADR 0026).
// Projects the PEP 691 simple-index `files[]` array; the production
// consumer uses `files[]`, not the `releases{}` map shape.
pub mod projection;
// PyPI's version ordering (PEP 440).
mod version_ordering;

pub use version_ordering::Pep440Ordering;

/// PyPI format handler (PEP 503 compliant).
///
/// Compiled-in Rust struct behind the `FormatHandler` trait boundary.
/// See explanation/format-handlers.md + ADR 0005.
pub struct PyPiFormatHandler;

/// What PyPI calls a per-version JSON `urls[].url` it refuses under
/// [`require_https_metadata_url`] — PyPI's one definition of that wording.
/// Every PyPI call site of the rule names this constant (this module's
/// `urls[]` parser, `hort-http-pypi`'s pull-through), and the prefetch path
/// forwards it from the download leg, so all of them refuse in the same
/// words.
///
/// The text is what operators search the logs for, so it is pinned
/// verbatim by this module's tests; changing it is an operator-visible
/// change, not a tidy-up.
pub const PYPI_FILE_URL_SUBJECT: MetadataUrlSubject =
    MetadataUrlSubject::new("PyPI returned non-https URL");

/// Maximum length of a PEP 503 normalised project name in bytes. PEP 503
/// itself does not impose a hard cap; PEP 426 metadata sets practical
/// limits well below 256 bytes. Rejected at the path-parser boundary.
const PYPI_NAME_MAX: usize = 256;

/// Maximum length of a PyPI artifact filename (wheel per PEP 427 §3 or
/// sdist per PEP 625 §1) accepted by the path parser. Real-world wheel
/// filenames sit comfortably under 256 bytes even with long platform tags.
const PYPI_FILENAME_MAX: usize = 256;

/// Maximum length of a PyPI version string accepted by the publish-side
/// validator. PEP 440 imposes no hard byte cap, but real-world version
/// strings are well under 64 bytes; 256 leaves generous headroom for
/// local-version identifiers
/// (`1.0+ubuntu.20.04.1`) without admitting log-pollution payloads.
const PYPI_VERSION_MAX: usize = 256;

/// Validate that `name` is a legal PEP 503 §3 normalised project name.
///
/// Rules:
/// - Charset `^[A-Za-z0-9_.-]+$` (case-insensitive — normalisation
///   collapses runs of `-_.` to a single `-` and lowercases, but that
///   happens AFTER validation).
/// - Length 1..=256 bytes.
/// - First byte must not be `-` or `.` (a leading separator is not a
///   legal name in PEP 503's collapsing grammar — `..` and `-foo`
///   normalise to nothing or to a leading hyphen).
/// - No control bytes (`\x00`-`\x1f`, `\x7f`).
///
/// Returns [`DomainError::Validation`] tagged with the structured field
/// name `pypi.name`. Error messages **never** include the rejected input
/// (it can be megabytes of attacker-controlled bytes — log-pollution
/// risk).
///
/// Visibility: `pub` rather than `pub(crate)` because the publish-side
/// caller (`crates/hort-http-pypi/src/lib.rs::upload`) sits in a different
/// crate — `pub(crate)` would not compile across crate boundaries.
pub fn validate_pep_503_name(name: &str) -> DomainResult<()> {
    if name.is_empty() {
        return Err(DomainError::Validation(
            "pypi.name: empty project name is not permitted".to_string(),
        ));
    }
    if name.len() > PYPI_NAME_MAX {
        return Err(DomainError::Validation(format!(
            "pypi.name: exceeds {PYPI_NAME_MAX}-byte cap"
        )));
    }
    // safe: `name` is non-empty (checked above), so as_bytes()[0] exists.
    let first = name.as_bytes()[0];
    if first == b'-' || first == b'.' {
        return Err(DomainError::Validation(
            "pypi.name: must not start with '-' or '.'".to_string(),
        ));
    }
    for b in name.as_bytes() {
        let in_charset = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
        if !in_charset {
            return Err(DomainError::Validation(
                "pypi.name: contains a byte outside [A-Za-z0-9_.-]".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validate that `filename` is a legal PyPI artifact filename (PEP 427
/// wheel or PEP 625 sdist).
///
/// Rules:
/// - Charset `^[A-Za-z0-9._+-]+$`. The `+` is required to admit PEP 440
///   local-version identifiers embedded in filenames
///   (e.g. `example-1.0+local.tar.gz`).
/// - Length 1..=256 bytes.
/// - No path separators (`/`, `\`).
/// - No control bytes (`\x00`-`\x1f`, `\x7f`).
///
/// Returns [`DomainError::Validation`] tagged with the structured field
/// name `pypi.filename`. The path-separator and control-byte checks are
/// implicit in the charset allowlist, but the structured error message
/// makes the intent legible at the call site.
///
/// Visibility: `pub` rather than `pub(crate)` because the publish-side
/// caller (`crates/hort-http-pypi/src/lib.rs::upload`) sits in a different
/// crate. This validator supersedes the weaker `validate_publish_filename`
/// previously living in `hort-http-pypi`.
pub fn validate_pypi_filename(filename: &str) -> DomainResult<()> {
    if filename.is_empty() {
        return Err(DomainError::Validation(
            "pypi.filename: empty filename is not permitted".to_string(),
        ));
    }
    if filename.len() > PYPI_FILENAME_MAX {
        return Err(DomainError::Validation(format!(
            "pypi.filename: exceeds {PYPI_FILENAME_MAX}-byte cap"
        )));
    }
    for b in filename.as_bytes() {
        let in_charset = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+');
        if !in_charset {
            return Err(DomainError::Validation(
                "pypi.filename: contains a byte outside [A-Za-z0-9._+-]".to_string(),
            ));
        }
    }
    // A filename consisting entirely of dots (`.`, `..`, `...`, …) is
    // accepted by the charset above but expresses traversal intent
    // when concatenated into a path template like
    // `simple/{project}/{filename}`. PyPI never emits such filenames
    // (every legitimate sdist or wheel carries a `{name}-{version}`
    // prefix), so rejecting them is invisible to real clients and
    // closes the gap that the deleted `validate_publish_filename`
    // previously covered.
    if filename.bytes().all(|b| b == b'.') {
        return Err(DomainError::Validation(
            "pypi.filename: must not consist entirely of dots".to_string(),
        ));
    }
    Ok(())
}

/// Validate that `version` is a syntactically plausible PyPI version
/// string for the publish-side multipart `version` field.
///
/// Rules:
/// - Charset `^[A-Za-z0-9.+!_-]+$`. Covers the PEP 440 surface
///   (release segments, pre/post/dev, epoch with `!`, local-version
///   identifiers with `+`) plus the `_` and `-` characters that
///   appear in legacy-but-real-world version strings.
/// - Length 1..=256 bytes.
/// - No leading or trailing whitespace (the charset allowlist
///   already excludes interior whitespace, but the no-leading /
///   no-trailing rule is restated for symmetry with PEP 440's
///   "normalised version has no surrounding whitespace" guarantee).
///
/// **Scope (NARROW):** this is a permissive PEP 440 *charset* gate,
/// **not** a full PEP 440 parser. It rejects log-injection
/// (`\r\n`), null bytes, traversal markers (`/`, `\`), and oversize
/// payloads. It does NOT enforce PEP 440 component grammar
/// (`<release>(<.dev>...)?(<+local>)?`) because the cost of full
/// parsing here is unjustified — the downstream
/// `PyPiFormatHandler::normalize_name` does not consume the version,
/// and the upstream PyPI metadata fetch handles semantic version
/// comparison on its own. If a future need requires stricter semantics,
/// this validator can call into a dedicated PEP 440 parser; the
/// structured error shape stays stable.
///
/// Returns [`DomainError::Validation`] tagged with the structured
/// field name `pypi.version`. Error messages **never** include the
/// rejected input (log-pollution / response-reflection risk).
pub fn validate_pypi_version(version: &str) -> DomainResult<()> {
    if version.is_empty() {
        return Err(DomainError::Validation(
            "pypi.version: empty version is not permitted".to_string(),
        ));
    }
    if version.len() > PYPI_VERSION_MAX {
        return Err(DomainError::Validation(format!(
            "pypi.version: exceeds {PYPI_VERSION_MAX}-byte cap"
        )));
    }
    // Charset allowlist already excludes interior whitespace; explicit
    // leading/trailing checks would be redundant. Keeping a single
    // charset loop for legibility and so the error message names the
    // exact rule that fired.
    for b in version.as_bytes() {
        let in_charset = b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'!' | b'_' | b'-');
        if !in_charset {
            return Err(DomainError::Validation(
                "pypi.version: contains a byte outside [A-Za-z0-9.+!_-]".to_string(),
            ));
        }
    }
    Ok(())
}

/// Extract a version string from a PyPI distribution filename, mirroring
/// the helper in
/// `crates/hort-http-pypi/src/simple_index.rs::pypi_extract_version_from_filename`
/// verbatim. The two copies stay in lock-step on purpose: keeping the
/// filename grammar in `hort-formats` lets the format handler's
/// `extract_upstream_versions` parse the upstream simple-index without
/// reaching across the layering into `hort-http-pypi` (forbidden by the
/// dep graph).
///
/// Returns `None` for filenames whose suffix is not a recognised
/// distribution archive or whose stem has no `-`. Callers treat `None`
/// as "skip this entry"; the prefetch-tick walk drops unparseable
/// entries silently per the hot-path policy.
///
/// `pub` so the `hort-formats-upstream` discovery seam can derive its
/// version list from the cached `PypiSimpleIndexProjection`'s `files[]`
/// filenames.
pub fn pypi_extract_version_from_filename(filename: &str) -> Option<String> {
    // Wheels: longest extension wins so `.whl` isn't shadowed.
    if let Some(stem) = filename.strip_suffix(".whl") {
        let mut parts = stem.split('-');
        let _name = parts.next()?;
        let version = parts.next()?;
        if version.is_empty() {
            return None;
        }
        return Some(version.to_string());
    }
    // Sdists. Longest suffixes first so `.tar.gz` doesn't accidentally
    // short-circuit on `.gz`.
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".egg"] {
        if let Some(stem) = filename.strip_suffix(ext) {
            let (_, version) = stem.rsplit_once('-')?;
            if version.is_empty() {
                return None;
            }
            return Some(version.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The version the distribution filename carries, against the declared one
// ---------------------------------------------------------------------------

/// Distribution-filename extensions whose stem ends with the version.
///
/// Longest suffixes first so `.tar.gz` does not short-circuit on `.gz` —
/// the same ordering, for the same reason, as
/// [`pypi_extract_version_from_filename`].
const PYPI_SDIST_EXTENSIONS: &[&str] = &[".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".egg"];

/// PEP 503 name normalisation: lowercase, and collapse every run of
/// `-`, `_` or `.` to a single `-`.
///
/// The body of [`PyPiFormatHandler::normalize_name`], lifted to a free
/// function because [`check_pypi_filename_version`] needs the same
/// normalisation to apply pip's filename rule and a second copy of it is a
/// second answer to "are these the same project".
#[must_use]
pub fn pep_503_normalize(name: &str) -> String {
    let mut result = String::with_capacity(name.len());
    let mut in_separator_run = false;

    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            if !in_separator_run && !result.is_empty() {
                result.push('-');
                in_separator_run = true;
            }
        } else {
            in_separator_run = false;
            result.extend(c.to_lowercase());
        }
    }

    // Remove trailing separator.
    if result.ends_with('-') {
        result.pop();
    }

    result
}

/// Escape a version the way a distribution filename carries it.
///
/// The binary-distribution-format specification (PEP 427 and its successor
/// text) defines the wheel filename's components as escaped with
/// `re.sub("[^\w\d.]+", "_", component)` — so `1.0.0+local.1` is written
/// `1.0.0_local.1` in the filename while the metadata still says
/// `1.0.0+local.1`. Comparing the two spellings byte-for-byte would refuse
/// the exact form the specification prescribes.
///
/// The fold is ASCII-only on the `\w` class and additionally lowercases,
/// because a PEP 440 version compares case-insensitively and a build
/// backend may normalise `1.0.0RC1` to `1.0.0rc1` in the filename while the
/// metadata keeps the author's spelling. Both moves can only make two
/// spellings of the *same* version agree; neither can make two different
/// versions agree, because every character that survives the fold survives
/// it identically on both sides.
fn pypi_filename_version_key(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    let mut pending_underscore = false;
    for ch in version.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            if pending_underscore {
                out.push('_');
                pending_underscore = false;
            }
            out.extend(ch.to_lowercase());
        } else {
            // A *run* of non-class characters collapses to one `_`.
            pending_underscore = true;
        }
    }
    if pending_underscore {
        out.push('_');
    }
    out
}

/// What comparing a distribution filename's version against the declared
/// one concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PypiFilenameVersion {
    /// The filename carries the declared version, under the escaping its
    /// own grammar defines.
    Agrees,
    /// The filename carries no version this grammar can read, so there is
    /// nothing to disagree with.
    ///
    /// `pip` derives a candidate's version from the filename and skips a
    /// link whose filename it cannot parse, so a filename with no readable
    /// version produces no divergence between what hort records and what a
    /// client resolves — it produces a file no client will install.
    Undecidable,
    /// The filename names a different version than the declared one.
    Diverges {
        /// The version the filename carries, sanitised.
        in_filename: String,
    },
}

/// Compare the version a PyPI distribution filename carries against the
/// version the upload declared.
///
/// # Why these two can diverge at all, and why that matters
///
/// A legacy-API upload declares `name` and `version` as form fields, and
/// supplies the filename separately in the `content` part's
/// `Content-Disposition`. hort stores the declared version and serves the
/// file at `simple/{name}/{filename}` — but a client resolving that index
/// does **not** read hort's stored version. PEP 503 publishes only links,
/// and `pip` recovers each candidate's version from the *filename*. So an
/// upload declaring `1.0.0` under the filename `foo-9.9.9.tar.gz` is
/// installed as `9.9.9` by every client while every record hort keeps of it
/// says `1.0.0`.
///
/// # How the filename's version is recovered
///
/// `declared_name` is what makes this faithful rather than approximate, and
/// it is the whole reason this is not just a call to
/// [`pypi_extract_version_from_filename`]:
///
/// - **Wheel** — the binary-distribution-format specification fixes the
///   filename as
///   `{distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl`, and
///   escapes every component so a `-` cannot survive inside one. The version
///   is therefore the second `-`-delimited component, unambiguously, and the
///   name is not needed to find it.
/// - **sdist** — the version is whatever follows the project name, and the
///   name itself may contain `-`. `pip` finds the boundary by walking the
///   stem's `-` positions and taking the first one whose prefix
///   PEP 503-normalises to the project it is resolving
///   (`_find_name_version_sep`); everything after it is the version. This
///   function applies that same rule, because a rule that disagrees with the
///   client's is a check that can pass on a filename the client reads
///   differently. A trailing-`-` split would read `foo-9.9.9-0.tar.gz` as
///   version `0` where `pip` reads `9.9.9-0` — and an upload declaring `0`
///   under that filename would then be waved through as agreeing.
/// - If no `-` prefix normalises to `declared_name`, the filename's name
///   component is not this project's — a *name* divergence, which is a
///   different question and not this one. The grammar helper's answer stands
///   so that case is neither refused here nor silently blessed.
///
/// # The two spellings the specifications allow
///
/// The comparison is not byte equality, because two spellings of one version
/// are both legal:
///
/// 1. The filename escaping. The specification escapes each component with
///    `re.sub("[^\w\d.]+", "_", component)`, so the metadata version
///    `1.0.0+local.1` is written `1.0.0_local.1`. Both sides pass through
///    [`pypi_filename_version_key`], which also ASCII-lowercases (a PEP 440
///    version compares case-insensitively, and a backend may normalise
///    `1.0.0RC1` → `1.0.0rc1` in the filename while the metadata keeps the
///    author's spelling). Every character that survives the fold survives it
///    identically on both sides, so the fold can make two spellings of the
///    *same* version agree and can never make two different versions agree.
/// 2. The unescaped spelling, compared verbatim. PEP 625 requires a
///    normalised PEP 440 version in an sdist filename and a normalised one
///    never contains `-`, but [`validate_pypi_version`] is a permissive
///    charset gate that admits the legacy spelling — so `foo-1.0-1.tar.gz`
///    declaring `1.0-1` agrees, rather than this check inventing a grammar
///    rule the publish path does not otherwise enforce.
#[must_use]
pub fn check_pypi_filename_version(
    filename: &str,
    declared_name: &str,
    declared_version: &str,
) -> PypiFilenameVersion {
    // No version this grammar can read: `pip` skips a link it cannot parse,
    // so there is no disagreement between what hort records and what a
    // client resolves — there is a file no client will install.
    let Some(in_filename) = pypi_filename_version_component(filename, declared_name) else {
        return PypiFilenameVersion::Undecidable;
    };
    if in_filename == declared_version
        || pypi_filename_version_key(&in_filename) == pypi_filename_version_key(declared_version)
    {
        return PypiFilenameVersion::Agrees;
    }
    PypiFilenameVersion::Diverges {
        in_filename: crate::publish_identity::sanitize_declared(&in_filename),
    }
}

/// The version component of a distribution filename, by the rule the
/// resolving client uses. See [`check_pypi_filename_version`] for why the
/// project name is part of the sdist rule and not the wheel one.
fn pypi_filename_version_component(filename: &str, declared_name: &str) -> Option<String> {
    // Wheels first: the longest extension wins so `.whl` is not shadowed,
    // and its version component is positional.
    if filename.strip_suffix(".whl").is_some() {
        return pypi_extract_version_from_filename(filename);
    }
    for ext in PYPI_SDIST_EXTENSIONS {
        let Some(stem) = filename.strip_suffix(ext) else {
            continue;
        };
        let canonical = pep_503_normalize(declared_name);
        for (sep, _) in stem.match_indices('-') {
            if pep_503_normalize(&stem[..sep]) == canonical {
                let version = &stem[sep + 1..];
                return (!version.is_empty()).then(|| version.to_string());
            }
        }
        break;
    }
    // Not a recognised archive suffix, or an sdist whose name component is
    // not this project's. Fall back to the shared filename grammar, which is
    // also what the index-side readers use.
    pypi_extract_version_from_filename(filename)
}

/// Extract the basename of an `href="…"` attribute value (the filename —
/// the last `/`-delimited segment, with both the `?…` query and the
/// `#…` fragment stripped). Used by the PyPI simple-index
/// version-extractor walk; PEP 503 publishes the file digest in a
/// `#sha256=…` fragment that must NOT leak into the filename grammar.
fn pypi_filename_from_href(href: &str) -> Option<&str> {
    let no_fragment = href.split('#').next().unwrap_or(href);
    let no_query = no_fragment.split('?').next().unwrap_or(no_fragment);
    let basename = no_query.rsplit('/').next()?;
    if basename.is_empty() {
        None
    } else {
        Some(basename)
    }
}

/// Scan a PEP 503 simple-index HTML body for the `href="..."` value of
/// every `<a ...>` anchor. Hand-rolled so the `hort-formats` crate stays
/// regex-free; `hort-http-pypi` uses `regex::Regex` (`FULL_ANCHOR_RE`)
/// but that dependency isn't worth adding here. The scanner only needs
/// the `href`-attribute values; PEP 503 §Content forbids tags that would
/// confuse a `<a` substring scan inside attribute values.
fn pypi_scan_href_values(html: &str) -> Vec<&str> {
    let bytes = html.as_bytes();
    let mut out: Vec<&str> = Vec::new();
    let mut i = 0;
    while i + 2 < bytes.len() {
        // Find `<a` (ASCII-case-insensitive) followed by whitespace.
        if (bytes[i] == b'<')
            && (bytes[i + 1] == b'a' || bytes[i + 1] == b'A')
            && matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b'\r')
        {
            // Scan forward for `href=` (ASCII case-insensitive) up to
            // the next `>`; bail at the tag close.
            let tag_start = i;
            let mut j = i + 2;
            let mut href_value: Option<&str> = None;
            while j < bytes.len() && bytes[j] != b'>' {
                // Match the substring `href=` case-insensitively.
                if j + 5 <= bytes.len()
                    && bytes[j..j + 4].eq_ignore_ascii_case(b"href")
                    && bytes[j + 4] == b'='
                {
                    let after_eq = j + 5;
                    if after_eq < bytes.len()
                        && (bytes[after_eq] == b'"' || bytes[after_eq] == b'\'')
                    {
                        let quote = bytes[after_eq];
                        let value_start = after_eq + 1;
                        if let Some(rel_end) = bytes[value_start..].iter().position(|&b| b == quote)
                        {
                            let value_end = value_start + rel_end;
                            // safe: the slice originates from a `&str` (`html`) and we cut
                            // strictly on ASCII bytes (`"` / `'`), so the resulting bytes are
                            // a valid UTF-8 substring.
                            if let Ok(s) = std::str::from_utf8(&bytes[value_start..value_end]) {
                                href_value = Some(s);
                            }
                            j = value_end + 1;
                            continue;
                        }
                    }
                }
                j += 1;
            }
            if let Some(v) = href_value {
                out.push(v);
            }
            i = j.max(tag_start + 1);
            continue;
        }
        i += 1;
    }
    out
}

/// Find the wheel's `<dist-info>/METADATA` member in a ZIP and return
/// its contents bounded by [`PYPI_WHEEL_METADATA_MAX_BYTES`].
///
/// Generic over `Read + Seek` rather than taking `&[u8]`, because a ZIP
/// is indexed at its tail: `iter_zip_entries` reads the central
/// directory and then seeks to the one member this function wants. Given
/// a seekable payload that is not in memory — a spill file — the bytes
/// this reads are the central directory plus one member, so extracting a
/// megabyte of METADATA out of a gigabyte wheel costs a megabyte. A
/// `&[u8]` parameter would have obliged every caller to hold the whole
/// archive first, which is the cost this signature exists to avoid.
///
/// Separated from the `FormatHandler` impl so the kernel is testable
/// directly without manufacturing a [`PayloadAccess`]. Lives next to its
/// callers; not exported.
///
/// Returns:
/// - `Ok(None)` — the payload is not a valid ZIP, or the ZIP carries zero
///   `*.dist-info/METADATA` entries. Non-fatal: the wheel ingest
///   already succeeded; PEP 658 is simply not advertised.
/// - `Ok(Some(bytes))` — METADATA bytes (first matching entry; the
///   wheel spec mandates exactly one, but a malformed wheel with
///   multiple entries logs `debug!` and uses the first).
/// - `Err(DomainError::Validation)` — the matched entry exceeds
///   [`PYPI_WHEEL_METADATA_MAX_BYTES`], OR an `archive_bounds` guard
///   tripped (entry-count cap / compression-ratio). The entry-count cap
///   (SUP-5) is shared with [`locate_wheel_metadata_in_zip`]: both walk
///   the central directory through [`archive_bounds::iter_zip_entries`]
///   (`MAX_ENTRIES = 1024`), so a wheel whose central directory exceeds
///   the cap is rejected uniformly on either metadata path.
///
/// Routed through the same audited [`archive_bounds::iter_zip_entries`]
/// (`crate::archive_bounds::iter_zip_entries`) as the sibling
/// [`locate_wheel_metadata_in_zip`] — the single sanctioned home for ZIP
/// extraction. The only difference between the two is fatality: this PEP
/// 658 path is best-effort (a non-ZIP / corrupt buffer is `Ok(None)`,
/// because the primary wheel ingest already succeeded and PEP 658 is
/// merely not advertised), whereas the dependency-extraction sibling has
/// already magic-sniffed its buffer as a zip and treats a parse failure
/// as a corrupt-wheel `Err`. A *bounds* trip (entry cap / ratio) is fatal
/// on BOTH paths — never silently downgraded to `Ok(None)`.
fn extract_wheel_metadata_from_zip<R: Read + Seek>(zip: R) -> DomainResult<Option<Bytes>> {
    let mut first_match: Option<Bytes> = None;
    let mut match_count: usize = 0;
    let mut read_err: Option<String> = None;

    let iter_result = crate::archive_bounds::iter_zip_entries(
        zip,
        crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
        |name, reader| {
            if read_err.is_some() || !is_wheel_metadata_path(name) {
                return;
            }
            match_count += 1;
            // First match wins (the wheel spec mandates exactly one
            // `*.dist-info/METADATA`); count the rest for the debug log but
            // do not re-read them.
            if first_match.is_some() {
                return;
            }
            // Parser-input sanity cap on the EXTRACTED entry (the
            // archive-level decompression-bomb / compression-ratio guard is
            // `iter_zip_entries`' `BoundedReader` job). `take(cap + 1)` lets
            // us detect an entry that overruns the metadata cap; a read error
            // is an `archive_bounds` bounds trip (compression-ratio /
            // output-cap) and is FATAL — never a silent skip. Mirrors the
            // sibling `locate_wheel_metadata_in_zip` exactly.
            let mut bytes_out: Vec<u8> = Vec::new();
            let mut limited = reader.take(PYPI_WHEEL_METADATA_MAX_BYTES + 1);
            match limited.read_to_end(&mut bytes_out) {
                Ok(_) if bytes_out.len() as u64 > PYPI_WHEEL_METADATA_MAX_BYTES => {
                    read_err = Some(format!(
                        "wheel METADATA entry read overran cap of {PYPI_WHEEL_METADATA_MAX_BYTES} \
                         bytes (entry header lied about uncompressed size)"
                    ));
                }
                Ok(_) => first_match = Some(Bytes::from(bytes_out)),
                Err(e) => {
                    read_err = Some(format!("wheel METADATA entry read failed: {e}"));
                }
            }
        },
    );

    match iter_result {
        // The skipped-name count is not picked up here: this path's
        // not-found outcome is a silent, non-fatal `Ok(None)` with no
        // diagnosis to attach it to. The fatal sibling
        // `locate_wheel_metadata_in_zip` does carry it.
        Ok(_) => {}
        // A non-ZIP / corrupt buffer is non-fatal on the PEP 658 path: the
        // wheel ingest already succeeded; PEP 658 just is not advertised.
        Err(crate::archive_bounds::ZipIterError::Open(_)) => return Ok(None),
        // An entry-count / bounds trip (SUP-5) is hostile — fail closed.
        Err(e @ crate::archive_bounds::ZipIterError::Bounds(_))
        | Err(e @ crate::archive_bounds::ZipIterError::Entry { .. }) => {
            return Err(DomainError::Validation(format!(
                "pypi wheel zip rejected during PEP 658 metadata extraction: {e}"
            )));
        }
    }

    // An over-cap read or a bounds trip mid-read is fatal — fail closed.
    if let Some(msg) = read_err {
        return Err(DomainError::Validation(msg));
    }

    if match_count > 1 {
        // Wheel spec mandates exactly one. pip picks the first; we do
        // the same and log for the operator. Does NOT error.
        tracing::debug!(
            match_count,
            "wheel has multiple *.dist-info/METADATA entries — picking the first"
        );
    }

    // Zero `*.dist-info/METADATA` entries falls through here as `Ok(None)` —
    // a malformed wheel that verified primary content. Non-fatal.
    Ok(first_match)
}

/// PEP 427 §A — wheel METADATA lives at
/// `<distribution>-<version>.dist-info/METADATA` at the archive root.
/// Match by suffix `/METADATA` whose parent component ends with
/// `.dist-info`. Forbids deeper nesting (a path like
/// `foo/bar.dist-info/METADATA` is not the wheel METADATA).
fn is_wheel_metadata_path(name: &str) -> bool {
    let Some(parent) = name.strip_suffix("/METADATA") else {
        return false;
    };
    // The parent must contain no further `/` (root-level dist-info)
    // and must end with `.dist-info`.
    !parent.contains('/') && parent.ends_with(".dist-info")
}

impl FormatHandler for PyPiFormatHandler {
    fn format_key(&self) -> &str {
        "pypi"
    }

    /// Poetry resolves and publishes through PyPI's Simple API and upload
    /// endpoint. Conda is not listed: conda speaks `repodata.json` and its
    /// own package containers, a different protocol under a different
    /// handler (see `RepositoryFormat::Conda`).
    fn alias_formats(&self) -> &[RepositoryFormat] {
        &[RepositoryFormat::Poetry]
    }

    /// A PyPI file's own name states its distribution format: `.whl` is
    /// the PEP 427 zip carrying `*.dist-info/METADATA`, and a `.tar.gz`
    /// is the sdist carrying `PKG-INFO`. Those are the two containers a
    /// scanner can be handed as an extracted tree.
    ///
    /// The long-tail sdist containers PyPI still hosts — `.zip`,
    /// `.tar.bz2`, `.egg` — classify as [`ArtifactKind::Other`] rather
    /// than `PySdist`: the variant names both a metadata layout *and* a
    /// container, and claiming a container the materialiser cannot open
    /// would turn a clean refusal into an extraction failure.
    fn scan_kind(&self, artifact: &hort_domain::entities::artifact::Artifact) -> ArtifactKind {
        let filename = artifact
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&artifact.path)
            .to_ascii_lowercase();
        if filename.ends_with(".whl") {
            ArtifactKind::PyWheel
        } else if filename.ends_with(".tar.gz") {
            ArtifactKind::PySdist
        } else {
            ArtifactKind::Other
        }
    }

    /// A wheel or sdist ships the distribution's own modules; its
    /// dependencies are `Requires-Dist` declarations resolved by the
    /// installer against the index, so the BOM's components are names the
    /// artifact does not carry.
    ///
    /// This is what decides a dependency finding's authority over the
    /// artifact: a component the BOM names and the payload does not
    /// carry is `ComponentRelation::NotContained`, which
    /// `Finding::may_condemn_artifact` denies release authority — a
    /// vulnerability in `urllib3` is not a vulnerability in the wheel
    /// that merely asks for it. Unchanged by the payload-derived BOM
    /// below: reading the declaration out of the artifact's own bytes
    /// makes the declaration trustworthy, not the dependency present.
    fn payload_contains_components(&self) -> bool {
        false
    }

    /// `Some(self)` — PyPI implements [`PayloadSbom`]. A wheel carries
    /// its own `<dist-info>/METADATA` and an sdist its `PKG-INFO`, so
    /// the artifact's dependency declaration is **in the artifact** and
    /// a proxied distribution — whose stored `format_metadata` is only
    /// `{"source": "pypi_upstream_pull", "upstream_url": …}` — no longer
    /// scans as though it declared nothing. See the impl block below.
    fn payload_sbom(&self) -> Option<&dyn PayloadSbom> {
        Some(self)
    }

    /// `Some(self)` — a wheel and a gzip sdist each have a layout a
    /// content scanner reads; see the [`PayloadMaterialisation`] impl
    /// below.
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        Some(self)
    }

    /// Parse a download path like `simple/{project}/{filename}` into coordinates.
    ///
    /// Version is not extracted from the filename — it comes from upload
    /// metadata during ingest, not from the download path.
    fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords> {
        // Strip leading slash if present.
        let path = path.strip_prefix('/').unwrap_or(path);

        // Expected: simple/{project}/{filename}
        let parts: Vec<&str> = path.splitn(3, '/').collect();
        if parts.len() != 3 || parts[0] != "simple" || parts[1].is_empty() || parts[2].is_empty() {
            return Err(DomainError::Validation(format!(
                "invalid PyPI download path: expected simple/{{project}}/{{filename}}, got: {path}"
            )));
        }

        let project = parts[1];
        let filename = parts[2];

        // Strict path-component validation BEFORE any further use. Rejects
        // `..`, control bytes, mixed path-separator injection, and
        // >256-byte attacker-supplied names.
        // PEP 503 §3 charset for the project; PEP 427 / PEP 625 charset
        // for the filename. Both surface as `DomainError::Validation`
        // with structured `pypi.<field>` tags.
        validate_pep_503_name(project)?;
        validate_pypi_filename(filename)?;

        // The read path uses the SSOT constructor so it embeds the PEP 503
        // NORMALIZED project segment (was the raw project — a PEP 503
        // violation that split `Foo.Bar`/`foo_bar` into separate projection
        // rows). pypi carries no version in the path, so `version = ""`;
        // the filename is required and embedded verbatim.
        let path = self.build_artifact_logical_path(project, "", Some(filename))?;
        Ok(ArtifactCoords {
            name: self.normalize_name(project),
            name_as_published: project.to_string(),
            version: None,
            path,
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        })
    }

    /// The single logical-projection-path constructor for pypi.
    /// `simple/{n}/{filename}` with `n = normalize_name(name)` (PEP
    /// 503: lowercase + collapse `[-_.]+` → `-`) and the filename embedded
    /// VERBATIM. `filename` is REQUIRED (pypi is multi-distribution — one
    /// `(name, version)` maps to many files); `None` is rejected.
    /// `version` is ignored (pypi paths carry no version segment).
    fn build_artifact_logical_path(
        &self,
        name: &str,
        version: &str,
        filename: Option<&str>,
    ) -> DomainResult<String> {
        let _ = version;
        let filename = filename.ok_or_else(|| {
            DomainError::Validation("pypi build_artifact_logical_path requires a filename".into())
        })?;
        let n = self.normalize_name(name);
        Ok(format!("simple/{n}/{filename}"))
    }

    /// PyPI METADATA (including long description) — 128 KB cap
    /// (calibrated against real-world METADATA sizes).
    fn metadata_expected_max_bytes(&self) -> usize {
        131_072
    }

    /// Per-version JSON API path:
    /// `/pypi/{normalized_name}/{version}/json`. The name is normalised
    /// per PEP 503 to match pypi.org's canonical URL form.
    ///
    /// Returns `None` if `coords.version` is `None`. File-pull paths
    /// derive a version from the filename before reaching this method,
    /// so in practice the orchestrator always passes a version; the
    /// `None`-on-missing-version branch matches the trait's `Option`
    /// shape (no `DomainResult` to surface a `Validation` through) and
    /// the orchestrator surfaces the missing-checksum-path case at
    /// dispatch time.
    fn upstream_checksum_metadata_path(&self, coords: &ArtifactCoords) -> Option<String> {
        let version = coords.version.as_deref()?;
        let normalized = self.normalize_name(&coords.name);
        Some(format!("/pypi/{normalized}/{version}/json"))
    }

    /// `pypi_simple_proj:{mapping_id}:{pep_503_name}`; `hort-http-pypi`
    /// writes the row. Both Simple API serve arms project to the same
    /// `PypiSimpleIndexProjection`, so there is one key, not one per arm.
    ///
    /// Poetry resolves to this handler through `alias_formats`, so its
    /// repositories share the key. Conda has no handler and so no key.
    fn upstream_index_projection_key(
        &self,
        mapping_id: uuid::Uuid,
        package_raw_name: &str,
    ) -> Option<String> {
        Some(format!(
            "pypi_simple_proj:{mapping_id}:{}",
            pep_503_normalize(package_raw_name)
        ))
    }

    /// `Some(self)` — pypi implements [`VersionDiscovery`]. See that impl
    /// block below for which members it participates in.
    fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
        Some(self)
    }

    /// Parse a per-version PyPI JSON API body, find the `urls[]` entry
    /// whose `filename` matches the basename of `coords.path`, and
    /// extract `digests.sha256`.
    ///
    /// SHA-1 / MD5 fallback is REJECTED: an entry with only `md5` in
    /// `digests` produces `Validation`, not a softer fallback.
    ///
    /// Streaming (see ADR 0026): `body` is a streaming reader over the
    /// per-version JSON API body. Unlike the npm packument / cargo
    /// sparse-index pages, this body is the small per-version metadata
    /// (bounded by the 128 KiB [`PYPI_VERSION_JSON_MAX_BYTES`] cap, a
    /// dedicated buffer bound decoupled from `metadata_expected_max_bytes`);
    /// it is read into a capped buffer and parsed — same `urls[]` walk,
    /// same SHA-256 / md5-rejection / no-urls-array / file-not-published
    /// error taxonomy (the per-version-JSON projector's flattened
    /// `Vec<files>` cannot distinguish "no urls array" from "empty urls",
    /// which gate distinct upstream-verification diagnostics). The cap and
    /// `>`-boundary are preserved.
    fn parse_upstream_checksum(
        &self,
        body: &mut dyn Read,
        coords: &ArtifactCoords,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        let filename = coords.path.rsplit('/').next().unwrap_or("");
        if filename.is_empty() {
            return Err(DomainError::Validation(
                "upstream PyPI parser requires a non-empty path basename in coords".to_string(),
            ));
        }

        // Pre-parse size cap — defence in depth above the fetch-streaming
        // cap. The body is read into a buffer bounded by the cap (so an
        // over-cap body cannot force an unbounded allocation). Two layers
        // protect against parse-bomb workloads:
        //   (a) the cap bounds INPUT SIZE;
        //   (b) serde_json's built-in recursion limit (default 128) bounds
        //       PARSE-TREE DEPTH.
        // Do NOT call Deserializer::disable_recursion_limit on this path.
        let max = PYPI_VERSION_JSON_MAX_BYTES as usize;
        let body = crate::stream_helpers::read_to_capped_vec(body, max, |len, max| {
            format!("upstream metadata body is {len} bytes; pypi version-json max is {max}")
        })?;

        let doc: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
            DomainError::Validation(format!("upstream PyPI response is not valid JSON: {e}"))
        })?;

        let urls = doc.get("urls").and_then(|v| v.as_array()).ok_or_else(|| {
            DomainError::Validation("upstream PyPI response has no urls array".to_string())
        })?;

        select_published_sha256(
            urls.iter()
                .map(|u| (value_str(u.get("filename")), sha256_of(u))),
            filename,
            coords,
        )
    }

    /// Normalize a package name per PEP 503 §4:
    /// replace any run of `-`, `_`, or `.` with a single `-`, then lowercase.
    fn normalize_name(&self, name: &str) -> String {
        pep_503_normalize(name)
    }

    /// Build an SBOM from a PyPI per-version JSON API body. Narrowed to
    /// PEP 508 requirements rather than free-form `requirements.txt`.
    fn extract_sbom(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        _payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Sbom>> {
        let requires_dist = pypi_requires_dist(format_metadata);

        let licenses = extract_pypi_license_list(format_metadata);

        // Build the subject from coords regardless of whether the
        // PyPI metadata exposes `requires_dist`. A leaf wheel (no
        // declared deps) still needs the subject so osv-scanner can
        // detect vulnerabilities on the wheel itself.
        let subject_purl_name = self.normalize_name(&coords.name);
        let subject = build_subject_component(
            coords,
            Ecosystem::PyPI,
            "pkg:pypi/",
            &subject_purl_name,
            licenses.clone(),
        );

        let Some(reqs) = requires_dist else {
            return Ok(Some(Sbom {
                subject: Some(subject),
                components: vec![],
            }));
        };

        // The unparseable count is dropped here and consumed on the
        // payload path (`declared_or_empty`), because this signature has
        // nowhere to put it: `extract_sbom` answers `Option<Sbom>` with
        // no resolution beside it, so it cannot say "read and not usable"
        // at all. Nothing is lost — a format with a `PayloadSbom` is
        // never routed here by the scan orchestrator, and pypi has one.
        Ok(Some(Sbom {
            subject: Some(subject),
            components: pypi_components_from_requirements(&reqs, &licenses).components,
        }))
    }

    /// Open the wheel ZIP, seek to `<pkg>-<version>.dist-info/METADATA`,
    /// and return its raw bytes for the PEP 658 metadata-files endpoint.
    ///
    /// Recognises a wheel by the path's `.whl` suffix (PEP 427 §3
    /// filename grammar). Sdists (`.tar.gz`, `.zip`, `.tgz`, …) and any
    /// non-wheel path return `Ok(None)` — PEP 658 applies only to
    /// wheels.
    ///
    /// Non-fatal failure modes (`Ok(None)`):
    ///
    /// - Path is not a wheel (sdist or unrecognised suffix).
    /// - Payload bytes are not a valid ZIP (corrupted wheel that
    ///   somehow passed primary-content-hash verification).
    /// - Wheel ZIP has zero `*.dist-info/METADATA` entries (malformed
    ///   wheel that nonetheless verified).
    ///
    /// The non-fatal posture is intentional: a corrupt wheel that
    /// primary-content-hash-verified must not block ingest; PEP 658
    /// simply does not advertise for it and pip falls back to
    /// whole-wheel download.
    ///
    /// Fatal failure mode (`Err(DomainError::Validation)`):
    ///
    /// - The METADATA entry's reported uncompressed size exceeds
    ///   [`PYPI_WHEEL_METADATA_MAX_BYTES`] (1 MiB). Checked on the
    ///   ZIP header **before** reading any bytes — so a maliciously
    ///   crafted entry claiming 1 KB compressed expanding to 1 GB is
    ///   rejected on the header, not after OOM. Defense-in-depth: the
    ///   actual read is also capped at 1 MiB.
    ///
    /// Malformed wheel with multiple `*.dist-info/METADATA` entries
    /// (the wheel spec mandates exactly one): picks the first matching
    /// entry and logs `debug!`. Does NOT error — pip's behaviour is
    /// the same (first-match wins).
    fn extract_wheel_metadata_bytes(
        &self,
        coords: &ArtifactCoords,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<Option<Bytes>> {
        // PEP 427 §3 — wheel filenames end `.whl`. Reuses the same
        // suffix check `pypi_extract_version_from_filename` uses; a
        // factored helper would be one-liner indirection that the
        // hot path does not need.
        if !coords.path.ends_with(".whl") {
            return Ok(None);
        }
        // ZIP parsing needs `Read + Seek`, and each arm supplies it
        // without copying the payload a second time:
        //
        // - `Bytes` wraps the caller's slice in a `Cursor`. Copying it
        //   into a `Vec` first would hold a second whole archive
        //   alongside the caller's for the duration of the walk, to no
        //   end — `Cursor<&[u8]>` is already `Read + Seek`.
        // - `ReadSeek` is passed straight through. These bytes are not
        //   in memory and must not be put there: the walk reads the
        //   central directory and the one METADATA member, so peak
        //   occupancy is the member's cap rather than the wheel's size.
        // - `ReadStream` is forward-only, so there is no way to reach a
        //   ZIP's tail-indexed member table other than to buffer it.
        //   No production caller takes this arm for a wheel; it is kept
        //   so the variant has a defined meaning rather than a panic.
        match payload {
            PayloadAccess::Bytes(b) => extract_wheel_metadata_from_zip(Cursor::new(b)),
            PayloadAccess::ReadSeek(r) => extract_wheel_metadata_from_zip(r),
            PayloadAccess::ReadStream(mut r) => {
                let mut v = Vec::new();
                if r.read_to_end(&mut v).is_err() {
                    // Non-fatal: a stream that errored on read can't
                    // be PEP-658-advertised; pip falls back. The wheel
                    // ingest succeeded before this method is invoked.
                    return Ok(None);
                }
                extract_wheel_metadata_from_zip(Cursor::new(v))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PayloadSbom — the dependency declaration is in the artifact
// ---------------------------------------------------------------------------

/// How a PyPI row's bytes are laid out for a content scanner, over the
/// shapes [`FormatHandler::scan_kind`] above gives those rows.
impl PayloadMaterialisation for PyPiFormatHandler {
    /// Both distributions unpack as they are named, at the root:
    ///
    /// - **A wheel** is a ZIP whose `*.dist-info/METADATA` is exactly what
    ///   an installer copies into `site-packages` — **installed** package
    ///   metadata, which an analyzer reads where installed packages are
    ///   read. Its evidence is [`EvidenceClass::Installed`].
    /// - **A gzip sdist** is a *source* distribution, read for both
    ///   classes. Where the build left one, its `*.egg-info/` is built
    ///   package metadata read as installed metadata is
    ///   ([`EvidenceClass::Installed`]); and the project's own pre-build
    ///   declarations — `requirements*.txt`, `uv.lock`, `poetry.lock` —
    ///   ship beside the source and are read only where declarations are
    ///   ([`EvidenceClass::Declaration`]). Neither class covers the
    ///   other: a setuptools sdist's egg metadata yields what a reading
    ///   of its declarations does not, and a flit-core or hatchling one,
    ///   which writes no egg metadata at all, yields findings only from
    ///   its declarations. Declaring one class would leave the other's
    ///   findings unreachable.
    ///
    /// The long-tail sdist containers (`.zip`, `.tar.bz2`, `.egg`) are not
    /// given these shapes by `scan_kind`, so they have no layout.
    ///
    /// Exhaustive with no wildcard arm. A layout answered `None` by
    /// default is a row no scanner reads, and the abstention that follows
    /// does not hold it — so a new shape has to say here, where its format
    /// decides, whether it has one.
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
        let tree = |container| ShapeRule::Tree {
            container,
            placement: PlacementRule::AtRoot,
        };
        match kind {
            ArtifactKind::PyWheel => Some(LayoutRule::new(
                tree(ArchiveContainer::Zip),
                EvidenceClasses::only(EvidenceClass::Installed),
            )),
            ArtifactKind::PySdist => Some(LayoutRule::new(
                tree(ArchiveContainer::GzipTar),
                EvidenceClasses::only(EvidenceClass::Installed).with(EvidenceClass::Declaration),
            )),
            ArtifactKind::MavenJar
            | ArtifactKind::MavenPom
            | ArtifactKind::NpmTarball
            | ArtifactKind::CargoCrate
            | ArtifactKind::OciBlob
            | ArtifactKind::OciManifest
            | ArtifactKind::Other => None,
        }
    }
}

/// PyPI's [`PayloadSbom`] participation: the BOM's components come from
/// the distribution's **own** dependency declaration — `Requires-Dist`
/// in a wheel's `<dist-info>/METADATA` or an sdist's `PKG-INFO`.
///
/// # Why the payload and not the stored metadata
///
/// Both upstream ingest sites store `format_metadata` as exactly
/// `{"source": "pypi_upstream_pull", "upstream_url": …}`, so a proxied
/// distribution's declaration never reached the scan subject at all: the
/// metadata-only path found no `requires_dist` and produced a
/// subject-only BOM, and on a policy whose backend adjudicates the BOM
/// every proxied distribution was assessed as though it declared no
/// dependencies. The bytes were in CAS and digest-verified the whole
/// time; only the SBOM path did not read them. Reading upstream's own
/// JSON instead would bind the BOM to upstream's word about bytes hort
/// can read itself, which ADR 0006's reasoning rejects.
///
/// # PyPI is never `Resolved`
///
/// `Requires-Dist` is a set of PEP 508 **specifiers** over **direct**
/// edges: `requests (==2.31.0)` names a version, `click (>=8.0)` names a
/// range, and neither is the output of a closure walk — this reader
/// never resolves one, and strips environment markers on the way. So
/// every successful extraction here is [`SbomResolution::Declared`],
/// pinned requirements included;
/// [`SbomResolution::Resolved`] would claim a resolve that did not
/// happen, and overstating is the direction ADR 0007 makes dangerous.
///
/// # Every failure is soft about the BOM and closed about the verdict
///
/// No arm returns `Err`: a hostile or corrupt archive must not be able
/// to abort a scan. But a subject-only BOM is not a *clean* scan — the
/// three arms that could not read the declaration all report
/// [`SbomResolution::UnusableLockfile`], which the scan orchestrator
/// spends as a gating absence rather than as a thinner BOM, so a backend
/// whose entire input is the component list abstains instead of
/// returning an empty finding set over an artifact nothing examined.
/// Fail-soft about the BOM is not fail-soft about release authority.
impl PayloadSbom for PyPiFormatHandler {
    fn extract_sbom_from_payload(
        &self,
        coords: &ArtifactCoords,
        format_metadata: &serde_json::Value,
        payload: PayloadAccess<'_>,
    ) -> DomainResult<PayloadSbomExtraction> {
        let licenses = extract_pypi_license_list(format_metadata);
        let subject_purl_name = self.normalize_name(&coords.name);
        let subject = build_subject_component(
            coords,
            Ecosystem::PyPI,
            "pkg:pypi/",
            &subject_purl_name,
            licenses.clone(),
        );

        match read_pypi_declaration(payload) {
            PypiDeclaration::Stated(reqs) => {
                let refs: Vec<&str> = reqs.iter().map(String::as_str).collect();
                Ok(declared_or_empty(subject, &refs, &licenses))
            }
            // Read, and it says its own value is not the answer. The
            // distinction from an empty declaration is the whole of PEP
            // 643: the same absent field means "none" in one document
            // and "ask the built distribution" in another.
            PypiDeclaration::NotCanonical(why) => {
                tracing::warn!(
                    package = %coords.name,
                    reason = %why,
                    "pypi SBOM: the distribution's dependency declaration is not canonical — \
                     holding it as an unread declaration rather than as an empty one",
                );
                Ok(subject_only(subject, SbomResolution::UnusableLockfile))
            }
            PypiDeclaration::Unread(why) => {
                // **`format_metadata` stays a consulted input, not a
                // discarded one.** The direct-upload publish handler
                // stores twine's multipart harvest under `pkg_info`, so
                // for a hosted distribution hort holds its own record of
                // the publisher's declaration, taken at the door. The
                // artifact's bytes outrank it wherever both exist (they
                // are verified; the harvest is an assertion about them)
                // and have already won in the arms above — this arm is
                // reached only when there are no bytes to prefer.
                //
                // An absent or empty record is not a rescue: it says no
                // more than the unreadable archive did, so the gating
                // absence stands. Only a declaration actually on record
                // substitutes for one that could not be read.
                match pypi_requires_dist(format_metadata) {
                    Some(reqs) if !reqs.is_empty() => {
                        tracing::debug!(
                            package = %coords.name,
                            reason = %why,
                            "pypi SBOM: no declaration in the payload; using the stored \
                             publish-time harvest",
                        );
                        Ok(declared_or_empty(subject, &reqs, &licenses))
                    }
                    _ => {
                        tracing::warn!(
                            package = %coords.name,
                            reason = %why,
                            "pypi SBOM: the distribution's dependency declaration could not be \
                             read and none is on record",
                        );
                        Ok(subject_only(subject, SbomResolution::UnusableLockfile))
                    }
                }
            }
        }
    }
}

/// A way a dependency declaration that is **present** fails to yield
/// the distribution's requirement list whole.
///
/// Each variant is a fact only its own reader can see; what every one
/// of them is worth is decided in one place, by
/// [`refuse_unread_declaration`].
#[derive(Clone, Copy)]
enum UnreadDeclaration {
    /// `Requires-Dist` fields present with no value — folded onto a
    /// continuation that carries nothing, or left empty on their own
    /// line. Counted rather than flagged so an operator knows how much
    /// of the document to go looking at.
    FieldsWithNoValue(usize),
    /// Requirement lines the PEP 508 reader could not parse, beside the
    /// `readable` ones it could.
    UnparseableRequirements { unparseable: usize, readable: usize },
    /// An sdist whose `Metadata-Version` puts no completeness guarantee
    /// behind its fields — below PEP 643's 2.2, or unreadable. Carries
    /// the version for the diagnostic.
    NoCompletenessGuarantee(Option<(u32, u32)>),
}

/// **A declaration that cannot be read in full is not a complete one —
/// the criterion, stated here and consumed by every shape that fails
/// it.**
///
/// A PyPI distribution's dependency declaration earns the complete
/// verdict — [`PypiDeclaration::Stated`] from the header reader, and
/// the [`SbomResolution::Declared`] the BOM builder derives from it —
/// only when what the reader holds is the whole of what the document
/// states. Anything less is an unread declaration:
/// [`PypiDeclaration::NotCanonical`], and
/// [`SbomResolution::UnusableLockfile`] at the port boundary, which the
/// scan orchestrator spends as a gating absence rather than as a
/// thinner BOM (ADR 0007).
///
/// **Why one criterion and not one per shape.** Every shape in
/// [`UnreadDeclaration`] overstates in the same direction: a component
/// list missing what the reader could not read presents itself as
/// complete, and under a policy whose backend adjudicates that list an
/// artifact whose dependencies were never established records a clean
/// scan. Written per shape, the rule got stated once and applied to one
/// of them — a `Requires-Dist` folded onto an empty continuation —
/// while the *unfolded* empty field, the unparseable line beside a
/// parseable one, and the sdist below metadata 2.2 each took the
/// complete verdict instead. A fifth shape now has one home rather than
/// three precedents to pick from.
///
/// Returns the operator-readable reason; the caller spends it on the
/// arm its own layer has for an unread declaration.
fn refuse_unread_declaration(shape: UnreadDeclaration) -> String {
    match shape {
        UnreadDeclaration::FieldsWithNoValue(fields) => format!(
            "{fields} of the distribution's `Requires-Dist` fields are present and carry no \
             value, so the requirement each one states cannot be read — Core Metadata requires \
             every `Requires-Dist` entry to name a project, so an empty value is a statement \
             that did not come out and not one that there is no dependency"
        ),
        UnreadDeclaration::UnparseableRequirements {
            unparseable,
            readable,
        } => format!(
            "{unparseable} of the distribution's {total} requirement lines are in a syntax this \
             PEP 508 reader cannot parse, so the {readable} it did read are part of the \
             declaration rather than the whole of it",
            total = unparseable + readable
        ),
        UnreadDeclaration::NoCompletenessGuarantee(Some((major, minor))) => format!(
            "the sdist's PKG-INFO is metadata {major}.{minor}, which predates PEP 643's \
             `Dynamic` field (metadata 2.2) — the Core Metadata specification directs a reader \
             to treat every field in such a document as if it were specified `Dynamic`, so what \
             it says about `Requires-Dist` guarantees neither that the built distribution \
             declares the same requirements nor that it declares none"
        ),
        UnreadDeclaration::NoCompletenessGuarantee(None) => {
            "the sdist's PKG-INFO states no readable `Metadata-Version`, so nothing puts a \
             completeness guarantee behind its fields (PEP 643 made that guarantee available \
             from metadata 2.2) — what it says about `Requires-Dist` guarantees neither that \
             the built distribution declares the same requirements nor that it declares none"
                .to_string()
        }
    }
}

/// Turn a read declaration into an extraction, keeping the outcomes a
/// component list can have apart.
///
/// - No requirement lines at all → [`SbomResolution::NoLockfile`]: the
///   declaration was read and states there are none, which is as
///   truthful as an absent document and just as non-gating.
/// - Every line parsed → [`SbomResolution::Declared`].
/// - Any line that did not → the declaration was not read in full,
///   which is [`SbomResolution::UnusableLockfile`] and gates, by
///   [`refuse_unread_declaration`]'s criterion. One readable line
///   beside one this reader cannot parse is the case that matters:
///   `Declared` over the readable remainder says "these are the
///   distribution's dependencies" about a list the document is longer
///   than, and the line that fell out is as likely to be the one an
///   advisory matches as any other.
fn declared_or_empty(
    subject: SbomComponent,
    reqs: &[&str],
    licenses: &[String],
) -> PayloadSbomExtraction {
    if reqs.is_empty() {
        return subject_only(subject, SbomResolution::NoLockfile);
    }
    let read = pypi_components_from_requirements(reqs, licenses);
    if read.unparseable > 0 {
        tracing::warn!(
            package = %subject.name,
            reason = %refuse_unread_declaration(UnreadDeclaration::UnparseableRequirements {
                unparseable: read.unparseable,
                readable: read.components.len(),
            }),
            "pypi SBOM: the distribution's dependency declaration was not read in full — \
             holding it as an unread declaration rather than as the part of it that parsed",
        );
        return subject_only(subject, SbomResolution::UnusableLockfile);
    }
    PayloadSbomExtraction {
        sbom: Some(Sbom {
            subject: Some(subject),
            components: read.components,
        }),
        resolution: SbomResolution::Declared,
        // PyPI walks no closure, so there is no traversed-but-unemitted
        // population to count. A requirement line this reader cannot
        // parse is not one either: it is a declaration that could not be
        // used, which the caller above reports as such.
        skipped_non_registry: 0,
    }
}

/// Build the BOM component list from a set of PEP 508 requirement
/// strings.
///
/// One definition, consumed by both the artifact's own `Requires-Dist`
/// and a stored `pkg_info.requires_dist` harvest of those same lines, so
/// the two cannot produce different lists for the same declaration.
///
/// Environment markers are dropped and the requirement kept — including
/// an `extra ==`-gated one. That is deliberately **not**
/// [`parse_wheel_metadata_into_specs`]'s rule, which filters
/// extras-gated lines out: there the output seeds the transitive
/// prefetch cascade, where a dev/test extras closure is a 10–100×
/// fan-out of packages nothing downstream installs. Here the output is a
/// BOM, where naming a component an installer *may* activate costs one
/// advisory lookup and no download — and
/// [`PyPiFormatHandler::payload_contains_components`] already denies
/// every such finding authority over the artifact.
///
/// **The unparseable count comes back with the components** rather than
/// being left for a caller to infer: whether the declaration was read
/// in full is [`refuse_unread_declaration`]'s question, and only this
/// function knows the answer.
fn pypi_components_from_requirements(reqs: &[&str], licenses: &[String]) -> RequirementComponents {
    let mut components = Vec::new();
    let mut unparseable = 0usize;
    for req_str in reqs {
        let Some((name, version)) = parse_pep_508_requirement(req_str) else {
            unparseable += 1;
            continue;
        };
        let normalised_name = pep_503_normalize(&name);
        let purl = match version.as_deref() {
            Some(v) => format!("pkg:pypi/{normalised_name}@{v}"),
            None => format!("pkg:pypi/{normalised_name}"),
        };
        components.push(SbomComponent {
            purl,
            name: normalised_name,
            version,
            ecosystem: Ecosystem::PyPI,
            licenses: licenses.to_vec(),
            direct_dependency: true,
        });
    }
    RequirementComponents {
        components,
        unparseable,
    }
}

/// What a set of requirement lines yielded: the BOM components, and how
/// many of the lines produced none.
///
/// **The count is carried, not inferred.** `reqs.len() -
/// components.len()` happens to equal it today only because every line
/// yields exactly one component or none — the first rule that drops a
/// *readable* line (a duplicate, or an extras-gated entry, which the
/// cascade reader already drops and this one deliberately keeps) would
/// silently turn that subtraction into an unread declaration and gate
/// every distribution with such a line.
struct RequirementComponents {
    /// One component per line that parsed, in declaration order.
    components: Vec<SbomComponent>,
    /// Lines the PEP 508 reader could not parse. Non-zero is a
    /// declaration that was not read in full — see
    /// [`refuse_unread_declaration`].
    unparseable: usize,
}

/// What a PyPI distribution's own dependency declaration turned out to
/// say, once its metadata document has been located and classified.
///
/// The three arms exist because "the field is absent" is not one fact.
/// In a built wheel it means the distribution requires nothing; in an
/// sdist that marks the field `Dynamic`, or whose metadata predates the
/// version that made such a marking possible, it means the answer is
/// elsewhere. Collapsing the two would let an artifact whose
/// dependencies were never established record a clean scan under a
/// policy whose backend adjudicates the component list (ADR 0007).
#[derive(Debug, PartialEq, Eq)]
enum PypiDeclaration {
    /// The document states the distribution's requirements. Every
    /// `Requires-Dist` value in declaration order; **empty is a
    /// statement**, not an absence — this distribution declares none.
    Stated(Vec<String>),
    /// The document was read and does not state them in full: it marks
    /// `Requires-Dist` dynamic (PEP 643), it is an sdist whose metadata
    /// version puts no completeness guarantee behind its fields, it
    /// carries a `Requires-Dist` field with no readable value, or its
    /// RFC 5322 header block folds an authority-bearing field into
    /// something that cannot be read as that field's value. The
    /// criterion the middle two share with the BOM builder's own
    /// partial reading is [`refuse_unread_declaration`]'s.
    NotCanonical(String),
    /// No metadata document could be read out of the payload: the bytes
    /// are not one of the two containers, the archive is unreadable, the
    /// container carries no metadata member, or the member is not UTF-8.
    Unread(String),
}

/// Which of the two PyPI distribution containers a payload is.
///
/// The distinction is not cosmetic: it decides whether an absent
/// `Requires-Dist` is a statement about the distribution or an absence
/// of one (see [`PypiDeclaration`]). Resolved by
/// [`classify_pypi_container`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PypiContainer {
    /// A PEP 427 wheel — a zip carrying `*.dist-info/METADATA`.
    Wheel,
    /// A source distribution — a gzip tar carrying `<root>/PKG-INFO`.
    Sdist,
}

/// Locate and classify the dependency declaration in a stored PyPI
/// distribution.
///
/// Every failure is a [`PypiDeclaration::Unread`] carrying
/// operator-readable text — never an `Err`, and never silence.
fn read_pypi_declaration(payload: PayloadAccess<'_>) -> PypiDeclaration {
    let (container, bytes) = match locate_pypi_metadata_document(payload) {
        Ok(found) => found,
        Err(why) => return PypiDeclaration::Unread(why),
    };

    // PEP 566 §3 — the metadata document is UTF-8.
    match std::str::from_utf8(&bytes) {
        Ok(text) => classify_requires_dist(text, container),
        Err(e) => PypiDeclaration::Unread(format!("pypi metadata body is not valid UTF-8: {e}")),
    }
}

/// Pull the metadata document — a wheel's `<dist-info>/METADATA` or an
/// sdist's `PKG-INFO` — out of whichever shape the payload arrives in,
/// reading no more of the distribution than the shape forces.
///
/// # The archive cap
///
/// Every arm that has to hold the archive holds at most
/// [`PYPI_DIST_MAX_BYTES`] of it. That bound is this function's, and it
/// is **not** the 1 MiB cap on the METADATA member: the member cap
/// bounds what comes *out* of the archive and would otherwise be applied
/// after an unbounded read of the archive itself. The scan orchestrator
/// hands over a [`PayloadAccess::ReadStream`] wrapping a CAS read, so
/// without a cap here there is nothing between a stored artifact and
/// this process's memory.
///
/// # Why the seekable arm is not just "the stream arm with a cap"
///
/// A ZIP is indexed by the central directory at its tail, so a
/// forward-only reader leaves no way to reach a member other than to
/// buffer the whole archive — which is what the cap exists to bound.
/// [`PayloadAccess::ReadSeek`] exists precisely to remove that buffer,
/// and its contract says a handler handed it must not read the payload
/// whole, so the wheel arm walks the member table in place and reads one
/// member. A gzip sdist is a different matter: it is decoded
/// front-to-back and seeking buys nothing, so that arm reads under the
/// cap exactly as the stream arm does.
fn locate_pypi_metadata_document(
    payload: PayloadAccess<'_>,
) -> Result<(PypiContainer, Vec<u8>), String> {
    match payload {
        // Already in the caller's memory — the cap is a bound on the
        // parse work rather than on an allocation here, and refusing
        // over it keeps one answer for one artifact whichever variant
        // carried it.
        PayloadAccess::Bytes(b) => {
            if b.len() > PYPI_DIST_MAX_BYTES {
                return Err(over_archive_cap(b.len()));
            }
            locate_in_archive_buffer(b)
        }
        PayloadAccess::ReadStream(mut r) => {
            let buf = read_archive_under_cap(&mut *r)?;
            locate_in_archive_buffer(&buf)
        }
        PayloadAccess::ReadSeek(mut r) => match sniff_pypi_container(&mut r)? {
            PypiContainer::Wheel => match locate_wheel_metadata_in_zip(r) {
                Ok(scan) => Ok((PypiContainer::Wheel, wheel_metadata_or_reason(scan)?)),
                Err(e) => Err(format!("wheel is not a readable zip: {e}")),
            },
            PypiContainer::Sdist => {
                let buf = read_archive_under_cap(&mut r)?;
                locate_in_archive_buffer(&buf)
            }
        },
    }
}

/// Sniff which container a seekable payload is and rewind, so the walk
/// that follows starts where it would have without the look.
fn sniff_pypi_container(reader: &mut (impl Read + Seek + ?Sized)) -> Result<PypiContainer, String> {
    let mut magic = [0u8; 4];
    let mut read = 0usize;
    while read < magic.len() {
        match reader.read(&mut magic[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) => return Err(format!("pypi distribution could not be read: {e}")),
        }
    }
    reader
        .seek(std::io::SeekFrom::Start(0))
        .map_err(|e| format!("pypi distribution could not be rewound after sniffing: {e}"))?;
    classify_pypi_container(&magic[..read])
}

/// Which container a distribution's leading bytes say it is.
///
/// Sniffed from the magic rather than from a filename, mirroring
/// [`PyPiFormatHandler::extract_dependency_specs`] — the payload arrives
/// as bytes with no name attached.
fn classify_pypi_container(magic: &[u8]) -> Result<PypiContainer, String> {
    match magic {
        // Wheel = zip. Magic `PK\x03\x04` (local file header).
        [0x50, 0x4B, 0x03, 0x04, ..] => Ok(PypiContainer::Wheel),
        // sdist = gzip. Magic `\x1f\x8b`.
        [0x1F, 0x8B, ..] => Ok(PypiContainer::Sdist),
        _ => Err(
            "unrecognised pypi distribution container: expected a wheel zip \
                  (PK\\x03\\x04) or an sdist gzip (\\x1f\\x8b)"
                .to_string(),
        ),
    }
}

/// Read a distribution into memory under [`PYPI_DIST_MAX_BYTES`].
///
/// `read_to_capped_vec` takes `max + 1` bytes through `Take` and refuses
/// on the overrun, so an over-cap distribution is rejected having
/// allocated one byte past the cap — never the whole stream.
fn read_archive_under_cap(reader: &mut dyn Read) -> Result<Vec<u8>, String> {
    crate::stream_helpers::read_to_capped_vec(reader, PYPI_DIST_MAX_BYTES, |len, max| {
        format!("pypi distribution artifact is {len} bytes; pypi distribution max is {max}")
    })
    .map_err(|e| e.to_string())
}

/// The over-cap refusal for a payload whose length is known up front,
/// worded identically to the streamed one.
fn over_archive_cap(len: usize) -> String {
    format!(
        "pypi distribution artifact is {len} bytes; pypi distribution max is \
         {PYPI_DIST_MAX_BYTES}"
    )
}

/// Locate the metadata document in an in-memory distribution.
fn locate_in_archive_buffer(buf: &[u8]) -> Result<(PypiContainer, Vec<u8>), String> {
    match classify_pypi_container(buf)? {
        PypiContainer::Wheel => match locate_wheel_metadata_in_zip(Cursor::new(buf)) {
            Ok(scan) => Ok((PypiContainer::Wheel, wheel_metadata_or_reason(scan)?)),
            Err(e) => Err(format!("wheel is not a readable zip: {e}")),
        },
        PypiContainer::Sdist => match locate_sdist_pkg_info(buf) {
            Ok(Some(bytes)) => Ok((PypiContainer::Sdist, bytes)),
            Ok(None) => Err("sdist carries no PKG-INFO entry at its root".to_string()),
            Err(e) => Err(format!("sdist is not a readable gzip-tar: {e}")),
        },
    }
}

/// The wheel walk's `None` turned into a reason, with the skipped-name
/// count beside it.
///
/// The count is stated even when it is zero: it rules out the one other
/// way this verdict is reached, so an operator can tell a wheel that
/// genuinely has no METADATA member from one whose member was passed
/// over unread.
fn wheel_metadata_or_reason(scan: WheelMetadataScan) -> Result<Vec<u8>, String> {
    scan.metadata.ok_or_else(|| {
        format!(
            "wheel carries no *.dist-info/METADATA entry; {} entries were skipped for an \
             undecodable name",
            scan.undecodable_names
        )
    })
}

/// Read the sdist's root `PKG-INFO` out of a gzip tar.
///
/// Routed through
/// [`archive_bounds::read_tar_gz_entry`](crate::archive_bounds::read_tar_gz_entry)
/// — the sanctioned gzip-tar reader, which bounds cumulative
/// decompressed output, entry count and the compression ratio, and
/// rejects a nested archive. Its output cap is **cumulative** across the
/// sequential scan, so a `PKG-INFO` ordered late in a large sdist is
/// unreachable and reads as absent; the sdist format places it directly
/// under the single root directory and every real build tool writes it
/// early.
fn locate_sdist_pkg_info(buf: &[u8]) -> DomainResult<Option<Vec<u8>>> {
    crate::archive_bounds::read_tar_gz_entry(
        Cursor::new(buf),
        buf.len() as u64,
        crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
        is_sdist_pkg_info_path,
    )
}

/// Whether a tar entry name is the sdist's **own** `PKG-INFO`.
///
/// The sdist format puts it directly inside the single top-level
/// directory (`<name>-<version>/PKG-INFO`); a bare root `PKG-INFO` is
/// accepted too. Anything deeper is rejected deliberately: a packaged
/// project may ship another distribution's metadata as test data or a
/// vendored tree, and reading that as this artifact's declaration would
/// put another package's dependencies in this artifact's BOM. A leading
/// `./` is tolerated — tar writers emit both forms for the same path.
fn is_sdist_pkg_info_path(name: &str) -> bool {
    let name = name.strip_prefix("./").unwrap_or(name);
    match name.strip_suffix("PKG-INFO") {
        Some("") => true,
        Some(prefix) => prefix
            .strip_suffix('/')
            .is_some_and(|root| !root.is_empty() && !root.contains('/')),
        None => false,
    }
}

/// Classify a PyPI metadata document's `Requires-Dist` declaration.
///
/// Reads three fields, and the latter two are what the earlier
/// metadata-only path never looked at:
///
/// - `Requires-Dist` — the requirement lines themselves.
/// - `Dynamic` — PEP 643's marker. `Dynamic: Requires-Dist` says the
///   field's value in **this** document is not canonical for what gets
///   built, so its absence is unknown rather than empty.
/// - `Metadata-Version` — which decides whether the document's fields
///   carry a completeness guarantee at all, for a stated
///   `Requires-Dist` as much as for an absent one.
///
/// Header field names are matched case-insensitively (RFC 5322 §3.6.8),
/// through the one definition both readers of this document share —
/// [`core_metadata_field`]. That is not tidiness: a case-sensitive
/// match that missed a `dynamic:` spelling would read a non-canonical
/// declaration as a canonical one, and the fail-open direction is the
/// one that matters here.
///
/// For the same reason the document is **unfolded** before it is read
/// (see [`unfold_rfc5322_block`]): a value folded onto a continuation
/// line is part of its header's value, so `Dynamic:` followed by
/// ` Requires-Dist` declares the field dynamic just as a single-line
/// `Dynamic: Requires-Dist` does. Reading per physical line dropped the
/// continuation and read that document as declaring nothing dynamic —
/// a static empty declaration over a distribution that explicitly
/// withheld its requirement list.
///
/// A reassembly this reader cannot make sense of is reported
/// [`PypiDeclaration::NotCanonical`] — an **unreadable** declaration,
/// never an empty one. The empty arm grants release authority under a
/// policy whose backend adjudicates the component list (ADR 0007), so
/// it is reserved for a document that says there are no requirements.
///
/// Whether what came out of the document is the whole of what it states
/// is not decided here: this function gathers the facts and
/// [`refuse_unread_declaration`] holds the criterion, so the shapes
/// that fail it cannot drift apart.
fn classify_requires_dist(text: &str, container: PypiContainer) -> PypiDeclaration {
    let mut requires: Vec<String> = Vec::new();
    let mut fields_with_no_value = 0usize;
    let mut requires_dist_is_dynamic = false;
    let mut metadata_version: Option<(u32, u32)> = None;

    // Classified per *field*, not per physical line: a folded value is
    // part of its header's value, so the continuation has to be joined
    // back on before any of this is read. `unfold_rfc5322_block` stops
    // at the blank line, so the long description below it stays out.
    let headers = match unfold_rfc5322_block(text) {
        Ok(headers) => headers,
        Err(why) => return PypiDeclaration::NotCanonical(why),
    };

    for header in &headers {
        let Some((field, value)) = core_metadata_field(&header.line) else {
            continue;
        };
        match field {
            CoreMetadataField::RequiresDist => {
                // A field present with no value states a requirement
                // this reader cannot recover, not one the distribution
                // declined to state — and the difference is release
                // authority. Folding is not the test: a value folded
                // onto a continuation that carries nothing and one left
                // empty on its own line are the same unreadable state,
                // and used to take opposite verdicts purely because one
                // of them was reassembled.
                if value.is_empty() {
                    fields_with_no_value += 1;
                } else {
                    requires.push(value.to_string());
                }
            }
            CoreMetadataField::Dynamic => {
                // Only a reassembled value is held to this: what the
                // document states on one line is read as it stands, and
                // what this reader joined back together must come out
                // legible. A fold that splits the field name yields
                // text no field is called, and reading that as "not
                // dynamic" would withhold the declaration exactly as
                // dropping the continuation did.
                if header.folded && !is_core_metadata_field_name(value) {
                    return PypiDeclaration::NotCanonical(
                        "the distribution's `Dynamic` field is folded across lines into text \
                         that is not a single Core Metadata field name (PEP 643), so whether it \
                         marks `Requires-Dist` dynamic cannot be read"
                            .to_string(),
                    );
                }
                if value.eq_ignore_ascii_case("Requires-Dist") {
                    requires_dist_is_dynamic = true;
                }
            }
            CoreMetadataField::MetadataVersion => {
                metadata_version = parse_metadata_version(value);
            }
        }
    }

    if requires_dist_is_dynamic {
        return PypiDeclaration::NotCanonical(
            "the distribution declares `Dynamic: Requires-Dist` (PEP 643), so this document's \
             requirement list is not canonical for the built distribution"
                .to_string(),
        );
    }

    if fields_with_no_value > 0 {
        return PypiDeclaration::NotCanonical(refuse_unread_declaration(
            UnreadDeclaration::FieldsWithNoValue(fields_with_no_value),
        ));
    }

    // What the document states is legible. Whether it is the whole of
    // what the installed distribution will declare depends on which
    // document this is — and that question is asked of the *document*,
    // not of whether it happened to state any requirement, because the
    // guarantee PEP 643 made available covers a present field and an
    // absent one alike.
    match container {
        // A wheel is the **built** distribution: its METADATA describes
        // what was built, which is why PEP 643 permits `Dynamic` only in
        // a source distribution and why `pip` resolves a wheel's
        // dependencies from exactly this field. There is no later
        // document for the answer to move to, so what it states —
        // including an absent `Requires-Dist` — is the wheel's own
        // declaration, at every metadata version, 2.2 included.
        PypiContainer::Wheel => PypiDeclaration::Stated(requires),
        // An sdist's PKG-INFO is a **pre-build** document whose fields
        // may be recomputed when a wheel is built from it, and before
        // metadata 2.2 it had no way to say which ones were settled.
        // PEP 643 exists to close precisely that gap, and the Core
        // Metadata specification draws the consequence in both
        // directions: below 2.2 every field is to be read as if it were
        // specified `Dynamic`, so silence proves nothing AND the
        // requirement lines such a document *does* state are a lower
        // bound on what a wheel built from it declares rather than that
        // wheel's declaration —
        // all the more so because an sdist's dependencies commonly live
        // in `setup.py` / `pyproject.toml`, which no reader here
        // executes. From 2.2 on, a field absent from `Dynamic` is
        // declared static and the document stands as written.
        PypiContainer::Sdist => match metadata_version {
            Some(version) if version >= (2, 2) => PypiDeclaration::Stated(requires),
            below_2_2 => PypiDeclaration::NotCanonical(refuse_unread_declaration(
                UnreadDeclaration::NoCompletenessGuarantee(below_2_2),
            )),
        },
    }
}

/// One field of an RFC 5322 header block, with any folded continuation
/// lines joined back onto it.
struct UnfoldedHeader<'a> {
    /// The field's whole logical line — its first physical line with
    /// every continuation appended and the line breaks removed. Borrowed
    /// when the field occupied one line, which is the overwhelming
    /// majority of them.
    line: Cow<'a, str>,
    /// Whether the value arrived across more than one physical line, so
    /// `line` is a reassembly this reader performed rather than text the
    /// document states as it stands. `Dynamic` insists its reassembly
    /// is legible; see [`classify_requires_dist`]. `Requires-Dist` does
    /// not need to ask — a value that came out empty is unreadable
    /// however it arrived, which is [`refuse_unread_declaration`]'s
    /// criterion and not a fact about folding.
    folded: bool,
}

/// Unfold a Core Metadata document's RFC 5322 header block into one
/// entry per field.
///
/// A Core Metadata document (PEP 566) **is** an RFC 5322 header block,
/// and RFC 5322 §2.2.3 lets a long value be *folded*: a line beginning
/// with SP or HTAB continues the preceding line's value, and unfolding
/// is removing the line break in front of it. So a folded value is part
/// of its header's value, and a reader that classifies per *physical*
/// line drops the continuation — which for `Dynamic` and
/// `Requires-Dist` turns a declaration the document makes into one it
/// appears to withhold.
///
/// **The blank line still ends the block.** What follows it is the long
/// description, where indented prose is ordinary, so unfolding stops at
/// the break: an indented description line must never become a
/// continuation of the last header.
///
/// `Err` is the one block that cannot be unfolded at all: one whose
/// first line is already a continuation, leaving text with no field to
/// belong to. No conforming document has that shape — PEP 566 §3 puts
/// `Metadata-Version` first — and guessing which field such text
/// continues is precisely the guess that decides whether a dependency
/// declaration was withheld, so the document is reported unreadable
/// instead.
fn unfold_rfc5322_block(text: &str) -> Result<Vec<UnfoldedHeader<'_>>, String> {
    let mut headers: Vec<UnfoldedHeader<'_>> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(last) = headers.last_mut() else {
                let why = "the metadata document's RFC 5322 header block opens with a folded \
                           continuation line, so that text belongs to no field and the \
                           declaration cannot be read";
                return Err(why.to_string());
            };
            // RFC 5322 §2.2.3: unfolding removes the line break and
            // keeps the whitespace that marked the line a continuation.
            last.line.to_mut().push_str(line);
            last.folded = true;
            continue;
        }
        headers.push(UnfoldedHeader {
            line: Cow::Borrowed(line),
            folded: false,
        });
    }
    Ok(headers)
}

/// Whether a value is a single Core Metadata field name — the only
/// thing PEP 643's `Dynamic` admits as its value.
///
/// A field name is a token of letters, digits and hyphens, so it cannot
/// span a fold's whitespace: `Dynamic:` + ` Requires` + ` -Dist`
/// reassembles into something no field is called, and which conforming
/// readers reject rather than resolve.
fn is_core_metadata_field_name(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Split an RFC 5322 header line into a lowercased field name and its
/// trimmed value.
///
/// Returns `None` for anything that is not a header line: a folded
/// continuation (which begins with whitespace, so the name would carry
/// it) and a line with no colon.
///
/// **Joining a continuation is not this function's job** — the block is
/// unfolded by [`unfold_rfc5322_block`] before anything reaches here.
/// Answering `Some` for a continuation line would make a wrapped value
/// look like a field of its own, so `  Dynamic: Requires-Dist` inside a
/// wrapped `Description` would read as a PEP 643 marker.
fn rfc5322_header(line: &str) -> Option<(String, &str)> {
    let (name, value) = line.split_once(':')?;
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    Some((name.to_ascii_lowercase(), value.trim()))
}

/// A Core Metadata field one of this module's two readers of a metadata
/// document has to recognise.
///
/// Both readers walk the same unfolded header block;
/// [`core_metadata_field`] is the one definition of which field a line
/// in it states.
enum CoreMetadataField {
    /// PEP 508 requirement lines — the dependency declaration itself.
    /// The only field both readers consume.
    RequiresDist,
    /// PEP 643's marker: the named field's value in this document is
    /// not canonical for the built distribution.
    Dynamic,
    /// Which Core Metadata version the document claims, which decides
    /// whether its fields carry a completeness guarantee at all.
    MetadataVersion,
}

/// Which Core Metadata field an unfolded header line states, and its
/// trimmed value.
///
/// **One definition of what *is* a `Requires-Dist` field, consumed by
/// both readers of the document** — the release-authority reader
/// ([`classify_requires_dist`]) and the prefetch-cascade reader
/// ([`parse_wheel_metadata_into_specs`]). RFC 5322 §3.6.8 makes field
/// names case-insensitive, and the two readers disagreed about it: one
/// matched the lowercased name this function produces while the other
/// compared a `Requires-Dist:` prefix literally, so a wheel spelling
/// the field `requires-dist:` declared a dependency to the BOM and
/// declared nothing to the cascade — the same verified bytes, two
/// contradictory statements about what the distribution depends on, and
/// a package the cascade never warmed and advisory matching never asked
/// about.
///
/// Unfolding is already shared ([`unfold_rfc5322_block`]); this is the
/// other half of reading a field, and sharing one and not the other is
/// exactly where the readers came apart.
///
/// `None` for every other field and for anything that is not a header
/// line at all (see [`rfc5322_header`]).
fn core_metadata_field(line: &str) -> Option<(CoreMetadataField, &str)> {
    let (name, value) = rfc5322_header(line)?;
    let field = match name.as_str() {
        "requires-dist" => CoreMetadataField::RequiresDist,
        "dynamic" => CoreMetadataField::Dynamic,
        "metadata-version" => CoreMetadataField::MetadataVersion,
        _ => return None,
    };
    Some((field, value))
}

/// Parse a `Metadata-Version` value into `(major, minor)` for ordered
/// comparison against PEP 643's 2.2 threshold.
///
/// A value with no `.` is read as `(major, 0)`, so a future `3` compares
/// above 2.2 rather than reading as unparseable. Anything genuinely
/// unparseable is `None`, which the caller treats as the pre-2.2 case —
/// the fail-closed direction, since the whole question is whether a
/// guarantee is in force.
fn parse_metadata_version(raw: &str) -> Option<(u32, u32)> {
    let raw = raw.trim();
    match raw.split_once('.') {
        Some((major, minor)) => {
            // `2.2.1` is not a metadata version, but reading its leading
            // `2.2` is strictly better than discarding it.
            let minor = minor.split('.').next().unwrap_or(minor);
            Some((major.trim().parse().ok()?, minor.trim().parse().ok()?))
        }
        None => Some((raw.parse().ok()?, 0)),
    }
}

/// pypi's [`VersionDiscovery`] participation — every member. The download
/// leg fans out over the per-version JSON's `urls[]`: one leg per
/// distribution (sdist + N wheels), each with its own published SHA-256.
impl VersionDiscovery for PyPiFormatHandler {
    /// [`Pep440Ordering`] — PEP 440 precedence.
    fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
        &Pep440Ordering
    }

    /// Extract the upstream-published version-string set from a PyPI
    /// simple-index body (PEP 503 HTML *or* PEP 691 JSON; the format is
    /// sniffed from the leading bytes).
    ///
    /// HTML path: scans `<a ... href="...">` anchors and applies the
    /// filename → version helper ([`pypi_extract_version_from_filename`])
    /// to each anchor's basename. Mirrors the hot-path trigger reader in
    /// `crates/hort-http-pypi/src/simple_index.rs::parse_upstream_versions_pypi`
    /// (the HTML arm).
    ///
    /// JSON path (PEP 691): reads the `versions[]` array directly when
    /// present; otherwise falls back to the helper-via-filename walk
    /// across `files[]`. Mirrors the hot-path JSON arm.
    ///
    /// Unparseable bodies (binary garbage, neither valid UTF-8 nor
    /// JSON) yield `Ok(Vec::new())` — same degrade-open policy as the
    /// hot-path trigger; the next tick re-evaluates.
    ///
    /// Bounded by the existing 128 KB
    /// [`FormatHandler::metadata_expected_max_bytes`]
    /// cap, raised here to a 10 MiB ceiling to admit
    /// realistic simple-index pages (the per-version JSON cap was
    /// sized for METADATA only — a project with thousands of versions
    /// publishes a much larger HTML index). Bodies above 10 MiB are
    /// rejected as `Validation` (same shape as the npm 5 MB cap).
    ///
    /// Streaming (see ADR 0026): `body` is a streaming reader over the
    /// simple-index page. The PyPI simple-index walk is dual-mode —
    /// PEP 503 HTML (anchor scan over the whole body as a `&str`) OR PEP
    /// 691 JSON (`versions[]` / `files[]`); both modes need the body in
    /// memory. The body is read into a buffer bounded by the 10 MiB
    /// simple-index cap (so an over-cap body cannot force an unbounded
    /// allocation), then the existing byte-slice logic runs unchanged —
    /// byte-identical version list, HTML/JSON sniffing, and degrade-open
    /// policy. (The `PypiSimpleIndexProjector` only covers the PEP 691
    /// JSON `files[]` arm, not the HTML arm or the `versions[]` array,
    /// so it is not a drop-in here; the discovery seam in
    /// `hort-formats-upstream` uses the projector for the JSON-only
    /// serve path.)
    fn extract_upstream_versions(&self, body: &mut dyn Read) -> DomainResult<Vec<String>> {
        // Simple-index pages are bounded separately from per-version
        // JSON metadata; 10 MiB hard cap (a project with O(10^4) versions,
        // average filename ~80 bytes per anchor,
        // tops out under 4 MiB — leaving 2.5x headroom).
        const SIMPLE_INDEX_MAX_BYTES: usize = 10 * 1024 * 1024;
        let body =
            crate::stream_helpers::read_to_capped_vec(body, SIMPLE_INDEX_MAX_BYTES, |len, max| {
                format!("pypi simple-index body is {len} bytes; per-format max is {max}")
            })?;
        let body = body.as_slice();

        // PEP 691 JSON path — peek for a leading `{` after any
        // whitespace. Cheap pre-check; the full sniff is the serde
        // parse below.
        let leading = body.iter().find(|&&b| !b.is_ascii_whitespace()).copied();
        if leading == Some(b'{') {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
                let mut out: Vec<String> = Vec::new();
                if let Some(arr) = value.get("versions").and_then(|v| v.as_array()) {
                    for entry in arr {
                        if let Some(s) = entry.as_str() {
                            out.push(s.to_string());
                        }
                    }
                }
                if out.is_empty() {
                    if let Some(files) = value.get("files").and_then(|v| v.as_array()) {
                        for f in files {
                            let filename = f
                                .get("filename")
                                .and_then(|x| x.as_str())
                                .map(str::to_string)
                                .or_else(|| {
                                    f.get("url")
                                        .and_then(|x| x.as_str())
                                        .and_then(|u| u.rsplit('/').next().map(str::to_string))
                                });
                            if let Some(fn_str) = filename {
                                if let Some(v) = pypi_extract_version_from_filename(&fn_str) {
                                    out.push(v);
                                }
                            }
                        }
                    }
                }
                return Ok(out);
            }
            // Falls through to HTML path on malformed JSON — a
            // mis-served body labelled JSON but actually shaped like
            // HTML still gets one more chance.
        }

        // HTML path — anchor walk + per-filename version extract.
        let Ok(html) = std::str::from_utf8(body) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<String> = Vec::new();
        for href in pypi_scan_href_values(html) {
            if let Some(filename) = pypi_filename_from_href(href) {
                if let Some(v) = pypi_extract_version_from_filename(filename) {
                    out.push(v);
                }
            }
        }
        Ok(out)
    }

    /// PyPI PEP 503 simple-index path — version-agnostic.
    /// **Differs** from [`FormatHandler::upstream_checksum_metadata_path`]
    /// (which returns `/pypi/<name>/<version>/json` and requires a
    /// version). The simple-index document carries the version SET;
    /// the per-version JSON carries the per-version checksum. PyPI is
    /// the format where the metadata-index path and the per-version
    /// checksum path are structurally distinct (for npm + cargo the
    /// two coincide — see their `upstream_metadata_path` impls).
    ///
    /// Returns the path with the PEP 503 `normalize_name` form. The
    /// upstream-proxy adapter composes onto the mapping's
    /// `upstream_url` base; pairs with
    /// [`upstream_metadata_accept`](Self::upstream_metadata_accept)
    /// which prefers PEP 691 JSON over HTML.
    fn upstream_metadata_path(&self, package: &str) -> Option<String> {
        let normalized = self.normalize_name(package);
        Some(format!("/simple/{normalized}/"))
    }

    /// PEP 691 content negotiation — prefer JSON (cheap parse), fall
    /// back to HTML. Upstream PyPI (`pypi.org`) and the modern mirrors
    /// (`pypi.python.org` redirects, devpi, simpleindex, recent
    /// Bandersnatch builds) serve both; the JSON path hits the cheap
    /// [`serde_json`] parser, the HTML fallback uses the slower
    /// [`FULL_ANCHOR_RE`](crate::pypi::FULL_ANCHOR_RE)-shaped walk.
    fn upstream_metadata_accept(&self) -> Vec<String> {
        vec![
            "application/vnd.pypi.simple.v1+json".to_string(),
            "text/html;q=0.5".to_string(),
        ]
    }

    /// The two containers
    /// [`extract_dependency_specs`](VersionDiscovery::extract_dependency_specs)
    /// recognises: the `.whl` zip, whose `*.dist-info/METADATA` carries
    /// `Requires-Dist`, and the `.tar.gz` sdist.
    ///
    /// The long-tail sdist containers PyPI still hosts — `.zip`,
    /// `.tar.bz2`, `.tar.xz`, `.egg` — answer `false`, for the same
    /// reason [`PyPiFormatHandler::scan_kind`] classifies them
    /// `Other`: the extractor sniffs the container from its leading
    /// bytes and reads a zip as a wheel or a gzip as an sdist, so a
    /// `.zip`/`.egg` reaches the wheel arm and fails on the absent
    /// `*.dist-info/METADATA` while a `.tar.bz2`/`.tar.xz` is neither
    /// container at all. Claiming a container the extractor cannot read
    /// turns a clean refusal into a failing job, which is the whole
    /// hazard this predicate exists to close.
    ///
    /// The sdist arm answers `true` even though it is a documented
    /// best-effort skip (PKG-INFO rarely carries `Requires-Dist`): a
    /// gzip sdist IS input the extractor reads and reports `Ok` on, and
    /// "read it and found nothing declared" is a different fact from
    /// "there was nothing to read". Only the second belongs here.
    fn path_carries_dependency_specs(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".whl") || lower.ends_with(".tar.gz")
    }

    /// Extract the *declared runtime* dependency specs from the **stored
    /// PyPI distribution artifact stream**.
    ///
    /// **Input is the stored distribution container, NOT a pre-selected
    /// METADATA body.** The transitive prefetch cascade hands this method the
    /// raw stored artifact it read from CAS (`read_artifact_bytes`), which for
    /// PyPI is either a **wheel** (`.whl` = a zip, magic `PK\x03\x04`) or an
    /// **sdist** (`.tar.gz` = gzip, magic `\x1f\x8b`). The method has no
    /// filename, so it sniffs the leading magic bytes to pick the container:
    ///
    /// - **wheel (zip):** a wheel's runtime deps are `Requires-Dist:` headers
    ///   in `{distribution}-{version}.dist-info/METADATA` (PEP 566 — RFC
    ///   5322-style headers). This method locates that entry INSIDE the zip via
    ///   the audited [`archive_bounds::iter_zip_entries`](crate::archive_bounds::iter_zip_entries)
    ///   and runs the private [`parse_wheel_metadata_into_specs`] parser on it.
    ///   A wheel with no `*.dist-info/METADATA` entry is corruption → `Err`.
    /// - **sdist (gzip):** best-effort skipped → `Ok(vec![])`. An sdist's
    ///   `PKG-INFO` frequently lacks `Requires-Dist` (the deps live in
    ///   `setup.py`/`pyproject.toml`, which require executing/parsing build
    ///   config), so the cascade skips sdists rather than emitting a partial
    ///   closure. Logged at `debug!`, not silent. (The PEP 658 `.metadata`
    ///   sidecar is a cleaner future dependency source for the wheel case;
    ///   out of scope here.)
    /// - **anything else:** a clear `Err` ("unrecognised pypi distribution
    ///   container") — raw METADATA or arbitrary bytes where a container is
    ///   expected, reported honestly.
    ///
    /// **Runtime classes only.** The extracted METADATA is parsed by
    /// [`parse_wheel_metadata_into_specs`], which walks `Requires-Dist:` lines
    /// but drops any gated by an `extra == '<name>'` environment marker — those
    /// are optional-extras deps (`pip install pkg[test]`) that balloon the
    /// transitive fan-out by the test/dev/docs extras production installs never
    /// pull. Plain markers without an `extra ==` clause (`; python_version >=
    /// '3.8'`) ARE kept — they constrain the platform but the dep is runtime.
    ///
    /// **Caps.** The compressed container stream is read into a capped buffer
    /// bounded by [`PYPI_DIST_MAX_BYTES`] (32 MiB compressed, matching the
    /// cascade's own artifact bound). The wheel-zip path's decompression-bomb /
    /// entry-count guards are `archive_bounds`' job; the *extracted* METADATA
    /// entry is separately bounded by [`PYPI_WHEEL_METADATA_MAX_BYTES`] (1 MiB)
    /// as a parser-input sanity cap on this identical content.
    ///
    /// **Errors.**
    /// - Input is neither a wheel zip nor an sdist gzip → `Validation`
    ///   ("unrecognised pypi distribution container").
    /// - Wheel zip is malformed / unreadable → `Validation`.
    /// - `*.dist-info/METADATA` absent from a wheel zip → `Validation`.
    /// - METADATA present but not valid UTF-8 → `Validation` (non-retry).
    /// - METADATA whose RFC 5322 header block opens with a folded
    ///   continuation line, so the text belongs to no field → `Validation`
    ///   (an unparseable manifest, not a wheel declaring nothing).
    /// - A well-formed wheel with zero declared runtime deps → `Ok(vec![])`.
    /// - sdist gzip → `Ok(vec![])` (best-effort skip).
    ///
    /// Streaming (see ADR 0026): `content` is a `&mut dyn Read`. The
    /// compressed bytes are read into a capped `Vec` to give
    /// `iter_zip_entries` the `Read + Seek` it needs (via a `Cursor`) and
    /// to sniff the leading magic — the cascade already buffers the
    /// compressed artifact, so this adds no second fetch.
    fn extract_dependency_specs(
        &self,
        content: &mut dyn Read,
    ) -> DomainResult<Vec<DependencySpec>> {
        // Read the compressed distribution container into a capped buffer:
        // we need the leading bytes to sniff the container type and a
        // `Read + Seek` (`Cursor`) for the zip central-directory walk.
        let buf =
            crate::stream_helpers::read_to_capped_vec(content, PYPI_DIST_MAX_BYTES, |len, max| {
                format!("pypi distribution artifact is {len} bytes; pypi distribution max is {max}")
            })?;

        match buf.as_slice() {
            // Wheel = zip. Magic `PK\x03\x04` (local file header).
            [0x50, 0x4B, 0x03, 0x04, ..] => {
                let scan = locate_wheel_metadata_in_zip(Cursor::new(&buf))?;
                // The skipped-name count is stated unconditionally, including
                // when it is zero: "0 skipped" is what rules out the one other
                // explanation for this verdict, so an operator reading the
                // message can tell a wheel that has no METADATA from a wheel
                // whose METADATA was passed over unread.
                let metadata = scan.metadata.ok_or_else(|| {
                    DomainError::Validation(format!(
                        "pypi wheel is missing a *.dist-info/METADATA entry (corrupt artifact); \
                         {} entries were skipped for an undecodable name",
                        scan.undecodable_names
                    ))
                })?;
                parse_wheel_metadata_into_specs(&metadata)
            }
            // sdist = gzip. Magic `\x1f\x8b`. Best-effort skip — sdist
            // PKG-INFO frequently lacks Requires-Dist.
            [0x1F, 0x8B, ..] => {
                tracing::debug!(
                    "pypi sdist (gzip) dependency specs are best-effort skipped \
                     (PKG-INFO frequently lacks Requires-Dist)"
                );
                Ok(Vec::new())
            }
            // Neither container — unrecognised bytes, reported honestly.
            _ => Err(DomainError::Validation(
                "unrecognised pypi distribution container: expected a wheel zip \
                 (PK\\x03\\x04) or an sdist gzip (\\x1f\\x8b)"
                    .to_string(),
            )),
        }
    }

    /// Resolve a PEP 440 specifier against an `available` set, returning
    /// the highest matching version string.
    ///
    /// See [`resolve_pep440_range_max`] for the full PEP 440 grammar
    /// coverage and the pre-release inclusion policy (pip-equivalent:
    /// pre-releases excluded unless the range explicitly names one,
    /// with a pre-only fallback when no final satisfies).
    ///
    /// Returns the matching version's original string from `available`
    /// (NOT a re-serialised `Version::to_string()`), so the caller can
    /// reuse it as the artifact-coords version string verbatim.
    fn resolve_range_max(&self, range: &str, available: &[&str]) -> DomainResult<Option<String>> {
        Ok(resolve_pep440_range_max(range, available))
    }

    /// The per-version JSON (`/pypi/{n}/{version}/json`), from the
    /// repository's own upstream: its `urls[]` enumerates every
    /// distribution of the version — the sdist and each wheel — with each
    /// one's URL and digests.
    fn download_metadata_requests(&self, coords: &ArtifactCoords) -> Vec<DownloadMetadataRequest> {
        self.upstream_checksum_metadata_path(coords)
            .into_iter()
            .map(|path| DownloadMetadataRequest {
                path,
                host: MetadataHost::Base,
            })
            .collect()
    }

    /// One leg per `urls[]` entry carrying a string `filename` and `url`,
    /// in document order; an entry missing either is not a distribution
    /// and yields no leg.
    ///
    /// The document is walked **once**, streaming: each entry is reduced
    /// to its filename, URL and `digests.sha256` as it is read, so the
    /// body is never held whole. A document that is not JSON, or carries
    /// no `urls` array, is an upstream condition —
    /// [`DownloadResolution::NoLegs`].
    ///
    /// Each leg's checksum follows exactly the rule
    /// [`parse_upstream_checksum`](FormatHandler::parse_upstream_checksum)
    /// applies to the same document: the **first** `urls[]` entry whose
    /// filename is the leg's basename supplies `digests.sha256`, no
    /// SHA-1/MD5 fallback, and a document over the 128 KiB
    /// [`PYPI_VERSION_JSON_MAX_BYTES`] cap verifies no distribution. A
    /// leg whose path or checksum cannot be built is an `Err` slot, so
    /// one bad distribution fails alone and the rest of the version
    /// still ingests.
    fn download_legs(
        &self,
        coords: &ArtifactCoords,
        documents: &dyn FetchedMetadata,
    ) -> DomainResult<DownloadResolution> {
        if coords.version.is_none() {
            return Err(DomainError::Validation(
                "a PyPI download leg needs a version".to_string(),
            ));
        }
        let walk = match read_fetched_document(documents, 0, walk_version_json)? {
            Ok(walk) => walk,
            Err(e) => {
                return Ok(DownloadResolution::NoLegs {
                    reason: e.to_string(),
                })
            }
        };
        let Some(files) = walk.files else {
            return Ok(DownloadResolution::NoLegs {
                reason: "upstream PyPI response has no urls array".to_string(),
            });
        };
        let legs = files
            .iter()
            .filter_map(|file| Some((file.filename.as_deref()?, file.url.as_deref()?)))
            .map(|(filename, url)| {
                let logical_path =
                    self.build_artifact_logical_path(&coords.name, "", Some(filename))?;
                let basename = logical_path.rsplit('/').next().unwrap_or("");
                if basename.is_empty() {
                    return Err(DomainError::Validation(
                        "upstream PyPI parser requires a non-empty path basename in coords"
                            .to_string(),
                    ));
                }
                if walk.body_bytes > PYPI_VERSION_JSON_MAX_BYTES {
                    let max = PYPI_VERSION_JSON_MAX_BYTES;
                    // The per-request parser reads at most `max + 1` bytes
                    // before refusing, so that is the length it reports.
                    return Err(DomainError::Validation(format!(
                        "upstream metadata body is {} bytes; pypi version-json max is {max}",
                        max + 1
                    )));
                }
                let checksum = select_published_sha256(
                    files
                        .iter()
                        .map(|f| (f.filename.as_deref(), f.sha256.as_deref())),
                    basename,
                    coords,
                )?;
                Ok(DownloadLeg {
                    logical_path: logical_path.clone(),
                    filename: Some(filename.to_string()),
                    reference: DownloadRef::AbsoluteUrl {
                        url: url.to_string(),
                        scheme: UrlSchemeRule::Https(PYPI_FILE_URL_SUBJECT),
                    },
                    checksum: ChecksumSource::Published(checksum),
                    gates_the_remaining_legs: false,
                })
            })
            .collect();
        Ok(DownloadResolution::Legs(legs))
    }

    /// PyPI never probes: each distribution's checksum is its `urls[]`
    /// entry's `digests.sha256`, handed over as
    /// [`ChecksumSource::Published`].
    fn parse_probed_checksum(
        &self,
        algorithm: HashAlgorithm,
        body: &mut dyn Read,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        let _ = (algorithm, body);
        Err(DomainError::Validation(
            "PyPI publishes its checksums in the per-version JSON and probes no sidecar"
                .to_string(),
        ))
    }
}

/// A JSON value's string content, `None` for anything that is not a
/// string — the per-version JSON's field reads are string-only.
fn value_str(value: Option<&serde_json::Value>) -> Option<&str> {
    value.and_then(serde_json::Value::as_str)
}

/// A `urls[]` entry's `digests.sha256`, when it is a string.
fn sha256_of(entry: &serde_json::Value) -> Option<&str> {
    value_str(entry.get("digests").and_then(|d| d.get("sha256")))
}

/// The SHA-256 a per-version JSON publishes for `filename`: the **first**
/// `urls[]` entry with that filename supplies it, and an entry without a
/// SHA-256 is refused rather than falling back to SHA-1/MD5.
///
/// `entries` is each `urls[]` entry as `(filename, digests.sha256)`. Both
/// readers of the document — the per-request
/// [`PyPiFormatHandler::parse_upstream_checksum`] and the prefetch walk in
/// [`PyPiFormatHandler::download_legs`] — select through this one rule, so
/// a distribution verifies against the same digest on either path.
fn select_published_sha256<'a>(
    entries: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>)>,
    filename: &str,
    coords: &ArtifactCoords,
) -> DomainResult<UpstreamPublishedChecksum> {
    let (_, sha256) = entries
        .into_iter()
        .find(|(name, _)| *name == Some(filename))
        .ok_or_else(|| {
            let version = coords.version.as_deref().unwrap_or("?");
            DomainError::Validation(format!(
                "upstream PyPI does not publish file {filename} for {}@{version}",
                coords.name
            ))
        })?;
    let sha256 = sha256.ok_or_else(|| {
        DomainError::Validation(format!(
            "upstream PyPI does not publish a SHA-256 digest for {filename}; \
             SHA-1/MD5 fallback is not accepted"
        ))
    })?;
    UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, sha256.to_lowercase())
}

/// One `urls[]` entry, reduced to the fields a download leg reads.
struct VersionJsonFile {
    filename: Option<String>,
    url: Option<String>,
    sha256: Option<String>,
}

/// A per-version JSON document, walked once.
struct VersionJsonWalk {
    /// The `urls` array's entries; `None` when the document has no `urls`
    /// array. A repeated `urls` key resolves as `serde_json::Value` does —
    /// the last one wins — so this walk and the per-request parser agree
    /// on which array the document carries.
    files: Option<Vec<VersionJsonFile>>,
    /// The whole document's length, for the
    /// [`PYPI_VERSION_JSON_MAX_BYTES`] verdict.
    body_bytes: u64,
}

/// Walk a per-version JSON document once, holding one `urls[]` entry at a
/// time rather than the document.
///
/// serde_json's default recursion limit stays on: it bounds the parse-tree
/// depth of any one entry.
fn walk_version_json(body: &mut dyn Read) -> DomainResult<VersionJsonWalk> {
    let reader = CountingReader::new(body);
    let counter = reader.counter();
    let mut de = serde_json::Deserializer::from_reader(reader);
    let top = serde::Deserializer::deserialize_map(&mut de, VersionJsonTopVisitor)
        .and_then(|files| de.end().map(|()| files))
        .map_err(|e| {
            DomainError::Validation(format!("upstream PyPI response is not valid JSON: {e}"))
        })?;
    Ok(VersionJsonWalk {
        files: top,
        body_bytes: counter.load(std::sync::atomic::Ordering::Relaxed),
    })
}

/// The document object: keeps the last `urls` value, skips every other
/// key without materialising it.
struct VersionJsonTopVisitor;

impl<'de> serde::de::Visitor<'de> for VersionJsonTopVisitor {
    type Value = Option<Vec<VersionJsonFile>>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a PyPI per-version JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut files = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            if key == "urls" {
                files = map.next_value::<VersionJsonUrls>()?.0;
            } else {
                let _: serde::de::IgnoredAny = map.next_value()?;
            }
        }
        Ok(files)
    }
}

/// A `urls` value: its entries when it is an array, `None` for any other
/// JSON value — the same answer `Value::as_array` gives.
struct VersionJsonUrls(Option<Vec<VersionJsonFile>>);

impl<'de> serde::Deserialize<'de> for VersionJsonUrls {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(VersionJsonUrlsVisitor)
    }
}

struct VersionJsonUrlsVisitor;

impl<'de> serde::de::Visitor<'de> for VersionJsonUrlsVisitor {
    type Value = VersionJsonUrls;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut files = Vec::new();
        while let Some(entry) = seq.next_element::<serde_json::Value>()? {
            files.push(VersionJsonFile {
                filename: value_str(entry.get("filename")).map(str::to_string),
                url: value_str(entry.get("url")).map(str::to_string),
                sha256: sha256_of(&entry).map(str::to_string),
            });
        }
        Ok(VersionJsonUrls(Some(files)))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        Ok(VersionJsonUrls(None))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(VersionJsonUrls(None))
    }
}

/// Locate the first `*.dist-info/METADATA` member in a wheel ZIP and
/// return its bytes, bounded by [`PYPI_WHEEL_METADATA_MAX_BYTES`].
///
/// Generic over `Read + Seek` rather than taking a buffer, because a
/// ZIP's member table is its tail-indexed central directory: handed a
/// seekable payload this walk reads that directory and the one member it
/// wants, so the archive itself never has to be in memory.
///
/// Routes through [`archive_bounds::iter_zip_entries`](crate::archive_bounds::iter_zip_entries)
/// — the single sanctioned home for ZIP extraction: entry count is bounded by
/// [`MAX_ENTRIES`](crate::archive_bounds::MAX_ENTRIES) and each entry's
/// decompressed output is bounded by the compression-ratio guard.
/// `iter_zip_entries` reads the central directory and seeks to each entry, so
/// reaching the METADATA member does not decompress the whole archive.
///
/// Distinct from [`extract_wheel_metadata_from_zip`] (the PEP 658
/// path), which uses the `zip` crate directly and returns `Ok(None)` for
/// a corrupt / non-ZIP buffer because that path is non-fatal at ingest. Here
/// the buffer has already been magic-sniffed as a zip, so a parse failure is a
/// genuine corrupt-wheel signal the cascade must surface as `Err`.
///
/// Returns:
/// - `Ok(scan)` with `scan.metadata == Some(bytes)` — the first matching
///   METADATA entry's bytes.
/// - `Ok(scan)` with `scan.metadata == None` — the zip is valid but carries no
///   `*.dist-info/METADATA` entry (the caller maps this to a corrupt-wheel
///   `Err`). `scan.undecodable_names` is how many file entries were skipped
///   because their names could not be decoded, which is the one other way
///   this verdict can be reached: without it the caller cannot tell "the
///   wheel has no METADATA" from "the member that would have matched was
///   passed over unread".
/// - `Err(DomainError::Validation)` — the buffer is not a readable ZIP, or an
///   `archive_bounds` guard tripped (entry-count / compression-ratio), or the
///   matched entry exceeds [`PYPI_WHEEL_METADATA_MAX_BYTES`].
fn locate_wheel_metadata_in_zip<R: Read + Seek>(reader: R) -> DomainResult<WheelMetadataScan> {
    let mut found: Option<Vec<u8>> = None;
    let mut read_err: Option<String> = None;
    let stats = crate::archive_bounds::iter_zip_entries(
        reader,
        crate::archive_bounds::BoundsConfig::default_for_metadata_extraction(),
        |name, reader| {
            // First match wins (the wheel spec mandates exactly one
            // `*.dist-info/METADATA`); skip every other entry without reading.
            if found.is_some() || read_err.is_some() || !is_wheel_metadata_path(name) {
                return;
            }
            // Parser-input sanity cap on the EXTRACTED entry (the
            // archive-level bomb guard is `iter_zip_entries`' job). `take`
            // bounds the allocation; a read overrun past the cap is rejected.
            let mut bytes = Vec::new();
            let mut limited = reader.take(PYPI_WHEEL_METADATA_MAX_BYTES + 1);
            match limited.read_to_end(&mut bytes) {
                Ok(_) if bytes.len() as u64 > PYPI_WHEEL_METADATA_MAX_BYTES => {
                    read_err = Some(format!(
                        "wheel METADATA entry exceeds cap of {PYPI_WHEEL_METADATA_MAX_BYTES} bytes"
                    ));
                }
                Ok(_) => found = Some(bytes),
                // A read error here is an `archive_bounds` bounds trip or a
                // corrupt entry — surface it as Err, never a silent skip.
                Err(e) => read_err = Some(format!("wheel METADATA entry read failed: {e}")),
            }
        },
    )
    .map_err(|e| DomainError::Validation(format!("pypi wheel is not a readable zip: {e}")))?;

    if let Some(msg) = read_err {
        return Err(DomainError::Validation(msg));
    }
    Ok(WheelMetadataScan {
        metadata: found,
        undecodable_names: stats.undecodable_names,
    })
}

/// What a completed wheel-METADATA walk found, plus what it had to pass
/// over to get there.
///
/// The two fields are reported together because the absence of METADATA is
/// only diagnosable alongside the count: a wheel that genuinely has no
/// `*.dist-info/METADATA` entry and a wheel whose METADATA entry was
/// skipped for an undecodable name produce the same `None`, and only the
/// handler can name the artifact that happened to.
struct WheelMetadataScan {
    /// The first matching `*.dist-info/METADATA` entry's bytes, if one was
    /// both present and readable.
    metadata: Option<Vec<u8>>,
    /// File entries the walk skipped because their names could not be
    /// decoded. See [`archive_bounds::ZipScanStats`](crate::archive_bounds::ZipScanStats).
    undecodable_names: usize,
}

/// Parse the *declared runtime* dependency specs from a wheel `METADATA`
/// (PEP 566) file body.
///
/// Factored out of [`PyPiFormatHandler::extract_dependency_specs`] so the
/// bytes-in/specs-out kernel is unit-testable directly without manufacturing
/// a wheel ZIP.
///
/// **Runtime classes only.** Walks `Requires-Dist:` lines but FILTERS OUT any
/// line carrying an `extra == '<name>'` environment marker (via
/// [`is_extras_gated_requirement`]) — those are optional-extras deps a plain
/// `pip install pkg` never activates. Plain markers without an `extra ==`
/// clause (`; python_version >= '3.8'`) ARE kept.
///
/// Each surviving field is parsed via [`parse_requires_dist_into_spec`] — name +
/// parenthesised-or-inline version specifier. The specifier (e.g. `(>=1.0,<2)`)
/// becomes the `range` field verbatim (no specifier → empty `range`). Fields
/// that don't parse as `Requires-Dist:` (other headers, the description body
/// after the first blank line) are silently skipped.
///
/// **Fields, not physical lines.** METADATA is an RFC 5322 header block, so a
/// requirement may be folded across lines; the block is unfolded by
/// [`unfold_rfc5322_block`] first and the extras-marker filter and the spec
/// parser both see the whole value. Reading per physical line truncated a
/// folded requirement to its first line and dropped the rest with no error,
/// so the dependency simply was not in the cascade and advisory matching
/// never asked about it.
///
/// **And the field name is matched through [`core_metadata_field`]**, the one
/// definition the release-authority reader also consumes, so a `requires-dist:`
/// spelling (field names are case-insensitive — RFC 5322 §3.6.8) cannot be a
/// declared dependency to one reader and invisible to the other.
///
/// **Completeness is not this reader's question.** A line it cannot parse is
/// one fewer package warmed, which costs a cache miss and grants no authority;
/// the same line reaching the BOM makes a shorter component list look like the
/// distribution's whole declaration, which is why
/// [`refuse_unread_declaration`]'s criterion is applied there and nothing
/// follows from it here. This signature has no way to say it in any case: an
/// `Err` is a failed prefetch job, not an abstention.
///
/// Input must be valid UTF-8 (PEP 566 §3) — otherwise `Validation`. A header
/// block that cannot be unfolded at all (its first line is a continuation) is
/// an unparseable manifest, which the port contract puts on `Validation` too.
/// Bounded by [`PYPI_WHEEL_METADATA_MAX_BYTES`] (1 MiB) as a parser-input
/// sanity cap on this identical content (the same canonical cap
/// [`extract_wheel_metadata_bytes`](PyPiFormatHandler::extract_wheel_metadata_bytes)
/// uses), decoupled from `metadata_expected_max_bytes`.
fn parse_wheel_metadata_into_specs(metadata: &[u8]) -> DomainResult<Vec<DependencySpec>> {
    if metadata.len() as u64 > PYPI_WHEEL_METADATA_MAX_BYTES {
        return Err(DomainError::Validation(format!(
            "pypi METADATA body is {} bytes; wheel METADATA max is {PYPI_WHEEL_METADATA_MAX_BYTES}",
            metadata.len()
        )));
    }
    let text = std::str::from_utf8(metadata).map_err(|e| {
        DomainError::Validation(format!("pypi METADATA body is not valid UTF-8: {e}"))
    })?;

    let mut out = Vec::new();
    // Walked per *field*, not per physical line: a `Requires-Dist` value
    // folded onto a continuation is still that field's value, and reading
    // only the first line drops the rest of the requirement silently.
    // `unfold_rfc5322_block` stops at the blank line, so the description
    // body below it — indented prose included — stays out.
    for header in unfold_rfc5322_block(text).map_err(DomainError::Validation)? {
        let Some((CoreMetadataField::RequiresDist, value)) = core_metadata_field(&header.line)
        else {
            continue;
        };
        // Drop extras-gated deps: `; extra == 'test'` / `; extra == "dev"`.
        // pip's source (`pip._internal.req.constructors`) does an equivalent
        // check at install time. The cascade never asks for extras → drop.
        if is_extras_gated_requirement(value) {
            continue;
        }
        let Some((name, range)) = parse_requires_dist_into_spec(value) else {
            continue;
        };
        out.push(DependencySpec { name, range });
    }
    Ok(out)
}

/// True if a PEP 508 requirement string is gated by an `extra == '...'`
/// environment marker — i.e. it is an optional-extras dependency that a
/// plain `pip install pkg` (no `[extras]`) would never activate.
///
/// Mirrors pip's behaviour: a `Requires-Dist: foo ; extra == 'test'`
/// line is only realised when the user explicitly requests the `test`
/// extra. The transitive prefetch cascade never asks for extras, so
/// the dep must be dropped. Non-extras markers (`python_version >=
/// '3.8'`, `sys_platform == 'linux'`) constrain platform compat but
/// don't gate the dep on user opt-in — those are kept.
///
/// Heuristic — looks for `extra` followed by `==`, `!=`, `in`, or
/// `not in` after the first `;`. PEP 508 admits whitespace anywhere
/// in the marker; the match is lowercase+whitespace-collapsed for
/// robustness.
///
/// Also covers the list-form (`extra in ['test', 'dev']`) and
/// negation-form (`extra not in ['test']`) marker syntaxes — PEP 508
/// permits both alongside the more common `==` / `!=`. Without this, a
/// `Requires-Dist: foo ; extra in ['test', 'dev']` line was treated
/// as a runtime dep and inflated the cascade fan-out.
fn is_extras_gated_requirement(req: &str) -> bool {
    let Some(marker) = req.split_once(';').map(|(_, m)| m) else {
        return false;
    };
    // Strip whitespace + lowercase for the comparison. PEP 508 markers
    // are case-sensitive for the `extra` env-marker name; lowercasing
    // here is a safety net against minor publisher inconsistency.
    let marker = marker
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    // Patterns observed in the wild:
    //   `extra=='test'`, `extra!='dev'`,
    //   `extra=='test'andpython_version>='3'` (combined marker),
    //   `extrain['test','dev']`        (list form — PEP 508 §"in" operator),
    //   `extranotin['test']`           (negated list form).
    // The whitespace-stripped+lowercased marker collapses
    //   `extra in [...]`       → `extrain[`
    //   `extra not in [...]`   → `extranotin[`
    // so a substring match on either is sufficient.
    marker.contains("extra==")
        || marker.contains("extra!=")
        || marker.contains("extrain[")
        || marker.contains("extranotin[")
}

/// Parse a `Requires-Dist` value into `(name, range)`. The `range` is
/// the version specifier verbatim — empty string when none is present.
///
/// Reuses the conventions of [`parse_pep_508_requirement`] but keeps
/// the *original* specifier string instead of distilling it down to an
/// exact-pin (which is what the SBOM path wants). The range grammar is
/// what the cascade feeds back into
/// [`PyPiFormatHandler::resolve_range_max`], so it must round-trip.
fn parse_requires_dist_into_spec(line: &str) -> Option<(String, String)> {
    // Drop the marker — only the requirement proper carries the range.
    let head = line.split(';').next()?.trim();
    if head.is_empty() {
        return None;
    }
    // Strip extras (`name[extras]`).
    let head_no_extras = if let Some(start) = head.find('[') {
        if let Some(end) = head[start..].find(']') {
            let mut s = String::with_capacity(head.len());
            s.push_str(head[..start].trim_end());
            s.push_str(head[start + end + 1..].trim_start());
            s
        } else {
            head.to_string()
        }
    } else {
        head.to_string()
    };

    // Parenthesised specifier — `name (>=1.0,<2)`.
    if let Some(open) = head_no_extras.find('(') {
        let close = head_no_extras[open..].find(')')?;
        let name = head_no_extras[..open].trim().to_string();
        let range = head_no_extras[open + 1..open + close].trim().to_string();
        if name.is_empty() {
            return None;
        }
        return Some((name, range));
    }

    // Inline specifier — `name>=1.0`.
    let bytes = head_no_extras.as_bytes();
    let mut split = None;
    for (i, b) in bytes.iter().enumerate() {
        if matches!(b, b'=' | b'>' | b'<' | b'~' | b'!') {
            split = Some(i);
            break;
        }
    }
    let (name, range) = match split {
        Some(i) => (
            head_no_extras[..i].trim().to_string(),
            head_no_extras[i..].trim().to_string(),
        ),
        None => (head_no_extras.trim().to_string(), String::new()),
    };
    if name.is_empty() {
        return None;
    }
    Some((name, range))
}

/// Parse a single PEP 508 requirement line into `(name, Option<version>)`.
///
/// Handled syntax (covers what registry-published `requires_dist` strings
/// realistically use):
/// - `name`
/// - `name [extras]`
/// - `name (==1.0)` / `name (>=1.0)` / `name (~=1.0,<2)` etc.
/// - `name==1.0` / `name>=1.0` (the legacy comma-less form)
/// - `name ; python_version >= '3.8'` (environment marker dropped)
///
/// A version is recovered only from a specifier that pins exactly one —
/// see [`pep_440_single_exact_version`]; every other operator, and every
/// multi-clause set, leaves the version as `None`. We deliberately do
/// NOT ship a full PEP 508 grammar parser — the intent is to parse
/// what's needed, not re-derive the full grammar.
fn parse_pep_508_requirement(line: &str) -> Option<(String, Option<String>)> {
    // 1. Drop the environment marker (everything after the first `;`).
    let head = line.split(';').next()?;
    let head = head.trim();
    if head.is_empty() {
        return None;
    }

    // 2. Strip extras (`[…]`) — they don't change identity for SBOM.
    let head_no_extras = if let Some(start) = head.find('[') {
        if let Some(end) = head[start..].find(']') {
            let mut s = String::with_capacity(head.len() - (end - start + 1));
            s.push_str(head[..start].trim_end());
            s.push_str(head[start + end + 1..].trim_start());
            s
        } else {
            head.to_string()
        }
    } else {
        head.to_string()
    };

    // 3. Split off the parenthesised version constraint, if any.
    //    `name (==1.0)` → name="name", spec="==1.0".
    let (name_part, spec_part) = if let Some(open) = head_no_extras.find('(') {
        let close = head_no_extras[open..].find(')')?;
        let name = head_no_extras[..open].trim().to_string();
        let spec = head_no_extras[open + 1..open + close].trim().to_string();
        (name, Some(spec))
    } else {
        // No parens — the version operator (if any) is inline.
        // Find the first byte that starts an operator and split.
        let bytes = head_no_extras.as_bytes();
        let mut split = None;
        for (i, b) in bytes.iter().enumerate() {
            if matches!(b, b'=' | b'>' | b'<' | b'~' | b'!') {
                split = Some(i);
                break;
            }
        }
        match split {
            Some(i) => (
                head_no_extras[..i].trim().to_string(),
                Some(head_no_extras[i..].trim().to_string()),
            ),
            None => (head_no_extras.trim().to_string(), None),
        }
    };

    if name_part.is_empty() {
        return None;
    }

    // 4. From the spec, recover a version only when the specifier pins
    //    exactly one. See [`pep_440_single_exact_version`] for why the
    //    first `==` clause is not that test.
    let version = spec_part.as_deref().and_then(pep_440_single_exact_version);

    Some((name_part, version))
}

/// Recover the one version a PEP 440 specifier set pins, or `None` when
/// it does not pin exactly one.
///
/// A version in a PURL is an assertion that the component **is** at that
/// version, so it may be written only from a specifier that admits
/// exactly one. Promoting the first `==` clause instead — which is what
/// this reader used to do — labelled three shapes exact that are not:
///
/// - `==1.*` is PEP 440 **prefix matching**: it names a release series,
///   and a PURL at `1` would be matched against advisories for a
///   version nothing resolves to.
/// - `==1.0,!=1.0` is unsatisfiable, and more generally a multi-clause
///   set carries a constraint the PURL cannot show. A reader of
///   `pkg:pypi/x@1.0` cannot see the clause that was dropped, so the
///   honest answer is to name the package and not the version.
/// - `===1.0` is **arbitrary equality** — a legacy string comparison
///   over a version PEP 440's grammar does not admit. Stripping `==`
///   from it yields `=1.0`, which was emitted into a PURL as though it
///   were a version.
///
/// Declining is the conservative direction on both axes: a versionless
/// PURL still names the package for advisory matching, and matching a
/// package broadly costs findings that
/// [`PyPiFormatHandler::payload_contains_components`] already denies
/// authority over the artifact — while a *wrong* version silently
/// matches the wrong advisories.
fn pep_440_single_exact_version(spec: &str) -> Option<String> {
    let mut clauses = spec.split(',').map(str::trim).filter(|c| !c.is_empty());
    let only = clauses.next()?;
    if clauses.next().is_some() {
        return None;
    }
    if only.starts_with("===") {
        return None;
    }
    let version = only.strip_prefix("==")?.trim();
    if version.is_empty() || version.contains('*') {
        return None;
    }
    Some(version.to_string())
}

/// The `Requires-Dist` strings recorded in a stored PyPI metadata
/// document — `pkg_info.requires_dist`, and that shape alone.
///
/// `twine` sends a **direct upload**'s `METADATA` fields as multipart
/// form fields and the publish handler stores that harvest under
/// `pkg_info`, so this is hort's own record of what a hosted
/// distribution's publisher declared, taken at the door.
///
/// # Why this reader accepts one shape and not three
///
/// It used to accept two more — `info.requires_dist` (the upstream
/// per-version PyPI JSON API body) and a top-level `requires_dist` (that
/// body sliced to one version). Neither has a producer anywhere in the
/// workspace: both pull-through ingest sites store `format_metadata` as
/// exactly `{"source": "pypi_upstream_pull", "upstream_url": …}`.
///
/// They are not kept as a tolerance, because the document they describe
/// is one hort must not read for this purpose. It is upstream's
/// assertion about bytes hort holds and can parse itself, and the
/// artifact's own `<dist-info>/METADATA` / `PKG-INFO` is now read
/// directly (see the [`PayloadSbom`] impl) — so a reader for the
/// upstream shape could only ever substitute a third party's word for a
/// verified document, which is the direction ADR 0006's reasoning
/// refuses. Leaving the branches in place would also leave the
/// invitation: an accepted shape with no producer reads as a supported
/// ingest path, and the next contributor's cheapest way to "fix" a
/// proxied BOM is to start storing it.
///
/// A repeated multipart field arrives as a JSON array and a
/// single-occurrence one as a bare string, so both are accepted — a
/// distribution with exactly one requirement is an ordinary shape, not a
/// malformed one. Non-string array elements are skipped rather than
/// failing the document: the array is publisher-supplied.
fn pypi_requires_dist(metadata: &serde_json::Value) -> Option<Vec<&str>> {
    let raw = metadata
        .get("pkg_info")
        .and_then(|pkg_info| pkg_info.get("requires_dist"))?;
    match raw {
        serde_json::Value::Array(items) => Some(items.iter().filter_map(|v| v.as_str()).collect()),
        serde_json::Value::String(one) => Some(vec![one.as_str()]),
        _ => None,
    }
}

/// Extract a license list from a PyPI per-release metadata JSON.
///
/// Reads `info.license` as the primary source (a free-form string).
/// When that is empty or absent, falls back to the PEP 639-style
/// `License ::` classifier in `info.classifiers`. Returns an empty
/// `Vec` when no license information is recoverable.
fn extract_pypi_license_list(metadata: &serde_json::Value) -> Vec<String> {
    let info = metadata.get("info");

    // Primary: `info.license` string.
    if let Some(s) = info.and_then(|i| i.get("license")).and_then(|v| v.as_str()) {
        if !s.is_empty() {
            return vec![s.to_string()];
        }
    }

    // Fallback: `License ::` classifiers.
    let mut out = Vec::new();
    if let Some(classifiers) = info
        .and_then(|i| i.get("classifiers"))
        .and_then(|v| v.as_array())
    {
        for c in classifiers {
            if let Some(s) = c.as_str() {
                if let Some(rest) = s.strip_prefix("License ::") {
                    out.push(rest.trim().to_string());
                }
            }
        }
    }
    out
}

/// Extract the upstream file URL for `filename` from a per-version PyPI JSON
/// API body.
///
/// Walks `urls[]` looking for an entry whose `filename` field equals
/// `filename` exactly (no case-folding — wheels and sdists are case-sensitive
/// on disk; PEP 503 normalisation applies to project names, not filenames),
/// then returns the entry's `url` field as a `String`.
///
/// The scheme check is [`require_https_metadata_url`] — the single
/// definition of "a metadata-supplied download URL must be `https://`",
/// shared with every other consumer of that rule rather than re-spelled
/// here.
///
/// `max_bytes` is the per-format input-size ceiling. The caller must pass
/// [`PyPiFormatHandler::metadata_expected_max_bytes`]; the parameter is
/// explicit because this is a free function with no `&self` to read it
/// from. A body larger than `max_bytes` is rejected as
/// [`DomainError::Validation`] before serde_json sees it.
///
/// Kept independent of `parse_upstream_checksum` on purpose: the redundant
/// `serde_json::from_slice` is cheap (PyPI single-version JSON is < 50 KB)
/// and the two parsers are called from different orchestration paths.
/// Combine only if profiling shows a hotspot.
///
/// Visibility: `pub` rather than `pub(crate)` because the sole external
/// caller (`crates/hort-http-pypi/src/upstream_pull.rs:232`) sits in a
/// different crate.
pub fn extract_upstream_file_url(
    body: &[u8],
    filename: &str,
    max_bytes: usize,
) -> DomainResult<String> {
    // Pre-parse size cap. See the matching block in
    // `PyPiFormatHandler::parse_upstream_checksum` for the full
    // defence-in-depth explanation.
    if body.len() > max_bytes {
        return Err(DomainError::Validation(format!(
            "upstream metadata body is {} bytes; per-format max is {}",
            body.len(),
            max_bytes
        )));
    }

    let doc: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
        DomainError::Validation(format!("upstream PyPI response is not valid JSON: {e}"))
    })?;

    let urls = doc.get("urls").and_then(|v| v.as_array()).ok_or_else(|| {
        DomainError::Validation("upstream PyPI response has no urls array".to_string())
    })?;

    let entry = urls
        .iter()
        .find(|u| u.get("filename").and_then(|v| v.as_str()) == Some(filename))
        .ok_or_else(|| {
            DomainError::Validation(format!("upstream PyPI does not publish file {filename}"))
        })?;

    let url = entry.get("url").and_then(|v| v.as_str()).ok_or_else(|| {
        DomainError::Validation(format!(
            "upstream PyPI urls[] entry for {filename} is missing a string url field"
        ))
    })?;

    require_https_metadata_url(url, PYPI_FILE_URL_SUBJECT)?;

    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::legs_of;
    use hort_domain::ports::format_handler::payload_layout_of;
    use hort_domain::types::{PayloadLayout, PayloadShape, Placement};

    fn handler() -> PyPiFormatHandler {
        PyPiFormatHandler
    }

    /// The ordering the handler answers is PEP 440's: a post-release
    /// sorts above the release it post-dates.
    #[test]
    fn version_discovery_orders_versions_by_pep_440() {
        let h = handler();
        let ordering = h
            .version_discovery()
            .expect("pypi participates")
            .version_ordering();
        assert_eq!(
            ordering.compare("1.0.post1", "1.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            ordering.compare("1.10.0", "1.9.0"),
            std::cmp::Ordering::Greater
        );
    }

    // -- the version the distribution filename carries ---------------------

    #[test]
    fn an_agreeing_sdist_filename_agrees() {
        assert_eq!(
            check_pypi_filename_version("foo-1.0.0.tar.gz", "foo", "1.0.0"),
            PypiFilenameVersion::Agrees
        );
    }

    #[test]
    fn an_agreeing_wheel_filename_agrees() {
        assert_eq!(
            check_pypi_filename_version("foo-1.0.0-py3-none-any.whl", "foo", "1.0.0"),
            PypiFilenameVersion::Agrees
        );
    }

    #[test]
    fn a_sdist_filename_naming_another_version_diverges() {
        assert_eq!(
            check_pypi_filename_version("foo-9.9.9.tar.gz", "foo", "1.0.0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9".into()
            }
        );
    }

    #[test]
    fn a_wheel_filename_naming_another_version_diverges() {
        assert_eq!(
            check_pypi_filename_version("foo-9.9.9-py3-none-any.whl", "foo", "1.0.0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9".into()
            }
        );
    }

    /// The binary-distribution-format specification escapes a filename
    /// component with `re.sub("[^\w\d.]+", "_", component)`, so a local
    /// version `1.0.0+local.1` is written `1.0.0_local.1`. Byte equality
    /// would refuse the exact spelling the spec prescribes.
    #[test]
    fn the_wheel_filename_escaping_the_spec_prescribes_agrees() {
        assert_eq!(
            check_pypi_filename_version(
                "foo-1.0.0_local.1-py3-none-any.whl",
                "foo",
                "1.0.0+local.1",
            ),
            PypiFilenameVersion::Agrees
        );
    }

    /// A PEP 440 version compares case-insensitively and a build backend
    /// may normalise the spelling in the filename while the metadata keeps
    /// the author's.
    #[test]
    fn a_case_difference_in_the_version_agrees() {
        assert_eq!(
            check_pypi_filename_version("foo-1.0.0rc1-py3-none-any.whl", "foo", "1.0.0RC1"),
            PypiFilenameVersion::Agrees
        );
    }

    /// The fold collapses a RUN of out-of-class characters to one `_`, as
    /// the specification's `+` quantifier does.
    #[test]
    fn a_run_of_escaped_characters_collapses_to_one_underscore() {
        assert_eq!(pypi_filename_version_key("1.0.0+-+1"), "1.0.0_1");
        assert_eq!(pypi_filename_version_key("1.0.0+"), "1.0.0_");
    }

    /// `validate_pypi_version` is a permissive charset gate that admits a
    /// legacy non-normalised version containing `-`. `pip`'s rule recovers
    /// the whole thing because it finds the boundary by the project name,
    /// so this agrees; refusing it would be this check inventing a grammar
    /// rule the publish path does not otherwise enforce.
    #[test]
    fn a_legacy_version_containing_a_hyphen_agrees_under_pips_rule() {
        assert_eq!(
            check_pypi_filename_version("foo-1.0-1.tar.gz", "foo", "1.0-1"),
            PypiFilenameVersion::Agrees
        );
    }

    /// The reason the project name is part of the sdist rule. A
    /// trailing-`-` split reads `foo-9.9.9-0.tar.gz` as version `0`, so an
    /// upload declaring `0` under that filename would be waved through as
    /// agreeing — while `pip`, which finds the boundary after the project
    /// name, resolves it as `9.9.9-0` and installs that.
    #[test]
    fn the_sdist_version_is_everything_after_the_project_name() {
        assert_eq!(
            check_pypi_filename_version("foo-9.9.9-0.tar.gz", "foo", "0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9-0".into()
            }
        );
        // And the same filename declaring what it actually carries agrees.
        assert_eq!(
            check_pypi_filename_version("foo-9.9.9-0.tar.gz", "foo", "9.9.9-0"),
            PypiFilenameVersion::Agrees
        );
    }

    /// The boundary is found on the PEP 503-*normalised* name, so the
    /// `-`/`_`/`.` spelling of the filename's name component does not have
    /// to match the declared one character for character.
    #[test]
    fn the_project_name_boundary_is_found_on_the_normalised_name() {
        for (filename, name) in [
            ("my_package-1.0.0.tar.gz", "my-package"),
            ("My.Package-1.0.0.tar.gz", "my_package"),
            ("my-package-1.0.0.tar.gz", "My.Package"),
        ] {
            assert_eq!(
                check_pypi_filename_version(filename, name, "1.0.0"),
                PypiFilenameVersion::Agrees,
                "{filename} / {name}"
            );
        }
    }

    /// A hyphenated project name whose own `-` would otherwise be read as
    /// the version boundary.
    #[test]
    fn a_hyphenated_project_name_does_not_swallow_the_version() {
        assert_eq!(
            check_pypi_filename_version("my-package-9.9.9.tar.gz", "my-package", "1.0.0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9".into()
            }
        );
    }

    /// An sdist whose name component is not this project's is a *name*
    /// divergence, which is a different question. The grammar helper's
    /// answer stands, so the case is neither refused here nor blessed.
    #[test]
    fn an_sdist_naming_another_project_falls_back_to_the_grammar() {
        assert_eq!(
            check_pypi_filename_version("other-1.0.0.tar.gz", "foo", "1.0.0"),
            PypiFilenameVersion::Agrees
        );
        assert_eq!(
            check_pypi_filename_version("other-9.9.9.tar.gz", "foo", "1.0.0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9".into()
            }
        );
    }

    /// A filename whose grammar yields no version is undecidable, not
    /// divergent: `pip` skips a link it cannot parse, so nothing a client
    /// resolves disagrees with what hort recorded.
    #[test]
    fn a_filename_with_no_readable_version_is_undecidable() {
        for name in ["foo.tar.gz", "foo", "foo-.tar.gz", "foo.whl"] {
            assert_eq!(
                check_pypi_filename_version(name, "foo", "1.0.0"),
                PypiFilenameVersion::Undecidable,
                "{name}"
            );
        }
    }

    /// The stem-suffix fallback must not let a wheel through on the
    /// strength of a tag that happens to end with the declared version.
    #[test]
    fn a_wheel_is_judged_on_its_version_component_alone() {
        assert_eq!(
            check_pypi_filename_version("foo-9.9.9-py3-none-1.0.0.whl", "foo", "1.0.0"),
            PypiFilenameVersion::Diverges {
                in_filename: "9.9.9".into()
            }
        );
    }

    #[test]
    fn a_crafted_filename_version_is_sanitised_before_it_reaches_the_refusal() {
        // `validate_pypi_filename` rejects control bytes before this check
        // ever runs on the publish path; the sanitiser is the second line,
        // for every other caller.
        let long = "9".repeat(crate::publish_identity::DECLARED_FRAGMENT_MAX_CHARS + 50);
        let PypiFilenameVersion::Diverges { in_filename } =
            check_pypi_filename_version(&format!("foo-{long}.tar.gz"), "foo", "1.0.0")
        else {
            panic!("expected a divergence");
        };
        assert_eq!(
            in_filename.chars().count(),
            crate::publish_identity::DECLARED_FRAGMENT_MAX_CHARS
        );
    }

    // -- normalize_name -------------------------------------------------------

    #[test]
    fn normalize_simple_lowercase() {
        assert_eq!(handler().normalize_name("requests"), "requests");
    }

    #[test]
    fn normalize_uppercase() {
        assert_eq!(handler().normalize_name("Requests"), "requests");
    }

    #[test]
    fn normalize_underscores_to_hyphens() {
        assert_eq!(handler().normalize_name("my_package"), "my-package");
    }

    #[test]
    fn normalize_dots_to_hyphens() {
        assert_eq!(handler().normalize_name("my.package"), "my-package");
    }

    #[test]
    fn normalize_mixed_separators() {
        assert_eq!(handler().normalize_name("My_Package.v2"), "my-package-v2");
    }

    #[test]
    fn normalize_consecutive_separators_collapse() {
        assert_eq!(handler().normalize_name("a-._b"), "a-b");
    }

    #[test]
    fn normalize_leading_separator_stripped() {
        assert_eq!(handler().normalize_name("_leading"), "leading");
    }

    #[test]
    fn normalize_trailing_separator_stripped() {
        assert_eq!(handler().normalize_name("trailing_"), "trailing");
    }

    #[test]
    fn normalize_empty() {
        assert_eq!(handler().normalize_name(""), "");
    }

    // -- parse_download_path --------------------------------------------------

    #[test]
    fn parse_valid_download_path() {
        let coords = handler()
            .parse_download_path("simple/requests/requests-2.31.0.tar.gz")
            .unwrap();
        assert_eq!(coords.name, "requests");
        assert_eq!(coords.version, None);
        assert_eq!(coords.path, "simple/requests/requests-2.31.0.tar.gz");
        assert_eq!(coords.format, RepositoryFormat::Pypi);
    }

    #[test]
    fn parse_download_path_with_leading_slash() {
        let coords = handler()
            .parse_download_path("/simple/my-pkg/my-pkg-1.0.0.whl")
            .unwrap();
        assert_eq!(coords.name, "my-pkg");
        assert_eq!(coords.path, "simple/my-pkg/my-pkg-1.0.0.whl");
    }

    #[test]
    fn parse_download_path_normalizes_project_name() {
        let coords = handler()
            .parse_download_path("simple/My_Package/My_Package-1.0.tar.gz")
            .unwrap();
        assert_eq!(coords.name, "my-package");
        // The stored path embeds the PEP 503 NORMALIZED project segment,
        // not the raw one — `simple/{normalized}/{filename verbatim}`.
        // Previously this wrote `simple/My_Package/...`,
        // a PEP-503-violating, variant-row-splitting path.
        assert_eq!(coords.path, "simple/my-package/My_Package-1.0.tar.gz");
        // `name_as_published` keeps the as-typed spelling for display/audit.
        assert_eq!(coords.name_as_published, "My_Package");
    }

    // -- build_artifact_logical_path ------------------------------------------

    /// `simple/{n}/{filename}` with `n` PEP-503-normalized and the
    /// filename embedded VERBATIM. `version` is ignored.
    #[test]
    fn build_logical_path_basic() {
        assert_eq!(
            handler()
                .build_artifact_logical_path("requests", "", Some("requests-2.31.0.tar.gz"))
                .unwrap(),
            "simple/requests/requests-2.31.0.tar.gz"
        );
    }

    /// The project segment is normalized but the filename is verbatim:
    /// a raw-cased project + a raw-cased filename normalizes only the
    /// path segment.
    #[test]
    fn build_logical_path_normalizes_only_project_segment() {
        assert_eq!(
            handler()
                .build_artifact_logical_path("My_Package", "1.0", Some("My_Package-1.0.tar.gz"))
                .unwrap(),
            "simple/my-package/My_Package-1.0.tar.gz"
        );
    }

    /// `version` is ignored — pypi paths carry no version segment.
    #[test]
    fn build_logical_path_ignores_version() {
        let with_ver = handler()
            .build_artifact_logical_path("foo", "9.9.9", Some("foo-1.0.tar.gz"))
            .unwrap();
        let empty_ver = handler()
            .build_artifact_logical_path("foo", "", Some("foo-1.0.tar.gz"))
            .unwrap();
        assert_eq!(with_ver, "simple/foo/foo-1.0.tar.gz");
        assert_eq!(with_ver, empty_ver);
    }

    /// `filename = None` is rejected — pypi is multi-distribution and the
    /// filename is required to make the path reachable.
    #[test]
    fn build_logical_path_requires_filename() {
        let err = handler()
            .build_artifact_logical_path("requests", "", None)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    /// pypi `normalize_name` already collapses `[-_.]` at the identity
    /// layer (PEP 503), so variants merge into one project at publish — no
    /// separate registration-collision check is needed.
    #[test]
    fn collision_key_is_none() {
        assert_eq!(handler().collision_key("Foo.Bar"), None);
        assert_eq!(handler().collision_key("foo_bar"), None);
    }

    /// Round-trip / inverse: the canonical request path parses to the
    /// canonical (normalized) path, and rebuilding from the parsed
    /// (name, filename) yields the same path.
    #[test]
    fn build_logical_path_round_trip() {
        // `foo-bar` is already PEP 503 canonical, so parse(p).path == p.
        let p = "simple/foo-bar/foo_bar-1.0.tar.gz";
        let coords = handler().parse_download_path(p).unwrap();
        assert_eq!(coords.path, p);
        let filename = coords.path.rsplit('/').next().unwrap();
        assert_eq!(
            handler()
                .build_artifact_logical_path(&coords.name, "", Some(filename))
                .unwrap(),
            p
        );
    }

    /// Variant collapse (the PEP 503 identity guard): `Foo.Bar` and
    /// `foo_bar` build the SAME path (`simple/foo-bar/...`).
    #[test]
    fn build_logical_path_variant_collapse() {
        let a = handler()
            .build_artifact_logical_path("Foo.Bar", "", Some("x-1.0.tar.gz"))
            .unwrap();
        let b = handler()
            .build_artifact_logical_path("foo_bar", "", Some("x-1.0.tar.gz"))
            .unwrap();
        assert_eq!(a, "simple/foo-bar/x-1.0.tar.gz");
        assert_eq!(a, b);
    }

    #[test]
    fn parse_invalid_path_missing_filename() {
        let err = handler()
            .parse_download_path("simple/requests")
            .unwrap_err();
        assert!(err.to_string().contains("invalid PyPI download path"));
    }

    #[test]
    fn parse_invalid_path_wrong_prefix() {
        let err = handler()
            .parse_download_path("packages/requests/requests-1.0.tar.gz")
            .unwrap_err();
        assert!(err.to_string().contains("invalid PyPI download path"));
    }

    #[test]
    fn parse_invalid_path_empty_project() {
        let err = handler()
            .parse_download_path("simple//requests-1.0.tar.gz")
            .unwrap_err();
        assert!(err.to_string().contains("invalid PyPI download path"));
    }

    #[test]
    fn parse_invalid_path_empty() {
        let err = handler().parse_download_path("").unwrap_err();
        assert!(err.to_string().contains("invalid PyPI download path"));
    }

    // -- validate_pep_503_name -----------------------------------------------

    #[test]
    fn validate_pep_503_name_rejects_empty() {
        let err = validate_pep_503_name("").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("pypi.name"),
            "must include structured field name: {err}"
        );
    }

    #[test]
    fn validate_pep_503_name_rejects_257_bytes() {
        let s = "a".repeat(257);
        let err = validate_pep_503_name(&s).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_accepts_256_byte_boundary() {
        let s = "a".repeat(256);
        validate_pep_503_name(&s).expect("256 bytes is the boundary, must accept");
    }

    #[test]
    fn validate_pep_503_name_rejects_leading_hyphen() {
        let err = validate_pep_503_name("-foo").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_leading_dot() {
        let err = validate_pep_503_name(".foo").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_dotdot() {
        let err = validate_pep_503_name("..").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_path_traversal() {
        let err = validate_pep_503_name("../etc").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_control_byte() {
        let err = validate_pep_503_name("foo\x00bar").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_crlf() {
        let err = validate_pep_503_name("\r\nfoo").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_del_byte() {
        // 0x7F (DEL) is a control character per the spec.
        let err = validate_pep_503_name("foo\x7fbar").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_path_separator() {
        let err = validate_pep_503_name("foo/bar").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_rejects_outside_charset() {
        // `@` is not in the PEP 503 §3 normalised name grammar.
        let err = validate_pep_503_name("foo@bar").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn validate_pep_503_name_accepts_basic_lowercase() {
        validate_pep_503_name("requests").expect("lowercase ASCII must pass");
    }

    #[test]
    fn validate_pep_503_name_accepts_mixed_case() {
        validate_pep_503_name("Flask").expect("PEP 503 §3 allows mixed case");
    }

    #[test]
    fn validate_pep_503_name_accepts_hyphens() {
        validate_pep_503_name("django-rest-framework").expect("hyphens allowed");
    }

    #[test]
    fn validate_pep_503_name_accepts_underscores_and_dots() {
        validate_pep_503_name("my_package.v2").expect("underscore + dot allowed");
    }

    #[test]
    fn validate_pep_503_name_accepts_digits() {
        validate_pep_503_name("zope2").expect("digits allowed");
    }

    // -- validate_pypi_filename ----------------------------------------------

    #[test]
    fn validate_pypi_filename_rejects_empty() {
        let err = validate_pypi_filename("").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("pypi.filename"),
            "must include structured field name: {err}"
        );
    }

    #[test]
    fn validate_pypi_filename_rejects_257_bytes() {
        let s = "a".repeat(257);
        let err = validate_pypi_filename(&s).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_accepts_256_byte_boundary() {
        let s = "a".repeat(256);
        validate_pypi_filename(&s).expect("256 bytes is the boundary, must accept");
    }

    #[test]
    fn validate_pypi_filename_rejects_forward_slash() {
        let err = validate_pypi_filename("foo/bar.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_backslash() {
        let err = validate_pypi_filename("foo\\bar.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_control_byte() {
        let err = validate_pypi_filename("foo\x00.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_crlf() {
        let err = validate_pypi_filename("foo\r\n.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_del_byte() {
        let err = validate_pypi_filename("foo\x7f.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_outside_charset() {
        // `@` is not in the wheel/sdist filename charset.
        let err = validate_pypi_filename("foo@bar.tar.gz").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_accepts_sdist() {
        validate_pypi_filename("requests-2.31.0.tar.gz").expect("sdist filename must pass");
    }

    #[test]
    fn validate_pypi_filename_accepts_wheel() {
        // PEP 427 §3 wheel filename
        // {distribution}-{version}(-{build})?-{python.tag}-{abi.tag}-{platform.tag}.whl
        validate_pypi_filename("numpy-1.26.0-cp311-cp311-manylinux_2_17_x86_64.whl")
            .expect("wheel filename must pass");
    }

    #[test]
    fn validate_pypi_filename_accepts_local_version_with_plus() {
        // PEP 440 local version identifier (e.g. `1.0+local`) embeds in
        // wheel/sdist filenames; the `+` must be admitted.
        validate_pypi_filename("example-1.0+local.tar.gz")
            .expect("PEP 440 local version `+` must be admitted");
    }

    #[test]
    fn validate_pypi_filename_accepts_wheel_with_build_number() {
        // PEP 427 §3 build tag — purely numeric; just confirm typical shape.
        validate_pypi_filename("foo-1.0-1-py3-none-any.whl").expect("build-tag wheel must pass");
    }

    #[test]
    fn validate_pypi_filename_rejects_dotdot() {
        // `..` is in the charset (just two `.` bytes) but expresses
        // traversal intent and is never a legitimate PyPI sdist / wheel
        // filename.
        let err = validate_pypi_filename("..").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_single_dot() {
        // `.` would collapse to the current-directory marker if
        // concatenated into a path template — same class as `..`.
        let err = validate_pypi_filename(".").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn validate_pypi_filename_rejects_only_dots_long() {
        // Any-length all-dots filename is rejected.
        let err = validate_pypi_filename("....").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    // -- validate_pypi_version ------------------------------------------------

    #[test]
    fn validate_pypi_version_rejects_empty() {
        let err = validate_pypi_version("").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("pypi.version"),
            "must include structured field name: {err}"
        );
    }

    #[test]
    fn validate_pypi_version_rejects_257_bytes() {
        let s = "1".repeat(257);
        let err = validate_pypi_version(&s).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_accepts_256_byte_boundary() {
        let s = "1".repeat(256);
        validate_pypi_version(&s).expect("256 bytes is the boundary, must accept");
    }

    #[test]
    fn validate_pypi_version_rejects_crlf() {
        let err = validate_pypi_version("1.0\r\nInjected").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_lf_only() {
        let err = validate_pypi_version("1.0\nfoo").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_null_byte() {
        let err = validate_pypi_version("1.0\x00bad").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_del_byte() {
        let err = validate_pypi_version("1.0\x7fbad").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_forward_slash() {
        let err = validate_pypi_version("1.0/etc").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_backslash() {
        let err = validate_pypi_version("1.0\\etc").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_space() {
        // Whitespace is outside the charset.
        let err = validate_pypi_version("1.0 beta").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_rejects_outside_charset() {
        // `@` is outside the PEP 440 character set used here.
        let err = validate_pypi_version("1.0@beta").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.version"));
    }

    #[test]
    fn validate_pypi_version_accepts_simple_release() {
        validate_pypi_version("1.0.0").expect("simple release version must pass");
    }

    #[test]
    fn validate_pypi_version_accepts_pre_release() {
        validate_pypi_version("1.0.0a1").expect("PEP 440 pre-release must pass");
        validate_pypi_version("1.0.0rc1").expect("PEP 440 rc must pass");
    }

    #[test]
    fn validate_pypi_version_accepts_post_and_dev() {
        validate_pypi_version("1.0.post1").expect("PEP 440 post must pass");
        validate_pypi_version("1.0.dev1").expect("PEP 440 dev must pass");
    }

    #[test]
    fn validate_pypi_version_accepts_epoch() {
        // PEP 440 epoch uses `!`.
        validate_pypi_version("1!1.0.0").expect("PEP 440 epoch must pass");
    }

    #[test]
    fn validate_pypi_version_accepts_local_version() {
        // PEP 440 local version uses `+`.
        validate_pypi_version("1.0.0+ubuntu.20.04.1").expect("PEP 440 local version must pass");
    }

    #[test]
    fn validate_pypi_version_accepts_legacy_underscore() {
        // Legacy version strings sometimes contain `_` (PEP 440
        // permits it under normalization rules). The charset gate
        // admits it; downstream consumers normalise as needed.
        validate_pypi_version("1.0_alpha").expect("underscore must pass charset gate");
    }

    // -- parse_download_path strict-validation tests -------------------------

    #[test]
    fn parse_download_path_rejects_dotdot_in_name() {
        let err = handler()
            .parse_download_path("simple/../requests-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_traversal_in_name() {
        // Without a path separator the wildcard accepts `..%2Fetc` as a
        // single segment after splitn(3); the validator catches the `%`
        // (outside the PEP 503 charset).
        let err = handler()
            .parse_download_path("simple/..%2Fetc/foo-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_control_byte_in_name() {
        let err = handler()
            .parse_download_path("simple/foo\x00bar/foo-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_oversize_name() {
        let big = "a".repeat(257);
        let err = handler()
            .parse_download_path(&format!("simple/{big}/foo-1.0.tar.gz"))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_leading_hyphen_in_name() {
        let err = handler()
            .parse_download_path("simple/-foo/foo-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_leading_dot_in_name() {
        let err = handler()
            .parse_download_path("simple/.foo/foo-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.name"));
    }

    #[test]
    fn parse_download_path_rejects_control_byte_in_filename() {
        let err = handler()
            .parse_download_path("simple/foo/foo\x00-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn parse_download_path_rejects_oversize_filename() {
        let big = "a".repeat(257);
        let err = handler()
            .parse_download_path(&format!("simple/foo/{big}"))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn parse_download_path_rejects_outside_charset_in_filename() {
        // `@` not in the filename charset.
        let err = handler()
            .parse_download_path("simple/foo/foo@bar-1.0.tar.gz")
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(err.to_string().contains("pypi.filename"));
    }

    #[test]
    fn parse_download_path_accepts_local_version_filename() {
        // PEP 440 local version with `+` survives the filename validator.
        let coords = handler()
            .parse_download_path("simple/example/example-1.0+local.tar.gz")
            .unwrap();
        assert_eq!(coords.name, "example");
    }

    #[test]
    fn parse_download_path_accepts_full_wheel_filename() {
        let coords = handler()
            .parse_download_path("simple/numpy/numpy-1.26.0-cp311-cp311-manylinux_2_17_x86_64.whl")
            .unwrap();
        assert_eq!(coords.name, "numpy");
    }

    // -- format_key -----------------------------------------------------------

    #[test]
    fn format_key_is_pypi() {
        assert_eq!(handler().format_key(), "pypi");
    }

    // -- metadata_expected_max_bytes -----------------------------------------

    #[test]
    fn metadata_expected_max_bytes_is_128_kb() {
        assert_eq!(handler().metadata_expected_max_bytes(), 131_072);
    }

    // -- upstream_checksum_metadata_path -------------------------------------

    fn coords_for(name: &str, version: Option<&str>, filename: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.to_string(),
            name_as_published: name.to_string(),
            version: version.map(str::to_string),
            path: format!("simple/{name}/{filename}"),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        }
    }

    /// The simple-index projection key, byte for byte: one row per
    /// package, named by the PEP 503 normalised form, whatever spelling the
    /// request or the rejected artifact used.
    #[test]
    fn upstream_index_projection_key_is_one_pep_503_row_per_package() {
        let id = uuid::Uuid::parse_str("0b9f1c52-6d1e-4a39-8a55-3f1d2c4b5a69").unwrap();
        let h = PyPiFormatHandler;
        for raw in [
            "Some.Package",
            "some_package",
            "SOME-PACKAGE",
            "some--package",
        ] {
            assert_eq!(
                h.upstream_index_projection_key(id, raw).as_deref(),
                Some("pypi_simple_proj:0b9f1c52-6d1e-4a39-8a55-3f1d2c4b5a69:some-package"),
                "{raw}"
            );
        }
        // A trailing separator run is dropped, not kept as a dangling `-`.
        assert_eq!(
            h.upstream_index_projection_key(id, "foo-_.").as_deref(),
            Some("pypi_simple_proj:0b9f1c52-6d1e-4a39-8a55-3f1d2c4b5a69:foo")
        );
    }

    /// The key is built from the very function the handler's
    /// `normalize_name` exposes, so a change to PEP 503 handling moves the
    /// writer, the evictor and the artifact name together.
    #[test]
    fn upstream_index_projection_key_follows_normalize_name() {
        let id = uuid::Uuid::nil();
        let h = PyPiFormatHandler;
        for raw in ["Foo", "a.b_c-d", "x___y", "Z"] {
            assert_eq!(
                h.upstream_index_projection_key(id, raw),
                Some(format!("pypi_simple_proj:{id}:{}", h.normalize_name(raw)))
            );
        }
    }

    #[test]
    fn upstream_checksum_metadata_path_happy_path() {
        let coords = coords_for("requests", Some("2.31.0"), "requests-2.31.0.tar.gz");
        assert_eq!(
            handler().upstream_checksum_metadata_path(&coords),
            Some("/pypi/requests/2.31.0/json".to_string())
        );
    }

    #[test]
    fn upstream_checksum_metadata_path_normalises_pep503() {
        // Mixed case + underscore must collapse to lowercased + `-` form.
        let coords = ArtifactCoords {
            name: "My_Package".to_string(),
            name_as_published: "My_Package".to_string(),
            version: Some("1.0.0".to_string()),
            path: "simple/My_Package/My_Package-1.0.0.tar.gz".to_string(),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        };
        assert_eq!(
            handler().upstream_checksum_metadata_path(&coords),
            Some("/pypi/my-package/1.0.0/json".to_string())
        );
    }

    #[test]
    fn upstream_checksum_metadata_path_returns_none_when_version_missing() {
        let coords = coords_for("requests", None, "requests-2.31.0.tar.gz");
        assert_eq!(handler().upstream_checksum_metadata_path(&coords), None);
    }

    // -- parse_upstream_checksum ---------------------------------------------

    const REQUESTS_WHEEL_SHA256: &str =
        "58cd2187c01e70e6e26505bca751777aa9f2ee0b7f4300988b709f44e013003f";
    const REQUESTS_SDIST_SHA256: &str =
        "942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1";

    #[test]
    fn parse_upstream_checksum_wheel_happy_path() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let coords = coords_for(
            "requests",
            Some("2.31.0"),
            "requests-2.31.0-py3-none-any.whl",
        );
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(cs.hex(), REQUESTS_WHEEL_SHA256);
    }

    #[test]
    fn parse_upstream_checksum_sdist_happy_path() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let coords = coords_for("requests", Some("2.31.0"), "requests-2.31.0.tar.gz");
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(cs.hex(), REQUESTS_SDIST_SHA256);
    }

    /// Regression guard: the stored `coords.path` name segment uses the
    /// PEP-503-normalized form (`simple/{normalized}/{filename}`).
    /// `coords.path` is **dual-use**: besides keying the projection, its
    /// BASENAME (`rsplit('/').next()`) is what `parse_upstream_checksum`
    /// matches against the upstream `urls[]` entry to pull `digests.sha256`
    /// — the mandatory upstream-checksum verification (Origin pillar). The
    /// existing happy-path tests use already-canonical names (`requests`),
    /// so they do NOT exercise a path whose name segment was normalized
    /// FROM a raw input. This pins that the normalized `simple/my-package/`
    /// prefix does not perturb the basename match: a raw `My_Package`
    /// builds `simple/my-package/My_Package-1.0.tar.gz` (segment normalized,
    /// filename verbatim) and still resolves the checksum.
    #[test]
    fn parse_upstream_checksum_resolves_through_normalized_prefix_path() {
        const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        // The SSOT constructor normalizes the name segment but keeps the
        // filename verbatim.
        let path = handler()
            .build_artifact_logical_path("My_Package", "", Some("My_Package-1.0.tar.gz"))
            .unwrap();
        assert_eq!(path, "simple/my-package/My_Package-1.0.tar.gz");

        let coords = ArtifactCoords {
            name: "my-package".to_string(),
            name_as_published: "My_Package".to_string(),
            version: Some("1.0".to_string()),
            path,
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        };

        let body = format!(
            r#"{{"urls":[{{"filename":"My_Package-1.0.tar.gz","digests":{{"sha256":"{SHA}"}}}}]}}"#
        );
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
            .unwrap();
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(cs.hex(), SHA);
    }

    #[test]
    fn parse_upstream_checksum_md5_only_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/legacy_md5_only.json");
        let coords = coords_for("legacy", Some("1.0"), "legacy-1.0-py3-none-any.whl");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("does not publish a SHA-256 digest"),
            "unexpected message: {err}"
        );
        assert!(
            err.to_string()
                .contains("SHA-1/MD5 fallback is not accepted"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_empty_urls_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/empty_urls.json");
        let coords = coords_for("ghost", Some("0.0.1"), "ghost-0.0.1.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        // urls[] is present but empty, so the no-match branch fires.
        assert!(
            err.to_string()
                .contains("does not publish file ghost-0.0.1.tar.gz for ghost@0.0.1"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_malformed_body_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/malformed.txt");
        let coords = coords_for("anything", Some("1.0"), "anything-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("not valid JSON"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_missing_urls_key_returns_validation_error() {
        // Synthesised body with no `urls` key at all.
        let body = br#"{"info":{},"releases":{}}"#;
        let coords = coords_for("anything", Some("1.0"), "anything-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("upstream PyPI response has no urls array"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_urls_not_array_returns_validation_error() {
        // `urls` exists but is not an array — same error as missing.
        let body = br#"{"info":{},"releases":{},"urls":{"not":"an array"}}"#;
        let coords = coords_for("anything", Some("1.0"), "anything-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("upstream PyPI response has no urls array"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_filename_not_in_urls_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let coords = coords_for("requests", Some("2.31.0"), "nonexistent-2.31.0.whl");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("does not publish file nonexistent-2.31.0.whl for requests@2.31.0"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_wrong_length_sha256_propagates_validation_error() {
        // Synthesised JSON with a too-short sha256 — the constructor of
        // UpstreamPublishedChecksum must reject it.
        let body = br#"{"urls":[{"filename":"x-1.0.tar.gz","digests":{"sha256":"deadbeef"}}]}"#;
        let coords = coords_for("x", Some("1.0"), "x-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn parse_upstream_checksum_non_hex_sha256_propagates_validation_error() {
        // 64 chars but with non-hex 'g' — checksum constructor must reject.
        let bad = "g".repeat(64);
        let body = format!(
            r#"{{"urls":[{{"filename":"x-1.0.tar.gz","digests":{{"sha256":"{bad}"}}}}]}}"#,
        );
        let coords = coords_for("x", Some("1.0"), "x-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn parse_upstream_checksum_empty_path_returns_validation_error() {
        // Defensive: caller bug where coords.path is empty.
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let coords = ArtifactCoords {
            name: "requests".to_string(),
            name_as_published: "requests".to_string(),
            version: Some("2.31.0".to_string()),
            path: String::new(),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        };
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("non-empty path basename"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn parse_upstream_checksum_uppercase_sha256_normalised() {
        // The constructor of UpstreamPublishedChecksum requires lowercase
        // hex; the parser lowercases incoming sha256 to be defensive
        // against upstream encoding variations.
        let upper = REQUESTS_WHEEL_SHA256.to_ascii_uppercase();
        let body = format!(
            r#"{{"urls":[{{"filename":"requests-2.31.0-py3-none-any.whl","digests":{{"sha256":"{upper}"}}}}]}}"#,
        );
        let coords = coords_for(
            "requests",
            Some("2.31.0"),
            "requests-2.31.0-py3-none-any.whl",
        );
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(body.as_bytes()), &coords)
            .unwrap();
        assert_eq!(cs.hex(), REQUESTS_WHEEL_SHA256);
    }

    #[test]
    fn parse_upstream_checksum_empty_digests_returns_validation_error() {
        // urls[] entry exists, filename matches, but `digests` is empty.
        let body = br#"{"urls":[{"filename":"x-1.0.tar.gz","digests":{}}]}"#;
        let coords = coords_for("x", Some("1.0"), "x-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("does not publish a SHA-256 digest"),
            "unexpected message: {err}"
        );
    }

    // -- extract_upstream_file_url -------------------------------------------

    /// Cap used by every `extract_upstream_file_url` test. Matches
    /// `PyPiFormatHandler::metadata_expected_max_bytes()`; declared as a
    /// constant so the boundary tests below stay legible. The tests for
    /// the size gate use the live `metadata_expected_max_bytes()` value
    /// to exercise the contract.
    const PYPI_TEST_MAX: usize = 131_072;

    const REQUESTS_WHEEL_URL: &str = "https://files.pythonhosted.org/packages/70/8e/0e2d847013cb52cd35b38c009bb167a1a26b2ce6cd6965bf26b47bc0bf44/requests-2.31.0-py3-none-any.whl";
    const REQUESTS_SDIST_URL: &str = "https://files.pythonhosted.org/packages/9d/be/10918a2eac4ae9f02f6cfe6414b7a155ccd8f7f9d4380d62fd5b955065c3/requests-2.31.0.tar.gz";

    #[test]
    fn extract_upstream_file_url_wheel_happy_path() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let url =
            extract_upstream_file_url(body, "requests-2.31.0-py3-none-any.whl", PYPI_TEST_MAX)
                .unwrap();
        assert_eq!(url, REQUESTS_WHEEL_URL);
    }

    #[test]
    fn extract_upstream_file_url_sdist_happy_path() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let url = extract_upstream_file_url(body, "requests-2.31.0.tar.gz", PYPI_TEST_MAX).unwrap();
        assert_eq!(url, REQUESTS_SDIST_URL);
    }

    #[test]
    fn extract_upstream_file_url_non_https_url_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/non_https_url.json");
        let err = extract_upstream_file_url(body, "shady-1.0-py3-none-any.whl", PYPI_TEST_MAX)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("non-https"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_filename_not_in_urls_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json");
        let err = extract_upstream_file_url(body, "nonexistent.whl", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("does not publish file nonexistent.whl"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_malformed_body_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/malformed.txt");
        let err =
            extract_upstream_file_url(body, "anything-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("not valid JSON"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_empty_urls_returns_validation_error() {
        let body = include_bytes!("../tests/fixtures/pypi/empty_urls.json");
        let err = extract_upstream_file_url(body, "ghost-0.0.1.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        // urls[] is present but empty, so the no-match branch fires.
        assert!(
            err.to_string()
                .contains("does not publish file ghost-0.0.1.tar.gz"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_missing_urls_key_returns_validation_error() {
        // Synthesised body with no `urls` key at all.
        let body = br#"{"info":{},"releases":{}}"#;
        let err =
            extract_upstream_file_url(body, "anything-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("upstream PyPI response has no urls array"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_urls_not_array_returns_validation_error() {
        // `urls` exists but is not an array — same error as missing.
        let body = br#"{"urls":{"not":"an array"}}"#;
        let err =
            extract_upstream_file_url(body, "anything-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string()
                .contains("upstream PyPI response has no urls array"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_entry_missing_url_field_returns_validation_error() {
        // urls[] entry matches the filename but has no `url` field at all.
        let body = br#"{"urls":[{"filename":"x-1.0.tar.gz"}]}"#;
        let err = extract_upstream_file_url(body, "x-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("missing a string url field"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn extract_upstream_file_url_url_not_string_returns_validation_error() {
        // url present but not a string (e.g. a number).
        let body = br#"{"urls":[{"filename":"x-1.0.tar.gz","url":42}]}"#;
        let err = extract_upstream_file_url(body, "x-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("missing a string url field"),
            "unexpected message: {err}"
        );
    }

    /// Distinct from the file-fixture test: confirm `http://` specifically
    /// hits the non-https branch (regression guard against accidentally
    /// accepting http via a typo like `http`) — and is refused in PyPI's
    /// own words. The full message is pinned rather than a fragment of it:
    /// [`PYPI_FILE_URL_SUBJECT`] is what operators search the logs for, and
    /// it reads exactly as it did when each call site spelled it.
    #[test]
    fn extract_upstream_file_url_http_scheme_explicitly_rejected() {
        let body =
            br#"{"urls":[{"filename":"x-1.0.tar.gz","url":"http://example.com/x-1.0.tar.gz"}]}"#;
        let err = extract_upstream_file_url(body, "x-1.0.tar.gz", PYPI_TEST_MAX).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert_eq!(
            err.to_string(),
            DomainError::Validation(
                "upstream PyPI returned non-https URL: http://example.com/x-1.0.tar.gz".to_string()
            )
            .to_string()
        );
    }

    // -- pre-parse size cap ---------------------------------------------------
    //
    // Defence in depth above the fetch-streaming cap. The parse path must
    // refuse a body larger than the per-format `metadata_expected_max_bytes()`
    // ceiling BEFORE handing it to serde_json. The pair (size cap +
    // serde_json's default recursion limit of 128) bounds both INPUT SIZE and
    // PARSE-TREE DEPTH.

    /// Build a valid PyPI per-version JSON body padded to exactly
    /// `target_len` bytes by inserting whitespace inside the document.
    /// Whitespace between JSON tokens is legal per RFC 8259 §2 — the
    /// padded body must still parse.
    fn pypi_padded_body(filename: &str, target_len: usize) -> Vec<u8> {
        // 64-hex sha256 (deterministic — content does not matter).
        let sha = "a".repeat(64);
        let core = format!(
            r#"{{"urls":[{{"filename":"{filename}","digests":{{"sha256":"{sha}"}},"url":"https://example.com/{filename}"}}]}}"#
        );
        assert!(
            core.len() <= target_len,
            "core body ({} bytes) exceeds target ({})",
            core.len(),
            target_len
        );
        let mut out = Vec::with_capacity(target_len);
        // Insert padding whitespace right after the leading `{`. JSON
        // permits whitespace between any pair of structural tokens, so
        // a space after `{` is well-formed.
        out.push(b'{');
        let pad = target_len - core.len();
        out.extend(std::iter::repeat_n(b' ', pad));
        out.extend_from_slice(&core.as_bytes()[1..]);
        debug_assert_eq!(out.len(), target_len);
        out
    }

    #[test]
    fn parse_upstream_checksum_rejects_body_one_byte_over_cap() {
        // Cap is the dedicated per-version-JSON bound, NOT
        // `metadata_expected_max_bytes`.
        let max = PYPI_VERSION_JSON_MAX_BYTES as usize;
        let body = pypi_padded_body("x-1.0.tar.gz", max + 1);
        let coords = coords_for("x", Some("1.0"), "x-1.0.tar.gz");
        let err = handler()
            .parse_upstream_checksum(&mut Cursor::new(&body), &coords)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("upstream metadata body is")
                && msg.contains(&(max + 1).to_string())
                && msg.contains(&max.to_string())
                && msg.contains("pypi version-json max is"),
            "size diagnostic missing: {msg}"
        );
    }

    #[test]
    fn parse_upstream_checksum_accepts_body_at_cap_boundary() {
        // Body sized exactly at the cap parses normally — the size gate
        // must use `>` not `>=` so the boundary admits.
        let max = PYPI_VERSION_JSON_MAX_BYTES as usize;
        let body = pypi_padded_body("x-1.0.tar.gz", max);
        let coords = coords_for("x", Some("1.0"), "x-1.0.tar.gz");
        let cs = handler()
            .parse_upstream_checksum(&mut Cursor::new(&body), &coords)
            .expect("at-cap body must parse");
        assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
    }

    // -- download legs -------------------------------------------------------

    fn pypi_legs(
        version: Option<&str>,
        documents: Vec<Vec<u8>>,
    ) -> DomainResult<DownloadResolution> {
        let coords = crate::test_support::download_leg_coords("x", version, RepositoryFormat::Pypi);
        handler().download_legs(&coords, &crate::test_support::InMemoryDocuments(documents))
    }

    /// Every leg's checksum is what the per-request parser answers for the
    /// same document and the same file — the two readers select through one
    /// rule, so an `Ok` leg and an `Ok` parse agree and an `Err` leg is an
    /// `Err` parse.
    fn assert_legs_agree_with_the_per_request_parser(body: &[u8]) {
        let legs = legs_of(pypi_legs(Some("1.0"), vec![body.to_vec()]));
        assert!(
            !legs.is_empty(),
            "the agreement check needs at least one leg"
        );
        for leg in legs {
            let Ok(leg) = leg else { continue };
            let coords = ArtifactCoords {
                path: leg.logical_path.clone(),
                ..crate::test_support::download_leg_coords("x", Some("1.0"), RepositoryFormat::Pypi)
            };
            let parsed = handler()
                .parse_upstream_checksum(&mut Cursor::new(body), &coords)
                .unwrap();
            assert_eq!(leg.checksum, ChecksumSource::Published(parsed), "{leg:?}");
        }
    }

    #[test]
    fn download_metadata_requests_ask_the_repository_upstream_for_the_version_json() {
        let coords = crate::test_support::download_leg_coords(
            "My_Package",
            Some("1.0.0"),
            RepositoryFormat::Pypi,
        );
        assert_eq!(
            handler().download_metadata_requests(&coords),
            vec![DownloadMetadataRequest {
                path: "/pypi/my-package/1.0.0/json".to_string(),
                host: MetadataHost::Base,
            }]
        );
    }

    #[test]
    fn download_legs_are_one_per_distribution_in_document_order() {
        let body = include_bytes!("../tests/fixtures/pypi/requests_2.31.0.json").to_vec();
        let coords = crate::test_support::download_leg_coords(
            "requests",
            Some("2.31.0"),
            RepositoryFormat::Pypi,
        );
        let resolution = handler()
            .download_legs(&coords, &crate::test_support::InMemoryDocuments(vec![body]))
            .unwrap();
        let legs = legs_of(Ok(resolution));
        let leg = |filename: &str, url: &str, sha256: &str| DownloadLeg {
            logical_path: format!("simple/requests/{filename}"),
            filename: Some(filename.to_string()),
            reference: DownloadRef::AbsoluteUrl {
                url: url.to_string(),
                scheme: UrlSchemeRule::Https(PYPI_FILE_URL_SUBJECT),
            },
            checksum: ChecksumSource::Published(
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, sha256.to_string()).unwrap(),
            ),
            gates_the_remaining_legs: false,
        };
        assert_eq!(
            legs.into_iter().collect::<DomainResult<Vec<_>>>().unwrap(),
            vec![
                leg(
                    "requests-2.31.0-py3-none-any.whl",
                    "https://files.pythonhosted.org/packages/70/8e/0e2d847013cb52cd35b38c009bb167a1a26b2ce6cd6965bf26b47bc0bf44/requests-2.31.0-py3-none-any.whl",
                    REQUESTS_WHEEL_SHA256,
                ),
                leg(
                    "requests-2.31.0.tar.gz",
                    "https://files.pythonhosted.org/packages/9d/be/10918a2eac4ae9f02f6cfe6414b7a155ccd8f7f9d4380d62fd5b955065c3/requests-2.31.0.tar.gz",
                    REQUESTS_SDIST_SHA256,
                ),
            ]
        );
    }

    #[test]
    fn download_legs_skip_entries_that_name_no_distribution_and_fail_a_bad_one_alone() {
        let upper = "A".repeat(64);
        let body = format!(
            r#"{{"urls":[
                {{"filename":"x-1.0.tar.gz","url":"https://e.example/x-1.0.tar.gz","digests":{{"md5":"00"}}}},
                {{"url":"https://e.example/unnamed"}},
                {{"filename":"x-1.0-no-url.whl"}},
                {{"filename":7,"url":"https://e.example/7"}},
                5,
                "entry",
                {{"filename":"x-1.0-py3-none-any.whl","url":"https://e.example/x.whl","digests":{{"sha256":"{upper}"}}}}
            ]}}"#
        );
        let legs = legs_of(pypi_legs(Some("1.0"), vec![body.clone().into_bytes()]));
        assert_eq!(legs.len(), 2, "{legs:?}");
        let err = legs[0].as_ref().unwrap_err();
        assert!(
            err.to_string().contains("does not publish a SHA-256"),
            "{err:?}"
        );
        let ok = legs[1].as_ref().unwrap();
        assert_eq!(ok.filename.as_deref(), Some("x-1.0-py3-none-any.whl"));
        assert_eq!(
            ok.checksum,
            ChecksumSource::Published(
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, "a".repeat(64)).unwrap()
            )
        );
        assert_legs_agree_with_the_per_request_parser(body.as_bytes());
    }

    #[test]
    fn download_legs_take_a_repeated_filename_digest_from_its_first_entry() {
        let (first, second) = ("1".repeat(64), "2".repeat(64));
        let body = format!(
            r#"{{"urls":[
                {{"filename":"x-1.0.tar.gz","url":"https://e.example/a","digests":{{"sha256":"{first}"}}}},
                {{"filename":"x-1.0.tar.gz","url":"https://e.example/b","digests":{{"sha256":"{second}"}}}}
            ]}}"#
        );
        let legs = legs_of(pypi_legs(Some("1.0"), vec![body.clone().into_bytes()]));
        let checksums: Vec<_> = legs
            .iter()
            .map(|leg| leg.as_ref().unwrap().checksum.clone())
            .collect();
        let expected = ChecksumSource::Published(
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, first).unwrap(),
        );
        assert_eq!(checksums, vec![expected.clone(), expected]);
        assert_legs_agree_with_the_per_request_parser(body.as_bytes());
    }

    #[test]
    fn download_legs_refuse_a_filename_with_no_basename() {
        let body = br#"{"urls":[{"filename":"dir/","url":"https://e.example/d","digests":{"sha256":"00"}}]}"#;
        let legs = legs_of(pypi_legs(Some("1.0"), vec![body.to_vec()]));
        let err = legs[0].as_ref().unwrap_err();
        assert!(
            err.to_string().contains("non-empty path basename"),
            "{err:?}"
        );
    }

    #[test]
    fn download_legs_verify_no_distribution_of_an_over_cap_document() {
        let max = PYPI_VERSION_JSON_MAX_BYTES as usize;
        let legs = legs_of(pypi_legs(
            Some("1.0"),
            vec![pypi_padded_body("x-1.0.tar.gz", max + 1)],
        ));
        let err = legs[0].as_ref().unwrap_err();
        let per_request = handler()
            .parse_upstream_checksum(
                &mut Cursor::new(pypi_padded_body("x-1.0.tar.gz", max + 1)),
                &coords_for("x", Some("1.0"), "x-1.0.tar.gz"),
            )
            .unwrap_err();
        assert_eq!(err.to_string(), per_request.to_string());

        let at_cap = pypi_padded_body("x-1.0.tar.gz", max);
        assert!(legs_of(pypi_legs(Some("1.0"), vec![at_cap.clone()]))[0].is_ok());
        assert_legs_agree_with_the_per_request_parser(&at_cap);
    }

    #[test]
    fn download_legs_read_the_last_urls_key_as_a_json_value_would() {
        let named = r#"[{"filename":"x-1.0.tar.gz","url":"https://e.example/x","digests":{"sha256":"00"}}]"#;
        let later_array = format!(r#"{{"urls":"x","info":{{"k":[1,2]}},"urls":{named}}}"#);
        assert_eq!(
            legs_of(pypi_legs(Some("1.0"), vec![later_array.into_bytes()])).len(),
            1
        );
        let later_null = format!(r#"{{"urls":{named},"urls":null}}"#);
        assert!(matches!(
            pypi_legs(Some("1.0"), vec![later_null.into_bytes()]).unwrap(),
            DownloadResolution::NoLegs { .. }
        ));
    }

    #[test]
    fn download_legs_are_none_for_a_document_without_a_urls_array() {
        let malformed = include_bytes!("../tests/fixtures/pypi/malformed.txt");
        let not_arrays = ["true", "-1", "1", "1.5", r#""s""#, "null", r#"{"a":[1]}"#]
            .map(|urls| format!(r#"{{"urls":{urls}}}"#).into_bytes());
        let bodies = not_arrays.into_iter().chain([
            br#"{"info":{}}"#.to_vec(),
            b"[]".to_vec(),
            br#"{"urls":[]} trailing"#.to_vec(),
            malformed.to_vec(),
        ]);
        for body in bodies {
            let resolution = pypi_legs(Some("1.0"), vec![body.clone()]).unwrap();
            assert!(
                matches!(resolution, DownloadResolution::NoLegs { .. }),
                "{}: got {resolution:?}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    /// The `urls` reader answers every value JSON has, so serde_json never
    /// asks it what it expected; a value outside JSON's data model is
    /// refused naming it.
    #[test]
    fn a_urls_value_outside_the_json_data_model_is_refused() {
        let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"urls");
        let err = <VersionJsonUrls as serde::Deserialize>::deserialize(bytes)
            .err()
            .expect("bytes are not a JSON value");
        assert!(err.to_string().contains("any JSON value"), "{err}");
    }

    #[test]
    fn download_legs_are_empty_for_an_empty_urls_array() {
        let body = include_bytes!("../tests/fixtures/pypi/empty_urls.json").to_vec();
        assert!(legs_of(pypi_legs(Some("1.0"), vec![body])).is_empty());
    }

    #[test]
    fn download_legs_refuse_coords_without_a_version() {
        let err = pypi_legs(None, vec![]).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn download_legs_pass_a_delivery_failure_through() {
        let err = pypi_legs(Some("1.0"), vec![]).unwrap_err();
        assert!(err.to_string().contains("not delivered"), "got {err:?}");
    }

    #[test]
    fn parse_probed_checksum_is_refused_because_pypi_never_probes() {
        let err = handler()
            .parse_probed_checksum(HashAlgorithm::Sha256, &mut &b"00"[..])
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn extract_upstream_file_url_rejects_body_one_byte_over_cap() {
        // The free function gains an explicit `max_bytes` parameter
        // because it has no `&self` to read from the handler.
        let max = PyPiFormatHandler.metadata_expected_max_bytes();
        let body = pypi_padded_body("x-1.0.tar.gz", max + 1);
        let err = extract_upstream_file_url(&body, "x-1.0.tar.gz", max).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("upstream metadata body is")
                && msg.contains(&(max + 1).to_string())
                && msg.contains(&max.to_string())
                && msg.contains("per-format max is"),
            "size diagnostic missing: {msg}"
        );
    }

    #[test]
    fn extract_upstream_file_url_accepts_body_at_cap_boundary() {
        let max = PyPiFormatHandler.metadata_expected_max_bytes();
        let body = pypi_padded_body("x-1.0.tar.gz", max);
        let url =
            extract_upstream_file_url(&body, "x-1.0.tar.gz", max).expect("at-cap body must parse");
        assert_eq!(url, "https://example.com/x-1.0.tar.gz");
    }

    // -- extract_sbom ---------------------------------------------------------

    use hort_domain::types::{Ecosystem, PayloadAccess};

    fn sbom_coords(name: &str, version: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: name.to_string(),
            name_as_published: name.to_string(),
            version: Some(version.to_string()),
            path: format!("simple/{name}/{name}-{version}.tar.gz"),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn extract_sbom_pypi_happy_path_from_the_upload_harvest() {
        // `pkg_info.requires_dist` is the one recorded shape: twine's
        // multipart harvest, stored by the direct-upload publish
        // handler. The license still comes off `info`, which is a
        // different key path and unaffected.
        let metadata = serde_json::json!({
            "info": {
                "name": "myapp",
                "version": "1.0.0",
                "license": "MIT",
            },
            "pkg_info": {
                "requires_dist": [
                    "requests (==2.31.0)",
                    "click >=8.0",
                ],
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");

        assert_eq!(sbom.components.len(), 2);
        let requests = sbom
            .components
            .iter()
            .find(|c| c.name == "requests")
            .expect("requests present");
        assert_eq!(requests.purl, "pkg:pypi/requests@2.31.0");
        assert_eq!(requests.version.as_deref(), Some("2.31.0"));
        assert_eq!(requests.ecosystem, Ecosystem::PyPI);
        assert!(requests.direct_dependency);
        assert_eq!(requests.licenses, vec!["MIT".to_string()]);

        // Non-`==` constraint → version is None
        let click = sbom
            .components
            .iter()
            .find(|c| c.name == "click")
            .expect("click present");
        assert!(click.version.is_none());
        assert_eq!(click.purl, "pkg:pypi/click");
    }

    /// The upstream per-version JSON shapes (`info.requires_dist` and a
    /// top-level `requires_dist`) are **not** read: no ingest path
    /// produces them, and the document they describe is upstream's
    /// assertion about bytes hort reads itself through `PayloadSbom`.
    /// A document carrying only those keys declares nothing here.
    #[test]
    fn extract_sbom_pypi_ignores_the_unproduced_upstream_json_shapes() {
        let metadata = serde_json::json!({
            "info": { "requires_dist": ["requests (==2.31.0)"] },
            "requires_dist": ["urllib3 (==1.26.0)"],
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(
            sbom.components.is_empty(),
            "an unproduced upstream shape must not be a dependency source: {:?}",
            sbom.components
        );
        assert!(sbom.subject.is_some(), "the subject is still built");
    }

    #[test]
    fn extract_sbom_pypi_environment_marker_is_stripped() {
        // PEP 508 env markers are dropped from the canonical name+version.
        let metadata = serde_json::json!({
            "pkg_info": {
                "requires_dist": [
                    "importlib-metadata (==4.0.0); python_version >= '3.8'",
                ],
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 1);
        let comp = &sbom.components[0];
        // PEP 503 normalisation is applied to the name in the PURL.
        assert_eq!(comp.name, "importlib-metadata");
        assert_eq!(comp.purl, "pkg:pypi/importlib-metadata@4.0.0");
        assert_eq!(comp.version.as_deref(), Some("4.0.0"));
    }

    #[test]
    fn extract_sbom_pypi_extras_are_stripped() {
        // PEP 508 extras (`name [extras] (==1.0)`) are dropped from name.
        let metadata = serde_json::json!({
            "pkg_info": {
                "requires_dist": [
                    "requests[security] (==2.31.0)",
                ],
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "requests");
        assert_eq!(sbom.components[0].purl, "pkg:pypi/requests@2.31.0");
    }

    #[test]
    fn extract_sbom_pypi_normalises_pep503_name_in_purl() {
        // PEP 503 §4: `Foo_Bar.baz` normalises to `foo-bar-baz`.
        let metadata = serde_json::json!({
            "pkg_info": {
                "requires_dist": [
                    "Foo_Bar.baz (==1.0)",
                ],
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "foo-bar-baz");
        assert_eq!(sbom.components[0].purl, "pkg:pypi/foo-bar-baz@1.0");
    }

    #[test]
    fn extract_sbom_pypi_empty_requires_dist_returns_some_empty() {
        let metadata = serde_json::json!({
            "info": { "requires_dist": [] },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components.is_empty());
    }

    /// **The F11-3 regression.** A direct upload's `METADATA` fields are
    /// stored under `pkg_info` (the publish handler's multipart
    /// harvest), and the SBOM reader looked only at `info.requires_dist`
    /// and the top level — so every hosted PyPI distribution produced a
    /// subject-only BOM, and a BOM-adjudicating backend assessed it as
    /// declaring no dependencies at all.
    #[test]
    fn extract_sbom_pypi_reads_a_hosted_uploads_pkg_info_requires_dist() {
        let metadata = serde_json::json!({
            "pkg_info": {
                "metadata_version": "2.1",
                "requires_python": ">=3.8",
                "requires_dist": [
                    "requests (==2.31.0)",
                    "click >=8.0",
                ],
            },
        });
        let coords = sbom_coords("myapp", "1.0.0");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, PayloadAccess::Bytes(b""))
            .expect("Some")
            .expect("Some");

        let mut names: Vec<&str> = sbom.components.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec!["click", "requests"],
            "a hosted publish's declared dependencies must reach the scan subject"
        );
        let requests = sbom
            .components
            .iter()
            .find(|c| c.name == "requests")
            .expect("requests present");
        assert_eq!(requests.purl, "pkg:pypi/requests@2.31.0");
        assert!(requests.direct_dependency);
    }

    /// A distribution with exactly one requirement: the legacy upload
    /// API has no list type, so a field that occurs once is a bare
    /// string. Reading only the array shape would report that single
    /// dependency as absent.
    #[test]
    fn extract_sbom_pypi_reads_a_single_occurrence_requires_dist_string() {
        let metadata = serde_json::json!({
            "pkg_info": { "requires_dist": "requests (==2.31.0)" },
        });
        let coords = sbom_coords("myapp", "1.0.0");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, PayloadAccess::Bytes(b""))
            .expect("Some")
            .expect("Some");
        assert_eq!(
            sbom.components
                .iter()
                .map(|c| c.purl.as_str())
                .collect::<Vec<_>>(),
            vec!["pkg:pypi/requests@2.31.0"]
        );
    }

    /// There is no longer a precedence question in this reader: the
    /// upstream `info` shape is not a dependency source, so a document
    /// carrying both keys is read from the recorded harvest alone.
    /// Precedence between the *harvest* and the *artifact's own bytes*
    /// is decided one layer up, in the `PayloadSbom` impl, where the
    /// bytes win.
    #[test]
    fn extract_sbom_pypi_reads_the_harvest_even_beside_an_upstream_shape() {
        let metadata = serde_json::json!({
            "info": { "requires_dist": ["requests (==2.31.0)"] },
            "pkg_info": { "requires_dist": ["attrs (==1.0)"] },
        });
        let coords = sbom_coords("myapp", "1.0.0");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, PayloadAccess::Bytes(b""))
            .expect("Some")
            .expect("Some");
        assert_eq!(
            sbom.components
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            vec!["attrs"]
        );
    }

    #[test]
    fn extract_sbom_pypi_no_requires_dist_returns_some_empty() {
        // Manifest exists but has no requires_dist key.
        let metadata = serde_json::json!({ "info": { "name": "myapp" } });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components.is_empty());
    }

    #[test]
    fn extract_sbom_pypi_null_metadata_returns_some_empty() {
        let metadata = serde_json::Value::Null;
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(sbom.components.is_empty());
    }

    /// Leaf PyPI package: subject is populated from coords even when the
    /// wheel has no declared dependencies.
    #[test]
    fn extract_sbom_pypi_leaf_package_populates_subject_from_coords() {
        let metadata = serde_json::json!({
            "info": {
                "license": "MIT",
                "requires_dist": [],
            },
        });
        let coords = sbom_coords("requests", "2.31.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");

        let subject = sbom.subject.as_ref().expect("subject must be populated");
        assert_eq!(subject.purl, "pkg:pypi/requests@2.31.0");
        assert_eq!(subject.name, "requests");
        assert_eq!(subject.ecosystem, Ecosystem::PyPI);
        assert!(sbom.components.is_empty());
    }

    /// Subject is populated even when no `requires_dist` field is
    /// present, and when the manifest itself is null.
    #[test]
    fn extract_sbom_pypi_null_metadata_still_populates_subject_from_coords() {
        let coords = sbom_coords("requests", "2.31.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &serde_json::Value::Null, payload)
            .expect("Some")
            .expect("Some");
        let subject = sbom
            .subject
            .as_ref()
            .expect("subject must be populated even when metadata is Null");
        assert_eq!(subject.purl, "pkg:pypi/requests@2.31.0");
    }

    #[test]
    fn extract_sbom_pypi_license_from_classifier_is_extracted() {
        // When `info.license` is empty, fall back to PEP 639-style
        // `License ::` classifiers.
        let metadata = serde_json::json!({
            "info": {
                "license": "",
                "classifiers": [
                    "Development Status :: 4 - Beta",
                    "License :: OSI Approved :: BSD License",
                ],
            },
            "pkg_info": { "requires_dist": ["foo (==1.0)"] },
        });
        let coords = sbom_coords("myapp", "1.0.0");
        let payload = PayloadAccess::Bytes(b"");

        let sbom = PyPiFormatHandler
            .extract_sbom(&coords, &metadata, payload)
            .expect("Some")
            .expect("Some");
        assert!(
            sbom.components[0]
                .licenses
                .iter()
                .any(|l| l.contains("BSD License")),
            "license classifier not surfaced: {:?}",
            sbom.components[0].licenses
        );
    }

    // -- PayloadSbom: the declaration is in the artifact ---------------------

    use crate::test_support::build_tar_gz_bytes;

    /// The `format_metadata` **both** upstream ingest sites store — a
    /// source marker and a URL, and no dependency information at all.
    /// Every test that passes this is a test about the artifact's own
    /// bytes, because there is nothing else to read.
    fn proxied_metadata() -> serde_json::Value {
        serde_json::json!({
            "source": "pypi_upstream_pull",
            "upstream_url": "https://pypi.org/simple/myapp/",
        })
    }

    fn wheel_with_metadata(body: &str) -> Vec<u8> {
        build_wheel_zip(&[
            ("myapp-1.0.0.dist-info/METADATA", body.as_bytes()),
            ("myapp/__init__.py", b"" as &[u8]),
        ])
    }

    fn sdist_with_pkg_info(body: &str) -> Vec<u8> {
        build_tar_gz_bytes(&[
            ("myapp-1.0.0/PKG-INFO", body.as_bytes()),
            ("myapp-1.0.0/setup.py", b"# nothing" as &[u8]),
        ])
    }

    /// Run the payload path over in-memory bytes.
    fn extract_payload(payload: &[u8], metadata: &serde_json::Value) -> PayloadSbomExtraction {
        PyPiFormatHandler
            .extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                metadata,
                PayloadAccess::Bytes(payload),
            )
            .expect("the payload path never returns Err")
    }

    fn purls(extraction: &PayloadSbomExtraction) -> Vec<&str> {
        extraction
            .sbom
            .as_ref()
            .expect("a BOM")
            .components
            .iter()
            .map(|c| c.purl.as_str())
            .collect()
    }

    /// **The reported defect, as a test.** A proxied wheel's stored
    /// `format_metadata` is exactly the source marker — so under the
    /// metadata-only path its dependency declaration never reached the
    /// scan subject, and every proxied distribution was assessed as
    /// though it declared nothing. The declaration was inside the
    /// artifact the whole time.
    #[test]
    fn a_proxied_wheel_yields_a_component_list_from_its_own_bytes() {
        // The premise: the stored document really does carry nothing.
        assert!(
            pypi_requires_dist(&proxied_metadata()).is_none(),
            "the proxied metadata shape must carry no declaration"
        );

        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.1\nName: myapp\nVersion: 1.0.0\n\
             Requires-Dist: requests (==2.31.0)\nRequires-Dist: click (>=8.0)\n\
             \nA long description that mentions Requires-Dist: ignored (==9.9)\n",
        );
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(
            purls(&extraction),
            vec!["pkg:pypi/requests@2.31.0", "pkg:pypi/click"],
            "the body after the first blank line is not a header block"
        );
    }

    /// The sdist shape: `PKG-INFO` under the single root directory.
    #[test]
    fn an_sdist_yields_a_component_list_from_its_pkg_info() {
        let sdist = sdist_with_pkg_info(
            "Metadata-Version: 2.2\nName: myapp\nVersion: 1.0.0\n\
             Requires-Dist: urllib3 (==1.26.0)\n",
        );
        let extraction = extract_payload(&sdist, &proxied_metadata());

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@1.26.0"]);
    }

    /// **A fully pinned wheel is still not a resolve.** `Resolved`
    /// promises a resolved-dependency document AND a successful closure
    /// walk; this reader takes the direct `Requires-Dist` lines and
    /// never walks a closure, so the exactness of the versions does not
    /// earn the stronger value. Asserted because the opposite — all-`==`
    /// ⇒ `Resolved` — was this change's own earlier rule.
    #[test]
    fn a_fully_pinned_wheel_reports_declared_and_never_resolved() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\nVersion: 1.0.0\n\
             Requires-Dist: requests (==2.31.0)\nRequires-Dist: urllib3 (==2.0.7)\n",
        );
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(
            extraction.resolution,
            SbomResolution::Declared,
            "every component is exactly pinned, and it is still a declaration"
        );
        assert_ne!(extraction.resolution, SbomResolution::Resolved);
        assert_eq!(
            purls(&extraction),
            vec!["pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@2.0.7"]
        );
    }

    /// A PEP 440 **prefix match** names a release series, not a version.
    #[test]
    fn a_prefix_match_specifier_does_not_reach_a_versioned_purl() {
        let wheel = wheel_with_metadata("Metadata-Version: 2.3\nRequires-Dist: requests (==1.*)\n");
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(purls(&extraction), vec!["pkg:pypi/requests"]);
        let component = &extraction.sbom.as_ref().unwrap().components[0];
        assert!(
            component.version.is_none(),
            "`==1.*` admits every release in the 1 series: {:?}",
            component.version
        );
    }

    /// A multi-clause specifier set carries a constraint the PURL cannot
    /// show, and this one is unsatisfiable outright. Promoting its first
    /// `==` clause is what the reader used to do.
    #[test]
    fn a_multi_clause_specifier_does_not_reach_a_versioned_purl() {
        let wheel =
            wheel_with_metadata("Metadata-Version: 2.3\nRequires-Dist: requests (==1.0,!=1.0)\n");
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(purls(&extraction), vec!["pkg:pypi/requests"]);
    }

    /// PEP 440 **arbitrary equality**. Stripping `==` off it used to
    /// emit `=1.0` into a PURL — not a version at all.
    #[test]
    fn an_arbitrary_equality_specifier_does_not_reach_a_versioned_purl() {
        let wheel =
            wheel_with_metadata("Metadata-Version: 2.3\nRequires-Dist: requests (===1.0)\n");
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(purls(&extraction), vec!["pkg:pypi/requests"]);
    }

    /// An sdist whose metadata is 2.2+ and does not mark the field
    /// dynamic has **declared** that it needs nothing. Subject-only, and
    /// `NoLockfile` rather than a gating absence: there is nothing for a
    /// hold to wait on. Not an `Err`.
    #[test]
    fn a_static_empty_declaration_is_subject_only_and_no_lockfile() {
        let sdist = sdist_with_pkg_info("Metadata-Version: 2.2\nName: myapp\nVersion: 1.0.0\n");
        let extraction = extract_payload(&sdist, &proxied_metadata());

        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        let sbom = extraction.sbom.expect("subject-only, not absent");
        assert!(sbom.components.is_empty());
        assert_eq!(
            sbom.subject.expect("subject").purl,
            "pkg:pypi/myapp@1.0.0",
            "the artifact itself is still worth an advisory query"
        );
    }

    /// A **wheel** is the built distribution: its METADATA is what `pip`
    /// resolves from, and PEP 643's `Dynamic` is not permitted in one
    /// precisely because there is no later document for the answer to
    /// move to. So an absent `Requires-Dist` is a statement at every
    /// metadata version — including the pre-2.2 versions that make an
    /// *sdist*'s silence meaningless.
    #[test]
    fn a_pre_2_2_wheel_with_no_requirements_has_still_declared_none() {
        let wheel = wheel_with_metadata("Metadata-Version: 2.1\nName: myapp\nVersion: 1.0.0\n");
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(extraction.resolution, SbomResolution::NoLockfile);
        assert!(extraction.sbom.expect("subject-only").components.is_empty());
    }

    /// `Dynamic: Requires-Dist` (PEP 643) says this document's value is
    /// not canonical for what gets built — so its absence is **unknown**,
    /// and unknown is a gating absence, not an empty dependency set.
    #[test]
    fn a_dynamic_requires_dist_is_unknown_and_gates() {
        let sdist = sdist_with_pkg_info(
            "Metadata-Version: 2.2\nName: myapp\nVersion: 1.0.0\n\
             Dynamic: Requires-Dist\n",
        );
        let extraction = extract_payload(&sdist, &proxied_metadata());

        assert_eq!(
            extraction.resolution,
            SbomResolution::UnusableLockfile,
            "a declaration the artifact marks non-canonical is unread, not empty"
        );
    }

    /// Header field names are case-insensitive (RFC 5322 §3.6.8), and
    /// here a case-sensitive match would be **fail-open**: a `dynamic:`
    /// spelling missed reads a non-canonical declaration as a canonical
    /// one and releases on it.
    #[test]
    fn a_lowercased_dynamic_header_is_still_read() {
        let sdist =
            sdist_with_pkg_info("metadata-version: 2.2\nname: myapp\ndynamic: requires-dist\n");
        assert_eq!(
            extract_payload(&sdist, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// Below metadata 2.2 an sdist had no way to say whether a field was
    /// settled — which is the gap PEP 643 was written to close — and an
    /// sdist's dependencies commonly live in `setup.py` / `pyproject.toml`
    /// that no reader here executes. Silence there proves nothing.
    #[test]
    fn a_pre_2_2_sdist_with_no_requirements_is_unknown_and_gates() {
        let sdist = sdist_with_pkg_info("Metadata-Version: 2.1\nName: myapp\nVersion: 1.0.0\n");
        assert_eq!(
            extract_payload(&sdist, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// No readable `Metadata-Version` at all takes the same gating
    /// answer, because the question is whether a guarantee is in force.
    #[test]
    fn an_sdist_with_no_metadata_version_is_unknown_and_gates() {
        let sdist = sdist_with_pkg_info("Name: myapp\nVersion: 1.0.0\n");
        assert_eq!(
            extract_payload(&sdist, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A pre-2.2 sdist that *does* declare requirements has not
    /// declared them completely. The Core Metadata specification is
    /// literal about it — "if the sdist metadata version is older than
    /// version 2.2, then all fields should be treated as if they were
    /// specified with `Dynamic`" — so a wheel built from this sdist may
    /// declare requirements this document does not, and the lines it
    /// does carry are a lower bound rather than the list.
    ///
    /// This file used to draw the consequence from PEP 643's absence in
    /// one direction only: an **absent** `Requires-Dist` below 2.2 was
    /// correctly unreadable while a **present** one was taken as
    /// canonical, both read out of the same document. The lines are
    /// still read — the second half below is the same bytes at metadata
    /// 2.2, where the guarantee exists and the declaration stands — they
    /// just no longer confer completeness on their own.
    #[test]
    fn a_pre_2_2_sdist_that_declares_requirements_is_not_a_complete_declaration() {
        let body = "Name: myapp\nRequires-Dist: urllib3 (==1.26.0)\n";

        let pre_2_2 = format!("Metadata-Version: 2.1\n{body}");
        assert!(
            matches!(
                classify_requires_dist(&pre_2_2, PypiContainer::Sdist),
                PypiDeclaration::NotCanonical(_)
            ),
            "below 2.2 every field reads as `Dynamic`, present ones included"
        );
        assert_eq!(
            extract_payload(&sdist_with_pkg_info(&pre_2_2), &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile,
            "`Declared` here claims the distribution's dependencies from a document that \
             guarantees nothing about them"
        );

        // The same requirement at 2.2, where PEP 643 put a guarantee
        // behind a field absent from `Dynamic`: read, and complete.
        let at_2_2 = format!("Metadata-Version: 2.2\n{body}");
        let extraction = extract_payload(&sdist_with_pkg_info(&at_2_2), &proxied_metadata());
        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@1.26.0"]);
    }

    /// A **wheel** at the same metadata version is untouched by the rule
    /// above: PEP 643 permits `Dynamic` only in a source distribution,
    /// so there is no later document for a wheel's answer to move to and
    /// its METADATA stands as written. Without this the fail-closed arm
    /// would swallow every wheel built before metadata 2.2.
    #[test]
    fn a_pre_2_2_wheel_that_declares_requirements_is_still_complete() {
        let extraction = extract_payload(
            &wheel_with_metadata(
                "Metadata-Version: 2.1\nName: myapp\nRequires-Dist: urllib3 (==1.26.0)\n",
            ),
            &proxied_metadata(),
        );

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@1.26.0"]);
    }

    /// A corrupt wheel ZIP degrades to a subject-only BOM carrying
    /// `UnusableLockfile` — the gating arm — and does **not** return
    /// `Err`: a publisher-controlled byte sequence must not abort a scan.
    #[test]
    fn a_corrupt_wheel_zip_is_subject_only_and_unusable_not_err() {
        // The zip magic, and then nothing a zip reader can use.
        let mut corrupt = b"PK\x03\x04".to_vec();
        corrupt.extend_from_slice(&[0xFF; 64]);

        let extraction = extract_payload(&corrupt, &proxied_metadata());
        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        let sbom = extraction.sbom.expect("subject-only, never absent");
        assert!(sbom.components.is_empty());
        assert!(sbom.subject.is_some());
    }

    /// Bytes that are neither container are reported honestly, and
    /// gate — hort expected a distribution and did not get one.
    #[test]
    fn a_payload_that_is_not_a_distribution_gates() {
        assert_eq!(
            extract_payload(
                b"Metadata-Version: 2.3\nRequires-Dist: x\n",
                &proxied_metadata()
            )
            .resolution,
            SbomResolution::UnusableLockfile,
            "a bare METADATA body is not a distribution container"
        );
    }

    /// A wheel that verified but carries no `*.dist-info/METADATA`
    /// member has no declaration to read.
    #[test]
    fn a_wheel_with_no_metadata_member_gates() {
        let wheel = build_wheel_zip(&[("myapp/__init__.py", b"" as &[u8])]);
        assert_eq!(
            extract_payload(&wheel, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A declaration whose every line is unparseable was read and cannot
    /// be used — which is the gating arm, not an empty declaration. The
    /// opposite would report "this distribution declares nothing" about
    /// one that declares something in a syntax this reader cannot admit.
    #[test]
    fn a_declaration_no_line_of_which_parses_gates() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nRequires-Dist: ; python_version >= '3.8'\n",
        );
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        assert!(extraction.sbom.expect("subject-only").components.is_empty());
    }

    /// **One readable requirement line must not mask an unreadable one
    /// beside it.** The readable remainder is a shorter list, and a
    /// shorter list carrying `Declared` says "these are the
    /// distribution's dependencies" about a declaration this reader only
    /// partly read — the line that fell out is as likely to be the one
    /// an advisory matches as any other, and an SBOM-only policy books
    /// the result as a clean scan.
    ///
    /// A fixture whose lines *all* fail proves nothing about this: that
    /// case was already gating. The mixed one is what crosses the
    /// boundary.
    #[test]
    fn one_unparseable_requirement_beside_a_parseable_one_gates() {
        // `vulnerable (>=1` never closes its specifier, so the PEP 508
        // reader cannot parse it; `safe (==1.0)` parses.
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\n\
             Requires-Dist: safe (==1.0)\n\
             Requires-Dist: vulnerable (>=1\n",
        );
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(
            extraction.resolution,
            SbomResolution::UnusableLockfile,
            "a partial reading of the declaration is an unread one"
        );
        assert!(
            extraction
                .sbom
                .expect("the subject-only shape")
                .components
                .is_empty(),
            "no component may be claimed from a declaration that was not read in full"
        );
    }

    /// And the count the verdict rests on is **carried** by the reader
    /// that knows it, not inferred by the caller from a length
    /// difference: the first rule that drops a *readable* line would
    /// make that subtraction gate every distribution carrying one.
    #[test]
    fn the_component_builder_reports_the_lines_it_could_not_parse() {
        let read = pypi_components_from_requirements(
            &["safe (==1.0)", "vulnerable (>=1", "also-safe"],
            &[],
        );

        assert_eq!(read.unparseable, 1);
        assert_eq!(
            read.components
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            vec!["safe", "also-safe"]
        );
        assert_eq!(
            pypi_components_from_requirements(&["safe (==1.0)"], &[]).unparseable,
            0,
            "an all-readable declaration reports nothing unread"
        );
    }

    /// The metadata document must be UTF-8 (PEP 566 §3); bytes that are
    /// not are an unread declaration rather than a silent empty one.
    #[test]
    fn a_metadata_member_that_is_not_utf8_gates() {
        let wheel = build_wheel_zip(&[("myapp-1.0.0.dist-info/METADATA", &[0xFF, 0xFE, 0xFD][..])]);
        assert_eq!(
            extract_payload(&wheel, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// **The hosted path loses nothing.** A direct upload's declaration
    /// is recorded under `pkg_info` by the publish handler, and where
    /// the payload yields no declaration that record is still read — so
    /// moving PyPI onto the payload does not take the hosted BOM away.
    #[test]
    fn the_recorded_upload_harvest_still_yields_the_same_list() {
        let harvest = serde_json::json!({
            "pkg_info": {
                "requires_dist": ["requests (==2.31.0)", "click (>=8.0)"],
            },
        });
        // A payload with no declaration in it at all.
        let extraction = extract_payload(b"not a distribution", &harvest);

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(
            purls(&extraction),
            vec!["pkg:pypi/requests@2.31.0", "pkg:pypi/click"],
            "the same list the metadata-only path produced"
        );
        // And identical to what `extract_sbom` makes of the same record,
        // because both go through one component builder.
        let metadata_path = PyPiFormatHandler
            .extract_sbom(
                &sbom_coords("myapp", "1.0.0"),
                &harvest,
                PayloadAccess::Bytes(b""),
            )
            .expect("Ok")
            .expect("Some");
        assert_eq!(
            metadata_path
                .components
                .iter()
                .map(|c| c.purl.as_str())
                .collect::<Vec<_>>(),
            purls(&extraction)
        );
    }

    /// **Where both exist, the bytes win** (ADR 0006's reasoning: the
    /// bytes are verified, the harvest is an assertion about them).
    #[test]
    fn the_artifacts_own_bytes_outrank_the_recorded_harvest() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\nRequires-Dist: urllib3 (==2.0.7)\n",
        );
        let harvest = serde_json::json!({
            "pkg_info": { "requires_dist": ["attrs (==1.0)"] },
        });
        let extraction = extract_payload(&wheel, &harvest);

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@2.0.7"]);
    }

    /// An empty or absent record is not a rescue: it says no more than
    /// the unreadable archive did, so the gating absence stands.
    #[test]
    fn an_empty_recorded_harvest_does_not_rescue_an_unread_declaration() {
        let harvest = serde_json::json!({ "pkg_info": { "requires_dist": [] } });
        assert_eq!(
            extract_payload(b"not a distribution", &harvest).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A bytes payload over the archive cap is refused rather than
    /// parsed. Paired with the streamed test below, which is the one
    /// that shows the read is bounded.
    #[test]
    fn a_bytes_payload_over_the_archive_cap_is_refused() {
        let oversized = vec![0x50u8; PYPI_DIST_MAX_BYTES + 1];
        assert_eq!(
            extract_payload(&oversized, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A reader that can serve far more than the cap and counts what it
    /// was actually asked for.
    struct CountingZeros {
        remaining: usize,
        served: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Read for CountingZeros {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.remaining);
            buf[..n].fill(0);
            self.remaining -= n;
            self.served
                .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            Ok(n)
        }
    }

    /// **A streamed distribution above the archive cap is refused
    /// without an unbounded read.** This is the acceptance the 1 MiB
    /// METADATA-member cap does not satisfy: the member cap bounds what
    /// comes out of the archive, and on the `ReadStream` the scan
    /// orchestrator supplies it would be applied *after* reading the
    /// whole stream. The served count is the evidence — an unbounded
    /// read would have taken every byte on offer.
    #[test]
    fn a_streamed_distribution_over_the_cap_is_refused_without_an_unbounded_read() {
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let on_offer = PYPI_DIST_MAX_BYTES * 4;
        let reader = CountingZeros {
            remaining: on_offer,
            served: std::sync::Arc::clone(&served),
        };

        let extraction = PyPiFormatHandler
            .extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                &proxied_metadata(),
                PayloadAccess::ReadStream(Box::new(reader)),
            )
            .expect("over-cap is a soft degradation, never an Err");

        assert_eq!(extraction.resolution, SbomResolution::UnusableLockfile);
        let taken = served.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            taken <= PYPI_DIST_MAX_BYTES + 1,
            "the read must stop one byte past the cap, took {taken} of {on_offer}"
        );
    }

    /// The streaming variant the scan orchestrator actually hands over
    /// (ADR 0026) reaches the same declaration as the buffered one.
    #[test]
    fn the_streaming_payload_variant_reads_the_same_declaration() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\nRequires-Dist: requests (==2.31.0)\n",
        );
        let extraction = PyPiFormatHandler
            .extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                &proxied_metadata(),
                PayloadAccess::ReadStream(Box::new(Cursor::new(wheel.clone()))),
            )
            .expect("Ok");

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/requests@2.31.0"]);
    }

    /// The seekable variant exists so a wheel's tail-indexed member
    /// table can be walked without holding the archive, and its contract
    /// says a handler handed it must not read the payload whole. The
    /// served count is what shows this one does not: a wheel padded well
    /// past its own metadata is read for the central directory and the
    /// one member, not end to end.
    #[test]
    fn the_seekable_payload_variant_does_not_read_the_wheel_whole() {
        let mut files: Vec<(String, Vec<u8>)> = vec![(
            "myapp-1.0.0.dist-info/METADATA".to_string(),
            b"Metadata-Version: 2.3\nName: myapp\nRequires-Dist: requests (==2.31.0)\n".to_vec(),
        )];
        // Padding the deflate stream cannot shrink, so the archive on
        // the wire really is large — a patterned filler compresses to
        // nothing and the fixture would not test what it claims.
        let mut lcg: u64 = 0x2545_F491_4F6C_DD1D;
        for i in 0..8 {
            let body: Vec<u8> = (0..256 * 1024)
                .map(|_| {
                    lcg = lcg
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    (lcg >> 33) as u8
                })
                .collect();
            files.push((format!("myapp/data{i}.bin"), body));
        }
        let borrowed: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let wheel = build_wheel_zip(&borrowed);
        let wheel_len = wheel.len();
        assert!(
            wheel_len > 1024 * 1024,
            "the fixture must be large: {wheel_len}"
        );

        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let extraction = PyPiFormatHandler
            .extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                &proxied_metadata(),
                PayloadAccess::ReadSeek(Box::new(CountingSeekable {
                    inner: Cursor::new(wheel.clone()),
                    served: std::sync::Arc::clone(&served),
                })),
            )
            .expect("Ok");

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/requests@2.31.0"]);
        let taken = served.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            taken < wheel_len,
            "a seekable wheel must not be read whole: took {taken} of {wheel_len}"
        );
    }

    /// A seekable reader that counts the bytes it serves.
    struct CountingSeekable {
        inner: Cursor<Vec<u8>>,
        served: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Read for CountingSeekable {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.served
                .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            Ok(n)
        }
    }

    impl Seek for CountingSeekable {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// A seekable reader whose read or whose rewind fails — the two ways
    /// the container sniff's own I/O arms are reachable. With
    /// `fail_read` clear it serves a wheel's magic and then refuses to
    /// rewind, which is the arm that matters most: a payload the sniff
    /// cannot put back is one the walk after it would read from the
    /// wrong offset.
    struct FailingSeekable {
        fail_read: bool,
    }

    impl Read for FailingSeekable {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_read {
                return Err(std::io::Error::other("seekable payload read failed"));
            }
            let magic = b"PK\x03\x04";
            let n = buf.len().min(magic.len());
            buf[..n].copy_from_slice(&magic[..n]);
            Ok(n)
        }
    }

    impl Seek for FailingSeekable {
        fn seek(&mut self, _pos: std::io::SeekFrom) -> std::io::Result<u64> {
            Err(std::io::Error::other("seekable payload rewind failed"))
        }
    }

    /// The seekable arm's refusals are the buffered arm's, reached by a
    /// different route: a reader that errors, one too short to sniff, and
    /// a zip the walk cannot open all degrade softly and gate.
    #[test]
    fn the_seekable_arm_refuses_the_same_shapes_the_buffered_arm_does() {
        fn seekable(
            payload: Box<dyn hort_domain::types::sbom::SeekableRead + Send>,
        ) -> SbomResolution {
            PyPiFormatHandler
                .extract_sbom_from_payload(
                    &sbom_coords("myapp", "1.0.0"),
                    &proxied_metadata(),
                    PayloadAccess::ReadSeek(payload),
                )
                .expect("a soft degradation, never an Err")
                .resolution
        }

        // A read error while sniffing the container.
        assert_eq!(
            seekable(Box::new(FailingSeekable { fail_read: true })),
            SbomResolution::UnusableLockfile
        );
        // A payload the sniff cannot rewind: the walk after it would
        // start at the wrong offset, so the refusal is the answer.
        assert_eq!(
            seekable(Box::new(FailingSeekable { fail_read: false })),
            SbomResolution::UnusableLockfile
        );
        // Fewer bytes than a magic number — the short-read arm.
        assert_eq!(
            seekable(Box::new(Cursor::new(b"PK".to_vec()))),
            SbomResolution::UnusableLockfile
        );
        // Zip magic the walk cannot open.
        let mut corrupt = b"PK\x03\x04".to_vec();
        corrupt.extend_from_slice(&[0xFF; 64]);
        assert_eq!(
            seekable(Box::new(Cursor::new(corrupt))),
            SbomResolution::UnusableLockfile
        );
    }

    /// Seeking buys nothing on a gzip, which is decoded front-to-back, so
    /// the seekable arm reads an sdist under the archive cap exactly as
    /// the stream arm does — and reaches the same declaration.
    #[test]
    fn a_seekable_sdist_is_read_under_the_cap_and_reaches_its_declaration() {
        let sdist = sdist_with_pkg_info(
            "Metadata-Version: 2.2\nName: myapp\nRequires-Dist: urllib3 (==1.26.0)\n",
        );
        let extraction = PyPiFormatHandler
            .extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                &proxied_metadata(),
                PayloadAccess::ReadSeek(Box::new(Cursor::new(sdist))),
            )
            .expect("Ok");

        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@1.26.0"]);
    }

    /// An sdist whose archive carries no `PKG-INFO` at all has no
    /// declaration to read, so it gates rather than reading as an empty
    /// declaration — and it reaches that answer by **completing** the
    /// walk, not by tripping a bound.
    ///
    /// The filler is why: `read_tar_gz_entry`'s output cap is derived
    /// from the compressed size, and on a near-empty archive tar's zero
    /// padding compresses far better than the ratio limit allows, so the
    /// cap lands below the padded size and the scan aborts. A fixture
    /// that small would assert the same verdict for the wrong reason.
    #[test]
    fn an_sdist_with_no_pkg_info_member_gates() {
        let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
        let filler: Vec<u8> = (0..64 * 1024)
            .map(|_| {
                lcg = lcg
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (lcg >> 33) as u8
            })
            .collect();
        let sdist = build_tar_gz_bytes(&[
            ("myapp-1.0.0/setup.py", b"# nothing" as &[u8]),
            ("myapp-1.0.0/data.bin", filler.as_slice()),
        ]);

        // The premise: the walk completes and simply finds no PKG-INFO.
        assert!(
            matches!(locate_sdist_pkg_info(&sdist), Ok(None)),
            "the fixture must reach the no-such-member answer, not a bounds trip"
        );
        assert_eq!(
            extract_payload(&sdist, &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A continuation line belongs to the field it continues, never to a
    /// field of its own — so a `Description` that wraps onto a line
    /// reading `Dynamic: Requires-Dist` is a wrapped description, not a
    /// PEP 643 marker. The declaration around it is still read.
    #[test]
    fn a_continuation_line_belongs_to_the_field_it_continues() {
        let wheel = wheel_with_metadata(concat!(
            "Metadata-Version: 2.3\n",
            "Name: myapp\n",
            "Description: a summary that wraps\n",
            "  Dynamic: Requires-Dist\n",
            "Requires-Dist: urllib3 (==1.26.0)\n",
        ));
        let extraction = extract_payload(&wheel, &proxied_metadata());

        assert_eq!(
            extraction.resolution,
            SbomResolution::Declared,
            "a wrapped line is not a `Dynamic` field"
        );
        assert_eq!(purls(&extraction), vec!["pkg:pypi/urllib3@1.26.0"]);
    }

    // ----- RFC 5322 folding ------------------------------------------------
    //
    // Core Metadata is an RFC 5322 header block, so a value may be folded
    // onto a continuation line. Both readers below used to classify per
    // *physical* line, which dropped the continuation: a folded `Dynamic`
    // read as "nothing is dynamic" (a static empty declaration over a
    // distribution that withheld its requirement list) and a folded
    // `Requires-Dist` lost the rest of the requirement with no error.

    /// **The fail-open, as the disposition that carries it.** A metadata
    /// 2.2 sdist whose `Dynamic:` value is folded onto a continuation
    /// line marks `Requires-Dist` dynamic — `email.parser` with
    /// `compat32`, the parser the Core Metadata specification names,
    /// unfolds it to `Requires-Dist`. Read per physical line it was a
    /// static empty declaration, which becomes `NoLockfile` and a
    /// subject-only BOM an SBOM-only policy's backend answers
    /// `Analysed([])` over: a clean scan recorded over a distribution
    /// that explicitly said its requirement list is not canonical.
    ///
    /// The resolution — not the handler's `Option<Sbom>` — is what the
    /// scan orchestrator spends, so the resolution is what is asserted
    /// here. `UnusableLockfile` holds the artifact with no verdict;
    /// `NoLockfile` completes the run as not-applicable and releases on
    /// it. That the two dispose differently is pinned where the
    /// disposition is made, in `hort-app`'s `scan_orchestration_tests`
    /// (`a_subject_only_bom_from_an_unread_declaration_does_not_authorize_release`
    /// against `a_declared_empty_declaration_still_completes`); what is
    /// pinned here is which of the two this document lands on.
    #[test]
    fn a_folded_dynamic_marker_is_read_and_the_declaration_gates() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Version: 1.0.0\n",
            "Dynamic:\n",
            " Requires-Dist\n",
        );
        assert!(
            matches!(
                classify_requires_dist(body, PypiContainer::Sdist),
                PypiDeclaration::NotCanonical(_)
            ),
            "a folded `Dynamic` value is still a `Dynamic` declaration"
        );

        let extraction = extract_payload(&sdist_with_pkg_info(body), &proxied_metadata());
        assert_eq!(
            extraction.resolution,
            SbomResolution::UnusableLockfile,
            "a withheld declaration is unread, not empty — `NoLockfile` is the non-gating arm \
             and would have released this artifact"
        );
        assert!(
            extraction
                .sbom
                .expect("the subject-only shape")
                .components
                .is_empty(),
            "nothing was declared readable, so no component may be claimed"
        );
    }

    /// RFC 5322 §2.2.3 admits SP **or** HTAB as the fold's leading
    /// whitespace, and a producer that indents with a tab is making the
    /// same declaration.
    #[test]
    fn a_tab_folded_dynamic_marker_is_read_the_same_way() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Dynamic:\n",
            "\tRequires-Dist\n",
        );
        assert!(matches!(
            classify_requires_dist(body, PypiContainer::Sdist),
            PypiDeclaration::NotCanonical(_)
        ));
        assert_eq!(
            extract_payload(&sdist_with_pkg_info(body), &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// A folded `Requires-Dist` is read whole by the declaration
    /// reader, so the BOM carries the requirement the document states
    /// rather than the truncated head of it.
    #[test]
    fn a_folded_requires_dist_value_is_read_whole_by_the_declaration_reader() {
        let body = concat!(
            "Metadata-Version: 2.3\n",
            "Name: myapp\n",
            "Requires-Dist: requests\n",
            " (==2.31.0)\n",
        );
        assert_eq!(
            classify_requires_dist(body, PypiContainer::Wheel),
            PypiDeclaration::Stated(vec!["requests (==2.31.0)".to_string()])
        );
        assert_eq!(
            purls(&extract_payload(
                &wheel_with_metadata(body),
                &proxied_metadata()
            )),
            vec!["pkg:pypi/requests@2.31.0"],
            "read per physical line this was `requests` with no version"
        );
    }

    /// And read whole by the cascade reader, which is the half that lost
    /// a dependency in silence: nothing was withheld and nothing errored,
    /// the requirement simply was not in the list advisory matching sees.
    ///
    /// The extras marker on the continuation is the point of the second
    /// case: `is_extras_gated_requirement` runs on the **unfolded**
    /// value, so a line whose `; extra == 'test'` arrived on a
    /// continuation is filtered exactly as an inline one is. Per physical
    /// line the marker was invisible and the dev-only dependency entered
    /// the prefetch cascade as a runtime one.
    #[test]
    fn a_folded_requires_dist_value_is_read_whole_by_the_cascade_reader() {
        let specs = parse_wheel_metadata_into_specs(
            concat!(
                "Metadata-Version: 2.3\n",
                "Name: myapp\n",
                "Requires-Dist: requests\n",
                " (==2.31.0)\n",
            )
            .as_bytes(),
        )
        .expect("specs");
        assert_eq!(
            specs
                .iter()
                .map(|s| (s.name.as_str(), s.range.as_str()))
                .collect::<Vec<_>>(),
            vec![("requests", "==2.31.0")]
        );

        let gated = parse_wheel_metadata_into_specs(
            concat!(
                "Metadata-Version: 2.3\n",
                "Name: myapp\n",
                "Requires-Dist: pytest (==7.0.0)\n",
                " ; extra == 'test'\n",
            )
            .as_bytes(),
        )
        .expect("specs");
        assert!(
            gated.is_empty(),
            "the extras filter reads the unfolded value: {gated:?}"
        );
    }

    /// The two readers diverge on an extras-gated requirement **on
    /// purpose**, and that divergence has to survive unfolding in both
    /// directions. The cascade reader drops one (above); the declaration
    /// reader keeps it, because in the BOM it is one advisory lookup over
    /// a component whose artifact `payload_contains_components() == false`
    /// already denies authority over, while in the cascade it is a
    /// dev/test download fan-out that inflates the closure 10-100x.
    ///
    /// Unfolding hands both readers the same whole value, so this is the
    /// half that goes wrong by making the extras filter the *unfolder's*
    /// business rather than each reader's: a filter applied during
    /// reassembly would silently take the requirement out of the BOM too,
    /// and nothing else in this file would notice.
    #[test]
    fn a_folded_extras_gated_requirement_is_still_kept_in_the_bom() {
        let body = concat!(
            "Metadata-Version: 2.3\n",
            "Name: myapp\n",
            "Requires-Dist: requests (==2.31.0)\n",
            "Requires-Dist: pytest (==7.0.0)\n",
            " ; extra == 'test'\n",
        );
        assert_eq!(
            purls(&extract_payload(
                &wheel_with_metadata(body),
                &proxied_metadata()
            )),
            vec!["pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@7.0.0"],
            "the BOM keeps an extras-gated requirement whether or not it was folded"
        );
        let specs = parse_wheel_metadata_into_specs(body.as_bytes()).expect("specs");
        assert_eq!(
            specs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["requests"],
            "and the cascade still drops it, read whole"
        );
    }

    /// Two or more continuation lines are one value. RFC 5322 unfolding
    /// removes every line break that precedes whitespace, not just the
    /// first.
    #[test]
    fn a_multi_line_continuation_is_read_whole_by_both_readers() {
        let body = concat!(
            "Metadata-Version: 2.3\n",
            "Name: myapp\n",
            "Requires-Dist: requests\n",
            " (>=2.25,\n",
            " <3)\n",
        );
        assert_eq!(
            classify_requires_dist(body, PypiContainer::Wheel),
            PypiDeclaration::Stated(vec!["requests (>=2.25, <3)".to_string()])
        );
        let specs = parse_wheel_metadata_into_specs(body.as_bytes()).expect("specs");
        assert_eq!(
            specs
                .iter()
                .map(|s| (s.name.as_str(), s.range.as_str()))
                .collect::<Vec<_>>(),
            vec![("requests", ">=2.25, <3")]
        );
    }

    /// **The regression unfolding could introduce.** The header block
    /// ends at the first blank line and the long description follows,
    /// where indented prose is entirely ordinary. Neither half of the
    /// description may reach the declaration: an indented line must not
    /// become a continuation of the last header, and an un-indented one
    /// must not become a header. Both would replace a fail-open with a
    /// corrupted component list assembled out of publisher-controlled
    /// prose, which is the worse of the two failures: the first holds an
    /// artifact that should have been held, the second puts components
    /// in a BOM that the distribution never declared.
    ///
    /// The fixture carries both shapes — a description opening with a
    /// line that reads exactly like a PEP 643 marker, then indented
    /// continuation prose under it — so the test is red for a blank line
    /// that is skipped *and* for one that is merely not special-cased.
    #[test]
    fn an_indented_description_line_is_not_a_continuation_of_the_last_header() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Requires-Dist: urllib3 (==1.26.0)\n",
            "\n",
            "Dynamic: Requires-Dist\n",
            "  continued prose under it\n",
            "  Requires-Dist: evil (==9.9)\n",
            "    indented example code\n",
        );
        assert_eq!(
            classify_requires_dist(body, PypiContainer::Sdist),
            PypiDeclaration::Stated(vec!["urllib3 (==1.26.0)".to_string()]),
            "the description is not part of the header block"
        );
        let specs = parse_wheel_metadata_into_specs(body.as_bytes()).expect("specs");
        assert_eq!(
            specs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["urllib3"]
        );
    }

    /// A fold that splits the field name reassembles into text no field
    /// is called, and `packaging` rejects such a document outright. This
    /// reader cannot tell whether it meant `Requires-Dist`, so it
    /// reports the declaration **unreadable** — reaching for the empty
    /// arm here would reproduce the fail-open through a different door.
    #[test]
    fn a_dynamic_folded_into_a_name_no_field_has_is_unreadable_not_empty() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Dynamic:\n",
            " Requires\n",
            " -Dist\n",
        );
        assert!(
            matches!(
                classify_requires_dist(body, PypiContainer::Sdist),
                PypiDeclaration::NotCanonical(_)
            ),
            "an illegible reassembly of `Dynamic` is not a statement that nothing is dynamic"
        );
        assert_eq!(
            extract_payload(&sdist_with_pkg_info(body), &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// `Dynamic` naming some *other* field is a legible declaration that
    /// says nothing about `Requires-Dist`, folded or not — so the
    /// refusal above must not fire on it. Without this the fail-closed
    /// arm would hold every sdist that marks an unrelated field dynamic.
    #[test]
    fn a_folded_dynamic_naming_another_field_does_not_gate() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Dynamic:\n",
            " Provides-Extra\n",
            "Requires-Dist: urllib3 (==1.26.0)\n",
        );
        assert_eq!(
            classify_requires_dist(body, PypiContainer::Sdist),
            PypiDeclaration::Stated(vec!["urllib3 (==1.26.0)".to_string()])
        );
    }

    /// A `Requires-Dist` whose continuation carries nothing is a
    /// requirement this reader cannot recover, not one the distribution
    /// declined to state. The empty arm is for a document that says
    /// there are none.
    #[test]
    fn a_requires_dist_folded_onto_an_empty_continuation_is_unreadable_not_empty() {
        let body = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Requires-Dist:\n",
            "  \n",
        );
        assert!(matches!(
            classify_requires_dist(body, PypiContainer::Sdist),
            PypiDeclaration::NotCanonical(_)
        ));
        assert_eq!(
            extract_payload(&sdist_with_pkg_info(body), &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
    }

    /// **And the unfolded shape of the same unreadable state takes the
    /// same verdict.** `Requires-Dist:` with no value on its own line is
    /// a field that is present and states no requirement — Core
    /// Metadata requires every entry to name a project, so it is a
    /// statement that did not come out and not a statement that there is
    /// no dependency. It used to fall through the value-is-empty guard
    /// and be skipped in silence, reaching `Stated([])` and
    /// `NoLockfile`: the same document the folded case held, released on
    /// the strength of having happened not to wrap.
    #[test]
    fn a_requires_dist_with_no_value_is_unreadable_folded_or_not() {
        let unfolded = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Requires-Dist:\n",
        );
        let folded = concat!(
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
            "Requires-Dist:\n",
            "  \n",
        );

        for (shape, body) in [("unfolded", unfolded), ("folded", folded)] {
            assert!(
                matches!(
                    classify_requires_dist(body, PypiContainer::Sdist),
                    PypiDeclaration::NotCanonical(_)
                ),
                "the {shape} empty field is unreadable, not an empty declaration"
            );
            assert_eq!(
                extract_payload(&sdist_with_pkg_info(body), &proxied_metadata()).resolution,
                SbomResolution::UnusableLockfile,
                "the {shape} empty field must gate"
            );
        }

        // Nor does a readable line beside it make the document whole:
        // the unreadable field is a requirement that is still missing.
        assert!(matches!(
            classify_requires_dist(
                concat!(
                    "Metadata-Version: 2.3\n",
                    "Name: myapp\n",
                    "Requires-Dist: safe (==1.0)\n",
                    "Requires-Dist:\n",
                ),
                PypiContainer::Wheel
            ),
            PypiDeclaration::NotCanonical(_)
        ));
    }

    /// **Field names are case-insensitive (RFC 5322 §3.6.8), and both
    /// readers of the document have to agree about it.** The
    /// release-authority reader matched the lowercased name; the
    /// prefetch-cascade reader compared a literal `Requires-Dist:`
    /// prefix — so a wheel spelling the field `requires-dist:` declared
    /// a dependency to the BOM and declared nothing to the cascade. The
    /// same verified bytes, two contradictory statements about what the
    /// distribution depends on, and a package the cascade never warmed.
    #[test]
    fn a_lowercased_requires_dist_yields_the_same_dependency_set_to_both_readers() {
        let body = concat!(
            "metadata-version: 2.3\n",
            "name: myapp\n",
            "requires-dist: vulnerable (==1.0)\n",
        );

        // The release-authority reader (`classify_requires_dist`, via
        // the payload SBOM path).
        let extraction = extract_payload(&wheel_with_metadata(body), &proxied_metadata());
        assert_eq!(extraction.resolution, SbomResolution::Declared);
        assert_eq!(purls(&extraction), vec!["pkg:pypi/vulnerable@1.0"]);

        // The prefetch-cascade reader
        // (`parse_wheel_metadata_into_specs`).
        let specs = parse_wheel_metadata_into_specs(body.as_bytes()).expect("specs");
        assert_eq!(
            specs
                .iter()
                .map(|s| (s.name.as_str(), s.range.as_str()))
                .collect::<Vec<_>>(),
            vec![("vulnerable", "==1.0")],
            "the cascade read nothing out of this wheel while the BOM declared a dependency"
        );

        // And the canonical spelling is unchanged for both.
        let canonical = concat!(
            "Metadata-Version: 2.3\n",
            "Name: myapp\n",
            "Requires-Dist: vulnerable (==1.0)\n",
        );
        assert_eq!(
            purls(&extract_payload(
                &wheel_with_metadata(canonical),
                &proxied_metadata()
            )),
            vec!["pkg:pypi/vulnerable@1.0"]
        );
        assert_eq!(
            parse_wheel_metadata_into_specs(canonical.as_bytes())
                .expect("specs")
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            vec!["vulnerable"]
        );
    }

    /// A header block whose **first** line is a continuation leaves text
    /// belonging to no field, and guessing which field it continues is
    /// the guess that decides whether a declaration was withheld. No
    /// conforming document has that shape (PEP 566 §3 puts
    /// `Metadata-Version` first), so both readers refuse it: the
    /// declaration reader as unreadable, the cascade reader as the
    /// unparseable manifest its port contract puts on `Validation`.
    #[test]
    fn a_header_block_opening_with_a_continuation_is_refused_by_both_readers() {
        let body = concat!(
            " Requires-Dist\n",
            "Metadata-Version: 2.2\n",
            "Name: myapp\n",
        );
        assert!(matches!(
            classify_requires_dist(body, PypiContainer::Sdist),
            PypiDeclaration::NotCanonical(_)
        ));
        assert_eq!(
            extract_payload(&sdist_with_pkg_info(body), &proxied_metadata()).resolution,
            SbomResolution::UnusableLockfile
        );
        assert!(matches!(
            parse_wheel_metadata_into_specs(body.as_bytes()),
            Err(DomainError::Validation(_))
        ));
    }

    /// The unfolder's own contract, stated where it is cheap to read:
    /// one entry per field, continuations joined on with their
    /// whitespace and the line break removed (RFC 5322 §2.2.3), the
    /// block ended by the first blank line, and a leading continuation
    /// refused.
    #[test]
    fn unfold_rfc5322_block_joins_continuations_and_stops_at_the_blank_line() {
        let headers = unfold_rfc5322_block(concat!(
            "Name: myapp\n",
            "Requires-Dist: requests\n",
            " (==2.31.0)\n",
            "\tand more\n",
            "\n",
            " an indented description line\n",
        ))
        .expect("a readable block");

        let lines: Vec<(&str, bool)> = headers
            .iter()
            .map(|h| (h.line.as_ref(), h.folded))
            .collect();
        assert_eq!(
            lines,
            vec![
                ("Name: myapp", false),
                ("Requires-Dist: requests (==2.31.0)\tand more", true),
            ],
            "the description below the blank line is not part of the block"
        );

        assert!(unfold_rfc5322_block(" continues nothing\nName: myapp\n").is_err());
        assert!(unfold_rfc5322_block("").expect("an empty block").is_empty());
    }

    /// PEP 643's `Dynamic` admits exactly one Core Metadata field name,
    /// which is a token of letters, digits and hyphens — so it cannot
    /// span a fold's whitespace, and cannot be empty.
    #[test]
    fn a_core_metadata_field_name_is_a_single_token() {
        assert!(is_core_metadata_field_name("Requires-Dist"));
        assert!(is_core_metadata_field_name("requires-dist"));
        assert!(!is_core_metadata_field_name(""));
        assert!(!is_core_metadata_field_name("Requires -Dist"));
        assert!(!is_core_metadata_field_name(
            "Requires-Dist, Provides-Extra"
        ));
    }

    /// An `extra ==`-gated requirement stays **in the BOM**, which is
    /// deliberately not what the prefetch cascade does with one. There
    /// the output is a download fan-out a dev/test closure inflates
    /// 10–100×; here it is one advisory lookup over a component
    /// `payload_contains_components() == false` already denies authority
    /// over the artifact.
    #[test]
    fn an_extras_gated_requirement_is_kept_in_the_bom() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\n\
             Requires-Dist: requests (==2.31.0)\n\
             Requires-Dist: pytest (==7.0.0); extra == 'test'\n",
        );
        let extraction = extract_payload(&wheel, &proxied_metadata());
        assert_eq!(
            purls(&extraction),
            vec!["pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@7.0.0"]
        );

        // The cascade's reader over the same bytes drops it.
        let specs = parse_wheel_metadata_into_specs(
            b"Metadata-Version: 2.3\nName: myapp\n\
              Requires-Dist: requests (==2.31.0)\n\
              Requires-Dist: pytest (==7.0.0); extra == 'test'\n",
        )
        .expect("specs");
        assert_eq!(
            specs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["requests"],
            "the two readers differ on extras on purpose"
        );
    }

    /// Only the sdist's **own** root `PKG-INFO` is its declaration. A
    /// packaged project may ship another distribution's metadata as test
    /// data or a vendored tree, and reading that would put another
    /// package's dependencies in this artifact's BOM.
    #[test]
    fn only_the_sdists_root_pkg_info_is_its_declaration() {
        assert!(is_sdist_pkg_info_path("myapp-1.0.0/PKG-INFO"));
        assert!(is_sdist_pkg_info_path("./myapp-1.0.0/PKG-INFO"));
        assert!(is_sdist_pkg_info_path("PKG-INFO"));
        assert!(!is_sdist_pkg_info_path("myapp-1.0.0/tests/data/PKG-INFO"));
        assert!(!is_sdist_pkg_info_path("myapp-1.0.0/vendor/other/PKG-INFO"));
        assert!(!is_sdist_pkg_info_path("myapp-1.0.0/NOT-PKG-INFO"));
        assert!(!is_sdist_pkg_info_path("PKG-INFO.txt"));

        // And end to end: a nested copy is not read as the declaration.
        let sdist = build_tar_gz_bytes(&[
            (
                "myapp-1.0.0/tests/data/PKG-INFO",
                b"Metadata-Version: 2.3\nRequires-Dist: smuggled (==9.9)\n" as &[u8],
            ),
            (
                "myapp-1.0.0/PKG-INFO",
                b"Metadata-Version: 2.3\nName: myapp\nRequires-Dist: urllib3 (==1.26.0)\n"
                    as &[u8],
            ),
        ]);
        assert_eq!(
            purls(&extract_payload(&sdist, &proxied_metadata())),
            vec!["pkg:pypi/urllib3@1.26.0"]
        );
    }

    /// `Metadata-Version` is compared numerically, not lexically: 2.10
    /// is above the 2.2 threshold, and a bare major is read rather than
    /// discarded.
    #[test]
    fn metadata_version_is_compared_numerically() {
        assert_eq!(parse_metadata_version("2.2"), Some((2, 2)));
        assert_eq!(parse_metadata_version("2.10"), Some((2, 10)));
        assert_eq!(parse_metadata_version(" 2.1 "), Some((2, 1)));
        assert_eq!(parse_metadata_version("3"), Some((3, 0)));
        assert_eq!(parse_metadata_version("2.2.1"), Some((2, 2)));
        assert_eq!(parse_metadata_version("unversioned"), None);
        assert!(Some((2, 10)) > Some((2, 2)));

        // 2.10 is above the threshold, so an absent field is a statement.
        let sdist = sdist_with_pkg_info("Metadata-Version: 2.10\nName: myapp\n");
        assert_eq!(
            extract_payload(&sdist, &proxied_metadata()).resolution,
            SbomResolution::NoLockfile
        );
    }

    /// A folded continuation line is not a header, so a `Dynamic` value
    /// wrapped onto a continuation of some other field cannot be read as
    /// a field of its own.
    #[test]
    fn a_folded_continuation_line_is_not_a_header() {
        assert!(rfc5322_header("Requires-Dist: requests").is_some());
        assert!(rfc5322_header("  continued: value").is_none());
        assert!(rfc5322_header("no colon here").is_none());
        assert!(rfc5322_header(": empty name").is_none());
    }

    /// The declaration reader keeps the three outcomes apart as values,
    /// which is what lets the impl above spend each one differently.
    #[test]
    fn the_declaration_reader_reports_which_of_the_three_happened() {
        assert_eq!(
            classify_requires_dist(
                "Metadata-Version: 2.3\nRequires-Dist: x\n",
                PypiContainer::Wheel
            ),
            PypiDeclaration::Stated(vec!["x".to_string()])
        );
        assert_eq!(
            classify_requires_dist("Metadata-Version: 2.3\n", PypiContainer::Wheel),
            PypiDeclaration::Stated(Vec::new())
        );
        assert!(matches!(
            classify_requires_dist("Metadata-Version: 2.1\n", PypiContainer::Sdist),
            PypiDeclaration::NotCanonical(_)
        ));
        assert!(matches!(
            classify_requires_dist("", PypiContainer::Sdist),
            PypiDeclaration::NotCanonical(_)
        ));
    }

    /// The subject carries the artifact's own coordinate and its
    /// licenses, so an advisory against the distribution itself is found
    /// even when it declares no dependency.
    #[test]
    fn the_subject_carries_the_coordinate_and_licenses() {
        let metadata = serde_json::json!({ "info": { "license": "MIT" } });
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\nRequires-Dist: requests (==2.31.0)\n",
        );
        let sbom = extract_payload(&wheel, &metadata).sbom.expect("a BOM");

        let subject = sbom.subject.expect("subject");
        assert_eq!(subject.purl, "pkg:pypi/myapp@1.0.0");
        assert_eq!(subject.licenses, vec!["MIT".to_string()]);
        assert_eq!(sbom.components[0].licenses, vec!["MIT".to_string()]);
    }

    /// PEP 503 normalisation reaches the payload path too, so a
    /// declaration naming `Foo_Bar.baz` and an index naming `foo-bar-baz`
    /// produce the same PURL.
    #[test]
    fn the_payload_path_normalises_component_names() {
        let wheel = wheel_with_metadata(
            "Metadata-Version: 2.3\nName: myapp\nRequires-Dist: Foo_Bar.baz (==1.0)\n",
        );
        assert_eq!(
            purls(&extract_payload(&wheel, &proxied_metadata())),
            vec!["pkg:pypi/foo-bar-baz@1.0"]
        );
    }

    /// No arm of the payload path returns `Err`: SBOM enrichment must
    /// not be abortable by a publisher-controlled byte sequence. The
    /// posture it *does* take is the resolution, asserted per shape
    /// above.
    #[test]
    fn no_payload_shape_returns_err() {
        let shapes: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"PK\x03\x04garbage".to_vec(),
            b"\x1f\x8bnot really gzip".to_vec(),
            b"plain text".to_vec(),
            wheel_with_metadata("Metadata-Version: 2.3\n"),
            sdist_with_pkg_info("Metadata-Version: 2.1\n"),
        ];
        for shape in shapes {
            let out = PyPiFormatHandler.extract_sbom_from_payload(
                &sbom_coords("myapp", "1.0.0"),
                &proxied_metadata(),
                PayloadAccess::Bytes(&shape),
            );
            assert!(out.is_ok(), "payload shape returned Err: {out:?}");
            assert!(
                out.unwrap().sbom.is_some(),
                "every arm keeps the subject so the artifact itself is still queried"
            );
        }
    }

    // -- upstream_metadata_path + upstream_metadata_accept -------------------

    #[test]
    fn upstream_metadata_path_pypi_uses_pep503_simple_index_normalised() {
        // PyPI is the format where the metadata-index path
        // (/simple/<name>/) differs structurally from
        // `upstream_checksum_metadata_path` (/pypi/<name>/<version>/json,
        // per-version). PEP 503 §"Normalized name" — punctuation and
        // case collapse before lookup.
        let handler = handler();
        // Lower-case unchanged.
        assert_eq!(
            handler.upstream_metadata_path("requests"),
            Some("/simple/requests/".to_string()),
        );
        // Mixed case normalises to lower.
        assert_eq!(
            handler.upstream_metadata_path("Requests"),
            Some("/simple/requests/".to_string()),
        );
        // Underscore + dash + dot collapse to a single dash per
        // `PyPiFormatHandler::normalize_name` (PEP 503).
        assert_eq!(
            handler.upstream_metadata_path("zope.interface"),
            Some("/simple/zope-interface/".to_string()),
        );
    }

    /// The two containers the extractor recognises, and the long tail
    /// it does not.
    ///
    /// `.zip` and `.egg` are refused even though they ARE sdists: the
    /// extractor sniffs the leading bytes, reads any zip as a wheel and
    /// then fails on the absent `*.dist-info/METADATA`, so admitting
    /// them would enqueue exactly the job that cannot succeed.
    /// `.tar.bz2` and `.tar.xz` are neither of its containers at all.
    /// The same split, for the same reason,
    /// [`PyPiFormatHandler::scan_kind`] makes between `PyWheel` /
    /// `PySdist` and `Other`.
    #[test]
    fn path_carries_dependency_specs_admits_the_wheel_and_the_gzip_sdist() {
        let handler = handler();

        for admitted in [
            "simple/requests/requests-2.31.0-py3-none-any.whl",
            "simple/requests/requests-2.31.0.tar.gz",
            "simple/requests/REQUESTS-2.31.0-PY3-NONE-ANY.WHL",
        ] {
            assert!(
                handler.path_carries_dependency_specs(admitted),
                "{admitted}"
            );
        }

        for refused in [
            "simple/requests/requests-2.31.0.zip",
            "simple/requests/requests-2.31.0.egg",
            "simple/requests/requests-2.31.0.tar.bz2",
            "simple/requests/requests-2.31.0.tar.xz",
            "simple/requests/",
            "simple/requests/requests-2.31.0-py3-none-any.whl.metadata",
        ] {
            assert!(!handler.path_carries_dependency_specs(refused), "{refused}");
        }
    }

    #[test]
    fn upstream_metadata_accept_pypi_negotiates_pep691_json_first() {
        // PEP 691 content negotiation — JSON preferred, HTML fallback.
        // The order matters: pypi.org and modern mirrors honour
        // Accept-quality preference; emitting JSON first means a
        // cached JSON response always wins over a cached HTML one.
        let accept = handler().upstream_metadata_accept();
        assert!(
            accept
                .iter()
                .any(|a| a.contains("application/vnd.pypi.simple") && a.contains("+json")),
            "PEP 691 JSON Accept must be present; got {accept:?}"
        );
        assert!(
            accept.iter().any(|a| a.contains("text/html")),
            "text/html fallback must be present; got {accept:?}"
        );
        // JSON listed before HTML — the order is load-bearing for
        // quality-value-based selection by some upstreams.
        let json_pos = accept.iter().position(|a| a.contains("+json")).unwrap();
        let html_pos = accept.iter().position(|a| a.contains("text/html")).unwrap();
        assert!(
            json_pos < html_pos,
            "JSON Accept must precede HTML fallback; got {accept:?}"
        );
    }

    // -- extract_upstream_versions -------------------------------------------

    #[test]
    fn extract_upstream_versions_pypi_html_walks_anchors_and_extracts_filename_versions() {
        // Realistic PEP 503 fragment. Anchor text doesn't matter; the
        // walker only consumes the `href=` attribute value.
        let body = br#"<!DOCTYPE html>
<html><body>
<a href="/packages/source/r/requests/requests-2.31.0.tar.gz#sha256=abc">requests-2.31.0.tar.gz</a>
<a href="/packages/py3/r/requests/requests-2.31.0-py3-none-any.whl">requests-2.31.0-py3-none-any.whl</a>
<a href="/packages/source/r/requests/requests-2.32.0.tar.gz">requests-2.32.0.tar.gz</a>
</body></html>"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        // Note: the wheel + sdist for 2.31.0 each yield one entry —
        // the planner dedups via its `seen_upstream` HashMap; the
        // extractor does NOT dedup at this layer.
        assert!(vs.contains(&"2.31.0".to_string()));
        assert!(vs.contains(&"2.32.0".to_string()));
        assert_eq!(vs.iter().filter(|v| *v == "2.31.0").count(), 2);
    }

    #[test]
    fn extract_upstream_versions_pypi_html_handles_single_quotes_and_case() {
        // Mixed-case `HREF`, single-quote attribute value — both
        // accepted (PEP 503 says nothing about which the upstream
        // uses).
        let body = br#"<a HREF='/packages/x/example-1.0.tar.gz'>example-1.0.tar.gz</a>"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert_eq!(vs, vec!["1.0".to_string()]);
    }

    #[test]
    fn extract_upstream_versions_pypi_html_strips_query_string_from_href() {
        // `#sha256=…` fragment + `?token=…` query both stripped before
        // basename extraction (mirrors the simple-index helper).
        let body = br#"<a href="/x/foo-1.2.tar.gz?download=1#sha256=ab">foo-1.2.tar.gz</a>"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert_eq!(vs, vec!["1.2".to_string()]);
    }

    #[test]
    fn extract_upstream_versions_pypi_html_skips_unrecognised_suffix() {
        // `.rar` is not a PyPI distribution suffix; the filename
        // helper returns None and the entry is dropped.
        let body = br#"<a href="x/foo-1.0.rar">foo-1.0.rar</a>"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert!(vs.is_empty());
    }

    #[test]
    fn extract_upstream_versions_pypi_json_pep691_reads_versions_array() {
        let body = br#"{
            "name": "requests",
            "files": [],
            "versions": ["2.31.0", "2.32.0", "3.0.0"]
        }"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert_eq!(
            vs,
            vec![
                "2.31.0".to_string(),
                "2.32.0".to_string(),
                "3.0.0".to_string()
            ]
        );
    }

    #[test]
    fn extract_upstream_versions_pypi_json_fallback_to_files_filename() {
        // PEP 691 body with no `versions[]` but well-formed `files[]`
        // — the walker derives a version from each filename.
        let body = br#"{
            "name": "foo",
            "files": [
                {"filename": "foo-1.0.tar.gz", "url": "https://x/foo-1.0.tar.gz"},
                {"filename": "foo-2.0-py3-none-any.whl", "url": "https://x/foo-2.0.whl"}
            ]
        }"#;
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert!(vs.contains(&"1.0".to_string()));
        assert!(vs.contains(&"2.0".to_string()));
    }

    #[test]
    fn extract_upstream_versions_pypi_invalid_utf8_returns_empty_vec() {
        // Degrade-open: a body that's neither valid JSON nor valid
        // UTF-8 yields an empty vec, not an error.
        let body = &[0xffu8, 0xfe, 0xfd, 0x00, 0xab];
        let vs = handler()
            .extract_upstream_versions(&mut Cursor::new(body))
            .expect("Ok");
        assert!(vs.is_empty());
    }

    #[test]
    fn extract_upstream_versions_pypi_over_cap_returns_validation_error() {
        // 10 MiB cap declared inside the impl; any body above
        // 10 * 1024 * 1024 bytes is rejected.
        let body = vec![b'a'; 10 * 1024 * 1024 + 1];
        let err = handler()
            .extract_upstream_versions(&mut Cursor::new(&body))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // -- extract_wheel_metadata_bytes ----------------------------------------

    // Wheel-ZIP fixtures live in the crate-shared
    // `test_support::build_wheel_zip` helper (gated by the same
    // `test-support` feature `archive_bounds::build_zip_bytes` is)
    // so the cross-crate consumer (`hort-http-pypi`'s `.metadata`
    // cache-miss tests) can reuse the same construction without taking
    // a direct `zip` dep.
    use crate::test_support::build_wheel_zip;

    /// Canonical METADATA body shape — RFC 5322-style headers with a
    /// `Metadata-Version` first line (PEP 566 §3). The "starts with
    /// `Metadata-Version:`" assertion in the happy-path test is the
    /// load-bearing PEP 658 wire-format check.
    fn sample_metadata_body() -> &'static [u8] {
        b"Metadata-Version: 2.1\n\
          Name: example\n\
          Version: 1.0.0\n\
          Summary: example package for PEP 658\n\
          Requires-Python: >=3.8\n\
          Requires-Dist: requests (>=2.25)\n\
          \n\
          Long description body\n"
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_wheel_with_metadata_returns_bytes() {
        // Happy path: a wheel ZIP carrying the canonical
        // `<pkg>-<version>.dist-info/METADATA` entry returns the bytes
        // verbatim, starting with `Metadata-Version:` per PEP 566 §3.
        let zip_bytes = build_wheel_zip(&[
            ("example-1.0.0.dist-info/METADATA", sample_metadata_body()),
            ("example-1.0.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
            ("example/__init__.py", b""),
        ]);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok")
            .expect("Some");
        assert!(
            out.starts_with(b"Metadata-Version:"),
            "PEP 566 METADATA must begin with `Metadata-Version:` — got {:?}",
            std::str::from_utf8(&out[..20.min(out.len())]).unwrap_or("<non-utf8>"),
        );
        assert_eq!(out.as_ref(), sample_metadata_body());
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_sdist_returns_none() {
        // PEP 658 applies only to wheels. A `.tar.gz` sdist path
        // short-circuits at the `.whl` suffix check — no ZIP open
        // attempted, even if the payload bytes happen to be a valid ZIP.
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0.tar.gz");
        let payload = PayloadAccess::Bytes(b"PK\x03\x04any zip-shaped bytes");
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok");
        assert!(out.is_none());
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_wheel_without_metadata_member_returns_none() {
        // Malformed wheel: a valid ZIP that does not carry a
        // `*.dist-info/METADATA` entry. Non-fatal — the wheel ingest
        // already succeeded; PEP 658 simply does not advertise for
        // this artifact.
        let zip_bytes = build_wheel_zip(&[("example/__init__.py", b""), ("README.txt", b"hi")]);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok");
        assert!(
            out.is_none(),
            "wheel without METADATA member must be non-fatal Ok(None)"
        );
    }

    /// Deterministic pseudo-random byte vector (xorshift64) — used to build
    /// an *incompressible* METADATA entry whose post-decompression size is
    /// honest (it does not collapse under DEFLATE), so the over-cap reject
    /// exercises the metadata-byte cap rather than the compression-ratio
    /// guard.
    fn incompressible_bytes(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_oversized_metadata_returns_validation_error() {
        // A wheel METADATA entry whose decompressed size exceeds
        // PYPI_WHEEL_METADATA_MAX_BYTES (1 MiB) is rejected. Incompressible
        // bytes ensure the entry stays > 1 MiB through DEFLATE (so it passes
        // the compression-ratio guard and trips the metadata-cap reject, not
        // the ratio guard), and `take(cap + 1)` bounds the read so a
        // multi-GB entry is refused without OOM.
        let oversized = incompressible_bytes(1024 * 1024 + 4096);
        let zip_bytes =
            build_wheel_zip(&[("example-1.0.0.dist-info/METADATA", oversized.as_slice())]);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let err = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .unwrap_err();
        assert!(
            matches!(err, DomainError::Validation(_)),
            "oversized METADATA must surface as Validation, got: {err:?}",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("METADATA") && msg.contains("cap"),
            "size diagnostic missing: {msg}",
        );
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_corrupt_zip_returns_none() {
        // A `.whl` path with bytes that are not a valid ZIP archive
        // (e.g. truncated, garbage, non-PK header) must be non-fatal —
        // the wheel ingest already succeeded by primary-content hash
        // verification; PEP 658 simply does not advertise. Returning
        // `Err` here would bring down the ingest request.
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(b"not a zip at all");
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok");
        assert!(
            out.is_none(),
            "corrupt-ZIP wheel must be non-fatal Ok(None)"
        );
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_entry_count_over_cap_is_rejected() {
        // SUP-5: the PEP 658 metadata-extraction path must honour the same
        // `archive_bounds::MAX_ENTRIES` (1024) central-directory cap that the
        // sibling `locate_wheel_metadata_in_zip` enforces. A wheel whose
        // central directory exceeds the cap is hostile (entry-count
        // exhaustion vector) and must FAIL CLOSED — a `Validation` error,
        // never a silent `Ok(None)` that would bypass the bound.
        let mut entries: Vec<(String, &[u8])> = Vec::new();
        for i in 0..(crate::archive_bounds::MAX_ENTRIES + 5) {
            entries.push((format!("padding/file_{i}.txt"), b"x" as &[u8]));
        }
        // METADATA lives last, so reaching it requires walking past the cap.
        entries.push((
            "example-1.0.0.dist-info/METADATA".to_string(),
            sample_metadata_body(),
        ));
        let entry_refs: Vec<(&str, &[u8])> =
            entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let zip_bytes = build_wheel_zip(&entry_refs);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let err = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect_err("over-cap wheel central directory must fail closed");
        assert!(
            matches!(err, DomainError::Validation(_)),
            "entry-count over-cap must surface as Validation, got: {err:?}",
        );
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_multiple_metadata_entries_picks_first() {
        // Malformed wheel with two `*.dist-info/METADATA` entries (the
        // wheel spec mandates exactly one). The implementation picks
        // the FIRST matching entry and logs a `debug!` — does NOT
        // error. Mirrors pip's first-match-wins behaviour.
        let first_body = b"Metadata-Version: 2.1\nName: first\nVersion: 1.0.0\n" as &[u8];
        let second_body = b"Metadata-Version: 2.1\nName: second\nVersion: 2.0.0\n" as &[u8];
        let zip_bytes = build_wheel_zip(&[
            ("first-1.0.0.dist-info/METADATA", first_body),
            ("second-2.0.0.dist-info/METADATA", second_body),
        ]);
        let coords = coords_for("first", Some("1.0.0"), "first-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok")
            .expect("Some");
        assert_eq!(
            out.as_ref(),
            first_body,
            "multi-dist-info wheel must pick the FIRST METADATA entry",
        );
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_read_stream_payload_is_supported() {
        // `PayloadAccess::ReadStream` is the streaming-input variant.
        // The implementation slurps it into memory (ZIP parsing needs
        // Read + Seek); a stream that errors on read is non-fatal.
        let zip_bytes =
            build_wheel_zip(&[("example-1.0.0.dist-info/METADATA", sample_metadata_body())]);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let stream: Box<dyn Read + Send + '_> = Box::new(zip_bytes.as_slice());
        let payload = PayloadAccess::ReadStream(stream);
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok")
            .expect("Some");
        assert_eq!(out.as_ref(), sample_metadata_body());
    }

    #[test]
    fn extract_wheel_metadata_bytes_pypi_metadata_at_cap_boundary_is_accepted() {
        // Boundary regression: an entry exactly at the cap (1 MiB) must be
        // accepted; the size gate uses `>` not `>=` so the boundary admits.
        // Without this guard a future "fix" tightening to `>=` would
        // silently reject a legitimate 1 MiB entry. Incompressible bytes
        // keep the entry honestly at 1 MiB through DEFLATE so it clears the
        // archive_bounds compression-ratio guard and the metadata-cap reject
        // is the only gate under test.
        let exactly_at_cap = incompressible_bytes(1024 * 1024);
        let zip_bytes = build_wheel_zip(&[(
            "example-1.0.0.dist-info/METADATA",
            exactly_at_cap.as_slice(),
        )]);
        let coords = coords_for("example", Some("1.0.0"), "example-1.0.0-py3-none-any.whl");
        let payload = PayloadAccess::Bytes(&zip_bytes);
        let out = handler()
            .extract_wheel_metadata_bytes(&coords, payload)
            .expect("Ok")
            .expect("Some");
        assert_eq!(out.len(), 1024 * 1024);
    }

    #[test]
    fn is_wheel_metadata_path_recognises_canonical_layout() {
        // PEP 427 §A — `<pkg>-<version>.dist-info/METADATA` at the
        // archive root. Recognised forms:
        assert!(is_wheel_metadata_path("example-1.0.0.dist-info/METADATA"));
        assert!(is_wheel_metadata_path(
            "complex_name-2.0.0rc1.dist-info/METADATA"
        ));
    }

    #[test]
    fn is_wheel_metadata_path_rejects_deeper_nesting_and_lookalikes() {
        // Not the wheel METADATA — must NOT match:
        assert!(!is_wheel_metadata_path("subdir/foo.dist-info/METADATA"));
        assert!(!is_wheel_metadata_path("METADATA"));
        assert!(!is_wheel_metadata_path("example.dist-info/OTHER"));
        assert!(!is_wheel_metadata_path("example/METADATA"));
        assert!(!is_wheel_metadata_path(
            "example-1.0.0.dist-info/sub/METADATA"
        ));
    }

    // -- parse_wheel_metadata_into_specs (private parser) ------------------
    //
    // These test the pure `Requires-Dist` METADATA-text parse logic DIRECTLY
    // against the factored-out private fn (METADATA bytes in, specs out). They
    // do NOT exercise the archive/magic-sniff layer — that is covered by the
    // `_from_wheel_zip` / `_sdist_gzip` / `_unknown_magic` archive-shape tests
    // below. The split mirrors the npm
    // `parse_npm_runtime_dependencies`-vs-`_from_tgz` test split.

    /// Real-shape wheel `METADATA` fragment with a mix of runtime
    /// deps, platform-marker deps, and extras-gated deps. The
    /// runtime-vs-extras boundary is the load-bearing assertion:
    /// extras-gated lines MUST drop out, plain-marker lines stay.
    /// Modelled on a trimmed-down `requests-2.31.0` METADATA.
    #[test]
    fn parse_wheel_metadata_drops_extras_keeps_runtime_and_plain_markers() {
        let body = b"Metadata-Version: 2.1\n\
Name: requests\n\
Version: 2.31.0\n\
Summary: Python HTTP for Humans.\n\
License: Apache 2.0\n\
Requires-Python: >=3.7\n\
Requires-Dist: charset-normalizer (<4,>=2)\n\
Requires-Dist: idna (<4,>=2.5)\n\
Requires-Dist: urllib3 (<3,>=1.21.1)\n\
Requires-Dist: certifi (>=2017.4.17)\n\
Requires-Dist: PySocks (!=1.5.7,>=1.5.6) ; extra == 'socks'\n\
Requires-Dist: chardet (<6,>=3.0.2) ; extra == 'use_chardet_on_py3'\n\
Requires-Dist: pytest ; extra == 'test'\n\
Requires-Dist: typing_extensions ; python_version < \"3.8\"\n\
\n\
This is the long description body that follows the blank line.\n\
It MUST NOT be parsed for Requires-Dist.\n\
Requires-Dist: not-real (>=1.0)\n";

        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();

        // Runtime + plain-marker deps survive.
        for expected in &[
            "charset-normalizer",
            "idna",
            "urllib3",
            "certifi",
            "typing_extensions",
        ] {
            assert!(
                names.contains(expected),
                "missing runtime dep {expected}: {names:?}"
            );
        }
        // Extras-gated deps drop out.
        for forbidden in &["PySocks", "chardet", "pytest"] {
            assert!(
                !names.contains(forbidden),
                "extras-gated dep {forbidden} leaked into specs: {names:?}"
            );
        }
        // The post-blank-line "Requires-Dist:" line in the description
        // body MUST NOT be picked up.
        assert!(
            !names.contains(&"not-real"),
            "description-body Requires-Dist line leaked: {names:?}"
        );

        // Ranges are preserved verbatim (the parenthesised specifier
        // form) so `resolve_range_max` gets the original grammar.
        let charset = specs
            .iter()
            .find(|s| s.name == "charset-normalizer")
            .expect("charset-normalizer present");
        assert_eq!(charset.range, "<4,>=2");
    }

    #[test]
    fn parse_wheel_metadata_inline_specifier_form() {
        // The legacy comma-less form `name>=1.0` (no parens) — pip
        // emits this for old-style metadata. Range still round-trips.
        let body = b"Metadata-Version: 2.1\n\
Name: legacy\n\
Requires-Dist: foo>=1.0\n\
Requires-Dist: bar==2.3\n\
\n";
        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        assert_eq!(specs.len(), 2);
        let map: std::collections::HashMap<&str, &str> = specs
            .iter()
            .map(|s| (s.name.as_str(), s.range.as_str()))
            .collect();
        assert_eq!(map.get("foo"), Some(&">=1.0"));
        assert_eq!(map.get("bar"), Some(&"==2.3"));
    }

    #[test]
    fn parse_wheel_metadata_no_requires_dist_is_empty_vec() {
        // A leaf wheel — no declared deps. NOT an error.
        let body = b"Metadata-Version: 2.1\n\
Name: leaf\n\
Version: 1.0.0\n\
\n";
        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        assert!(specs.is_empty());
    }

    #[test]
    fn parse_wheel_metadata_invalid_utf8_returns_validation_error() {
        // METADATA must be UTF-8 per PEP 566 §3. Invalid bytes are a
        // genuine structural error.
        let body = b"Metadata-Version: 2.1\nName: bad\n\xff\xfe";
        let err = parse_wheel_metadata_into_specs(body).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn parse_wheel_metadata_over_cap_returns_validation_error() {
        // The parser-input cap is the canonical wheel-METADATA bound (1 MiB),
        // the SAME cap `extract_wheel_metadata_bytes` uses for this identical
        // content — NOT `metadata_expected_max_bytes`. A blank-header body one
        // byte over the cap is rejected.
        let max = PYPI_WHEEL_METADATA_MAX_BYTES as usize;
        let body = vec![b' '; max + 1];
        let err = parse_wheel_metadata_into_specs(&body).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("wheel METADATA max is") && msg.contains(&max.to_string()),
            "size diagnostic missing: {msg}"
        );
    }

    #[test]
    fn parse_wheel_metadata_at_cap_boundary_is_accepted() {
        // A body sized exactly at the wheel-METADATA cap parses (gate is
        // `>`, not `>=`). The padding follows a real header line so the
        // block is a readable RFC 5322 one — a body that opens with
        // whitespace is a continuation belonging to no field and is
        // refused on its own terms, which is not what this asserts. It
        // carries no blank line and no `Requires-Dist:` header, so it
        // yields zero deps.
        let max = PYPI_WHEEL_METADATA_MAX_BYTES as usize;
        let mut body = b"Metadata-Version: 2.1\n".to_vec();
        body.resize(max, b'X');
        assert_eq!(body.len(), max);
        let out = parse_wheel_metadata_into_specs(&body).expect("at-cap body must parse");
        assert!(out.is_empty());
    }

    #[test]
    fn parse_wheel_metadata_requirement_with_no_version_keeps_empty_range() {
        // `Requires-Dist: foo` — no specifier at all. The cascade
        // sees an empty range and `resolve_range_max("")` → None.
        let body = b"Metadata-Version: 2.1\n\
Name: pkg\n\
Requires-Dist: foo\n\
\n";
        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "foo");
        assert_eq!(specs[0].range, "");
    }

    #[test]
    fn parse_wheel_metadata_requirement_with_extras_strips_extras() {
        // `name[extras]` — the extras list is dropped (we ingest the
        // BASE dep). PEP 508 extras are about installing the base
        // package with optional features, not about declaring
        // additional deps.
        let body = b"Metadata-Version: 2.1\n\
Name: pkg\n\
Requires-Dist: requests[socks] (>=2.31)\n\
\n";
        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "requests");
        assert_eq!(specs[0].range, ">=2.31");
    }

    // -- resolve_range_max ---------------------------------------------------

    #[test]
    fn resolve_range_max_pypi_compatible_release_picks_highest() {
        let avail = ["1.3.0", "1.4.0", "1.4.5", "1.5.0", "2.0.0"];
        let out = handler().resolve_range_max("~=1.4", &avail).expect("Ok");
        assert_eq!(out.as_deref(), Some("1.5.0"));
    }

    #[test]
    fn resolve_range_max_pypi_compound_range() {
        let avail = ["1.0.0", "1.5.0", "1.9.0", "2.0.0"];
        let out = handler()
            .resolve_range_max(">=1.0,<2.0", &avail)
            .expect("Ok");
        assert_eq!(out.as_deref(), Some("1.9.0"));
    }

    #[test]
    fn resolve_range_max_pypi_no_match_returns_none() {
        let avail = ["1.0.0", "1.1.0"];
        assert_eq!(
            handler().resolve_range_max(">=2", &avail).expect("Ok"),
            None
        );
    }

    #[test]
    fn resolve_range_max_pypi_unparseable_range_returns_none() {
        let avail = ["1.0.0"];
        assert_eq!(
            handler()
                .resolve_range_max("<<not a specifier>>", &avail)
                .expect("Ok"),
            None
        );
    }

    #[test]
    fn resolve_range_max_pypi_empty_available_returns_none() {
        assert_eq!(handler().resolve_range_max(">=1", &[]).expect("Ok"), None);
    }

    #[test]
    fn resolve_range_max_pypi_prereleases_excluded_by_default() {
        // `>=1.0` does NOT explicitly admit pre-releases — final 1.5.0
        // wins over the alpha. Matches pip's default behaviour.
        let avail = ["1.0.0", "2.0.0a1", "1.5.0"];
        let out = handler().resolve_range_max(">=1.0", &avail).expect("Ok");
        assert_eq!(out.as_deref(), Some("1.5.0"));
    }

    // -- is_extras_gated_requirement -----------------------------------------
    //
    // Covers `==`/`!=` recognition plus the list-form (`in [...]`) and
    // negated-list-form (`not in [...]`) marker syntaxes that PEP 508
    // permits.

    #[test]
    fn is_extras_gated_requirement_recognises_extra_in_list_form() {
        assert!(is_extras_gated_requirement(
            "foo ; extra in ['test', 'dev']"
        ));
        assert!(is_extras_gated_requirement(
            "foo (>=1.0) ; extra in [\"test\"]"
        ));
    }

    #[test]
    fn is_extras_gated_requirement_recognises_extra_not_in_negation() {
        assert!(is_extras_gated_requirement(
            "foo ; extra not in ['test', 'dev']"
        ));
    }

    #[test]
    fn is_extras_gated_requirement_still_recognises_eq_neq_from_item_11() {
        // Regression: list-form extension must not break ==/ != coverage.
        assert!(is_extras_gated_requirement("foo ; extra == 'test'"));
        assert!(is_extras_gated_requirement("foo ; extra != 'dev'"));
    }

    #[test]
    fn is_extras_gated_requirement_does_not_match_non_extras_markers() {
        // platform / python-version markers must NOT be classified as
        // extras-gated (those are runtime deps the cascade follows).
        assert!(!is_extras_gated_requirement(
            "foo ; python_version >= '3.8'"
        ));
        assert!(!is_extras_gated_requirement(
            "foo ; sys_platform == 'linux'"
        ));
        assert!(!is_extras_gated_requirement("foo"));
    }

    #[test]
    fn parse_wheel_metadata_drops_extra_in_list_form_requirement() {
        // Bonus regression: a Requires-Dist line gated by `extra in [...]`
        // must NOT appear in the cascade's dependency specs (it would inflate
        // the prefetch fan-out by closures the cascade never actually wants).
        let body = b"Metadata-Version: 2.1\n\
Name: example\n\
Version: 1.0.0\n\
Requires-Dist: real-dep>=1.0\n\
Requires-Dist: extras-only-dep ; extra in ['test', 'dev']\n\
Requires-Dist: also-extras ; extra not in ['prod']\n";
        let specs = parse_wheel_metadata_into_specs(body).expect("Ok");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["real-dep"]);
    }

    // -- extract_dependency_specs ARCHIVE-AWARE ------------------------------------
    //
    // The cascade hands `extract_dependency_specs` the *stored distribution
    // artifact* — a wheel (zip, `PK\x03\x04`) or an sdist (gzip, `\x1f\x8b`),
    // NOT a pre-selected METADATA body. A wheel's runtime deps live in
    // `*.dist-info/METADATA` INSIDE the zip; an sdist is best-effort skipped.
    // The pure `Requires-Dist` parse logic is unit tested directly against the
    // private `parse_wheel_metadata_into_specs`
    // fn (the `_metadata` tests above); these tests build a real
    // distribution container and assert the trait method routes correctly.

    /// Build a minimal sdist `.tar.gz` (gzip-tar, `\x1f\x8b` magic) in
    /// memory. Used to assert the sdist arm of `extract_dependency_specs`
    /// best-effort skips (returns `Ok(vec![])`).
    fn make_sdist_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (name, body) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).expect("make_sdist_tar_gz: set_path");
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append(&header, *body)
                .expect("make_sdist_tar_gz: append");
        }
        let gz = builder.into_inner().expect("make_sdist_tar_gz: finish tar");
        gz.finish().expect("make_sdist_tar_gz: finish gzip")
    }

    /// Feeding the trait method a real `.whl` (a zip carrying
    /// `<dist>-<ver>.dist-info/METADATA`, as the cascade does) must locate
    /// the METADATA entry INSIDE the zip and return ONLY the runtime deps —
    /// extras-gated lines dropped. Before the archive-aware fix this failed
    /// because the impl parsed the zip bytes as METADATA text and found no
    /// `Requires-Dist:` headers (zip magic is not RFC-5322).
    #[test]
    fn extract_dependency_specs_pypi_from_wheel_zip_returns_only_runtime_deps() {
        let metadata = b"Metadata-Version: 2.1\n\
Name: requests\n\
Version: 2.31.0\n\
Requires-Python: >=3.7\n\
Requires-Dist: charset-normalizer (<4,>=2)\n\
Requires-Dist: idna (<4,>=2.5)\n\
Requires-Dist: typing_extensions ; python_version < \"3.8\"\n\
Requires-Dist: pytest ; extra == 'test'\n\
Requires-Dist: PySocks (>=1.5.6) ; extra == 'socks'\n\
\n\
Long description body.\n" as &[u8];
        let whl = build_wheel_zip(&[
            ("requests-2.31.0.dist-info/METADATA", metadata),
            ("requests-2.31.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
            ("requests/__init__.py", b""),
        ]);
        let specs = handler()
            .extract_dependency_specs(&mut Cursor::new(whl))
            .expect("a real .whl with dist-info/METADATA must parse");
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        // Runtime + plain-marker deps survive.
        for expected in &["charset-normalizer", "idna", "typing_extensions"] {
            assert!(
                names.contains(expected),
                "missing runtime dep {expected}: {names:?}"
            );
        }
        // Extras-gated deps drop out.
        for forbidden in &["pytest", "PySocks"] {
            assert!(
                !names.contains(forbidden),
                "extras-gated dep {forbidden} leaked from the wheel: {names:?}"
            );
        }
        // Range round-trips verbatim.
        let charset = specs
            .iter()
            .find(|s| s.name == "charset-normalizer")
            .expect("charset-normalizer present");
        assert_eq!(charset.range, "<4,>=2");
    }

    /// An sdist (`.tar.gz`, gzip magic `\x1f\x8b`) → best-effort skip,
    /// `Ok(vec![])`. sdist `PKG-INFO` frequently lacks `Requires-Dist`,
    /// so the cascade skips it rather than erroring.
    #[test]
    fn extract_dependency_specs_pypi_sdist_gzip_returns_empty_vec() {
        let sdist = make_sdist_tar_gz(&[(
            "requests-2.31.0/PKG-INFO",
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
        )]);
        let specs = handler()
            .extract_dependency_specs(&mut Cursor::new(sdist))
            .expect("sdist is best-effort skipped, not an error");
        assert!(
            specs.is_empty(),
            "sdist deps are best-effort skipped: {specs:?}"
        );
    }

    /// A valid wheel zip that carries NO `*.dist-info/METADATA` entry is
    /// corruption for a wheel → `Err` (the cascade fails the walk
    /// non-retry; absence is corruption, not a leaf package).
    #[test]
    fn extract_dependency_specs_pypi_wheel_missing_metadata_is_err() {
        let whl = build_wheel_zip(&[("requests/__init__.py", b""), ("README.txt", b"hi")]);
        let err = handler()
            .extract_dependency_specs(&mut Cursor::new(whl))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    /// The not-found diagnosis states how many entries the walk passed
    /// over for a name it could not decode. Absence of METADATA and a
    /// METADATA entry skipped unread produce the same verdict, and only
    /// this handler knows which artifact it was reading, so the number has
    /// to appear here. It is stated even when it is zero: "0 skipped" is
    /// what rules the second explanation out.
    #[test]
    fn extract_dependency_specs_pypi_missing_metadata_diagnosis_states_the_skip_count() {
        let whl = build_wheel_zip(&[("requests/__init__.py", b"")]);
        let err = handler()
            .extract_dependency_specs(&mut Cursor::new(whl))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("0 entries were skipped for an undecodable name"),
            "the diagnosis must name the skip count: {err}"
        );
    }

    /// Bytes whose leading magic is neither `PK\x03\x04` (wheel/zip) nor
    /// `\x1f\x8b` (sdist/gzip) → a clear `Err` (raw METADATA or arbitrary
    /// bytes handed where a distribution container is expected).
    #[test]
    fn extract_dependency_specs_pypi_unknown_magic_is_err() {
        let body = b"Metadata-Version: 2.1\nRequires-Dist: foo>=1.0\n";
        let err = handler()
            .extract_dependency_specs(&mut Cursor::new(body))
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
        assert!(
            err.to_string().contains("pypi distribution container"),
            "error must name the container mismatch: {err}"
        );
    }

    // -- scan_kind -----------------------------------------------------------

    /// A PyPI file's own name states its distribution format. Only the
    /// two containers the materialiser can open are claimed; the
    /// long-tail sdist containers PyPI still hosts classify as `Other`,
    /// because claiming `PySdist` for a `.zip` would turn a clean refusal
    /// into an extraction failure.
    #[test]
    fn scan_kind_claims_wheels_and_gzip_sdists_only() {
        let h = PyPiFormatHandler;
        let cases: &[(&str, ArtifactKind)] = &[
            (
                "simple/urllib3/urllib3-1.26.4-py2.py3-none-any.whl",
                ArtifactKind::PyWheel,
            ),
            (
                "simple/urllib3/urllib3-1.26.4-PY3-NONE-ANY.WHL",
                ArtifactKind::PyWheel,
            ),
            (
                "simple/urllib3/urllib3-1.26.4.tar.gz",
                ArtifactKind::PySdist,
            ),
            ("simple/legacy/legacy-1.0.zip", ArtifactKind::Other),
            ("simple/legacy/legacy-1.0.tar.bz2", ArtifactKind::Other),
            ("simple/legacy/legacy-1.0-py3.7.egg", ArtifactKind::Other),
            ("simple/legacy/legacy-1.0.tgz", ArtifactKind::Other),
            ("simple/legacy", ArtifactKind::Other),
        ];
        for (path, expected) in cases {
            assert_eq!(
                h.scan_kind(&crate::test_support::artifact_row_at(path)),
                *expected,
                "{path}"
            );
        }
    }

    // -- payload materialisation ---------------------------------------

    #[test]
    fn a_wheel_is_a_zip_tree_read_as_installed_metadata() {
        let row = crate::test_support::artifact_row_at("simple/p/p-1.0-py3-none-any.whl");
        assert_eq!(
            payload_layout_of(&PyPiFormatHandler, ArtifactKind::PyWheel, &row),
            Some(PayloadLayout::new(
                PayloadShape::Tree {
                    container: ArchiveContainer::Zip,
                    placement: Placement::AtRoot,
                },
                EvidenceClasses::only(EvidenceClass::Installed)
            ))
        );
        assert!(PyPiFormatHandler.payload_materialisation().is_some());
    }

    /// **A gzip sdist declares both classes.** It is a source distribution:
    /// the egg metadata a setuptools build leaves is read as installed
    /// metadata, and the declarations every build ships beside the source
    /// are read only as declarations. Either class alone leaves the other's
    /// findings unreachable — a flit-core sdist carries no egg metadata at
    /// all, and a setuptools one's egg metadata yields what its
    /// declarations do not.
    #[test]
    fn a_gzip_sdist_is_read_for_its_declarations_and_its_built_metadata() {
        let row = crate::test_support::artifact_row_at("simple/p/p-1.0.tar.gz");
        let layout = payload_layout_of(&PyPiFormatHandler, ArtifactKind::PySdist, &row)
            .expect("a gzip sdist has a layout");
        assert_eq!(
            layout.shape(),
            &PayloadShape::Tree {
                container: ArchiveContainer::GzipTar,
                placement: Placement::AtRoot,
            }
        );
        assert_eq!(
            layout.evidence(),
            EvidenceClasses::only(EvidenceClass::Declaration).with(EvidenceClass::Installed)
        );
    }

    #[test]
    fn no_other_shape_has_a_pypi_layout() {
        let row = crate::test_support::artifact_row_at("simple/legacy/legacy-1.0.zip");
        for kind in [
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::OciBlob,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ] {
            assert_eq!(
                payload_layout_of(&PyPiFormatHandler, kind, &row),
                None,
                "{kind}"
            );
        }
    }
}
