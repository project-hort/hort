//! Canonical `ArtifactCoords` builders for OCI artifacts.
//!
//! The OCI handler layer builds coords explicitly rather than calling
//! `FormatHandler::parse_download_path` (`OciFormatHandler::parse_download_path`
//! returns a validation error and is never on the hot path). These helpers
//! keep the mapping from `(image-name, digest)` to `ArtifactCoords` in one
//! place so blob-pull, manifest-pull, and push paths all agree on the path
//! layout.
//!
//! The role comes first so it can be read without parsing the name: `blobs`
//! and `manifests` are both valid OCI image names.
//!
//! ## Path layout
//!
//! - **Blob** — `path = "blobs/<name>/sha256:<hex>"`. Stored as the
//!   `Artifact.path` column so `ArtifactRepository::find_by_path` can use
//!   one indexed lookup per client request.
//! - **Manifest** — `path = "manifests/<name>/sha256:<hex>"`. Same shape as
//!   blobs but with a distinct prefix so the same content hash can hold
//!   both a manifest and a blob artifact under the same name without
//!   colliding on the `(repository_id, path)` UNIQUE constraint. A
//!   digest-by-ref manifest GET (`…/manifests/sha256:<hex>`) resolves
//!   directly by path; a tag GET resolves the tag to a hash via
//!   `RefUseCase::get(…)` and then hits the same manifest coords by
//!   hash.
//!
//! ## Identity fields
//!
//! - `name`, `name_as_published` — the raw image name (e.g.
//!   `library/nginx`). OCI image names are canonical as uploaded (see
//!   `OciFormatHandler::normalize_name` — identity function), so both
//!   fields carry the same value.
//! - `version = None` — OCI artifacts are addressable by content hash,
//!   not version string. A tag pointing at the manifest is a
//!   `MutableRef`, not a version on the artifact.
//! - `format` — the resolved repository's format, a required argument of
//!   every coordinate builder here. Ingest refuses coordinates whose format
//!   is not the target repository's, and the OCI routes answer for every
//!   key the OCI handler is registered under, so the protocol's own key is
//!   not a substitute (see `ArtifactCoords::format`). A lookup that needs
//!   only the path uses [`oci_blob_path`] / [`oci_manifest_path`], which
//!   take no format.
//! - `metadata = Value::Null` — `ArtifactCoords.metadata` is the output
//!   of `FormatHandler::parse_download_path`, which OCI does not use;
//!   payload metadata (media-type, subject digest) travels on
//!   `IngestRequest::payload_metadata` at ingest time, not on coords.

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::oci::{oci_artifact_path, OciArtifactRole};
use hort_domain::types::{ArtifactCoords, ContentHash};

/// The stored path of an OCI blob addressed by `(name, digest)`:
/// `blobs/<name>/sha256:<hex>`, the one indexed `find_by_path` key a blob
/// request resolves through.
///
/// The domain path grammar is also parsed by the format handler when it
/// decides whether a row can carry its own attestation.
pub fn oci_blob_path(name: &str, digest: &ContentHash) -> String {
    oci_artifact_path(OciArtifactRole::Blob, name, digest)
}

/// The stored path of an OCI manifest addressed by `(name, digest)`:
/// `manifests/<name>/sha256:<hex>`. Distinct from [`oci_blob_path`] so the
/// same digest can be held as both a manifest and a blob under one name.
pub fn oci_manifest_path(name: &str, digest: &ContentHash) -> String {
    oci_artifact_path(OciArtifactRole::Manifest, name, digest)
}

/// Build `ArtifactCoords` for an OCI blob addressed by `(name, digest)` in a
/// repository of `format`.
///
/// `path` is [`oci_blob_path`]; `format` is the resolved repository's
/// (see the module doc).
pub fn oci_blob_coords(
    name: &str,
    digest: &ContentHash,
    format: &RepositoryFormat,
) -> ArtifactCoords {
    ArtifactCoords {
        name: name.to_string(),
        name_as_published: name.to_string(),
        version: None,
        path: oci_blob_path(name, digest),
        format: format.clone(),
        metadata: serde_json::Value::Null,
    }
}

/// Build `ArtifactCoords` for an OCI manifest addressed by
/// `(name, digest)` in a repository of `format`.
///
/// Distinct prefix from [`oci_blob_coords`] so the same content hash can
/// hold both a manifest row and a blob row under the same image name
/// without colliding on the `(repository_id, path)` UNIQUE constraint —
/// legitimate for re-usable config blobs whose bytes happen to match a
/// manifest in some pathological test corpus, and load-bearing for
/// the manifest ingest path. `format` is the resolved repository's (see
/// the module doc).
pub fn oci_manifest_coords(
    name: &str,
    digest: &ContentHash,
    format: &RepositoryFormat,
) -> ArtifactCoords {
    ArtifactCoords {
        name: name.to_string(),
        name_as_published: name.to_string(),
        version: None,
        path: oci_manifest_path(name, digest),
        format: format.clone(),
        metadata: serde_json::Value::Null,
    }
}

/// Build `ArtifactCoords` for the OCI manifest-group root addressed by
/// `(name, manifest_digest)` in a repository of `format`.
///
/// The `path` field MUST be EMPTY (`String::new()`) and `metadata` MUST be
/// `Value::Null`. These zero values are load-bearing — the cross-format
/// `(repository_id, coords_json)` UNIQUE index canonicalises the coords
/// row at INSERT time, so a non-zero `path` or non-Null `metadata` here
/// would register a distinct group for every manifest PUT and break
/// idempotence on re-push.
///
/// The identity fields (`name`, `name_as_published`, `version`) mirror
/// [`oci_manifest_coords`] so a manifest artifact and its group root
/// share the `(name, version)` pair and can be joined back during read.
/// `version = None` because OCI groups are keyed by content hash on
/// their primary member's descriptor, carried in the group's member
/// coords, not on the group root itself.
///
/// `format` is part of the group's identity key, so it is the resolved
/// repository's — the same value every member of the group was ingested
/// under (see the module doc).
pub fn oci_group_coords(
    name: &str,
    _manifest_digest: &ContentHash,
    format: &RepositoryFormat,
) -> ArtifactCoords {
    ArtifactCoords {
        name: name.to_string(),
        name_as_published: name.to_string(),
        version: None,
        // MUST be empty — zero-path contract (see function doc).
        path: String::new(),
        format: format.clone(),
        // MUST be Value::Null — zero-metadata contract (see function doc).
        metadata: serde_json::Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OCI: RepositoryFormat = RepositoryFormat::Oci;

    const SAMPLE_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn sample_hash() -> ContentHash {
        SAMPLE_HEX.parse().unwrap()
    }

    #[test]
    fn blob_coords_path_is_blobs_sha256_hex() {
        let c = oci_blob_coords("library/nginx", &sample_hash(), &OCI);
        assert_eq!(c.path, format!("blobs/library/nginx/sha256:{SAMPLE_HEX}"));
    }

    #[test]
    fn blob_coords_name_fields_match_input_verbatim() {
        // Identity normalisation — the same string goes in both `name`
        // and `name_as_published` so drift-resilience lookups stay
        // consistent with OCI's grammar being canonical.
        let c = oci_blob_coords("Library/NGINX", &sample_hash(), &OCI);
        assert_eq!(c.name, "Library/NGINX");
        assert_eq!(c.name_as_published, "Library/NGINX");
    }

    #[test]
    fn blob_coords_version_is_none_and_metadata_is_null() {
        let c = oci_blob_coords("library/nginx", &sample_hash(), &OCI);
        assert_eq!(c.version, None);
        assert!(c.metadata.is_null());
    }

    /// Every builder stamps the format it is handed — the resolved
    /// repository's — and never a protocol constant, so a key registered to
    /// the OCI handler later is ingested under its own format with no edit
    /// here. The path, which is the lookup key, does not depend on it.
    #[test]
    fn every_builder_stamps_the_format_it_is_handed() {
        let alias = RepositoryFormat::Other("future-oci-alias".into());
        let hash = sample_hash();

        let blob = oci_blob_coords("x", &hash, &alias);
        assert_eq!(blob.format, alias);
        assert_eq!(blob.path, oci_blob_coords("x", &hash, &OCI).path);
        assert_eq!(blob.path, oci_blob_path("x", &hash));

        let manifest = oci_manifest_coords("x", &hash, &alias);
        assert_eq!(manifest.format, alias);
        assert_eq!(manifest.path, oci_manifest_path("x", &hash));

        let group = oci_group_coords("x", &hash, &alias);
        assert_eq!(group.format, alias);
        assert_eq!(group.path, "");
    }

    #[test]
    fn manifest_coords_path_is_manifests_sha256_hex() {
        let c = oci_manifest_coords("library/nginx", &sample_hash(), &OCI);
        assert_eq!(
            c.path,
            format!("manifests/library/nginx/sha256:{SAMPLE_HEX}")
        );
    }

    #[test]
    fn group_coords_path_is_empty() {
        // The cross-format `(repository_id, coords_json)` UNIQUE index
        // depends on this being the exact empty string. A non-empty path
        // here would register a distinct group per manifest PUT and break
        // the idempotence-on-re-push contract.
        let c = oci_group_coords("library/nginx", &sample_hash(), &OCI);
        assert_eq!(c.path, "");
    }

    #[test]
    fn group_coords_metadata_is_null() {
        let c = oci_group_coords("library/nginx", &sample_hash(), &OCI);
        assert!(
            c.metadata.is_null(),
            "group metadata must be Null (zero-metadata contract)"
        );
    }

    #[test]
    fn group_coords_name_matches_input() {
        let c = oci_group_coords("library/nginx", &sample_hash(), &OCI);
        assert_eq!(c.name, "library/nginx");
        assert_eq!(c.name_as_published, "library/nginx");
    }

    #[test]
    fn group_coords_version_is_none() {
        // Groups are keyed by name, not by version — manifest digest
        // travels on the group's member coords, not the root.
        let c = oci_group_coords("x", &sample_hash(), &OCI);
        assert!(c.version.is_none());
    }

    #[test]
    fn group_coords_same_for_same_name_different_digest() {
        // Critical for idempotence: two PUTs to the same image name but
        // different manifest digests must resolve to the SAME group
        // coords. The manifest digest is carried on group members, not
        // on the group root.
        let hash_a: ContentHash = SAMPLE_HEX.parse().unwrap();
        let hash_b: ContentHash = "a".repeat(64).parse().unwrap();
        let a = oci_group_coords("library/nginx", &hash_a, &OCI);
        let b = oci_group_coords("library/nginx", &hash_b, &OCI);
        assert_eq!(a.name, b.name);
        assert_eq!(a.path, b.path);
        assert_eq!(a.version, b.version);
    }

    #[test]
    fn blob_and_manifest_paths_never_collide_for_same_hash() {
        // Load-bearing: both rows are keyed by `(repository_id, path)`
        // in the adapter — if the prefixes ever collapsed, a legitimate
        // blob+manifest pair sharing bytes (pathological but legal)
        // would violate the UNIQUE constraint. Regression guard.
        let b = oci_blob_coords("x", &sample_hash(), &OCI);
        let m = oci_manifest_coords("x", &sample_hash(), &OCI);
        assert_ne!(b.path, m.path);
        assert!(b.path.starts_with("blobs/"));
        assert!(m.path.starts_with("manifests/"));
    }
}
