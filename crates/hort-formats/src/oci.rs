// OCI manifest streaming projector (see ADR 0026).
pub mod projection;

use std::io::Read;

use hort_domain::entities::artifact::Artifact;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::oci::{parse_oci_artifact_path, ManifestBlobRef, OciArtifactRole};
use hort_domain::ports::format_handler::{
    CompositeFormat, FormatHandler, GroupMembership, PayloadMaterialisation,
};
use hort_domain::types::{
    ArtifactCoords, ArtifactKind, EvidenceClass, EvidenceClasses, LayoutRule, ShapeRule,
};

/// Upper bound on the manifest bytes [`OciFormatHandler::extract_oci_manifest_blob_refs`]
/// reads from the caller's stream before parsing. Mirrors the write path's
/// `MANIFEST_BODY_MAX_BYTES` (`hort-http-oci::manifests_write`) — every
/// manifest already in CAS passed that same cap at ingest (push or
/// pull-through), so this is defence-in-depth against a corrupted stored
/// row, not a limit real manifests ever approach.
const MANIFEST_BLOB_REFS_MAX_BYTES: u64 = 1024 * 1024;

/// OCI format handler.
///
/// Unlike the single-file format handlers (PyPI, cargo, npm), OCI ingest
/// does NOT parse request paths into `ArtifactCoords` via
/// `FormatHandler::parse_download_path` — URL parsing happens in the
/// `/v2/*` request classifier, which constructs coords explicitly. The
/// trait method is present only to satisfy the port contract and returns
/// a validation error if ever called.
///
/// Group attachment is also explicit (see `classify_group_member`): OCI
/// groups are composed post-ingest from parsed manifest JSON in
/// `OciManifestUseCase::put_manifest`, not via the ingest-time hook.
/// Groups are composed only after JSON parse + digest lookup against
/// previously-uploaded blobs, which is outside the ingest-time hook's
/// contract (§2.14.2).
pub struct OciFormatHandler;

impl FormatHandler for OciFormatHandler {
    fn format_key(&self) -> &str {
        "oci"
    }

    /// An OCI row's path prefix is the only role signal it carries.
    ///
    /// `blobs/<name>/sha256:<hex>` is a blob — a layer or the image config —
    /// and `manifests/…` is a manifest or index. The two prefixes are
    /// disjoint by construction (they are what keeps a manifest and a
    /// blob sharing bytes from colliding on `(repository_id, path)`).
    ///
    /// The role is read with no reference to the name, which is why a path
    /// that carries none — a row the identity rewrite in
    /// `migrations/047_oci_artifact_paths_carry_the_name.sql` deliberately
    /// left behind — still classifies. A blob is a blob whichever release
    /// wrote its path; what such a row loses is reachability under a name it
    /// does not carry, which is a decision for the read paths and not for a
    /// role classifier.
    ///
    /// **Why a layer and a config share one kind.** Every blob is stored
    /// with `content_type: application/octet-stream` regardless of the
    /// role the manifest that names it assigns it (see
    /// [`is_provenance_constituent`](Self::is_provenance_constituent) for
    /// the same reasoning applied to provenance), and the role lives in
    /// the *manifest's* descriptor, not on the blob's own row. So no
    /// classification of the row can tell a `tar+gzip` layer from a JSON
    /// config, and inventing the distinction here would mean guessing.
    /// [`ArtifactKind::OciBlob`] states the honest fact and leaves the
    /// rest to two parties that can answer it: the materialiser has the
    /// bytes and reads the container out of them, and the application
    /// layer has the registry's other manifests and reads the **declared
    /// role** out of them
    /// (`hort_app::use_cases::layer_role_resolution`). Both are needed —
    /// a tar can be a root filesystem, and an OCI artifact's payload
    /// layer is a tar that is not one, so the container alone would make
    /// the materialisation a coincidence rather than a decision
    /// (ADR 0064 D6).
    fn scan_kind(&self, artifact: &Artifact) -> ArtifactKind {
        match parse_oci_artifact_path(&artifact.path).map(|parsed| parsed.role) {
            Some(OciArtifactRole::Blob) => ArtifactKind::OciBlob,
            Some(OciArtifactRole::Manifest) => ArtifactKind::OciManifest,
            None => ArtifactKind::Other,
        }
    }

    /// OCI composes: an image is assembled from the blobs a manifest names,
    /// and the composed image is the unit of filesystem assessment
    /// (ADR 0064). The capability is this handler itself, so the roles it
    /// gives are answered by the same implementation that gives the shapes
    /// they are answered for — see the [`CompositeFormat`] impl below.
    fn composite_format(&self) -> Option<&dyn CompositeFormat> {
        Some(self)
    }

    /// `Some(self)` — a blob has a layout a content scanner reads; see the
    /// [`PayloadMaterialisation`] impl below.
    fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
        Some(self)
    }

    /// The tag listing: an OCI repository names its images by tag, not by
    /// a version a registry could order, so its protocol answers "what is
    /// published" with the distribution spec's `GET /v2/<name>/tags/list`.
    /// Hort serves an OCI repository's images under `<repository>/<name>`,
    /// so that is the `<name>` the request carries.
    fn native_version_listing(&self, repository_key: &str, package: &str) -> Option<String> {
        Some(format!("GET /v2/{repository_key}/{package}/tags/list"))
    }

    /// OCI image names are canonical as uploaded — the spec's name grammar
    /// (`[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*`)
    /// is the normalisation. Returning the input verbatim is the correct
    /// implementation.
    fn normalize_name(&self, name: &str) -> String {
        name.to_owned()
    }

    /// OCI coords come from the `/v2/*` request classifier, not this trait.
    /// The classifier calls `OciManifestUseCase` / `OciBlobUseCase` directly
    /// with a pre-constructed `ArtifactCoords`; this method is never on the
    /// hot path. Returning an error preserves the port contract (the method
    /// must be present) without requiring a fictional URL grammar.
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        Err(DomainError::Validation(
            "oci handlers supply coords directly".into(),
        ))
    }

    /// An image carries its layers, so every component an OCI BOM could
    /// list is code physically inside the artifact — the one format in
    /// this build for which "my payload contains my components" is a
    /// positive claim rather than an inherited default. Stated explicitly
    /// for the same reason as `classify_group_member` below: it puts the
    /// claim beside the handler that makes it, so the census of which
    /// formats contain their closure is one grep over these impls rather
    /// than a list held somewhere else. (The trait default is `true`, and
    /// nothing consults it for OCI today — this handler extracts no SBOM.)
    fn payload_contains_components(&self) -> bool {
        true
    }

    /// Explicit override returning `None` — the trait default would give
    /// the same value, but the explicit override documents the §2.14.2
    /// rationale at the impl site: OCI group attachment is explicit in
    /// the manifest-PUT handler (`OciManifestUseCase::put_manifest`
    /// parses the manifest JSON, resolves blob references, and calls
    /// `ArtifactGroupUseCase::add_member` once per member), not implicit
    /// per ingest. Individual blob uploads (config, layer, manifest
    /// bytes) carry no group information — the manifest does, but only
    /// after JSON parse + digest lookup against previously-uploaded
    /// blobs, which is outside the ingest-time hook's contract.
    fn classify_group_member(
        &self,
        _coords: &ArtifactCoords,
        _path: &str,
    ) -> Option<GroupMembership> {
        None
    }

    /// OCI's protocol embeds the digest in the request itself —
    /// `/v2/{name}/blobs/sha256:<digest>` for blobs and the
    /// `Docker-Content-Digest` header for manifests. The use case reads
    /// the digest from the `VerifiedIngestRequest::ProtocolNative` variant
    /// rather than calling
    /// [`upstream_checksum_metadata_path`](FormatHandler::upstream_checksum_metadata_path),
    /// which stays at its default `None` (see ADR 0006 §9).
    fn protocol_native_integrity(&self) -> bool {
        true
    }

    /// Blob rows (an image's config + layers) are constituents; manifests
    /// and indexes are subjects.
    ///
    /// cosign signs a manifest or index digest, and those signed bytes
    /// transitively bind every blob digest they name — so a blob has no
    /// attestation of its own and never will. Its clearance arrives from
    /// its subject, via the verify-time cascade or the ingest-time
    /// late-joiner self-clear.
    ///
    /// The discriminator is the row's own `path`: the OCI adapter projects
    /// blobs at `blobs/<name>/sha256:<hex>` and manifests/indexes at
    /// `manifests/<name>/sha256:<hex>`, and the two roles are disjoint by
    /// construction (they are what keeps a manifest and a blob sharing
    /// bytes from colliding on `(repository_id, path)`). Media type is
    /// deliberately NOT consulted: every blob is stored as
    /// `application/octet-stream` regardless of whether the manifest that
    /// names it calls it a config or a layer, so the path is both the
    /// narrower and the more stable signal.
    fn is_provenance_constituent(&self, artifact: &Artifact) -> bool {
        matches!(
            parse_oci_artifact_path(&artifact.path),
            Some(path) if path.role == OciArtifactRole::Blob
        )
    }

    /// Reads `content` under [`MANIFEST_BLOB_REFS_MAX_BYTES`] and delegates
    /// the parse to [`hort_domain::oci::manifest_blob_refs`] — the pure
    /// domain helper is the single source of truth for the single-image
    /// manifest shape, shared with the provenance cascade's
    /// `manifest_blob_digests`.
    fn extract_oci_manifest_blob_refs(
        &self,
        _coords: &ArtifactCoords,
        content: &mut dyn Read,
    ) -> DomainResult<Vec<ManifestBlobRef>> {
        let mut buf = Vec::new();
        content
            .take(MANIFEST_BLOB_REFS_MAX_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| DomainError::Invariant(format!("manifest re-read failed: {e}")))?;
        hort_domain::oci::manifest_blob_refs(&buf)
    }
}

/// The composition an OCI repository's rows make (ADR 0064 D1–D4), over
/// the shapes [`FormatHandler::scan_kind`] above gives those rows.
impl CompositeFormat for OciFormatHandler {
    /// A manifest row is the composed image — the row the composite
    /// verdict lives on (ADR 0064 D4).
    fn composition_kind(&self) -> ArtifactKind {
        ArtifactKind::OciManifest
    }

    /// An OCI blob is a constituent: its bytes are one step in building a
    /// root filesystem, and the package set of the filesystem they end up
    /// in is not a function of the package sets its layers report on their
    /// own. A later layer adds packages an earlier one cannot be read for,
    /// and removes packages it carries. So a statement about what is
    /// *installed* in a layer's isolated tree is a statement about a tree
    /// nothing runs, and ADR 0064 D2 places it with the composition. A
    /// config blob shares the shape — the row cannot tell the two apart,
    /// see `scan_kind` — and carries no package surface, so answering for
    /// it moves nothing it has.
    ///
    /// The manifest is **not** a constituent: it is the composition, and
    /// answering `true` for it would move the verdict off the only row
    /// that holds one. A row `scan_kind` does not claim (`Other`) is
    /// neither, and no OCI row has any other shape. Exhaustive with no
    /// wildcard arm, so a new shape has to state which side of the line
    /// it is on here, where the format that produces it decides.
    fn is_constituent_kind(&self, kind: ArtifactKind) -> bool {
        match kind {
            ArtifactKind::OciBlob => true,
            ArtifactKind::OciManifest
            | ArtifactKind::MavenJar
            | ArtifactKind::MavenPom
            | ArtifactKind::NpmTarball
            | ArtifactKind::CargoCrate
            | ArtifactKind::PyWheel
            | ArtifactKind::PySdist
            | ArtifactKind::Other => false,
        }
    }
}

/// How an OCI row's bytes are laid out for a content scanner, over the
/// shapes [`FormatHandler::scan_kind`] above gives those rows.
impl PayloadMaterialisation for OciFormatHandler {
    /// - **A blob** is [`PayloadShape::Opaque`]: the row cannot say whether
    ///   it is a `tar+gzip` layer, an uncompressed tar or a JSON config
    ///   (see `scan_kind`), so the consumer recognises the container from
    ///   the bytes. What a layer is read for is the installed package
    ///   database of the root filesystem it is a step towards, so its
    ///   evidence is [`EvidenceClass::Installed`]. Whether a tar blob is
    ///   such a step at all is the role the manifests declare for it
    ///   (ADR 0064 D6), which travels beside the layout rather than in it:
    ///   it is a statement about other rows, not about this one's bytes.
    /// - **A manifest** has no layout. It is the composition (ADR 0064 D4),
    ///   materialised from its constituents' own descriptors rather than
    ///   from the manifest's bytes — which carry no package content.
    ///
    /// Exhaustive with no wildcard arm. A layout answered `None` by
    /// default is a row no scanner reads, and the abstention that follows
    /// does not hold it — so a new shape has to say here, where its format
    /// decides, whether it has one.
    fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
        match kind {
            ArtifactKind::OciBlob => Some(LayoutRule::new(
                ShapeRule::Opaque,
                EvidenceClasses::only(EvidenceClass::Installed),
            )),
            ArtifactKind::OciManifest
            | ArtifactKind::MavenJar
            | ArtifactKind::MavenPom
            | ArtifactKind::NpmTarball
            | ArtifactKind::CargoCrate
            | ArtifactKind::PyWheel
            | ArtifactKind::PySdist
            | ArtifactKind::Other => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::format_handler::payload_layout_of;
    use hort_domain::types::{CompositionRole, PayloadLayout, PayloadShape};

    use super::*;

    fn handler() -> OciFormatHandler {
        OciFormatHandler
    }

    #[test]
    fn format_returns_oci() {
        assert_eq!(handler().format_key(), "oci");
    }

    /// OCI lists no versions a registry could order, so its refusal
    /// points at the tag listing — under the repository the image is
    /// served from, with a nested image name kept whole.
    #[test]
    fn native_version_listing_is_the_tag_listing_under_the_repository() {
        assert!(handler().version_discovery().is_none());
        assert_eq!(
            handler().native_version_listing("mikrobi", "rails"),
            Some("GET /v2/mikrobi/rails/tags/list".to_string())
        );
        assert_eq!(
            handler().native_version_listing("docker-proxy", "library/alpine"),
            Some("GET /v2/docker-proxy/library/alpine/tags/list".to_string())
        );
    }

    #[test]
    fn normalize_name_is_identity() {
        // Mixed case, separators, nested paths — all must pass through
        // untouched. OCI image names are canonical as uploaded per the
        // distribution-spec name grammar.
        assert_eq!(handler().normalize_name("nginx"), "nginx");
        assert_eq!(handler().normalize_name("library/nginx"), "library/nginx");
        assert_eq!(
            handler().normalize_name("example.com/org/repo"),
            "example.com/org/repo"
        );
        assert_eq!(handler().normalize_name(""), "");
    }

    #[test]
    fn parse_download_path_returns_validation_error() {
        let err = handler()
            .parse_download_path("/v2/library/nginx/manifests/latest")
            .unwrap_err();
        match err {
            DomainError::Validation(msg) => {
                assert!(
                    msg.contains("oci handlers supply coords directly"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[test]
    fn classify_group_member_returns_none() {
        // Covers all OCI ingest shapes: a blob path, a manifest path,
        // an empty path. None must return group membership.
        let coords = ArtifactCoords {
            name: "library/nginx".into(),
            name_as_published: "library/nginx".into(),
            version: Some("sha256:abc".into()),
            path: "blobs/sha256:abc".into(),
            format: RepositoryFormat::Oci,
            metadata: serde_json::Value::Null,
        };
        assert!(handler()
            .classify_group_member(&coords, &coords.path)
            .is_none());

        let empty_path = ArtifactCoords {
            path: String::new(),
            ..coords.clone()
        };
        assert!(handler()
            .classify_group_member(&empty_path, &empty_path.path)
            .is_none());
    }

    /// OCI overrides `protocol_native_integrity` to `true` because the
    /// protocol embeds the digest in the request (see ADR 0006 §9).
    #[test]
    fn protocol_native_integrity_is_true() {
        assert!(handler().protocol_native_integrity());
    }

    /// OCI does not implement the `VersionDiscovery` capability group
    /// (issue #58) — `version_discovery()` inherits the `FormatHandler`
    /// accessor's `None` default. Structural replacement for the two
    /// former per-method tests (`extract_dependency_specs_inherits_default_empty_vec`
    /// / `resolve_range_max_inherits_default_none`), which lost their
    /// subject when those methods moved off `FormatHandler` onto
    /// `VersionDiscovery` — their reasoning is preserved here rather than
    /// discarded:
    ///
    /// - **No declared runtime deps.** OCI tags are exact pointers, not
    ///   version ranges; there is no notion of "declared runtime deps"
    ///   for an OCI image at this layer (honest-degradation rule: OCI
    ///   quarantine `503`s rather than substitute).
    /// - **No range concept.** OCI tags are not ranges, so there is
    ///   nothing for `resolve_range_max` to resolve against.
    ///
    /// Regression guard: OCI declaring `VersionDiscovery` participation
    /// would silently start enqueuing prefetch jobs for OCI artifacts,
    /// reintroducing the substitution behaviour the OCI handler explicitly
    /// rejects (see explanation/prefetch-pipeline.md).
    #[test]
    fn does_not_implement_version_discovery() {
        assert!(handler().version_discovery().is_none());
    }

    // ------------------------------------------------------------------
    // extract_oci_manifest_blob_refs (oci-membership-edge-backfill)
    // ------------------------------------------------------------------

    fn manifest_coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "library/nginx".into(),
            name_as_published: "library/nginx".into(),
            version: None,
            path: "manifests/sha256:abc".into(),
            format: RepositoryFormat::Oci,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn extract_oci_manifest_blob_refs_parses_config_and_layers() {
        let hc = "c".repeat(64);
        let ha = "a".repeat(64);
        let body = serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{hc}") },
            "layers": [ { "digest": format!("sha256:{ha}") } ],
        })
        .to_string();
        let mut reader = body.as_bytes();
        let refs = handler()
            .extract_oci_manifest_blob_refs(&manifest_coords(), &mut reader)
            .expect("valid manifest parses");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].role, hort_domain::oci::ManifestBlobRole::Config);
        assert_eq!(refs[0].hash.as_ref(), hc.as_str());
        assert_eq!(refs[1].role, hort_domain::oci::ManifestBlobRole::Layer);
        assert_eq!(refs[1].hash.as_ref(), ha.as_str());
    }

    #[test]
    fn extract_oci_manifest_blob_refs_rejects_malformed_json() {
        let mut reader: &[u8] = b"not json";
        let err = handler()
            .extract_oci_manifest_blob_refs(&manifest_coords(), &mut reader)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn extract_oci_manifest_blob_refs_bounds_the_read() {
        // A body larger than the cap must not be fully buffered — the
        // truncated (and therefore invalid) JSON surfaces as a
        // Validation error, never an unbounded read.
        let oversized = vec![b'a'; (MANIFEST_BLOB_REFS_MAX_BYTES as usize) + 1024];
        let mut reader: &[u8] = &oversized;
        let err = handler()
            .extract_oci_manifest_blob_refs(&manifest_coords(), &mut reader)
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    /// Every non-OCI-shaped call still parses through the trait's
    /// default-free OCI override (OCI is the only implementer that
    /// overrides this method) — an empty manifest (an index, or a
    /// config-less/layer-less object) yields `Ok(vec![])`, not an error.
    #[test]
    fn extract_oci_manifest_blob_refs_empty_object_is_empty() {
        let mut reader: &[u8] = b"{}";
        let refs = handler()
            .extract_oci_manifest_blob_refs(&manifest_coords(), &mut reader)
            .expect("empty object is a valid (empty) manifest");
        assert!(refs.is_empty());
    }

    // -- is_provenance_constituent ------------------------------------------

    /// An OCI artifact row at `path`, otherwise irrelevant to the
    /// classification (which reads nothing else).
    fn artifact_at(path: &str) -> Artifact {
        Artifact {
            // `Default::default()` rather than a named `Uuid` — the
            // classification reads only `path`, and hort-formats has no
            // direct `uuid` dependency to name the type with.
            id: Default::default(),
            repository_id: Default::default(),
            name: "library/nginx".into(),
            name_as_published: "library/nginx".into(),
            version: None,
            path: path.into(),
            size_bytes: 42,
            sha256_checksum: "a".repeat(64).parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: hort_domain::entities::artifact::QuarantineStatus::Quarantined,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            deleted_at: None,
        }
    }

    /// Config and layer blobs are constituents: cosign signs the
    /// manifest/index digest, so a blob has no attestation of its own and
    /// is cleared by its subject.
    #[test]
    fn blob_rows_are_provenance_constituents() {
        let hex = "b".repeat(64);
        assert!(handler()
            .is_provenance_constituent(&artifact_at(&format!("blobs/library/nginx/sha256:{hex}"))));
        assert!(handler().is_provenance_constituent(&artifact_at(&format!("blobs/sha256:{hex}"))));
        assert!(handler()
            .is_provenance_constituent(&artifact_at(&format!("blobs/manifests/sha256:{hex}"))));
    }

    /// Manifests and indexes are SUBJECTS — they are the digests cosign
    /// signs. Classifying one as a constituent would suppress the
    /// unsigned-at-expiry rejection that `provenance_mode: required`
    /// exists to enforce.
    #[test]
    fn manifest_and_index_rows_are_not_provenance_constituents() {
        let hex = "b".repeat(64);
        assert!(!handler().is_provenance_constituent(&artifact_at(&format!(
            "manifests/library/nginx/sha256:{hex}"
        ))));
        // The OCI group root, whose path is the empty string by contract.
        assert!(!handler().is_provenance_constituent(&artifact_at("")));
    }

    /// The discriminator is anchored at the START of the path. A row whose
    /// path merely CONTAINS the blob prefix later on is not a blob row —
    /// accepting it would let a crafted path suppress a subject's
    /// rejection.
    #[test]
    fn constituent_classification_is_prefix_anchored() {
        let hex = "b".repeat(64);
        assert!(!handler().is_provenance_constituent(&artifact_at(&format!(
            "manifests/blobs/library/nginx/sha256:{hex}"
        ))));
        // A different digest algorithm is not the CAS keyspace OCI blobs
        // are projected into, so it is not a blob row either.
        assert!(
            !handler().is_provenance_constituent(&artifact_at(&format!("blobs/name/sha512:{hex}")))
        );
    }

    // -- scan_kind -----------------------------------------------------------

    /// The parsed path is the only role signal an OCI row carries: a
    /// blob is a blob (layer or config — indistinguishable from the row),
    /// a manifest is a manifest, and anything else is unclaimed.
    #[test]
    fn scan_kind_splits_blobs_from_manifests_by_path_role() {
        let h = handler();
        let hex = "c".repeat(64);
        assert_eq!(
            h.scan_kind(&artifact_at(&format!("blobs/library/nginx/sha256:{hex}"))),
            ArtifactKind::OciBlob
        );
        assert_eq!(
            h.scan_kind(&artifact_at(&format!("manifests/blobs/sha256:{hex}"))),
            ArtifactKind::OciManifest
        );
        assert_eq!(
            h.scan_kind(&artifact_at(&format!("manifests/sha256:{hex}"))),
            ArtifactKind::OciManifest
        );
        assert_eq!(
            h.scan_kind(&artifact_at("manifests/v1.2.3")),
            ArtifactKind::Other
        );
        assert_eq!(
            h.scan_kind(&artifact_at("referrers/sha256:abc")),
            ArtifactKind::Other
        );
    }

    /// A blob is opaque — the bytes, not the row, say which container it is
    /// — and read for the installed tree it is a step towards. A manifest
    /// has none: it is the composition, assembled from its constituents.
    #[test]
    fn only_a_blob_has_a_layout_and_it_is_opaque() {
        let h = handler();
        let row = artifact_at("blobs/sha256:abc");
        assert_eq!(
            payload_layout_of(&h, ArtifactKind::OciBlob, &row),
            Some(PayloadLayout::new(
                PayloadShape::Opaque,
                EvidenceClasses::only(EvidenceClass::Installed)
            ))
        );
        assert!(h.payload_materialisation().is_some());
        for kind in [
            ArtifactKind::OciManifest,
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::Other,
        ] {
            assert_eq!(payload_layout_of(&h, kind, &row), None, "{kind}");
        }
    }

    // -- composite_format ----------------------------------------------------

    /// OCI composes, and every row it serves answers the role its shape
    /// gives it: a blob is a constituent, a manifest the composition, an
    /// unclaimed path neither. Read through `CompositionRole::of` — the
    /// one place the two answers combine — over rows this handler
    /// classified itself, so the test is about the roles the scan path
    /// actually reads.
    #[test]
    fn every_oci_row_answers_the_role_its_shape_gives_it() {
        let h = handler();
        assert!(h.composite_format().is_some(), "OCI is a composing format");
        let hex = "d".repeat(64);
        for (path, role) in [
            (
                format!("blobs/library/nginx/sha256:{hex}"),
                CompositionRole::Constituent,
            ),
            (
                format!("manifests/sha256:{hex}"),
                CompositionRole::Composition,
            ),
            ("manifests/v1.2.3".to_string(), CompositionRole::Neither),
        ] {
            let kind = h.scan_kind(&artifact_at(&path));
            assert_eq!(CompositionRole::of(&h, kind), role, "{path} ({kind})");
        }
    }

    /// Every shape outside OCI's two is neither — including the ones other
    /// formats produce, which an OCI handler never gives a row but which
    /// the exhaustive match still has to place.
    #[test]
    fn no_shape_but_an_oci_blob_is_an_oci_constituent() {
        let h = handler();
        for kind in [
            ArtifactKind::MavenJar,
            ArtifactKind::MavenPom,
            ArtifactKind::NpmTarball,
            ArtifactKind::CargoCrate,
            ArtifactKind::PyWheel,
            ArtifactKind::PySdist,
            ArtifactKind::OciManifest,
            ArtifactKind::Other,
        ] {
            assert!(!h.is_constituent_kind(kind), "{kind}");
        }
        assert!(h.is_constituent_kind(ArtifactKind::OciBlob));
        assert_eq!(h.composition_kind(), ArtifactKind::OciManifest);
    }
}
