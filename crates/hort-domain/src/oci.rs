//! OCI manifest parsing helpers — pure Rust, zero I/O. See ADR 0027.
//!
//! [`sigstore_bundle_layers`] extracts the CAS content hashes of the Sigstore
//! bundle blob(s) a cosign referrer manifest carries, so the provenance
//! orchestrator can read the *bundle* bytes (not the manifest bytes) the
//! Sigstore verifier needs. The same [`SIGSTORE_BUNDLE_MEDIA_TYPE`]
//! discriminator identifies "this OCI referrer is a cosign
//! signature/attestation" on the push-path reconcile.
//!
//! Two of the parsers here read the same `config` + `layers[]` descriptors with
//! **opposite** postures, and a reader must not pick one by name alone:
//! [`manifest_blob_refs`] skips a descriptor it cannot resolve (safe for a
//! clearance cascade — an unresolved constituent is one that does not get
//! cleared), while [`strict_manifest_nomination`] refuses and names the
//! offender (safe for a scan input — a skipped layer is a strict subset of the
//! image that gets analysed and reported as the image). See ADR 0064 D1.
//!
//! [`index_child_descriptors`] needs **both** postures over one document, and
//! so resolves the choice differently: it reports every unresolvable child
//! rather than deciding, and [`IndexChildren`] makes each caller name which
//! posture it is taking. An admission gate refuses the index; a reader of an
//! already-stored index skips the child and says so. Returning bare hashes —
//! which this parse once did — is what let both callers take the skipping
//! posture without either of them choosing it.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use serde::Deserialize;

use crate::error::{DomainError, DomainResult};
use crate::types::ContentHash;

/// The OCI `artifactType` / layer `mediaType` of a Sigstore bundle — the
/// `application/vnd.dev.sigstore.bundle.v0.3+json` format the Sigstore
/// verifier (`hort-adapters-provenance-sigstore`) consumes. The single discriminator
/// for "this OCI referrer is a cosign signature/attestation."
pub const SIGSTORE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// The OCI layer `mediaType` of a legacy cosign `simplesigning` signature —
/// the `cosign sign --key` shape (ADR 0039). The layer blob is the
/// `simplesigning` JSON payload (carrying `critical.image.docker-manifest-digest`);
/// the detached signature rides the layer annotation
/// [`COSIGN_SIGNATURE_ANNOTATION`]. Distinct from [`SIGSTORE_BUNDLE_MEDIA_TYPE`]
/// (the keyless v0.3 bundle) — the keyed verifier reads this shape, the Sigstore
/// verifier reads that one.
pub const COSIGN_SIMPLESIGNING_MEDIA_TYPE: &str =
    "application/vnd.dev.cosign.simplesigning.v1+json";

/// The OCI layer annotation key carrying the base64 detached cosign signature
/// over a [`COSIGN_SIMPLESIGNING_MEDIA_TYPE`] payload layer.
pub const COSIGN_SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";

/// The media type of an **in-toto Statement** carried in a DSSE envelope:
/// `application/vnd.in-toto+json`, the envelope media type the in-toto
/// Attestation Framework defines and the value a cosign attestation's DSSE
/// `payloadType` carries (see [`crate::provenance_bundle`]).
///
/// It is also the layer `mediaType` of a **BuildKit attestation manifest** —
/// the SLSA-provenance sibling every multi-arch index `docker buildx` produces
/// binds beside its platform children. That manifest's config is image-shaped
/// (`rootfs.type: layers`, one `diff_id` per payload), so nothing about the
/// config distinguishes it from a runnable image; the layer's declared payload
/// format is the only thing in either document that does. See
/// [`layer_media_type_is_non_filesystem_payload`].
pub const IN_TOTO_STATEMENT_MEDIA_TYPE: &str = "application/vnd.in-toto+json";

/// The media type of an SPDX software bill of materials in its JSON
/// serialisation: `application/spdx+json`, the value the SPDX specification
/// registers for that serialisation and the layer `mediaType` an SBOM
/// attachment manifest carries its document under.
pub const SPDX_JSON_MEDIA_TYPE: &str = "application/spdx+json";

/// The media type of a CycloneDX software bill of materials in its JSON
/// serialisation: `application/vnd.cyclonedx+json` — the SBOM format's
/// registered media type, and the other spelling an SBOM attachment manifest
/// declares its payload layer with.
pub const CYCLONEDX_JSON_MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";

/// Role prefixes for OCI artifact paths. The role leads the
/// `role/<name>/sha256:<hex>` path, and led the name-free
/// `role/sha256:<hex>` shape that preceded it. Keeping the role first lets a
/// name literally equal to `blobs` or `manifests` classify by the role it
/// actually carries.
pub const OCI_BLOB_PATH_PREFIX: &str = "blobs/";
pub const OCI_MANIFEST_PATH_PREFIX: &str = "manifests/";

/// The role of an OCI artifact row, independent of its image name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciArtifactRole {
    Blob,
    Manifest,
}

impl OciArtifactRole {
    /// Prefix shared by scoped and legacy paths for this role.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Blob => OCI_BLOB_PATH_PREFIX,
            Self::Manifest => OCI_MANIFEST_PATH_PREFIX,
        }
    }
}

/// Parsed OCI artifact identity.
///
/// `name: None` is the name-free shape rows carried before the name moved
/// into the identity key. **Nothing builds one** — [`oci_artifact_path`] is
/// the only builder and it always writes the name — and nothing looks a row
/// up by one: the rewrite in `migrations/047_oci_artifact_paths_carry_the_name.sql`
/// gives every such path its name, and the arm survives for the rows that
/// rewrite deliberately leaves (a name outside this grammar, or a row whose
/// name-carrying twin already holds the target path). The parse still reports
/// the role for them, because a blob is a blob whichever release wrote its
/// path — what `None` no longer buys is reachability under a name the row does
/// not carry, so every name-scoped decision reads it as "not the asked name".
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedOciArtifactPath<'a> {
    pub role: OciArtifactRole,
    pub name: Option<&'a str>,
    pub digest: &'a str,
}

/// Build the name-scoped identity path — the only path any write produces.
pub fn oci_artifact_path(role: OciArtifactRole, name: &str, digest: &ContentHash) -> String {
    format!("{}{name}/sha256:{}", role.prefix(), digest.as_ref())
}

/// Parse either path shape, validating the role, name, and SHA-256 segment.
pub fn parse_oci_artifact_path(path: &str) -> Option<ParsedOciArtifactPath<'_>> {
    let (role, rest) = if let Some(rest) = path.strip_prefix(OCI_BLOB_PATH_PREFIX) {
        (OciArtifactRole::Blob, rest)
    } else {
        (
            OciArtifactRole::Manifest,
            path.strip_prefix(OCI_MANIFEST_PATH_PREFIX)?,
        )
    };
    let (name, digest) = match rest.rsplit_once('/') {
        Some((name, digest)) if valid_oci_path_name(name) => (Some(name), digest),
        Some(_) => return None,
        None => (None, rest),
    };
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    Some(ParsedOciArtifactPath { role, name, digest })
}

fn valid_oci_path_name(name: &str) -> bool {
    name.len() <= 256
        && name.split('/').count() <= 8
        && name.split('/').all(|part| {
            !part.is_empty()
                && part.split(['.', '_', '-']).all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                })
        })
}

#[cfg(test)]
mod oci_path_tests {
    use super::*;

    #[test]
    fn the_built_path_round_trips_with_its_name() {
        let hash: ContentHash = "a".repeat(64).parse().unwrap();
        for role in [OciArtifactRole::Blob, OciArtifactRole::Manifest] {
            for name in ["library/nginx", "single", "blobs", "manifests"] {
                let path = oci_artifact_path(role, name, &hash);
                assert_eq!(
                    parse_oci_artifact_path(&path),
                    Some(ParsedOciArtifactPath {
                        role,
                        name: Some(name),
                        digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    })
                );
            }
        }
    }

    /// A name-free path is no longer built by anything, and the rows the
    /// rewrite leaves behind still have to classify: the parse reports their
    /// role and reports the namespace as unknown, which is what makes every
    /// name-scoped read refuse them.
    #[test]
    fn a_name_free_residue_path_classifies_its_role_with_no_name() {
        let hex = "a".repeat(64);
        for (path, role) in [
            (format!("blobs/sha256:{hex}"), OciArtifactRole::Blob),
            (format!("manifests/sha256:{hex}"), OciArtifactRole::Manifest),
        ] {
            let parsed = parse_oci_artifact_path(&path).expect("the residue shape still parses");
            assert_eq!(parsed.role, role);
            assert_eq!(parsed.name, None);
        }
    }

    #[test]
    fn malformed_paths_do_not_classify() {
        let hex = "a".repeat(64);
        for path in [
            format!("blobs/name/sha512:{hex}"),
            format!("blobs/foo//bar/sha256:{hex}"),
            format!("blobs/name/sha256:{}", "A".repeat(64)),
            format!("blobs/name/sha256:{}", "g".repeat(64)),
            format!("blobs/name/sha256:{}", "a".repeat(63)),
            format!("blobs/{}/sha256:{hex}", "a".repeat(257)),
            format!("blobs/a/b/c/d/e/f/g/h/i/sha256:{hex}"),
            format!("blobs/name-/sha256:{hex}"),
            format!("blobs/-name/sha256:{hex}"),
            format!("blobs/Name/sha256:{hex}"),
            format!("prefix/blobs/name/sha256:{hex}"),
        ] {
            assert_eq!(parse_oci_artifact_path(&path), None, "{path}");
        }
    }
}

/// The `mediaType` of an OCI image index (multi-arch "manifest of manifests"):
/// `application/vnd.oci.image.index.v1+json`. An index carries a `manifests[]`
/// array of child descriptors (one per platform) instead of `config`/`layers`.
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

/// The `mediaType` of a single-image OCI manifest:
/// `application/vnd.oci.image.manifest.v1+json` — the `config` + `layers[]`
/// shape, as opposed to [`OCI_IMAGE_INDEX_MEDIA_TYPE`]'s `manifests[]`.
///
/// Named here because a composed image's layout has to *write* it:
/// [`ImageLayout::manifest_media_type`] falls back to it for a manifest that
/// declares none, which the image spec permitted before it required the field.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// The `mediaType` of a Docker v2 manifest list — the Docker-schema analogue of
/// [`OCI_IMAGE_INDEX_MEDIA_TYPE`]. Same `manifests[]` shape; recognised so a
/// Docker-toolchain multi-arch push is treated as an index too.
pub const DOCKER_MANIFEST_LIST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";

/// The `mediaType` of a Docker v2 single-image manifest — the Docker-schema
/// analogue of [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`], exactly as
/// [`DOCKER_MANIFEST_LIST_MEDIA_TYPE`] is of [`OCI_IMAGE_INDEX_MEDIA_TYPE`].
///
/// Named here so the four types hort recognises are one set in one place:
/// [`declared_media_type_contradicts_shape`] refuses a document on the
/// strength of its declaration being recognised, and a vendor half missing
/// from that set would make a Docker-toolchain manifest's honest declaration
/// read as "a type hort cannot judge" — admitted, but with its own statement
/// about itself unusable.
pub const DOCKER_MANIFEST_V2_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v2+json";

/// Upper bound on the number of child descriptors [`index_child_descriptors`]
/// returns from a single image index, so a pathological `manifests[]` array
/// cannot force the caller to hold an unbounded reference set. Sized with
/// [`MAX_MANIFEST_BLOBS`], the other bound on what a manifest parse returns,
/// and like it a bound on a **read**: an index is not a composition, so the
/// whole-image assessment budget has nothing to say about how many children it
/// may bind. A real multi-arch index has a handful of children; 1024 is a generous
/// ceiling. An index declaring more than the cap is **rejected**
/// ([`DomainError::Validation`] from [`index_child_descriptors`]), never
/// truncated — an over-cap index is refused rather than silently accepted with
/// un-linked children.
const MAX_INDEX_CHILDREN: usize = 1024;

/// Minimal OCI image-manifest projection — only the fields bundle-layer
/// extraction needs. `serde` ignores every other manifest field.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciManifest {
    #[serde(default)]
    artifact_type: Option<String>,
    #[serde(default)]
    layers: Vec<OciLayer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciLayer {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    /// Layer annotations — the keyed `simplesigning` signature rides
    /// `dev.cosignproject.cosign/signature` here. `serde` defaults to empty for
    /// the bundle/SBOM layers that carry none.
    #[serde(default)]
    annotations: std::collections::HashMap<String, String>,
}

/// Returns the CAS content hash of every layer carrying a Sigstore bundle.
///
/// Two recognition modes (ADR 0027):
/// 1. any layer whose `mediaType` is [`SIGSTORE_BUNDLE_MEDIA_TYPE`]; else
/// 2. the manifest-level `artifactType` is that type **and** there is exactly
///    one layer (cosign new-bundle-format with a generically-typed bundle
///    layer) — that single layer's digest.
///
/// A non-Sigstore referrer (SBOM, an attestation of another predicate, an
/// ordinary image manifest) yields `Ok(vec![])` — skipped, not an error. A
/// layer digest that is not a `sha256:` CAS digest (other algorithm, or
/// malformed hex) is skipped. Malformed / non-manifest JSON is
/// [`crate::error::DomainError::Validation`].
pub fn sigstore_bundle_layers(manifest_json: &[u8]) -> DomainResult<Vec<ContentHash>> {
    let manifest: OciManifest = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    // Mode 1: layers whose own `mediaType` is the Sigstore bundle type.
    let mut hashes: Vec<ContentHash> = manifest
        .layers
        .iter()
        .filter(|l| l.media_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE))
        .filter_map(|l| l.digest.as_deref().and_then(parse_sha256_digest))
        .collect();

    // Mode 2: the manifest-level `artifactType` marks it a bundle and there is
    // exactly one layer (cosign new-bundle-format with a generically-typed
    // bundle layer). Only consulted when mode 1 found nothing.
    if hashes.is_empty()
        && manifest.artifact_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE)
        && manifest.layers.len() == 1
    {
        if let Some(h) = manifest.layers[0]
            .digest
            .as_deref()
            .and_then(parse_sha256_digest)
        {
            hashes.push(h);
        }
    }

    Ok(hashes)
}

/// Returns `true` iff the manifest is a **pure** Sigstore-bundle referrer:
/// it parses, carries **at least one** layer, and **every** layer's
/// `mediaType` is [`SIGSTORE_BUNDLE_MEDIA_TYPE`].
///
/// This is the push-path *exemption* predicate (ADR 0027): a
/// pushed manifest that matches is landed via the narrow signature-ingest
/// path (status `None`, no scan, no provenance) instead of the generic
/// quarantine/scan pipeline. The exemption trigger is the manifest's
/// declared media types, which a write-authed pusher fully controls — so
/// the predicate is deliberately **stricter** than [`sigstore_bundle_layers`]
/// (which permissively extracts *any* bundle layer for the verifier to
/// read). Requiring *every* layer to be a bundle makes "exempted" ⟺
/// "carries no runnable content": a mixed manifest (one bundle layer plus a
/// `tar+gzip` malware layer) is **not** pure, so it stays scanned. This is
/// the load-bearing anti-scan-evasion guard.
///
/// Recognition is keyed solely on the per-layer `mediaType`; the
/// manifest-level `artifactType` Mode-2 fallback that [`sigstore_bundle_layers`]
/// uses for *reading* is deliberately **not** consulted here — an
/// `artifactType`-only signal would leave a layer's true content untyped
/// and unproven, undermining the "no runnable content" guarantee.
///
/// The manifest `config` descriptor is **intentionally not inspected**: the
/// "no runnable content" guarantee concerns *layers* (the bytes a runtime
/// extracts/runs), not the config blob, which is JSON image-metadata that is
/// never run (a cosign signature manifest's config is the empty `{}` blob).
/// Scanners scan layers, so a config of any media type widens no scan-evasion
/// surface; gating on every *layer* being a bundle is the complete control.
///
/// A manifest with zero layers (or no `layers` key) yields `false` (nothing
/// to exempt). Malformed / non-manifest JSON is
/// [`crate::error::DomainError::Validation`] — the same error shape
/// [`sigstore_bundle_layers`] produces.
pub fn is_pure_sigstore_bundle(manifest_json: &[u8]) -> DomainResult<bool> {
    let manifest: OciManifest = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    Ok(!manifest.layers.is_empty()
        && manifest
            .layers
            .iter()
            .all(|l| l.media_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE)))
}

/// Returns `true` iff the manifest is a **pure** cosign `simplesigning`
/// referrer: it parses, carries **at least one** layer, and **every** layer's
/// `mediaType` is [`COSIGN_SIMPLESIGNING_MEDIA_TYPE`]. The keyed counterpart of
/// [`is_pure_sigstore_bundle`] — the push-path scan exemption (ADR 0039 §8): a
/// keyed `.sig` is signature material, not runnable content, so it is landed via
/// the narrow signature-ingest path (status `None`, no scan, the `oci_subject`
/// link) like a keyless `.sig`. The "every layer" requirement is the same
/// anti-scan-evasion guard: a mixed manifest (a simplesigning layer plus a
/// `tar+gzip` malware layer) is **not** pure → it stays scanned.
///
/// Recognition is keyed solely on the per-layer `mediaType` (not the signature
/// annotation): the exemption is about "no runnable content", which the media
/// type alone establishes. Malformed / non-manifest JSON is
/// [`crate::error::DomainError::Validation`].
pub fn is_pure_simplesigning(manifest_json: &[u8]) -> DomainResult<bool> {
    let manifest: OciManifest = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    Ok(!manifest.layers.is_empty()
        && manifest
            .layers
            .iter()
            .all(|l| l.media_type.as_deref() == Some(COSIGN_SIMPLESIGNING_MEDIA_TYPE)))
}

/// Which recognised signature carriage a layer's declared `mediaType` names.
///
/// The two carriages ADR 0039 recognises, and nothing else — an unrecognised
/// media type maps to no carriage ([`Self::of_media_type`] returns `None`),
/// which is what keeps a future bundle format out of every decision keyed on
/// this type instead of being refused by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCarriage {
    /// [`SIGSTORE_BUNDLE_MEDIA_TYPE`] — a Sigstore v0.3 bundle, keyless
    /// (Fulcio cert) or cosign-v3 keyed (bare public key).
    SigstoreBundle,
    /// [`COSIGN_SIMPLESIGNING_MEDIA_TYPE`] — the legacy keyed
    /// `cosign sign --key` payload layer.
    Simplesigning,
}

impl SignatureCarriage {
    /// The carriage `media_type` names, or `None` when it names none.
    pub fn of_media_type(media_type: &str) -> Option<Self> {
        match media_type {
            SIGSTORE_BUNDLE_MEDIA_TYPE => Some(Self::SigstoreBundle),
            COSIGN_SIMPLESIGNING_MEDIA_TYPE => Some(Self::Simplesigning),
            _ => None,
        }
    }

    /// The layer `mediaType` this carriage is declared as — for a diagnostic
    /// that has the carriage in hand and must name what was declared.
    pub fn media_type(self) -> &'static str {
        match self {
            Self::SigstoreBundle => SIGSTORE_BUNDLE_MEDIA_TYPE,
            Self::Simplesigning => COSIGN_SIMPLESIGNING_MEDIA_TYPE,
        }
    }

    /// Does `layer_bytes` have the shape this carriage names?
    ///
    /// **Shape, never validity.** Whether a signature is *valid* needs the
    /// trust root and the subject's bytes and stays in the verifiers
    /// (`hort-adapters-provenance-*`); this answers only "is this the kind of
    /// thing it claims to be", which is what a push-time door can ask without
    /// becoming a verification — or a denial-of-service surface — on the write
    /// path.
    ///
    /// Each arm is at most as strict as the corresponding verifier's own read,
    /// so a `false` here means **no** verifier could have read the bytes
    /// either. See
    /// [`is_well_formed_sigstore_bundle`](crate::provenance_bundle::is_well_formed_sigstore_bundle)
    /// and
    /// [`simplesigning_subject_digest`](crate::provenance_bundle::simplesigning_subject_digest)
    /// for which conditions that leaves and why.
    pub fn accepts(self, layer_bytes: &[u8]) -> bool {
        match self {
            Self::SigstoreBundle => {
                crate::provenance_bundle::is_well_formed_sigstore_bundle(layer_bytes)
            }
            Self::Simplesigning => {
                crate::provenance_bundle::simplesigning_subject_digest(layer_bytes).is_some()
            }
        }
    }
}

/// One layer of a manifest whose declared `mediaType` names a recognised
/// signature carriage: the layer blob's CAS hash plus the carriage it was
/// declared as. Mirrors [`ManifestBlobRef`]'s shape — the hash is what a
/// consumer reads the bytes by, the second field is what it must know about
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredSignatureLayer {
    pub hash: ContentHash,
    pub carriage: SignatureCarriage,
}

/// Every layer of `manifest_json` whose declared `mediaType` names a
/// recognised signature carriage, in manifest order.
///
/// This is the per-layer counterpart of the two purity predicates: they answer
/// "is EVERY layer signature material" over the same declared media types,
/// this one hands back the layers themselves so a consumer can go and look at
/// the bytes behind them. A layer declaring an unrecognised media type is
/// **omitted**, not an error — on a manifest the purity predicates admit there
/// are none, and on any other manifest the caller is not asking about it.
///
/// A layer whose `digest` is absent, uses another algorithm, or is malformed
/// hex is likewise omitted: there is no CAS object to reach for, which is the
/// same skip [`sigstore_bundle_layers`] and [`manifest_blob_refs`] apply.
/// Malformed / non-manifest JSON is [`DomainError::Validation`], the error
/// shape every parser in this module produces.
pub fn declared_signature_layers(
    manifest_json: &[u8],
) -> DomainResult<Vec<DeclaredSignatureLayer>> {
    let manifest: OciManifest = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    Ok(manifest
        .layers
        .iter()
        .filter_map(|l| {
            let carriage = SignatureCarriage::of_media_type(l.media_type.as_deref()?)?;
            let hash = l.digest.as_deref().and_then(parse_sha256_digest)?;
            Some(DeclaredSignatureLayer { hash, carriage })
        })
        .collect())
}

/// One legacy cosign `simplesigning` signature carried on a `.sig` referrer:
/// the CAS hash of the payload-layer blob (the `simplesigning` JSON) plus the
/// base64 detached signature read from the layer's
/// [`COSIGN_SIGNATURE_ANNOTATION`]. The keyed verifier
/// (`hort-adapters-provenance-sigstore`) reads the payload blob by
/// `payload_layer` and verifies `signature` over it against the pinned key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimplesigningSignature {
    /// CAS content hash of the `simplesigning` payload-layer blob.
    pub payload_layer: ContentHash,
    /// The base64-encoded detached signature (the layer annotation value).
    pub signature: String,
}

/// Extract every legacy cosign `simplesigning` signature a `.sig` referrer
/// manifest carries — the keyed-provenance counterpart of
/// [`sigstore_bundle_layers`] (ADR 0039 §8). For each layer whose `mediaType`
/// is [`COSIGN_SIMPLESIGNING_MEDIA_TYPE`] that ALSO carries a non-empty
/// [`COSIGN_SIGNATURE_ANNOTATION`] and a `sha256:` digest, returns the payload
/// layer hash + the signature. A layer missing either the annotation or a usable
/// `sha256:` digest is **skipped** (not an error) — it cannot be verified. A
/// non-simplesigning referrer (a v0.3 bundle, an SBOM, an ordinary manifest)
/// yields `Ok(vec![])`. Malformed / non-manifest JSON is
/// [`crate::error::DomainError::Validation`] — the same error shape
/// [`sigstore_bundle_layers`] produces.
///
/// Unlike [`sigstore_bundle_layers`] there is no manifest-level `artifactType`
/// fallback: the keyed signature is intrinsically per-layer (payload digest +
/// annotation live on the layer), so an `artifactType`-only signal carries
/// neither and is meaningless here.
pub fn simplesigning_signature_layers(
    manifest_json: &[u8],
) -> DomainResult<Vec<SimplesigningSignature>> {
    let manifest: OciManifest = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    Ok(manifest
        .layers
        .iter()
        .filter(|l| l.media_type.as_deref() == Some(COSIGN_SIMPLESIGNING_MEDIA_TYPE))
        .filter_map(|l| {
            let payload_layer = l.digest.as_deref().and_then(parse_sha256_digest)?;
            let signature = l.annotations.get(COSIGN_SIGNATURE_ANNOTATION)?;
            if signature.is_empty() {
                return None;
            }
            Some(SimplesigningSignature {
                payload_layer,
                signature: signature.clone(),
            })
        })
        .collect())
}

/// Upper bound on the number of blob digests [`manifest_blob_digests`]
/// returns from a single image manifest (`config` + `layers[]`), so a
/// pathological manifest cannot force the provenance cascade to hold an
/// unbounded reference set. A manifest declaring more is **rejected**
/// ([`DomainError::Validation`]), never truncated — mirroring
/// [`index_child_descriptors`]'s over-cap posture.
///
/// **This is a bound on a *read*, and it deliberately does not track the
/// admission gate downward.** It used to say it mirrored the write path's own
/// cap, and that stopped being true when admission began deriving from
/// [`ImageBudget::max_manifest_blob_references`] — a tighter number, because an
/// artifact hort cannot assess is one it must not accept. Two things keep this
/// one where it is:
///
/// - The relation that matters is this bound against the **assessment budget**,
///   and it is deliberate: 256 constituents refuses the shape this parse admits
///   as well-formed, because the parse accepting a manifest is a statement
///   about the manifest being describable and not about hort agreeing to
///   assemble it. `the_shipped_budget_is_the_whole_images_and_not_a_blobs` pins
///   it. Collapsing the two numbers would make that relation false by
///   construction.
/// - The cascade reads manifests hort did **not** admit — already-stored rows,
///   and pull-through-registered ones. Lowering this would begin refusing
///   provenance resolution for legacy manifests carrying more references than
///   admission now accepts, which is a behaviour change on data already in the
///   catalog. Those manifests were admitted under a past cap and must stay
///   readable.
const MAX_MANIFEST_BLOBS: usize = 1024;

/// Minimal single-image-manifest projection for
/// [`manifest_blob_digests`] — only the `config` + `layers[]` descriptor
/// digests. A distinct type from [`OciManifest`] (whose parse the
/// media-type/annotation helpers share) so widening this projection can
/// never perturb those parsers. `serde` ignores every other field.
#[derive(Deserialize)]
struct OciManifestBlobRefs {
    #[serde(default)]
    config: Option<OciBlobDescriptor>,
    #[serde(default)]
    layers: Vec<OciBlobDescriptor>,
}

#[derive(Deserialize)]
struct OciBlobDescriptor {
    #[serde(default)]
    digest: Option<String>,
}

/// Returns the CAS content hash of every blob a **single-image manifest**
/// references: the `config` descriptor's digest plus each `layers[*]` digest,
/// in manifest order (config first).
///
/// This is the constituent-derivation primitive of the provenance-clearance
/// cascade (ADR 0039): a manifest's bytes bind its config/layer digests, so a
/// signature verified over the manifest (or over an index that binds the
/// manifest) covers exactly these blobs.
///
/// `sha256`-only: a descriptor whose digest uses another algorithm or is
/// malformed hex is **skipped** (not an error), mirroring
/// [`sigstore_bundle_layers`]. It does **not** mirror
/// [`index_child_descriptors`], which reports such a descriptor instead: an
/// index child's `digest` is a REQUIRED descriptor property and an index that
/// does not name one is refused at admission, while this parse feeds the
/// provenance-clearance cascade, where an unresolved constituent is simply one
/// that does not get cleared. A descriptor with no `digest`, a missing `config`,
/// or an absent `layers` key are likewise skipped/empty. An image index (no
/// `config`/`layers`) yields `Ok(vec![])`. A manifest declaring more than
/// [`MAX_MANIFEST_BLOBS`] config+layer descriptors is **rejected** as
/// [`DomainError::Validation`] — never silently truncated. Malformed /
/// non-object JSON is [`DomainError::Validation`] — the same error shape
/// [`sigstore_bundle_layers`] produces.
pub fn manifest_blob_digests(manifest_json: &[u8]) -> DomainResult<Vec<ContentHash>> {
    Ok(manifest_blob_refs(manifest_json)?
        .into_iter()
        .map(|r| r.hash)
        .collect())
}

/// Which single-image-manifest descriptor a [`ManifestBlobRef`] came from —
/// the `content_references.kind` discriminator the OCI membership-edge
/// writers (the manifest-PUT path and the pull-through register-only path)
/// key their row on: `"oci_config"` for [`Config`](Self::Config),
/// `"oci_layer"` for [`Layer`](Self::Layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestBlobRole {
    Config,
    Layer,
}

/// One config/layer descriptor resolved from a single-image manifest —
/// the CAS hash plus which descriptor it came from. [`manifest_blob_digests`]
/// collapses this to a flat hash list for the provenance cascade, which
/// treats config and layers uniformly; a consumer that must write a
/// per-role `content_references` edge (config vs. layer) needs the role
/// alongside the hash, which position-in-list alone cannot reliably encode
/// once a malformed descriptor is skipped ahead of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestBlobRef {
    pub hash: ContentHash,
    pub role: ManifestBlobRole,
}

/// Returns every blob a **single-image manifest** references, tagged with
/// which descriptor it came from — the role-preserving counterpart of
/// [`manifest_blob_digests`], which this function now implements. Same
/// parse, same cap, same skip/error posture (see that function's doc);
/// order is config first, then layers in manifest order.
pub fn manifest_blob_refs(manifest_json: &[u8]) -> DomainResult<Vec<ManifestBlobRef>> {
    let manifest: OciManifestBlobRefs = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    let declared = manifest.layers.len() + usize::from(manifest.config.is_some());
    if declared > MAX_MANIFEST_BLOBS {
        return Err(DomainError::Validation(format!(
            "image manifest references {declared} config/layer blobs; max is {MAX_MANIFEST_BLOBS}",
        )));
    }

    let config_ref = manifest.config.iter().filter_map(|d| {
        d.digest
            .as_deref()
            .and_then(parse_sha256_digest)
            .map(|hash| ManifestBlobRef {
                hash,
                role: ManifestBlobRole::Config,
            })
    });
    let layer_refs = manifest.layers.iter().filter_map(|d| {
        d.digest
            .as_deref()
            .and_then(parse_sha256_digest)
            .map(|hash| ManifestBlobRef {
                hash,
                role: ManifestBlobRole::Layer,
            })
    });

    Ok(config_ref.chain(layer_refs).collect())
}

// ---------------------------------------------------------------------------
// The strict single-image parse — the composed scan unit's input (ADR 0064 D1)
// ---------------------------------------------------------------------------

/// The OCI `mediaType` of an uncompressed image layer:
/// `application/vnd.oci.image.layer.v1.tar`.
const OCI_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";

/// The OCI `mediaType` of a gzip-compressed image layer:
/// `application/vnd.oci.image.layer.v1.tar+gzip` — what nearly every image in
/// circulation declares.
const OCI_LAYER_TAR_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// The OCI `mediaType` of a zstd-compressed image layer:
/// `application/vnd.oci.image.layer.v1.tar+zstd` — the third layer container
/// the image spec defines, declared by the toolchains that opt into zstd.
const OCI_LAYER_TAR_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

/// The Docker-schema analogue of [`OCI_LAYER_TAR_GZIP_MEDIA_TYPE`]:
/// `application/vnd.docker.image.rootfs.diff.tar.gzip`. A Docker-toolchain push
/// carries this spelling with the identical container behind it, so a composed
/// image must be derivable from either vocabulary.
const DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";

/// The only `rootfs.type` an OCI image config may declare. A config whose
/// `rootfs` says anything else does not describe a layered filesystem, so the
/// manifest's layer list is not the composition it claims to be.
const ROOTFS_TYPE_LAYERS: &str = "layers";

/// Whether a layer's declared `mediaType` names a container the composed image
/// can be read out of.
///
/// **The set is the scanner's reach, not hort's.** The materialisation under
/// ADR 0064 D1 copies each layer blob from CAS into `blobs/sha256/<digest>`
/// **verbatim** — it decompresses nothing, and cannot, because that path *is*
/// the digest of those bytes and the manifest's descriptors address them by it.
/// So hort's own decoder inventory does not constrain this set; what governs is
/// what the scanner opens once handed the layout.
///
/// That makes the set **measured rather than reasoned**. Against Trivy 0.76.2 —
/// the version `docker/Dockerfile.worker` pins — on hand-built two-layer
/// layouts whose lower layer carried `/etc/os-release` and a dpkg database and
/// whose upper layer carried a larger one and no OS marker of its own, an upper
/// layer declaring `tar`, `tar+gzip` or `tar+zstd` composed identically: same
/// detected OS, same package inventory (measured 2026-11-26). So the upper
/// layer's container did not change what the scanner read out of either layer.
///
/// Measured the same way, the scanner decides by **content** rather than by
/// the declared type — it composed a layer whose `mediaType` was an
/// unrecognised spelling but whose bytes were a plain tar, and it failed the
/// whole scan loudly, with no report, on one declaring `tar+gzip` whose bytes
/// it could not decompress. So this set is hort's own gate in front of that,
/// and refusing a spelling the spec does not define is stricter than the
/// scanner requires: the declared type is what a parse can check, and a
/// composition hort cannot describe is not one it should hand over.
///
/// Questioning the set means **redoing that measurement** against the pinned
/// version. It is deliberately not derivable from the container sniffing in
/// `hort-adapters-scanner-trivy::workspace`, which decodes a layer *itself* to
/// present one blob as a root filesystem — a different path, with a different
/// and narrower decoder inventory, and no authority over this one.
///
/// Everything outside the set is withheld by absence rather than by an
/// enumeration of bad types —
///
/// - a `+xz` or bzip2 spelling is not an OCI layer media type at all. The image
///   spec defines exactly `tar`, `tar+gzip`, `tar+zstd` and their
///   `nondistributable` variants, and Docker adds `…rootfs.diff.tar.gzip`; a
///   spelling nothing can legitimately produce is refused as unrecognised, not
///   as a container awaiting a decoder.
/// - a `nondistributable` / `foreign` layer is bytes that by declaration live
///   somewhere else — fetched from the descriptor's `urls` — so the registry
///   does not hold the composition at all. **That reason is independent of
///   decoding**, so it covers the `nondistributable` zstd spelling too:
///   narrowing the decoding reason must not be allowed to collapse the two.
/// - an unrecognised type names a container nothing has stated it can read.
///
///
/// One kind of declared type never reaches here at all, and the exception is
/// what keeps the three bullets above about *images*: a layer declaring a
/// payload format that is not a filesystem — an attestation, a signature, an
/// SBOM — is refused one stage earlier, by
/// [`layer_media_type_is_non_filesystem_payload`], because that manifest was
/// never an image and the question this function asks does not apply to it.
/// That is an enumeration of named types, in the opposite direction and for the
/// opposite outcome; the two docs explain each other.
/// All of them must refuse rather than drop: a dropped layer yields a **strict
/// subset** of the image, which a scanner then analyses and reports as the
/// image — a clean verdict about the wrong subject.
///
/// Growing this set is a claim about what the scanner composes, so it belongs
/// with a measurement that shows it, never ahead of one.
fn layer_media_type_is_openable(media_type: &str) -> bool {
    matches!(
        media_type,
        OCI_LAYER_TAR_MEDIA_TYPE
            | OCI_LAYER_TAR_GZIP_MEDIA_TYPE
            | OCI_LAYER_TAR_ZSTD_MEDIA_TYPE
            | DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE
    )
}

/// Whether a layer's declared `mediaType` names a payload format that is **not
/// a filesystem at all** — an attestation, a signature, an SBOM document.
///
/// The counterpart of [`layer_media_type_is_openable`] and deliberately not its
/// complement. Both read the same field and they answer different questions:
///
/// - *openable* asks whether a composed image's layer can be **read out of**
///   the container it declares. Everything outside that set is withheld by
///   absence, and the manifest is still an image hort holds an incomplete
///   composition of — which is a fault worth reporting, and gates.
/// - this one asks whether the manifest is **an image at all**. A payload
///   format here is not a container with a missing decoder; it is a document
///   that was never a root filesystem, so the manifest declaring it is an OCI
///   *artifact* manifest. There is nothing to compose, nothing to assess and
///   nothing for a hold to wait on.
///
/// **The spec is the authority, in two steps.** The image spec defines an image
/// layer as a *filesystem changeset serialised as a tar archive*, and defines
/// exactly the `tar`, `tar+gzip` and `tar+zstd` media types plus their
/// `nondistributable` variants for it. Every member of the set below is, by its
/// own specification, a JSON document — each carries RFC 6839's `+json`
/// structured-syntax suffix, which states that its underlying syntax *is*
/// JSON. A tar archive is not a JSON document, so the two sets are disjoint by
/// construction rather than by this function's arrangement, and
/// `the_two_layer_media_type_sets_are_disjoint` asserts it.
///
/// **Why a cited list and not "anything `+json`".** The suffix argument above
/// would also run as a predicate, and it would be wrong to use it as one. This
/// set moves a manifest from *held, fail-closed* to *released with no composite
/// assessment*, which is the permissive direction: an entry added in error
/// takes a runnable image out of the gate, and the mistake is invisible —
/// nothing is left to look at. Refusing to decide is the safe answer, and an
/// unrecognised `+json` layer therefore keeps the openable set's
/// withheld-by-absence treatment ([`ConfigRefusal::UnsupportedLayer`]) until
/// somebody can name the format it belongs to. So growing this set is the
/// mirror image of growing the openable one: that one needs a measurement
/// against the pinned scanner, this one needs a specification that says the
/// payload is a document.
///
/// **Not an index-entry question.** A BuildKit attestation manifest is also
/// recognisable from the index that binds it — `platform: unknown/unknown`, the
/// `vnd.docker.reference.type=attestation-manifest` annotation — and neither is
/// reachable here. A composition is resolved from a manifest row's own bytes
/// and its config (ADR 0064 D1); the index descriptor that referenced it is not
/// an input, and a child manifest is a scan unit whether or not an index in this
/// registry still names it. The layer's declared payload format is the only
/// statement either document in hand makes about this.
fn layer_media_type_is_non_filesystem_payload(media_type: &str) -> bool {
    matches!(
        media_type,
        IN_TOTO_STATEMENT_MEDIA_TYPE
            | COSIGN_SIMPLESIGNING_MEDIA_TYPE
            | SIGSTORE_BUNDLE_MEDIA_TYPE
            | SPDX_JSON_MEDIA_TYPE
            | CYCLONEDX_JSON_MEDIA_TYPE
    )
}

/// Which descriptor of a single-image manifest a refusal is about.
///
/// [`Layer`](Self::Layer) carries the **zero-based index in manifest order** —
/// the order the layers are applied in — so the refusal names a position a
/// reader can find in the manifest bytes rather than a digest they must search
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageDescriptorSlot {
    /// The `config` descriptor.
    Config,
    /// `layers[N]`, zero-based in manifest order.
    Layer(usize),
}

impl fmt::Display for ImageDescriptorSlot {
    /// `config` / `layers[N]` — the spelling every phase of a composite scan
    /// names a constituent by, so a refusal from the acquisition and a refusal
    /// from the layout writer point an operator at the same position in the
    /// same manifest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config => f.write_str("config"),
            Self::Layer(index) => write!(f, "layers[{index}]"),
        }
    }
}

/// Why a declared descriptor does not name a blob in the CAS keyspace.
///
/// No variant carries the offending value: the slot says *which* descriptor and
/// the variant says *what* is wrong with it, which is what a caller needs in
/// order to refuse and name the offender. The declared value is in the manifest
/// bytes the caller already holds, and those bytes are declarant-controlled and
/// unbounded — a refusal is not the place to carry them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorProblem {
    /// The descriptor itself is absent. Only reachable for
    /// [`ImageDescriptorSlot::Config`]: a layer that was never declared is not
    /// a descriptor, it is a shorter `layers[]`.
    Missing,
    /// No `mediaType`. Only reachable for a layer: the config descriptor's
    /// media type is deliberately not inspected, because the config *bytes* are
    /// (its `rootfs`), which is the stronger statement about the same blob.
    MissingMediaType,
    /// No `digest` — the descriptor names no content at all.
    MissingDigest,
    /// A grammatical `<algorithm>:<encoded>` digest whose algorithm is not `sha256` —
    /// `sha512:…`, `blake3:…`. The declaration is **well-formed**: the OCI
    /// image spec's descriptor grammar admits any algorithm and says
    /// "Implementations SHOULD allow digests with unrecognized algorithms to
    /// pass validation if they comply with the above grammar". So this is not
    /// a malformed document — it is a document naming content hort's CAS
    /// keyspace cannot address, which is a different answer and belongs to a
    /// different wire code.
    UnsupportedAlgorithm,
    /// The digest has a separator but violates the OCI descriptor grammar:
    /// an empty or malformed algorithm, or an empty or forbidden encoded part.
    MalformedDigest,
    /// No `<algorithm>:` separator at all, so nothing identifies an algorithm.
    /// Unlike [`Self::UnsupportedAlgorithm`] this does not comply with the
    /// descriptor digest grammar, so it is a malformed declaration rather than
    /// an unsupported one.
    NoAlgorithmPrefix,
    /// A `sha256:` digest whose body is not 64 lowercase hex characters
    /// (short, over-long, non-hex, or upper-case).
    MalformedSha256,
}

impl DescriptorProblem {
    /// Whether the declaration **complies with the descriptor digest grammar**
    /// and is refused only because hort cannot address what it names.
    ///
    /// The split is the one the OCI spec draws: an unrecognised algorithm
    /// "SHOULD pass validation" and so does not make the document invalid,
    /// while a digest that matches no grammar does. A caller at a protocol
    /// boundary needs exactly this bit in order to pick between an
    /// invalid-document code and an unsupported-operation code, and deriving
    /// it here rather than re-matching per call site is what keeps the two
    /// from drifting apart.
    pub fn is_well_formed_but_unsupported(&self) -> bool {
        matches!(self, Self::UnsupportedAlgorithm)
    }
}

/// One layer of a composed image: the CAS hash of the layer blob plus the
/// container it declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageLayoutLayer {
    /// CAS content hash of the layer blob.
    pub hash: ContentHash,
    /// The declared layer `mediaType`, exactly as the descriptor spelled it.
    /// Carried so the value that decides whether the layer is openable travels
    /// with the layer instead of being re-derived from the manifest bytes
    /// downstream.
    ///
    /// On a layer reached through an [`ImageLayout`] it is always one
    /// [`layer_media_type_is_openable`] admitted — that is
    /// [`ManifestNomination::complete_with_config`]'s last refusal. On one
    /// reached through a [`ManifestNomination`] it is whatever was declared:
    /// the nomination exists so that a caller can acquire the config blob, and
    /// the config is what establishes that an openable container is even the
    /// right question to ask.
    pub media_type: String,
}

/// The composed scan unit of a single-image manifest (ADR 0064 D1): the config
/// blob and every layer blob, in the order the layers are applied.
///
/// Config and layers are separate fields rather than one role-tagged list
/// because the composition requires exactly one config and an ordered layer
/// sequence; a flat list would re-admit the positional ambiguity
/// [`ManifestBlobRef`]'s role tag exists to resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageLayout {
    /// CAS content hash of the image config blob.
    pub config: ContentHash,
    /// Every layer, in manifest order — never a subset. The order is
    /// load-bearing: it is the order the layers are applied in, and a composed
    /// filesystem assembled in any other order is a different filesystem.
    pub layers: Vec<ImageLayoutLayer>,
    /// The manifest's own declared `mediaType`, or
    /// [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`] when it declared none.
    ///
    /// Carried because an OCI image layout's `index.json` descriptor has to
    /// state the media type of the bytes it points at, and the only statement
    /// about those bytes that came *from* those bytes is this one. The stored
    /// artifact row's `content_type` is a header a pusher or an upstream
    /// supplied — which the pull-through membership path already refuses to let
    /// decide a manifest's structure, for the same reason.
    ///
    /// Substituting the OCI image-manifest type for a manifest that declares
    /// none is not a guess: this parse has just established that the bytes are
    /// a single-image manifest whose config describes a layered root
    /// filesystem, which is precisely what that media type asserts. (The image
    /// spec made the field optional before it made it required, so a manifest
    /// from that era legitimately omits it.)
    pub manifest_media_type: String,
}

// ---------------------------------------------------------------------------
// The whole-image budget — read by both phases of a composite scan
// ---------------------------------------------------------------------------

/// Whole-image ceiling on bytes a composition may cost, across the manifest,
/// the config and every layer.
///
/// 8 GiB. A composition is held **verbatim** — the acquisition writes the
/// declared bytes into CAS and the layout holds those same bytes on disk — so
/// this bounds the image's own wire size, the same quantity a registry client
/// pulls. Two things pick 8 rather than a larger number:
///
/// - It is the ceiling the single-blob path already accepts for **one**
///   artifact (`TrivyConfig::max_artifact_size`), so a composite scan can
///   never cost a worker more scratch disk than the worst single-blob scan it
///   already tolerates — however many layers the manifest declares.
/// - It is far above what real images weigh: a distroless or Alpine image is
///   tens of MiB, a full distro base a few hundred, and the heaviest published
///   CUDA / ML images are single-digit GiB compressed.
///
/// For the layout this is also the **scratch-disk** bound, and the two
/// coincide by construction rather than by omission: the layout is the only
/// thing in the workspace — no download staged beside it, no extraction,
/// nothing decompressed — so the bytes written *are* the footprint on disk.
/// The single-blob path needs two numbers precisely because it writes the
/// archive and then unpacks it.
///
/// Deliberately a compile-time constant rather than derived from the
/// operator's per-artifact knob: "this one artifact may be large" and "an
/// image may read this many bytes in aggregate" are different statements, and
/// the second bounds a count the declarant controls.
const MAX_IMAGE_LAYOUT_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Whole-image ceiling on the number of CAS objects a composition is made of:
/// the manifest, the config and every layer.
///
/// The bound is 256. Each constituent costs a storage round-trip, a file and
/// an inode — and, on a proxy that has to acquire it, an upstream fetch — so
/// the count is the multiplier on everything else in the budget. Real images
/// are tens of layers — the Docker daemon's own historical ceiling was 127,
/// and a build approaching it is already pathological — so 256 leaves that
/// doubled while refusing the shape the strict parse admits as well-formed (up
/// to [`MAX_MANIFEST_BLOBS`] descriptors). That the parse accepts such a
/// manifest is a statement about the manifest being describable, not about
/// hort agreeing to assemble it.
const MAX_IMAGE_LAYOUT_BLOBS: usize = 256;

/// Wall-clock ceiling on one **bounded span** of a composite scan. There are
/// two: the composition phase — resolving *and* acquiring — and writing the
/// result out as a layout.
///
/// It exists because nothing else bounds those spans. The scanner's own
/// `--timeout` and the adapter's Rust-side backstop around the child only
/// start once the layout exists, and neither a storage stream nor an upstream
/// response that trickles or stalls carries a deadline of its own — so without
/// this a composition could occupy a worker slot indefinitely without ever
/// reaching a scanner. The bound is on **occupancy**, not on the job's claim:
/// the worker renews a running row's lease every `lock_duration / 3`
/// (`JobsRepository::renew_lease`), so a long span does not lose the row — it
/// just holds a slot nothing can use.
///
/// A span is not a *step*. The composition phase reads the manifest document
/// out of CAS, acquires the config, reads it, and acquires the layers — four
/// steps that share **one** of these deadlines between them, including the two
/// reads, whose own ceiling bounds a document's *bytes* and not its time. A
/// composition that is produced in more steps is not a composition hort will
/// wait longer for, because what this bounds is the worker slot and the slot
/// does not care how the work was divided.
///
/// The number is 300 s, matching the default scan timeout
/// (`TrivyConfig::timeout`), so every span of a composite run is one number
/// rather than three. 300 s also covers the byte budget at a modest rate:
/// 8 GiB in 300 s is ~27 MiB/s.
const MAX_IMAGE_LAYOUT_DURATION: Duration = Duration::from_secs(300);

/// The whole-image bounds a composite scan runs under.
///
/// Compile-time policy, not an operator surface: these are safety bounds over
/// input a declarant controls, and an operator who could raise them could
/// re-open the exhaustion surface they close. Tests construct tightened values
/// directly.
///
/// **One definition, read by both phases.** Acquiring a constituent from an
/// upstream and writing it into a layout are different mechanisms in different
/// crates, but they are bounded by the *same* quantities: bytes the
/// composition costs, objects it is made of, wall-clock one span may occupy.
/// Two copies of those numbers could disagree, and the disagreement has a
/// direction — a byte ceiling on the fetch that exceeded the layout's would
/// pull bytes over the network that the layout is then guaranteed to refuse,
/// and a constituent ceiling that lagged it would do the same per object. So
/// the numbers live here, in the layer both phases already depend on, and
/// neither phase states them for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageBudget {
    /// Ceiling on bytes across every constituent.
    pub max_bytes: u64,
    /// Ceiling on constituents (manifest + config + layers).
    pub max_blobs: usize,
    /// Ceiling on wall-clock for one bounded span — the whole composition
    /// phase (its two document reads and its two acquisition phases), or the
    /// layout write. See [`MAX_IMAGE_LAYOUT_DURATION`].
    pub max_duration: Duration,
}

impl ImageBudget {
    /// The shipped bounds. See each constant for what it defends.
    #[must_use]
    pub const fn default_for_composite_scan() -> Self {
        Self {
            max_bytes: MAX_IMAGE_LAYOUT_BYTES,
            max_blobs: MAX_IMAGE_LAYOUT_BLOBS,
            max_duration: MAX_IMAGE_LAYOUT_DURATION,
        }
    }

    /// The most `config` + `layers[]` descriptors a single-image manifest may
    /// declare and still name a composition this budget can assess.
    ///
    /// **This is what an admission gate answers to**, and it is a derivation
    /// rather than a second number on purpose: a registry that accepts a
    /// manifest the composite scan can never compose has accepted an artifact
    /// it can never answer about, and the only way out of that state is a
    /// curator override. Two independently-chosen constants that happen to
    /// agree are exactly how the accepted set and the assessable set came
    /// apart in the first place, so admission reads [`max_blobs`](Self::
    /// max_blobs) through here and declares nothing of its own.
    ///
    /// The `- 1` is a change of unit and not a margin: `max_blobs` counts the
    /// **constituents** of a composition — the manifest, the config and every
    /// layer, which is what
    /// [`ManifestNomination::constituent_count`] reports and what both the
    /// acquisition and the layout writer spend — while a manifest's own
    /// descriptors name every one of those *except the manifest itself*. So a
    /// manifest declaring `n` blob references nominates `n + 1` constituents,
    /// and the two bounds are inclusive on both sides.
    ///
    /// Saturating because a budget is a plain struct a test may tighten to
    /// anything: a `max_blobs` of 0 admits no manifest at all, which is the
    /// honest answer rather than an arithmetic panic.
    #[must_use]
    pub const fn max_manifest_blob_references(&self) -> usize {
        self.max_blobs.saturating_sub(1)
    }
}

// ---------------------------------------------------------------------------
// The admission gate the budget derives
// ---------------------------------------------------------------------------

/// Minimal single-image-manifest projection for
/// [`refuse_manifest_past_assessment_budget`]: the two quantities a whole-image
/// bound is over — how many `config` + `layers[]` descriptors a manifest
/// declares, and what each one says it weighs.
///
/// A projection of its own, for the reason every other one in this module is:
/// widening it must not perturb the parsers the others share. It is also the
/// only one that reads `size`, a field the scan-side parses deliberately
/// ignore — a declared size is a claim about bytes nobody has read, which is
/// exactly what an *admission* gate has to work from and exactly what an
/// assessment must not.
#[derive(Deserialize)]
struct OciManifestDeclaredCost {
    #[serde(default)]
    config: Option<OciSizedDescriptor>,
    #[serde(default)]
    layers: Vec<OciSizedDescriptor>,
}

/// A `config` / `layers[]` descriptor as the admission gate reads it: what it
/// addresses and what it claims to weigh.
#[derive(Deserialize)]
struct OciSizedDescriptor {
    #[serde(default)]
    digest: Option<String>,
    /// Read **leniently**, the same way [`OciIndexChild::size`] is, and the
    /// lenient read is what makes the refusal reachable rather than a
    /// convenience. A value hort cannot read as an exact `i64` must arrive
    /// here as `None` — "no readable size", which
    /// [`refuse_manifest_past_assessment_budget`] refuses by slot. A strict
    /// read would instead fail the whole deserialisation, and that gate's
    /// escape hatch for a body that is not a manifest at all answers `Ok(())`
    /// — so every `"size": "a lot"` document would be **admitted** by the one
    /// path meant for bodies that declare no composition.
    #[serde(default, deserialize_with = "lenient_i64")]
    size: Option<i64>,
}

/// Why a single-image manifest declares a composition no composite scan under
/// a given [`ImageBudget`] could ever assess — the refusal side of
/// [`refuse_manifest_past_assessment_budget`].
///
/// The two **bound** variants carry **the actual, then the bound**, because
/// that pair is what an operator acts on: the bound alone says a wall exists
/// and not how far past it they are. The third is a conformance refusal and
/// carries neither — there is no bound a missing field is past — so it names
/// the offending slot instead, and never the declarant's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// More `config` + `layers[]` descriptors than
    /// [`ImageBudget::max_manifest_blob_references`] allows.
    TooManyBlobReferences {
        /// `config` + `layers[]` descriptors the manifest declared.
        declared: usize,
        /// The bound, derived from the budget's constituent ceiling.
        max: usize,
    },
    /// The manifest, its config and its layers declare more bytes between them
    /// than [`ImageBudget::max_bytes`] allows.
    DeclaredBytes {
        /// Bytes the manifest body plus its distinct declared constituents come
        /// to.
        declared: u64,
        /// The bound ([`ImageBudget::max_bytes`]).
        max: u64,
    },
    /// A `config` or `layers[]` descriptor declares no `size` hort can read:
    /// the field is absent, is not an exact integer, or is negative. `size` is
    /// REQUIRED on every descriptor by the OCI image spec, so this is a
    /// malformed document rather than a composition that is too large — which
    /// is why it is the one variant carrying no bound.
    ///
    /// Carries the slot and **never the value**, the discipline
    /// [`DescriptorProblem`] records for the same reason: when the field is
    /// absent there is nothing to withhold, and a negative one is a
    /// declarant-supplied value a refusal is not the place to carry.
    UnreadableDeclaredSize {
        /// Which descriptor — `config`, or `layers[N]` zero-based in manifest
        /// order.
        slot: ImageDescriptorSlot,
    },
}

/// Refuse a manifest body whose declared composition no composite scan under
/// `budget` could ever assess — **the admission gate**, decided from the
/// manifest's own declarations with nothing fetched and no catalog read.
///
/// # Why admission answers to the assessment budget
///
/// A manifest hort accepts but can never compose leaves an artifact in a state
/// only a curator override can leave: the composite verdict is permanently
/// absent, so the release authority never arrives, and the hold is
/// deadline-less rather than "not yet". A refusal at admission is honest and
/// immediately visible; a permanently stuck accepted image is not. So the
/// accepted set is derived from the assessable set — one declaration, read by
/// both — rather than bounded by a number of its own that agrees today.
///
/// # What it is over
///
/// Both of the budget's input-shaped bounds, from the bytes in hand:
///
/// - **Count.** `config` + `layers[]` descriptors, against
///   [`ImageBudget::max_manifest_blob_references`]. Not deduplicated, because
///   the count bound it answers to is not either: the acquisition and the
///   layout writer both spend it on [`ManifestNomination::constituent_count`],
///   which counts declared descriptors and not distinct objects.
/// - **Bytes.** The manifest body's own length plus each **distinct**
///   constituent's declared `size`, against [`ImageBudget::max_bytes`].
///   Deduplicated, because the layout writer charges one file on disk once —
///   a manifest repeating a 2 GiB layer five times costs 2 GiB there, and an
///   admission gate that charged 10 GiB would refuse an image the writer would
///   have assembled. Deduplicated by the digest **as declared**, which is the
///   same partition the writer's [`ContentHash`] set makes for any manifest
///   that can get past the digest grammar admission already enforces.
///
/// Both bounds are **inclusive**, matching the two they derive from: a
/// composition that exactly fits the budget assembles, so one that exactly
/// fits it is admitted.
///
/// # A declaration hort cannot read is refused, not charged as zero
///
/// **`size` is REQUIRED on every `config` and `layers[]` descriptor** by the
/// OCI image spec, so a descriptor declaring none — absent, not an exact
/// integer, or negative — is refused by slot
/// ([`AdmissionRefusal::UnreadableDeclaredSize`]). Charging it zero instead
/// let a manifest declaring **one** layer of unstated weight clear the byte
/// bound whatever it really weighed, and the count bound does not catch that:
/// one enormous layer is one reference. Such a manifest was admitted and then
/// refused by the assessment over its real bytes — accepted, then permanently
/// unassessable, which is the exact state this gate exists to prevent.
///
/// Refusing it is not a false positive against a valid document — it is
/// malformed input, the same thing
/// [`IndexChildDescriptor::declared_size`]'s `None` already records one
/// descriptor type over, where the admission-side consumer refuses the index
/// rather than reading past it. The refusal names hort's own slot and never
/// the declarant's value.
///
/// Checked for **every** descriptor, ahead of the deduplication above: whether
/// a sibling happens to repeat this digest is not what decides conformance,
/// and a refusal that depended on it would name a slot an operator cannot
/// predict from their own document.
///
/// `size: 0` is **readable, conformant and admitted**. The empty config blob
/// is two bytes and a genuinely empty layer is describable, so refusing a zero
/// would be an off-by-one into the valid range.
///
/// # What it is deliberately not over
///
/// **A readable declaration is a claim, and this gate holds the declarant to
/// nothing but it.** A descriptor that *understates* its `size` contributes
/// what it said and is admitted — so **the byte bound is over declarations,
/// not over bytes**, and an admitted manifest is not one whose content has
/// been shown to fit the budget. That is the residual. Closing it means
/// holding each descriptor against its stored row's `size_bytes`: a catalog
/// read per constituent on the manifest-`PUT` path, which is what lets this
/// gate run ahead of the mint with nothing fetched at all. That cost is a
/// decision of its own and it has not been taken. What stands without it is
/// that a manifest which under-declares is refused later by the assessment's
/// own byte accounting over the real bytes — the honest-but-late answer the
/// cheap check above no longer has to make for an *absent* declaration.
///
/// # The parse
///
/// A body that is not a JSON object of manifest shape is `Ok(())`: this gate
/// answers about a manifest that declares a composition, and a body that
/// declares nothing is a question for whoever parses it next — on the manifest
/// `PUT` path a `MANIFEST_INVALID`, on the pull-through path a mint with no
/// membership edges. Neither answer is this function's to pre-empt.
///
/// An image index is `Ok(())` for the same reason it is not a composition: it
/// has no `config` and no `layers[]`, so it declares a cost of its own body and
/// nothing else, and each child it binds is admitted as its own scan unit.
pub fn refuse_manifest_past_assessment_budget(
    manifest_json: &[u8],
    budget: &ImageBudget,
) -> Result<(), AdmissionRefusal> {
    let Ok(manifest) = serde_json::from_slice::<OciManifestDeclaredCost>(manifest_json) else {
        return Ok(());
    };

    let declared = manifest.layers.len() + usize::from(manifest.config.is_some());
    let max_references = budget.max_manifest_blob_references();
    if declared > max_references {
        return Err(AdmissionRefusal::TooManyBlobReferences {
            declared,
            max: max_references,
        });
    }

    // The manifest blob is a constituent too — the layout writer copies it
    // first and charges it — so the body in hand is the first term, and no
    // constituent can collide with it (a manifest's digest is over the bytes
    // that would have to name it).
    let mut declared_bytes = manifest_json.len() as u64;
    let mut seen: HashSet<&str> = HashSet::new();
    let config = manifest
        .config
        .iter()
        .map(|descriptor| (ImageDescriptorSlot::Config, descriptor));
    let layers = manifest
        .layers
        .iter()
        .enumerate()
        .map(|(index, descriptor)| (ImageDescriptorSlot::Layer(index), descriptor));
    for (slot, descriptor) in config.chain(layers) {
        // Every descriptor, ahead of the deduplication below: the image spec
        // requires a `size` on each one, so a sibling repeating this digest
        // does not make this descriptor conformant, and a refusal that
        // depended on it would name a slot the declarant cannot predict from
        // their own document. A negative value lands here with an absent one —
        // `u64::try_from` yields `None` for both, and neither is a weight.
        let Some(size) = descriptor.size.and_then(|s| u64::try_from(s).ok()) else {
            return Err(AdmissionRefusal::UnreadableDeclaredSize { slot });
        };
        // A descriptor naming nothing cannot be shown to be the same object as
        // any other, so it is charged on its own. It is also a manifest the
        // digest grammar refuses one step later, so this is the conservative
        // reading of a document that is not going to be admitted anyway.
        if let Some(digest) = descriptor.digest.as_deref() {
            if !seen.insert(digest) {
                continue;
            }
        }
        declared_bytes = declared_bytes.saturating_add(size);
    }
    if declared_bytes > budget.max_bytes {
        return Err(AdmissionRefusal::DeclaredBytes {
            declared: declared_bytes,
            max: budget.max_bytes,
        });
    }

    Ok(())
}

/// Minimal single-image-manifest projection for
/// [`strict_manifest_nomination`]: the `mediaType` discriminator, the `config`
/// and `layers[]` descriptors with their media types, and the *presence* of
/// `manifests[]`.
///
/// A distinct type from [`OciManifestBlobRefs`] for the same reason that one is
/// distinct from [`OciManifest`] — widening one projection must not perturb the
/// parsers the others share — and additionally because the two have opposite
/// postures over the same fields, which no shared projection should be able to
/// blur.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciStrictManifest {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    config: Option<OciStrictDescriptor>,
    #[serde(default)]
    layers: Vec<OciStrictDescriptor>,
    /// Child descriptors, counted and never read: an index is refused, not
    /// walked, so their contents are not this parse's business. Counting them
    /// is what recognises an index whose `mediaType` is absent or unexpected,
    /// the same structural probe [`is_image_index`] applies.
    #[serde(default)]
    manifests: Vec<serde::de::IgnoredAny>,
}

/// A `config` / `layers[]` descriptor as the strict parse reads it: the two
/// fields a composition needs from it, both optional on the wire so that an
/// omission becomes a named refusal instead of a parse error that cannot say
/// which descriptor was at fault.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciStrictDescriptor {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

/// Minimal image-**config** projection — only `rootfs`, the one part of the
/// config that makes a checkable statement about the manifest's layer list.
#[derive(Deserialize)]
struct OciImageConfigRootfs {
    #[serde(default)]
    rootfs: Option<OciConfigRootfs>,
}

/// The `rootfs` of an image config.
///
/// `diff_ids` deserialises to a count and not to values on purpose: a `diff_id`
/// is the digest of the **uncompressed** tar while a manifest layer digest is
/// the digest of the **compressed** blob, so the two are not expected to be
/// equal and comparing them would reject every ordinary image. Only the arity
/// is checkable from these bytes alone, and a projection that cannot hold the
/// values cannot be talked into comparing them later.
#[derive(Deserialize)]
struct OciConfigRootfs {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    diff_ids: Vec<serde::de::IgnoredAny>,
}

// ---------------------------------------------------------------------------
// The two stages of the strict parse
// ---------------------------------------------------------------------------

/// What a single-image manifest's own descriptors nominate: the config blob,
/// the ordered layer blobs, and the media type the manifest declares itself to
/// be.
///
/// The product of [`strict_manifest_nomination`] and the input to
/// [`ManifestNomination::complete_with_config`] — the seam between the strict
/// parse's two stages, and the only thing that crosses it. It exists because a
/// caller that must **acquire** the config blob before it can read it needs
/// the manifest's verdict on the manifest's own descriptors *first*: the
/// config digest to acquire is in here, and every refusal that does not depend
/// on the config bytes has already been made by the time one holds it.
///
/// "Nominate" is the **manifest bytes'** nomination — the bytes that decide
/// (ADR 0064 D1) — and not the `content_references` edges', which name a
/// constituent set without ordering it. What is nominated is still only a set
/// of CAS-shaped digests: whether those blobs exist is a completeness
/// precondition the caller owns, and this is the domain layer.
///
/// **Private fields, one producer.** The only way to obtain one is
/// [`strict_manifest_nomination`], which is what lets the completion stage —
/// and therefore every
/// [`ComposedImage`](crate::ports::scanner::ComposedImage) — carry the
/// manifest-side guarantees: a resolved config digest, a resolved digest and a
/// declared container for every layer, not an index, at least one layer, and a
/// descriptor count under [`MAX_MANIFEST_BLOBS`]. A hand-built nomination
/// could carry a layer nobody vetted.
///
/// Whether those containers are ones the materialisation can **open** is
/// deliberately *not* among them: that is a statement about the composed
/// layout, and the completion stage is where the config has established that a
/// composed layout is what this artifact is. So a nomination may name a layer
/// that will be refused.
///
/// What a nomination can **never** name is a layer declaring a payload format
/// that is not a filesystem: that refusal belongs to the producer
/// ([`ManifestRefusal::NonFilesystemLayer`]), so an OCI *artifact* manifest —
/// an attestation, a signature, an SBOM attachment — is recognised as
/// not-an-image from its own descriptors, rather than being carried forward as
/// an image with a bad layer. Private fields and one producer are what make
/// that a guarantee the completion stage can stand on instead of a convention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestNomination {
    /// CAS content hash of the image config blob.
    config: ContentHash,
    /// Every declared layer, in manifest order — never a subset.
    layers: Vec<ImageLayoutLayer>,
    /// The manifest's own declared `mediaType`, or
    /// [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`] when it declared none — see
    /// [`ImageLayout::manifest_media_type`], which is where it ends up.
    manifest_media_type: String,
}

impl ManifestNomination {
    /// CAS content hash of the image config blob the `config` descriptor
    /// names — the first blob a composition needs, because its bytes are what
    /// decide whether there is a composition at all.
    #[must_use]
    pub fn config(&self) -> &ContentHash {
        &self.config
    }

    /// Every layer the manifest declares, in the order they are applied.
    #[must_use]
    pub fn layers(&self) -> &[ImageLayoutLayer] {
        &self.layers
    }

    /// How many CAS objects the nominated composition is made of: the
    /// manifest, the config and every layer.
    ///
    /// The same count
    /// [`ComposedImage::constituent_count`](crate::ports::scanner::ComposedImage::constituent_count)
    /// reports for the composition this nomination completes into — which is
    /// what lets a whole-image count bound be spent **once**, from the
    /// manifest bytes alone, before any of those objects is probed or
    /// fetched.
    #[must_use]
    pub fn constituent_count(&self) -> usize {
        2 + self.layers.len()
    }

    /// The config-completion stage: read the image config blob the nomination
    /// names and either produce the composition or refuse it.
    ///
    /// Three of the four things decided here are statements the **config
    /// bytes** make: that they are an image config document at all, that they
    /// describe a layered root filesystem, and that they describe one with as
    /// many layers as the manifest declared. Everything else was settled by
    /// [`strict_manifest_nomination`] with no config blob in hand.
    ///
    /// The fourth is the one statement about the *manifest's* descriptors that
    /// belongs on this side of the seam: whether the materialisation can
    /// **open** every declared layer container. An unopenable container is a
    /// statement about what a scanner reads out of the composed layout, so it
    /// is only answerable once the config has established that a composed
    /// layout is what this artifact is.
    ///
    /// Which is **not** the same question as whether the declared payload is a
    /// filesystem at all, and conflating the two is what made an OCI *artifact*
    /// manifest report as an image with an unsupported layer instead of as
    /// something that was never an image. That question needs no config, so
    /// [`strict_manifest_nomination`] answers it and a nomination reaching here
    /// has already passed it.
    ///
    /// Consuming `self` is the point: the nominated layers *are* the
    /// composition's layers, and moving them means no copy of the list
    /// survives to be completed a second time against different bytes.
    ///
    /// A returned [`ImageLayout`] states only that the manifest and its config
    /// **agree** about a composition of CAS-shaped digests. Whether those blobs
    /// are *present* and readable is a completeness precondition the caller
    /// owns — this is the domain layer and it performs no I/O.
    pub fn complete_with_config(self, config_json: &[u8]) -> Result<ImageLayout, ConfigRefusal> {
        let config_doc: OciImageConfigRootfs = match serde_json::from_slice(config_json) {
            Ok(config_doc) => config_doc,
            Err(e) => return Err(ConfigRefusal::NotParseable(format!("{e}"))),
        };
        let Some(rootfs) = config_doc.rootfs.as_ref() else {
            return Err(ConfigRefusal::RootfsNotLayers);
        };
        if rootfs.kind.as_deref() != Some(ROOTFS_TYPE_LAYERS) {
            return Err(ConfigRefusal::RootfsNotLayers);
        }
        let diff_ids = rootfs.diff_ids.len();
        if diff_ids != self.layers.len() {
            return Err(ConfigRefusal::DiffIdArity {
                layers: self.layers.len(),
                diff_ids,
            });
        }
        // Last, and after the arity disagreement for the same reason a
        // descriptor fault outranks this one stage up: a layer list the config
        // is not about is not a list whose containers are worth naming.
        if let Some((index, layer)) = self
            .layers
            .iter()
            .enumerate()
            .find(|(_, layer)| !layer_media_type_is_openable(&layer.media_type))
        {
            return Err(ConfigRefusal::UnsupportedLayer {
                index,
                media_type: layer.media_type.clone(),
            });
        }

        Ok(ImageLayout {
            config: self.config,
            layers: self.layers,
            manifest_media_type: self.manifest_media_type,
        })
    }
}

/// Why a manifest's own descriptors nominate no composition — the refusal side
/// of [`strict_manifest_nomination`].
///
/// Separate variants rather than one error string, because they do not lead to
/// the same place: [`NotAnImage`](Self::NotAnImage) sends the caller to the
/// index's children (ADR 0064 D5), and the descriptor refusals are statements
/// that the manifest disagrees with the OCI image spec. A caller must be able
/// to tell them apart without matching on prose.
///
/// A type of its own — rather than arms of a wider outcome shared with the
/// config stage — is what makes this stage's *reach* readable: these are
/// exactly the refusals that need no config blob, so a caller holding only the
/// manifest bytes can already answer with one, and cannot be handed a
/// composition it has not earned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestRefusal {
    /// An image index or Docker manifest list: it binds references, not a
    /// runnable filesystem, so there is nothing to compose. Deliberately
    /// distinct from an empty result — for a scan input, "no constituents" and
    /// "this is not an image" must not look alike.
    NotAnImage,
    /// A single-image manifest declaring no layers: there is no composed
    /// filesystem to scan. Never "fine, zero layers".
    NoLayers,
    /// A layer declaring a payload format that is **not a filesystem** — an
    /// in-toto attestation, a cosign signature, an SBOM document (see
    /// [`layer_media_type_is_non_filesystem_payload`]). The manifest is an OCI
    /// *artifact* manifest, so like [`Self::NotAnImage`] there is nothing to
    /// compose; unlike it, the thing it binds is a payload of its own rather
    /// than references to other manifests.
    ///
    /// Decided from the manifest's descriptors alone, and therefore here rather
    /// than one stage on: the config bytes cannot change the answer. A BuildKit
    /// attestation manifest is the case that proves it has to be — its config
    /// is image-shaped, declaring `rootfs.type: layers` with one `diff_id` per
    /// payload, so every config-side check passes and the stage that reads them
    /// would report a runnable image hort cannot finish composing.
    ///
    /// Carries no media type, for [`DescriptorProblem`]'s reason: nothing
    /// renders one. The population is a legitimate and large one — every
    /// multi-arch index `docker buildx` builds carries an attestation child per
    /// platform — so its refusal is a steady state an operator must not be
    /// warned about once per row, and the declared value is in the manifest
    /// bytes the caller already holds.
    NonFilesystemLayer,
    /// More `config` + `layers[]` descriptors than [`MAX_MANIFEST_BLOBS`].
    /// Rejected, never truncated — a truncated layer list is exactly the strict
    /// subset this parse exists to refuse.
    TooManyDescriptors {
        /// `config` + `layers[]` descriptors the manifest declared.
        declared: usize,
        /// The cap ([`MAX_MANIFEST_BLOBS`]).
        max: usize,
    },
    /// A declared descriptor that does not name a blob in the CAS keyspace.
    /// The first such fault in manifest order (config first, then layers by
    /// index); the composition is refused either way, so the parse stops at the
    /// first offender rather than collecting them.
    MalformedDescriptor {
        /// Which descriptor.
        slot: ImageDescriptorSlot,
        /// What is wrong with it.
        problem: DescriptorProblem,
    },
    /// The manifest bytes are not a JSON object of manifest shape. Distinct
    /// from [`ConfigRefusal::NotParseable`] by *type* rather than by variant,
    /// so "which document was junk" — the difference between a bad push and a
    /// bad blob — is a distinction a caller cannot collapse by accident.
    NotParseable(String),
}

/// Why an image config does not complete the composition its manifest
/// nominated — the refusal side of
/// [`ManifestNomination::complete_with_config`].
///
/// Each is decidable only with the config blob in hand, which is what puts them
/// on this side of the split: on a pull-through manifest that means only once
/// it has been acquired. Three are statements the **config bytes** themselves
/// make; [`UnsupportedLayer`](Self::UnsupportedLayer) is a statement about the
/// *manifest's* layer descriptors that nevertheless needs the config, because
/// what a scanner can read out of a composed layout is only a question about
/// an artifact the config has established *is* a composed layout.
///
/// The converse is the other half of the same split, and it is a
/// [`ManifestRefusal`] rather than one of these: whether a declared layer is a
/// filesystem **at all** is answerable from the manifest alone, so it is
/// answered there (see [`ManifestRefusal::NonFilesystemLayer`]). A refusal that
/// does not need the config must not wait for it — on a pull-through row,
/// waiting means fetching a blob from upstream before a decision that never
/// depended on it, and being held when that fetch fails.
///
/// Two of the four are additionally the ordinary shape of a large, legitimate
/// population — an OCI *artifact* manifest, whose config is deliberately not
/// an image config — rather than a defect, which is why a caller must be able
/// to tell them apart from the other two without matching on prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigRefusal {
    /// The config bytes are not a JSON object of image-config shape. See
    /// [`ManifestRefusal::NotParseable`] for why the two documents' parse
    /// failures are separate types.
    NotParseable(String),
    /// The config declares no `rootfs`, or a `rootfs.type` other than
    /// `layers` — so it does not describe a layered filesystem and the
    /// manifest's layer list is not the composition it claims to be.
    RootfsNotLayers,
    /// The config's `rootfs.diff_ids` does not have one entry per manifest
    /// layer. The two describe the same stack from either end, so a length
    /// disagreement means at least one of them is not about this image.
    DiffIdArity {
        /// Layers the manifest declared.
        layers: usize,
        /// `diff_ids` the config declared.
        diff_ids: usize,
    },
    /// A layer whose declared container the materialisation cannot open — an
    /// unsupported compression, or a `nondistributable` / `foreign` layer whose
    /// bytes are held elsewhere. Carries the declared media type so the caller
    /// can say which layer it withheld for. That string is
    /// declarant-controlled and unbounded, so it belongs in a message, never in
    /// a metric label.
    ///
    /// Reached only over a config that has already said "layered root
    /// filesystem, and this many layers", **and** over a layer list the
    /// manifest stage has already cleared of known non-filesystem payloads
    /// ([`ManifestRefusal::NonFilesystemLayer`]). So the container is one hort
    /// has no decoder for or one whose bytes live elsewhere — not a payload
    /// format that was never a filesystem.
    ///
    /// This comment used to claim the first half alone made it "never an
    /// artifact manifest that was never an image", and that was false: a
    /// BuildKit attestation manifest's synthesised config declares a layered
    /// rootfs with one `diff_id` per payload, so it passed both config-side
    /// checks and landed here — reported as a runnable image with an
    /// unsupported layer, held, and terminal. The guarantee now rests on
    /// [`ManifestNomination`]'s single producer rather than on this paragraph:
    /// there is no way to reach this function with a layer list the earlier
    /// refusal would have rejected.
    ///
    /// It is still not a claim that the manifest *was* meant to be an image —
    /// a payload format nobody has named yet lands here too, which is the
    /// deliberately fail-closed direction (see
    /// [`layer_media_type_is_non_filesystem_payload`]).
    UnsupportedLayer {
        /// Zero-based index in manifest order.
        index: usize,
        /// The declared `mediaType`.
        media_type: String,
    },
}

/// Resolve `manifest_json` into the set of blobs a single-image manifest
/// nominates — the **manifest-only** stage of the strict parse (ADR 0064 D1),
/// and the strict counterpart of [`manifest_blob_refs`].
///
/// The two postures are deliberate opposites over the same descriptors, and
/// which one is safe depends entirely on what the result is used for:
///
/// - [`manifest_blob_refs`] **skips** a descriptor it cannot resolve. It feeds
///   the provenance-clearance cascade, where a skipped constituent is simply
///   one that does not get cleared — the safe direction.
/// - this function **refuses**, naming the offender. It feeds a scan, where a
///   skipped descriptor yields a strict subset of the image that a scanner
///   analyses and reports as the image: a clean verdict about the wrong
///   subject. Every declared descriptor is therefore accounted for.
///
/// **Nothing here reads the config blob**, and that is the whole reason this
/// stage is separable: a composition's config is itself a constituent, and on
/// a pull-through manifest it is as absent as the layers are, so a caller has
/// to be able to decide every manifest-side refusal *before* it goes and
/// acquires one. Which is also why the config descriptor's **media type** is
/// deliberately not inspected while its digest is: the config *bytes* are
/// (their `rootfs`), which is the stronger statement about the same blob and
/// belongs to the second stage.
///
/// A **layer** descriptor's media type is read here and judged **only** for
/// what the manifest alone can settle. The split is between two questions that
/// look like one:
///
/// - *is the declared payload a filesystem at all?* An attestation, a
///   signature or an SBOM document is not, whatever any config says, so this
///   stage refuses it ([`ManifestRefusal::NonFilesystemLayer`]).
/// - *can the materialisation open the container it declares?* That is a
///   statement about the composed layout, and only the config establishes that
///   a composed layout is what this artifact is, so that refusal is
///   [`ConfigRefusal::UnsupportedLayer`] and not one of this stage's.
///
/// So **two** manifest kinds are refused on sight, and for one reason: neither
/// binds a runnable filesystem. An index binds references to other manifests;
/// an artifact manifest binds a payload document. Everything else about
/// "was this meant to be an image?" is still the caller's call before it asks.
/// The manifest's own `mediaType` in particular is not required to be a known
/// image type, because OCI made it optional before it made it required and a
/// Docker-schema push spells it differently — the `config` + `layers[]` shape
/// is what is actually load-bearing. A BuildKit attestation manifest declares
/// the ordinary image-manifest `mediaType` and an image-shaped config, and is
/// recognised by neither.
pub fn strict_manifest_nomination(
    manifest_json: &[u8],
) -> Result<ManifestNomination, ManifestRefusal> {
    let manifest: OciStrictManifest = match serde_json::from_slice(manifest_json) {
        Ok(manifest) => manifest,
        Err(e) => return Err(ManifestRefusal::NotParseable(format!("{e}"))),
    };

    // An index binds references, not a runnable filesystem, so it is refused
    // before anything else: its `layers[]` is absent, and every later check
    // would describe it as some kind of defective image instead.
    let declares_index = matches!(
        manifest.media_type.as_deref(),
        Some(OCI_IMAGE_INDEX_MEDIA_TYPE) | Some(DOCKER_MANIFEST_LIST_MEDIA_TYPE)
    );
    if declares_index || !manifest.manifests.is_empty() {
        return Err(ManifestRefusal::NotAnImage);
    }

    // And next, for the same reason in the same words: a manifest whose layer
    // list declares a payload format that is not a filesystem binds a document,
    // not a runnable root filesystem, so every later check would describe it as
    // some kind of defective image instead. This is the one layer-media-type
    // question that belongs on this side of the seam — not "can the
    // materialisation open this container?", which needs the config to have
    // established that a composed layout is even what this artifact is, but "is
    // this a filesystem at all?", which the manifest's own descriptors answer
    // and no config can overturn. Deciding it here is also what keeps the
    // nomination from being completed, acquired or budgeted: an attestation
    // child of a proxied index costs no upstream config fetch and cannot be
    // held for one that fails.
    if manifest.layers.iter().any(|descriptor| {
        descriptor
            .media_type
            .as_deref()
            .is_some_and(layer_media_type_is_non_filesystem_payload)
    }) {
        return Err(ManifestRefusal::NonFilesystemLayer);
    }

    if manifest.layers.is_empty() {
        return Err(ManifestRefusal::NoLayers);
    }

    let declared = manifest.layers.len() + usize::from(manifest.config.is_some());
    if declared > MAX_MANIFEST_BLOBS {
        return Err(ManifestRefusal::TooManyDescriptors {
            declared,
            max: MAX_MANIFEST_BLOBS,
        });
    }

    let Some(config_descriptor) = manifest.config.as_ref() else {
        return Err(ManifestRefusal::MalformedDescriptor {
            slot: ImageDescriptorSlot::Config,
            problem: DescriptorProblem::Missing,
        });
    };
    let config = match strict_sha256_digest(config_descriptor.digest.as_deref()) {
        Ok(hash) => hash,
        Err(problem) => {
            return Err(ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Config,
                problem,
            })
        }
    };

    let mut layers = Vec::with_capacity(manifest.layers.len());
    for (index, descriptor) in manifest.layers.iter().enumerate() {
        let slot = ImageDescriptorSlot::Layer(index);
        let Some(media_type) = descriptor.media_type.as_deref() else {
            return Err(ManifestRefusal::MalformedDescriptor {
                slot,
                problem: DescriptorProblem::MissingMediaType,
            });
        };
        let hash = match strict_sha256_digest(descriptor.digest.as_deref()) {
            Ok(hash) => hash,
            Err(problem) => return Err(ManifestRefusal::MalformedDescriptor { slot, problem }),
        };
        // A descriptor fault is a statement about the manifest; an unopenable
        // container is a statement about what the scanner reads out of the
        // composed layout. Only the first belongs here: this stage runs with
        // no config blob in hand, and "the scanner cannot open this" is a
        // question about an artifact nothing has yet established is a composed
        // layout at all. The declared container travels forward on the layer
        // and `ManifestNomination::complete_with_config` decides it, once the
        // config has said there is a layered root filesystem to compose.
        // (A payload format that is not a filesystem is the exception, and it
        // was decided above: that one needs no config, so waiting for one would
        // be waiting for bytes that cannot change the answer.)
        layers.push(ImageLayoutLayer {
            hash,
            media_type: media_type.to_owned(),
        });
    }

    Ok(ManifestNomination {
        config,
        layers,
        manifest_media_type: manifest
            .media_type
            .unwrap_or_else(|| OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_owned()),
    })
}

/// Resolve a descriptor's declared `digest` into a CAS [`ContentHash`], or name
/// why it does not resolve.
///
/// The strict counterpart of [`parse_sha256_digest`], which collapses every
/// failure into `None` because its callers skip. Here they are distinct because
/// the caller must be able to say which one it refused for — and, at a protocol
/// boundary, because an unrecognised algorithm and an ungrammatical digest are
/// two different answers (see [`DescriptorProblem::is_well_formed_but_unsupported`]).
///
/// Grammar is checked before algorithm support: a digest with no separator or
/// an invalid algorithm or encoded portion is malformed. A grammatical digest
/// naming an algorithm other than `sha256` is unsupported, and a `sha256:` body
/// must contain exactly 64 lowercase hex characters. This is the same rule the OCI
/// HTTP adapter draws on a **request-line** digest
/// (`hort-http-oci`'s `digest::parse_digest`). Two boundaries, two inputs; one
/// rule. This is the copy that applies to a digest read out of a *document*.
fn strict_sha256_digest(digest: Option<&str>) -> Result<ContentHash, DescriptorProblem> {
    let Some(digest) = digest else {
        return Err(DescriptorProblem::MissingDigest);
    };
    let Some((algorithm, encoded)) = digest.split_once(':') else {
        return Err(DescriptorProblem::NoAlgorithmPrefix);
    };
    let algorithm_is_grammatical = algorithm.split(['+', '.', '_', '-']).all(|component| {
        !component.is_empty()
            && component
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    });
    let encoded_is_grammatical = !encoded.is_empty()
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'=' | b'_' | b'-'));
    if !algorithm_is_grammatical || !encoded_is_grammatical {
        return Err(if algorithm == "sha256" {
            DescriptorProblem::MalformedSha256
        } else {
            DescriptorProblem::MalformedDigest
        });
    }
    if algorithm != "sha256" {
        return Err(DescriptorProblem::UnsupportedAlgorithm);
    }
    encoded
        .parse()
        .map_err(|_| DescriptorProblem::MalformedSha256)
}

/// Minimal projection for [`manifest_subject_digest`] — only the
/// `subject` descriptor. A distinct type from [`OciManifestBlobRefs`]
/// and [`OciManifest`] for the same reason they are distinct from each
/// other: widening one projection must not perturb the parsers the other
/// helpers share. `serde` ignores every other manifest field.
#[derive(Deserialize)]
struct OciManifestSubject {
    #[serde(default)]
    subject: Option<OciBlobDescriptor>,
}

/// Returns the CAS content hash the manifest's **`subject` descriptor**
/// names — the artifact an OCI referrer (a cosign signature manifest, an
/// SBOM, an attestation) declares itself to be *about*.
///
/// This is the referrer's own statement of what it covers, read from the
/// referrer's bytes. It is therefore usable where the `oci_subject`
/// `content_references` row is not: that row is a mutable projection
/// derived from this very field at push time, so it can be stale or
/// absent, while the bytes are the thing the pusher's digest commits to.
/// The field is still only a *claim* — it says which artifact a signature
/// purports to cover, never that the signature verifies — so a caller
/// that acts on it must verify the referrer's bundle against that
/// subject's preimage.
///
/// `sha256`-only: a `subject.digest` using another algorithm or malformed
/// hex yields `Ok(None)`, mirroring [`manifest_blob_digests`] (and **not**
/// [`index_child_descriptors`], which reports the offender — a `subject` is an
/// OPTIONAL descriptor stating what a referrer is about, so an unreadable one
/// leaves a claim unmade rather than making the document invalid). A manifest
/// with no `subject` key, a `subject`
/// with no `digest`, or a `null` subject likewise yields `Ok(None)` — a
/// plain image manifest and an index both do. Malformed / non-object JSON
/// is [`DomainError::Validation`] — the same error shape
/// [`sigstore_bundle_layers`] produces.
pub fn manifest_subject_digest(manifest_json: &[u8]) -> DomainResult<Option<ContentHash>> {
    let manifest: OciManifestSubject = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI manifest: {e}")))?;

    Ok(manifest
        .subject
        .as_ref()
        .and_then(|d| d.digest.as_deref())
        .and_then(parse_sha256_digest))
}

/// Minimal OCI image-index projection — only the `manifests[]` child
/// descriptor array the index helpers read. A distinct type from
/// [`OciManifest`] (which reads `config`/`layers`): an index carries neither,
/// so parsing it as a manifest would silently drop its children. `serde`
/// ignores every other index field (`schemaVersion`, `mediaType`,
/// `annotations`, …). See ADR 0027 and design `docs/plans/oci-image-index.md`
/// §2 (D2).
#[derive(Deserialize)]
struct OciImageIndex {
    /// Child manifest descriptors — one per platform. Defaults to empty for a
    /// single-image manifest (which carries no `manifests` key), so
    /// [`is_image_index`] on such a manifest is `false`.
    #[serde(default)]
    manifests: Vec<OciIndexChild>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciIndexChild {
    #[serde(default)]
    digest: Option<String>,
    /// The descriptor's declared `size` in bytes — a REQUIRED descriptor
    /// property per the OCI image spec, which is also why it is read here and
    /// not inferred: "This REQUIRED property specifies the size, in bytes, of
    /// the raw content. […] If the length of the retrieved content does not
    /// match the specified length, the content SHOULD NOT be trusted."
    ///
    /// Read **leniently** — any JSON value that is not an exact `i64` lands as
    /// `None` rather than failing the parse of the whole document. That
    /// tolerance is load-bearing rather than lazy: this projection is also how
    /// four readers of *already-stored* indexes enumerate children, and an
    /// index admitted before this field was read at all may carry a `size`
    /// that is a float, a string or out of `i64` range. Making such a document
    /// unparseable would newly break the provenance cascade and the
    /// deliverability walk over rows that are already in the catalog, for a
    /// field that is only ever used to *refuse* — so a value hort cannot read
    /// is one it declines to compare against, never one that fails the read.
    #[serde(default, deserialize_with = "lenient_i64")]
    size: Option<i64>,
}

/// Deserialize any JSON value, yielding `Some` only for an exact `i64`.
///
/// Used for a declarant-supplied numeric field whose unreadability must not
/// fail the surrounding document — see [`OciIndexChild::size`] for why that is
/// the requirement here.
fn lenient_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(serde_json::Value::deserialize(deserializer)?.as_i64())
}

/// One child an image index declares, with the parts of its descriptor hort
/// can hold the stored child against.
///
/// Carries the `position` because a refusal has to name the offending child,
/// and the only name that does not mean echoing declarant-controlled bytes
/// back is its zero-based slot in `manifests[]` — the same reasoning
/// [`ImageDescriptorSlot`] records for a single-image manifest's descriptors.
///
/// It deliberately does **not** carry the descriptor's `mediaType`, and the
/// asymmetry with `size` is the reason: `size` is a property of the **bytes**,
/// so every stored row for one content hash agrees on it and a comparison
/// against one is well defined. The stored counterpart of `mediaType` is
/// `Artifact::content_type`, which is a **header** whoever wrote that row
/// supplied — a different kind of statement about the same content, and not
/// one the index's declarant made. Why that makes it uncomparable in practice
/// belongs where the comparison would happen and is recorded there, on
/// `hort-http-oci`'s `check_child_against_descriptor`; a domain type is the
/// wrong place to pin facts about the relational adapter, which can change
/// without this file being re-read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexChildDescriptor {
    /// Zero-based slot in the index's `manifests[]`.
    pub position: usize,
    /// CAS content hash the descriptor's `digest` names.
    pub hash: ContentHash,
    /// The declared `size` in bytes, when the descriptor carried one that is
    /// readable as an `i64`. `None` is a non-conformant descriptor (`size` is
    /// REQUIRED) and means there is no declaration to hold the stored bytes
    /// against — not that the sizes agree.
    pub declared_size: Option<i64>,
}

/// A declared index child that does not name content in hort's CAS keyspace,
/// and why.
///
/// Carries no declarant-supplied value, for the reason
/// [`DescriptorProblem`] records: the `position` says which child and the
/// `problem` says what is wrong with it, which is everything a caller needs in
/// order to refuse and name the offender, while the offending digest string is
/// declarant-controlled and unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexChildFault {
    /// Zero-based slot in the index's `manifests[]`.
    pub position: usize,
    /// What is wrong with the descriptor.
    pub problem: DescriptorProblem,
}

impl fmt::Display for IndexChildFault {
    /// `manifests[N]: <Problem>` — names the slot a reader can find in the
    /// index bytes, and the problem, without reproducing the declaration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "manifests[{}]: {:?}", self.position, self.problem)
    }
}

/// Every entry of an image index's `manifests[]`, split into the children that
/// resolve to a CAS hash and the ones that do not.
///
/// **The fields are private and there is no accessor that hands back only the
/// resolvable half.** That is the point of the type. A declared child that
/// does not resolve means one of two materially different things — the index is
/// invalid (a REQUIRED `digest` is absent, or the digest matches no grammar) or
/// the index is valid and names content hort cannot address — and the right
/// answer differs by caller: an **admission** gate must refuse the document,
/// while a reader of an already-stored index must not, or a single
/// unaddressable child would withdraw every platform the index can still
/// serve. Both callers used to get the same answer silently, because the
/// projection returned bare hashes and the unresolvable children were simply
/// not in the list. So the two intents are the two constructors out of this
/// type, and neither can be reached without naming which one it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexChildren {
    resolved: Vec<IndexChildDescriptor>,
    faults: Vec<IndexChildFault>,
}

impl IndexChildren {
    /// How many children the index declared — resolvable or not. The count the
    /// index claims, which is what a log line about a partial enumeration has
    /// to state in order to be a report of anything.
    pub fn declared(&self) -> usize {
        self.resolved.len() + self.faults.len()
    }

    /// Every declared child, or the **first** fault in `manifests[]` order.
    ///
    /// The accessor for a gate that admits the index: a child it cannot
    /// resolve is a refusal, so enumerating the rest buys nothing and the
    /// first offender is the one the refusal names.
    pub fn into_all_declared(self) -> Result<Vec<IndexChildDescriptor>, IndexChildFault> {
        match self.faults.first() {
            Some(fault) => Err(*fault),
            None => Ok(self.resolved),
        }
    }

    /// The children that resolve, with every fault handed to `report`.
    ///
    /// The accessor for a reader of an already-stored index. `report` is not
    /// optional and not a default: a caller on this path skips what it cannot
    /// resolve *by design*, and requiring the skip to be written down here is
    /// the only thing standing between that design and the silent drop this
    /// type replaced.
    pub fn into_resolvable(
        self,
        mut report: impl FnMut(IndexChildFault),
    ) -> Vec<IndexChildDescriptor> {
        for fault in self.faults {
            report(fault);
        }
        self.resolved
    }
}

/// Returns `true` iff `manifest_json` parses as a JSON object carrying a
/// **non-empty** `manifests[]` array — i.e. it is an image index / Docker
/// manifest list rather than a single-image manifest (which has `config` +
/// `layers` and no `manifests`).
///
/// Mirrors the shape of [`is_pure_sigstore_bundle`]: recognition is purely
/// structural (presence of children), not media-type-keyed, so an index whose
/// `mediaType` is absent or unexpected is still recognised by its
/// `manifests[]`. A single-image manifest, an empty `manifests: []`, or
/// malformed / non-object JSON all yield `false` (never a panic) — the callers
/// (the write-path dispatch, Item 2) use this as a fail-open shape probe, so a
/// non-index simply routes down the single-image path.
pub fn is_image_index(manifest_json: &[u8]) -> bool {
    serde_json::from_slice::<OciImageIndex>(manifest_json)
        .map(|index| !index.manifests.is_empty())
        .unwrap_or(false)
}

/// Returns `true` iff `manifest_json` parses as a JSON object that declares
/// `manifests` as an **empty array** and declares **neither `config` nor
/// `layers`** — an index document and nothing else, binding no children.
///
/// The one question about a manifest body that [`is_image_index`] deliberately
/// does not answer. That predicate keys on a **non-empty** `manifests[]`, and
/// its criterion is load-bearing exactly as it stands — the deliverability
/// walk, the index-child ingest and the provenance cascade all read it as
/// "this document has children to descend into". A childless index has none,
/// so it is correctly not one of its hits, and it is equally correctly **not**
/// a single-image manifest: it carries no `config`, which the image spec makes
/// REQUIRED.
///
/// That leaves a valid document falling between the two shapes, and the image
/// spec is explicit that it is valid — of an index's `manifests` property:
/// *"This REQUIRED property contains a list of manifests for specific
/// platforms. While this property MUST be present, the size of the array MAY
/// be zero."* ADR 0011 puts the specification above the implementation, so a
/// zero-length `manifests[]` is a document hort must read, not a malformed one
/// to refuse. hort does read it: its closure is empty, so
/// `ManifestDeliverabilityUseCase` answers `Deliverable` over it — "a document
/// that binds nothing has nothing to withhold it" — and it binds no children,
/// so it legitimately carries zero membership edges.
///
/// # Why `config` / `layers` disqualify a body with an empty `manifests[]`
///
/// **An admission gate and the serve path must classify the same bytes the
/// same way.** `{"config":{…},"layers":[…],"manifests":[]}` declares an empty
/// `manifests[]`, but the serve path reads it as an image —
/// `is_image_index` is `false` over it, so the constituent walk takes the
/// single-image arm and [`manifest_blob_refs`] returns its config and its
/// layers. Its closure is therefore **not** empty. Were this predicate to
/// answer `true` for it, admission would say "binds nothing" and mint it with
/// zero claims while the read says "binds config and layers" — leaving those
/// blobs carrying no membership claim from the manifest that references them,
/// the exact admission-vs-closure divergence refusing-at-the-door exists to
/// end. `{"manifests":[],"layers":[…]}` is the same shape one member down:
/// [`manifest_blob_refs`] skips the absent `config` and still returns the
/// layers.
///
/// So a body carrying image-manifest members is an image manifest whatever
/// else it declares, and it falls to its caller's single-image parse, which
/// derives the config and layer claims the serve path will also derive. The
/// spec does not arbitrate such a hybrid; hort's serve path does, and
/// admission follows it.
///
/// Everything that is not an index-and-nothing-else document answers `false`,
/// and four of those cases are worth naming because a caller's refusal depends
/// on them:
///
/// - A body with **no `manifests` member at all** (`{"schemaVersion":2}`) —
///   neither an index nor an image manifest, and still refused. This predicate
///   is not "the body is JSON".
/// - A `manifests` member that is **not an array** — a declaration the index
///   spec does not admit, so it is not a childless index either.
/// - A body declaring `config` or `layers` beside its empty `manifests[]` —
///   above.
/// - A body that is **not JSON**, or not a JSON object. Never a panic: the
///   parse failure is the `false`, and the caller's own JSON parse is what
///   names it in the refusal.
///
/// # Why this lives here
///
/// Beside [`is_image_index`], because its correctness is coupled to that
/// function's exact criterion — the two are read together or not at all, and a
/// reader who finds one without the other cannot tell which bodies fall
/// between them. It is a pure-byte predicate with zero I/O, so the domain
/// layer is where it belongs; the two admission sites that ask it (the
/// pull-through request legs' gate in `hort-http-oci` and `hort-app`'s
/// `oci-index-child-ingest` handler) share this one call rather than
/// re-stating a predicate that would then be stated differently per site.
pub fn is_childless_image_index(manifest_json: &[u8]) -> bool {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(manifest_json) else {
        return false;
    };
    // `Value::get` answers `None` for every non-object, so a JSON array,
    // string or `null` body falls out here rather than at the parse.
    if doc.get("config").is_some() || doc.get("layers").is_some() {
        return false;
    }
    doc.get("manifests")
        .and_then(|manifests| manifests.as_array())
        .is_some_and(Vec::is_empty)
}

/// Returns `true` iff `media_type` is an image-index / manifest-list media
/// type — the shape that carries `manifests[]` (child descriptors) instead of
/// `config` + `layers[]`.
///
/// **One definition, because two decisions read it and must not come to
/// disagree.** Every write path dispatches its blob/child parse on this
/// question (an index resolves its child manifests; every other type runs the
/// single-image parse), and [`declared_media_type_contradicts_shape`]
/// classifies a document's own declaration with it. A second spelling that
/// drifted would refuse a document for contradicting a shape no other reader
/// of the same bytes agreed it had.
pub fn is_index_media_type(media_type: &str) -> bool {
    media_type == OCI_IMAGE_INDEX_MEDIA_TYPE || media_type == DOCKER_MANIFEST_LIST_MEDIA_TYPE
}

/// Returns `true` iff `media_type` is a single-image manifest media type —
/// the `config` + `layers[]` shape, [`is_index_media_type`]'s counterpart.
///
/// Private because nothing dispatches on it: the write paths branch on "is
/// this an index", so the single-image arm is everything else. What this set
/// is for is the other half of [`declared_media_type_contradicts_shape`] —
/// hort can only call a declaration wrong about a shape it recognises, and
/// "not an index type" is not the same statement as "an image type". Docker
/// schema 1 is in neither set, which is the distinction: hort does not know
/// that document's shape, so it has nothing to check the declaration against.
fn is_image_manifest_media_type(media_type: &str) -> bool {
    media_type == OCI_IMAGE_MANIFEST_MEDIA_TYPE || media_type == DOCKER_MANIFEST_V2_MEDIA_TYPE
}

/// The `mediaType` the document declares **about itself**, when it declares
/// one that says anything.
///
/// `None` for a body that is not a JSON object, carries no `mediaType`, or
/// whose `mediaType` is not a non-blank string. The last case is the one worth
/// naming: a member that is a number, an object, `""` or whitespace declares
/// nothing, and treating it as a declaration would store it and then serve it
/// as a `Content-Type` — which an empty value turns into a response no client
/// can dispatch on and no `Accept` entry can match.
///
/// A declaration that does say something is returned **verbatim**, padding
/// included. `Accept` negotiation compares the stored string against what the
/// client sent, so a normalised copy would be a type the document did not
/// write.
///
/// Public because the three admission sites that refuse a self-contradicting
/// document name the declaration in their refusal diagnostics — the client
/// response deliberately does not carry it (manifest-JSON strings are
/// client-controlled content), which makes the log the only record of which
/// side the pusher or the upstream got wrong. One accessor rather than a read
/// per site, so no log can report a blank `mediaType` as a declaration this
/// function would have called absent.
pub fn declared_media_type(manifest_json: &[u8]) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_slice(manifest_json).ok()?;
    let declared = doc.get("mediaType")?.as_str()?;
    (!declared.trim().is_empty()).then(|| declared.to_owned())
}

/// Whether these bytes are an **index document**: [`is_image_index`] (a
/// non-empty `manifests[]`) or [`is_childless_image_index`] (an empty one and
/// no `config` / `layers`).
///
/// The two predicates together are "this body is an index and nothing else",
/// which is the shape question every admission gate and the serve path's
/// constituent walk already ask in exactly this pair. Reusing them rather
/// than re-deriving the criterion is load-bearing: [`is_image_index`] keys on
/// a typed parse of `manifests[]`, so a hand-rolled copy would classify a
/// malformed child array differently and admission would then disagree with
/// the read about the same bytes.
///
/// **Public because the hazard it names is not hypothetical.** The hosted
/// `PUT`'s header-vs-shape cross-check re-derived this question from the bare
/// [`is_image_index`], so `manifests: []` — a document the specification
/// makes conforming and the pull-through admits — was refused on a client
/// push with a `shape_is_index: false` that was untrue of those bytes, while
/// the self-contradiction check in the same handler would have answered
/// `true` for them. One definition answering one question is what stops a
/// document's classification depending on which door it arrived through.
pub fn is_index_shaped(manifest_json: &[u8]) -> bool {
    is_image_index(manifest_json) || is_childless_image_index(manifest_json)
}

/// Returns `true` iff the document's **own** `mediaType` contradicts its own
/// structure: a recognised index type ([`is_index_media_type`]) on a body
/// that is not index-shaped, or a recognised single-image type
/// ([`is_image_manifest_media_type`]) on a body that is.
///
/// A document whose own declaration disagrees with its own bytes does not say
/// what it claims to say, and a registry that mirrors it re-declares the
/// mislabelling under its own name: a client that dispatches on the type it
/// was served then parses the wrong shape. So the admission gates refuse one,
/// each in the answer it already has — the pull-through's admission refusal,
/// the hosted `PUT`'s `MANIFEST_INVALID`.
///
/// **Absent and unrecognised are not contradictions**, and that is a reading
/// of the specification rather than leniency. `mediaType` is SHOULD in both
/// `manifest.md` and `image-index.md` — *"This property SHOULD be used …
/// When used, this field MUST contain the media type
/// `application/vnd.oci.image.index.v1+json`"* — and neither says anything
/// about a declaration that contradicts the contents. So a body that declares
/// none is conformant, and one that declares a type hort does not recognise
/// (a future type, or Docker schema 1) is making a statement hort is not
/// equipped to call wrong. Both answer `false` here and are admitted; what
/// they get stored with is [`stored_manifest_media_type`]'s business.
///
/// A body that does not parse as a JSON object answers `false` too — never a
/// panic. Those bytes are refused by the caller's own parse, which is the
/// refusal that can name what failed; a "contradiction" verdict over them
/// would blame the wrong thing.
///
/// # Why this lives here
///
/// Beside [`is_image_index`] and [`is_childless_image_index`], for the reason
/// that placed the second one there: its correctness is coupled to their
/// exact criteria — it is the pair of them that decides what "index-shaped"
/// means for this check — and a reader who finds this predicate without them
/// cannot tell which bodies it calls self-consistent. It is a pure-byte
/// predicate with zero I/O, so the domain layer is where it belongs, and the
/// admission sites that ask it live in three different crates and share this
/// one call rather than re-stating a rule that would then be stated
/// differently per site.
pub fn declared_media_type_contradicts_shape(manifest_json: &[u8]) -> bool {
    let Some(declared) = declared_media_type(manifest_json) else {
        return false;
    };
    if is_index_media_type(&declared) {
        !is_index_shaped(manifest_json)
    } else if is_image_manifest_media_type(&declared) {
        is_index_shaped(manifest_json)
    } else {
        false
    }
}

/// The media type to **store** for a manifest document — the value hort will
/// serve it under and negotiate a client's `Accept` against.
///
/// The document's own `mediaType` when it declares one, else the type its
/// structure implies: [`OCI_IMAGE_INDEX_MEDIA_TYPE`] for an index-shaped body
/// (children or none), [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`] for everything else.
///
/// **The transport header is not an input, and that is the whole point.** A
/// manifest's media type tells a client how to parse the bytes it just
/// received; an upstream `Content-Type` is a statement about one HTTP
/// response, while the document's `mediaType` is part of the bytes that were
/// hashed, digest-verified and stored. Storing the header meant hort served
/// back a mislabelling it had already detected, so a client that dispatches
/// on the type it was handed parsed the wrong shape. The accepted cost of
/// keeping the document's statement instead is that a client whose `Accept`
/// names only the header's wrong type is refused rather than mis-served.
///
/// An **unrecognised** declaration is stored as the document wrote it, not
/// replaced by the structural fallback. hort cannot judge a future type (see
/// [`declared_media_type_contradicts_shape`]), and substituting its own guess
/// for a statement it cannot evaluate is the same mislabelling one source
/// further in — a Docker schema 1 body served as an OCI image manifest is as
/// wrong as an index served as an image.
///
/// Where nothing is declared, the structure cannot tell an OCI document from
/// a Docker one, so the OCI type is the only honest answer on each side — and
/// the single-image one is what the OCI serve path already falls back to for
/// a manifest with no stored type at all, so an absent declaration and an
/// absent row resolve to the same thing.
pub fn stored_manifest_media_type(manifest_json: &[u8]) -> String {
    if let Some(declared) = declared_media_type(manifest_json) {
        return declared;
    }
    if is_index_shaped(manifest_json) {
        OCI_IMAGE_INDEX_MEDIA_TYPE.to_owned()
    } else {
        OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_owned()
    }
}

/// Projects an image index's `manifests[]` into [`IndexChildren`]: one
/// [`IndexChildDescriptor`] per child whose `digest` names a CAS object, one
/// [`IndexChildFault`] per child whose does not.
///
/// **A child is a descriptor, not a hash, and an unresolvable one is not a
/// child to skip.** This parse used to return bare `Vec<ContentHash>` and drop
/// a child with no `digest`, a non-`sha256` algorithm or malformed hex —
/// mirroring how [`sigstore_bundle_layers`] treats a non-CAS *layer* digest.
/// The two are not alike, and that is the correction here. A sigstore bundle
/// layer whose digest is not a CAS digest is a legitimate layer that is none of
/// hort's business. A child descriptor is governed by the OCI image spec's
/// Content Descriptor rules, under which `digest` is a REQUIRED property —
/// "This REQUIRED property is the _digest_ of the targeted content, conforming
/// to the requirements outlined in Digests" — so an index whose `manifests[]`
/// holds an entry with no usable digest is not an index that failed to describe
/// one child, it is an index that does not say what it claims to say.
///
/// So this parse **reports** rather than drops, and the caller decides. It does
/// not itself refuse: the right answer differs by caller and [`IndexChildren`]
/// is the type that makes each one state which it is.
///
/// A fault is classified by [`strict_sha256_digest`], which separates a
/// well-formed digest naming an algorithm hort cannot address
/// ([`DescriptorProblem::UnsupportedAlgorithm`] — the spec says such a digest
/// SHOULD pass validation, so the document is valid and only unservable) from
/// one that matches no digest grammar at all
/// ([`DescriptorProblem::NoAlgorithmPrefix`] /
/// [`DescriptorProblem::MalformedDigest`] /
/// [`DescriptorProblem::MalformedSha256`], an invalid document).
///
/// An index declaring more than [`MAX_INDEX_CHILDREN`] children is **rejected**
/// as [`crate::error::DomainError::Validation`] — never silently truncated — so
/// an over-cap index is refused rather than accepted with un-linked children.
/// Unchanged by the correction above: it is a statement about the array, not
/// about one descriptor.
///
/// A single-image manifest (no `manifests[]`) or an empty `manifests: []`
/// yields an empty [`IndexChildren`] with no faults. Malformed / non-object
/// JSON is [`crate::error::DomainError::Validation`] — the same error shape
/// [`sigstore_bundle_layers`] produces.
pub fn index_child_descriptors(manifest_json: &[u8]) -> DomainResult<IndexChildren> {
    let index: OciImageIndex = serde_json::from_slice(manifest_json)
        .map_err(|e| DomainError::Validation(format!("not a valid OCI image index: {e}")))?;

    if index.manifests.len() > MAX_INDEX_CHILDREN {
        return Err(DomainError::Validation(format!(
            "image index references {} child manifests; max is {}",
            index.manifests.len(),
            MAX_INDEX_CHILDREN,
        )));
    }

    let mut resolved = Vec::new();
    let mut faults = Vec::new();
    for (position, child) in index.manifests.iter().enumerate() {
        match strict_sha256_digest(child.digest.as_deref()) {
            Ok(hash) => resolved.push(IndexChildDescriptor {
                position,
                hash,
                declared_size: child.size,
            }),
            Err(problem) => faults.push(IndexChildFault { position, problem }),
        }
    }
    Ok(IndexChildren { resolved, faults })
}

/// Parse an OCI `<algorithm>:<hex>` digest into a CAS [`ContentHash`]. Only
/// `sha256` maps to the CAS keyspace; any other algorithm, or malformed hex,
/// yields `None` (the caller skips that layer).
fn parse_sha256_digest(digest: &str) -> Option<ContentHash> {
    digest.strip_prefix("sha256:")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DomainError;

    fn hex64(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn manifest(value: &serde_json::Value) -> Vec<u8> {
        value.to_string().into_bytes()
    }

    #[test]
    fn single_bundle_layer_returns_its_content_hash() {
        let hex = hex64('a');
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{hex}"), "size": 42 }
            ]
        }));
        let got = sigstore_bundle_layers(&m).expect("valid manifest");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref(), hex.as_str());
    }

    #[test]
    fn multiple_bundle_layers_returns_all_in_order() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{ha}") },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{hb}") }
            ]
        }));
        let got = sigstore_bundle_layers(&m).expect("valid");
        let hashes: Vec<&str> = got.iter().map(AsRef::as_ref).collect();
        assert_eq!(hashes, vec![ha.as_str(), hb.as_str()]);
    }

    // -- simplesigning_signature_layers (ADR 0039 §8 keyed carriage) --------

    const SIG_ANNOTATION: &str = "dev.cosignproject.cosign/signature";

    #[test]
    fn simplesigning_layer_returns_payload_and_signature() {
        let hex = hex64('c');
        let sig = "MEUCIQDexampleSignatureBytesBase64==";
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE,
                    "digest": format!("sha256:{hex}"),
                    "size": 250,
                    "annotations": { SIG_ANNOTATION: sig }
                }
            ]
        }));
        let got = simplesigning_signature_layers(&m).expect("valid manifest");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].payload_layer.as_ref(), hex.as_str());
        assert_eq!(got[0].signature, sig);
    }

    #[test]
    fn multiple_simplesigning_layers_all_extracted_in_order() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{ha}"),
                  "annotations": { SIG_ANNOTATION: "sigA" } },
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{hb}"),
                  "annotations": { SIG_ANNOTATION: "sigB" } }
            ]
        }));
        let got = simplesigning_signature_layers(&m).expect("valid");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].signature, "sigA");
        assert_eq!(got[1].payload_layer.as_ref(), hb.as_str());
        assert_eq!(got[1].signature, "sigB");
    }

    #[test]
    fn sigstore_bundle_manifest_yields_no_simplesigning() {
        // A keyless v0.3 bundle referrer carries no simplesigning layer.
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        assert!(simplesigning_signature_layers(&m)
            .expect("valid")
            .is_empty());
    }

    #[test]
    fn simplesigning_layer_without_annotation_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        assert!(simplesigning_signature_layers(&m)
            .expect("valid")
            .is_empty());
    }

    #[test]
    fn simplesigning_layer_empty_signature_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')),
                  "annotations": { SIG_ANNOTATION: "" } }
            ]
        }));
        assert!(simplesigning_signature_layers(&m)
            .expect("valid")
            .is_empty());
    }

    #[test]
    fn simplesigning_layer_non_sha256_digest_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": "sha512:abc",
                  "annotations": { SIG_ANNOTATION: "sig" } }
            ]
        }));
        assert!(simplesigning_signature_layers(&m)
            .expect("valid")
            .is_empty());
    }

    #[test]
    fn simplesigning_malformed_json_is_validation_error() {
        let err = simplesigning_signature_layers(b"not json").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn simplesigning_signature_struct_constructs_and_debugs() {
        let s = SimplesigningSignature {
            payload_layer: hex64('a').parse().unwrap(),
            signature: "sig".into(),
        };
        assert_eq!(s.clone(), s);
        assert!(!format!("{s:?}").is_empty());
    }

    #[test]
    fn pure_simplesigning_single_layer_is_true() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        assert!(is_pure_simplesigning(&m).expect("valid"));
    }

    #[test]
    fn mixed_simplesigning_and_runnable_layer_is_false() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": format!("sha256:{}", hex64('b')) }
            ]
        }));
        assert!(!is_pure_simplesigning(&m).expect("valid"));
    }

    #[test]
    fn pure_simplesigning_zero_layers_is_false() {
        let m = manifest(&serde_json::json!({ "layers": [] }));
        assert!(!is_pure_simplesigning(&m).expect("valid"));
    }

    #[test]
    fn pure_simplesigning_bundle_layer_is_false() {
        // A keyless v0.3 bundle is not a simplesigning manifest.
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        assert!(!is_pure_simplesigning(&m).expect("valid"));
    }

    #[test]
    fn pure_simplesigning_malformed_json_is_validation_error() {
        let err = is_pure_simplesigning(b"nope").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn non_bundle_layers_return_empty() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{}", hex64('c')) }
            ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn artifact_type_with_single_generic_layer_matches() {
        let hex = hex64('d');
        let m = manifest(&serde_json::json!({
            "artifactType": SIGSTORE_BUNDLE_MEDIA_TYPE,
            "layers": [
                { "mediaType": "application/octet-stream", "digest": format!("sha256:{hex}") }
            ]
        }));
        let got = sigstore_bundle_layers(&m).expect("valid");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref(), hex.as_str());
    }

    #[test]
    fn artifact_type_with_multiple_generic_layers_does_not_match() {
        // artifactType says bundle, but >1 layer and none typed as bundle:
        // ambiguous which layer is the bundle → empty (conservative).
        let m = manifest(&serde_json::json!({
            "artifactType": SIGSTORE_BUNDLE_MEDIA_TYPE,
            "layers": [
                { "mediaType": "application/octet-stream", "digest": format!("sha256:{}", hex64('e')) },
                { "mediaType": "application/octet-stream", "digest": format!("sha256:{}", hex64('f')) }
            ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn artifact_type_single_layer_with_unparseable_digest_returns_empty() {
        // Mode 2 IS entered (artifactType=bundle, one generic layer), but the
        // layer's digest is not a sha256 CAS digest → the `if let Some` guard
        // pushes nothing (the load-bearing None arm — without the guard this
        // would panic on `unwrap`).
        let m = manifest(&serde_json::json!({
            "artifactType": SIGSTORE_BUNDLE_MEDIA_TYPE,
            "layers": [
                { "mediaType": "application/octet-stream",
                  "digest": format!("sha512:{}", "a".repeat(128)) }
            ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn non_sha256_layer_digest_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE,
                  "digest": format!("sha512:{}", "a".repeat(128)) }
            ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn invalid_hex_layer_digest_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": "sha256:not-valid-hex" }
            ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn bundle_layer_missing_digest_is_skipped() {
        let m = manifest(&serde_json::json!({
            "layers": [ { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE } ]
        }));
        assert!(sigstore_bundle_layers(&m).expect("valid").is_empty());
    }

    #[test]
    fn empty_manifest_object_returns_empty() {
        assert!(sigstore_bundle_layers(b"{}").expect("valid").is_empty());
    }

    #[test]
    fn malformed_json_is_validation_error() {
        let err = sigstore_bundle_layers(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn non_object_json_is_validation_error() {
        let err = sigstore_bundle_layers(b"[1, 2, 3]").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // is_pure_sigstore_bundle (push-path exemption predicate)
    // ----------------------------------------------------------------
    //
    // The *exemption* predicate: stricter than `sigstore_bundle_layers`.
    // `true` iff the manifest parses AND has >= 1 layer AND **every**
    // layer's `mediaType` is the Sigstore bundle media type — proving the
    // manifest carries nothing but bundle blobs (no runnable layer). This
    // is the load-bearing anti-scan-evasion guard: a mixed manifest
    // (bundle + tar+gzip) MUST be `false` so it stays scanned.

    #[test]
    fn pure_single_bundle_layer_is_true() {
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')), "size": 42 }
            ]
        }));
        assert!(is_pure_sigstore_bundle(&m).expect("valid manifest"));
    }

    #[test]
    fn pure_multiple_bundle_layers_is_true() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('b')) }
            ]
        }));
        assert!(is_pure_sigstore_bundle(&m).expect("valid"));
    }

    #[test]
    fn mixed_bundle_plus_tar_gzip_layer_is_false() {
        // THE SECURITY GUARD: a bundle layer beside a runnable tar+gzip
        // layer must NOT be exempted — it stays on the scan/quarantine
        // path. The exemption may fire only when "carries no runnable
        // content" holds.
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{}", hex64('b')) }
            ]
        }));
        assert!(
            !is_pure_sigstore_bundle(&m).expect("valid"),
            "a manifest with any non-bundle (runnable) layer must NOT be exempted"
        );
    }

    #[test]
    fn zero_layers_is_false() {
        // No layers at all: nothing to exempt. (An image manifest always
        // carries a config + >= 1 layer; a referrer with zero layers is
        // not a pure-bundle artifact.)
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": []
        }));
        assert!(!is_pure_sigstore_bundle(&m).expect("valid"));
    }

    #[test]
    fn missing_layers_key_is_false() {
        // `layers` absent (serde default → empty Vec) is the zero-layer
        // case — not exempted.
        assert!(!is_pure_sigstore_bundle(b"{}").expect("valid"));
    }

    #[test]
    fn non_bundle_only_layer_is_false() {
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{}", hex64('c')) }
            ]
        }));
        assert!(!is_pure_sigstore_bundle(&m).expect("valid"));
    }

    #[test]
    fn layer_with_no_media_type_is_false() {
        // A layer that declares no `mediaType` cannot be proven a bundle,
        // so the all-layers-bundle predicate fails (fail-closed).
        let m = manifest(&serde_json::json!({
            "layers": [
                { "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        assert!(!is_pure_sigstore_bundle(&m).expect("valid"));
    }

    #[test]
    fn pure_predicate_malformed_json_is_validation_error() {
        let err = is_pure_sigstore_bundle(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn pure_predicate_non_object_json_is_validation_error() {
        let err = is_pure_sigstore_bundle(b"[1, 2, 3]").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // SignatureCarriage + declared_signature_layers
    // ----------------------------------------------------------------
    //
    // The per-layer counterpart of the purity predicates: the push-path door
    // needs the layers themselves, so it can read the bytes behind each one
    // and ask whether they are the shape the layer declared.

    #[test]
    fn carriage_recognises_exactly_the_two_declared_media_types() {
        assert_eq!(
            SignatureCarriage::of_media_type(SIGSTORE_BUNDLE_MEDIA_TYPE),
            Some(SignatureCarriage::SigstoreBundle)
        );
        assert_eq!(
            SignatureCarriage::of_media_type(COSIGN_SIMPLESIGNING_MEDIA_TYPE),
            Some(SignatureCarriage::Simplesigning)
        );
    }

    /// Forward compatibility, at the source: an unrecognised media type names
    /// no carriage. A future bundle version is therefore not signature
    /// material to this code at all — it takes the generic, scanned ingest
    /// path — rather than being refused by a door that does not know it.
    #[test]
    fn an_unrecognised_media_type_names_no_carriage() {
        for mt in [
            "application/vnd.oci.image.layer.v1.tar+gzip",
            "application/spdx+json",
            "application/vnd.dev.sigstore.bundle.v0.4+json",
            "",
        ] {
            assert_eq!(
                SignatureCarriage::of_media_type(mt),
                None,
                "media type {mt}"
            );
        }
    }

    #[test]
    fn carriage_round_trips_its_media_type() {
        for c in [
            SignatureCarriage::SigstoreBundle,
            SignatureCarriage::Simplesigning,
        ] {
            assert_eq!(SignatureCarriage::of_media_type(c.media_type()), Some(c));
        }
    }

    #[test]
    fn carriage_accepts_only_its_own_shape() {
        let bundle = serde_json::json!({
            "verificationMaterial": { "publicKey": { "hint": "k" } },
            "dsseEnvelope": { "payload": "e30=", "payloadType": "x", "signatures": [] },
        })
        .to_string();
        let payload = serde_json::json!({
            "critical": { "image": { "docker-manifest-digest": "sha256:aa" } }
        })
        .to_string();

        assert!(SignatureCarriage::SigstoreBundle.accepts(bundle.as_bytes()));
        assert!(!SignatureCarriage::SigstoreBundle.accepts(payload.as_bytes()));
        assert!(SignatureCarriage::Simplesigning.accepts(payload.as_bytes()));
        assert!(!SignatureCarriage::Simplesigning.accepts(bundle.as_bytes()));
        for c in [
            SignatureCarriage::SigstoreBundle,
            SignatureCarriage::Simplesigning,
        ] {
            assert!(!c.accepts(b"unreadable rubbish"), "{c:?} accepted garbage");
        }
    }

    #[test]
    fn carriage_debug_and_copy_are_available() {
        let c = SignatureCarriage::SigstoreBundle;
        let copied = c;
        assert_eq!(copied, c);
        assert!(!format!("{c:?}").is_empty());
    }

    #[test]
    fn declared_signature_layers_returns_both_carriages_in_manifest_order() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": COSIGN_SIMPLESIGNING_MEDIA_TYPE, "digest": format!("sha256:{ha}") },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{hb}") }
            ]
        }));
        let got = declared_signature_layers(&m).expect("valid manifest");
        assert_eq!(
            got,
            vec![
                DeclaredSignatureLayer {
                    hash: ha.parse().expect("hex"),
                    carriage: SignatureCarriage::Simplesigning,
                },
                DeclaredSignatureLayer {
                    hash: hb.parse().expect("hex"),
                    carriage: SignatureCarriage::SigstoreBundle,
                },
            ]
        );
        assert!(!format!("{:?}", got[0]).is_empty());
        assert_eq!(got[0].clone(), got[0]);
    }

    /// A layer declaring an unrecognised media type is omitted rather than
    /// erroring: on a manifest the purity predicates admit there are none, and
    /// on a mixed manifest the caller is not asking about the runnable layer.
    #[test]
    fn unrecognised_and_undigestable_layers_are_omitted() {
        let hex = hex64('c');
        let m = manifest(&serde_json::json!({
            "layers": [
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{}", hex64('a')) },
                // Recognised media type, but no usable CAS digest: nothing to
                // read, so nothing to check.
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": "sha512:abc" },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": "sha256:nothex" },
                // No media type at all.
                { "digest": format!("sha256:{}", hex64('b')) },
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{hex}") }
            ]
        }));
        let got = declared_signature_layers(&m).expect("valid manifest");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].hash.as_ref(), hex.as_str());
    }

    #[test]
    fn declared_signature_layers_of_a_layerless_manifest_is_empty() {
        assert!(declared_signature_layers(b"{}").expect("valid").is_empty());
    }

    #[test]
    fn declared_signature_layers_malformed_json_is_validation_error() {
        let err = declared_signature_layers(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // image-index parsing (design §2 D2)
    // ----------------------------------------------------------------
    //
    // `is_image_index` is a structural shape probe (non-empty `manifests[]`);
    // `index_child_descriptors` projects every child descriptor, splitting the
    // ones whose `digest` names a CAS object from the ones that do not and
    // leaving the verdict to the caller. Bounded by `MAX_INDEX_CHILDREN`;
    // malformed JSON is the only document-level error.

    fn index(children: &serde_json::Value) -> Vec<u8> {
        manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": children,
        }))
    }

    #[test]
    fn index_media_type_constants_are_the_registered_types() {
        assert_eq!(
            OCI_IMAGE_INDEX_MEDIA_TYPE,
            "application/vnd.oci.image.index.v1+json"
        );
        assert_eq!(
            DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            "application/vnd.docker.distribution.manifest.list.v2+json"
        );
    }

    #[test]
    fn is_image_index_true_for_non_empty_manifests() {
        let m = index(&serde_json::json!([
            { "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "digest": format!("sha256:{}", hex64('a')), "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "digest": format!("sha256:{}", hex64('b')), "platform": { "architecture": "arm64", "os": "linux" } }
        ]));
        assert!(is_image_index(&m));
    }

    #[test]
    fn is_image_index_false_for_empty_manifests_array() {
        let m = index(&serde_json::json!([]));
        assert!(!is_image_index(&m));
    }

    #[test]
    fn is_image_index_false_for_single_image_manifest() {
        // A single-image manifest carries `config` + `layers`, no `manifests`.
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": format!("sha256:{}", hex64('c')), "size": 7 },
            "layers": [
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{}", hex64('d')) }
            ]
        }));
        assert!(!is_image_index(&m));
    }

    #[test]
    fn is_image_index_false_for_malformed_json() {
        assert!(!is_image_index(b"not json at all"));
    }

    #[test]
    fn is_image_index_false_for_non_object_json() {
        assert!(!is_image_index(b"[1, 2, 3]"));
    }

    // ----------------------------------------------------------------
    // `is_childless_image_index` — the truth table
    // ----------------------------------------------------------------
    //
    // Read beside `is_image_index` above: the criterion is "an index document
    // and nothing else" — an empty `manifests[]`, no `config`, no `layers`.
    // The two predicates do NOT partition every body between them, and the
    // rows below are mostly about what falls outside both: a body either
    // predicate misses is one its caller hands to the single-image parse, so
    // what each `false` really asserts is which parse these bytes get.

    #[test]
    fn an_empty_manifests_array_is_a_childless_index() {
        for body in [
            &br#"{"schemaVersion":2,"manifests":[]}"#[..],
            &br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#[..],
            &br#"{"manifests":[],"annotations":{"a":"b"}}"#[..],
        ] {
            assert!(
                is_childless_image_index(body),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert!(
                !is_image_index(body),
                "the two predicates must not both claim the same body: {}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn an_index_with_children_is_not_childless() {
        let body = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:aa","size":7}]}"#;
        assert!(!is_childless_image_index(body));
        assert!(is_image_index(body), "the sibling predicate owns this body");
    }

    /// The case the admission sites must keep refusing: a body that declares
    /// neither `config` nor `manifests` is not a manifest of either shape,
    /// and this predicate must not be readable as "it parsed as JSON".
    #[test]
    fn a_body_declaring_neither_config_nor_manifests_is_not_a_childless_index() {
        for body in [
            &br#"{"schemaVersion":2}"#[..],
            &br#"{}"#[..],
            &br#"{"schemaVersion":2,"layers":[]}"#[..],
        ] {
            assert!(
                !is_childless_image_index(body),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_single_image_manifest_is_not_a_childless_index() {
        let body = br#"{"schemaVersion":2,"config":{"digest":"sha256:cc","size":7},"layers":[]}"#;
        assert!(!is_childless_image_index(body));
    }

    /// **A hybrid body is an image manifest, not a childless index.** Its
    /// empty `manifests[]` is not what the serve path reads: `is_image_index`
    /// is `false` over it, so the constituent walk takes the single-image arm
    /// and `manifest_blob_refs` returns the config and the layers. Admitting
    /// it as "binds nothing" would mint it with zero claims over a closure
    /// that is not empty.
    #[test]
    fn a_body_declaring_image_members_beside_an_empty_manifests_array_is_not_childless() {
        let config = format!(
            "{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":7}}",
            hex64('c')
        );
        let layer = format!("{{\"digest\":\"sha256:{}\",\"size\":9}}", hex64('d'));
        let with_config = format!(
            "{{\"schemaVersion\":2,\"config\":{config},\"layers\":[{layer}],\"manifests\":[]}}"
        )
        .into_bytes();
        let layers_only =
            format!("{{\"schemaVersion\":2,\"layers\":[{layer}],\"manifests\":[]}}").into_bytes();
        let config_only =
            format!("{{\"schemaVersion\":2,\"config\":{config},\"manifests\":[]}}").into_bytes();
        for body in [&with_config, &layers_only, &config_only] {
            assert!(
                !is_childless_image_index(body),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert!(
                !is_image_index(body),
                "its `manifests[]` is empty, so the sibling predicate does not \
                 claim it either — the single-image parse does: {}",
                String::from_utf8_lossy(body)
            );
        }
        // And the closure the serve path derives over the same bytes, which is
        // what the three `false`s above are protecting: not empty.
        assert_eq!(
            manifest_blob_refs(&with_config)
                .expect("a config + layers body parses as a single-image manifest")
                .len(),
            2,
            "config + one layer"
        );
        assert_eq!(
            manifest_blob_refs(&layers_only)
                .expect("an absent config is skipped, not an error")
                .len(),
            1,
            "the layer alone"
        );
    }

    /// A `manifests` member the index spec does not admit is not a childless
    /// index — the admission sites refuse it through their own parse.
    #[test]
    fn a_manifests_member_that_is_not_an_array_is_not_a_childless_index() {
        for body in [
            &br#"{"manifests":{}}"#[..],
            &br#"{"manifests":null}"#[..],
            &br#"{"manifests":"none"}"#[..],
            &br#"{"manifests":0}"#[..],
        ] {
            assert!(
                !is_childless_image_index(body),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// Not JSON, not an object, and empty input: `false`, never a panic.
    #[test]
    fn a_body_that_is_not_a_json_object_is_not_a_childless_index() {
        for body in [
            &b"<html>404 not found</html>"[..],
            &b""[..],
            &b"[]"[..],
            &b"null"[..],
            &b"\"manifests\""[..],
        ] {
            assert!(
                !is_childless_image_index(body),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    // ----------------------------------------------------------------
    // `is_index_shaped` — the pair, as one answer
    // ----------------------------------------------------------------

    /// The verdict per body, spelled out — **both** index shapes are
    /// index-shaped, and everything the two predicates above leave between or
    /// outside them is not.
    ///
    /// Spelled out rather than compared against
    /// `is_image_index(..) || is_childless_image_index(..)`: that comparison
    /// is this function's own body, so it would hold however wrong either
    /// half became. What a caller needs from this predicate is the verdict,
    /// because asking it is how a caller avoids re-deriving the criterion and
    /// getting a different answer — a re-derivation that drifted is what made
    /// one admission gate refuse a document its sibling in the same handler
    /// called index-shaped.
    ///
    /// The union identity is asserted too, at the end, so the two halves
    /// cannot start answering about bodies this predicate does not.
    #[test]
    fn is_index_shaped_claims_both_index_shapes_and_nothing_else() {
        let child = format!("{{\"digest\":\"sha256:{}\",\"size\":7}}", hex64('a'));
        let config = format!("{{\"digest\":\"sha256:{}\",\"size\":7}}", hex64('c'));
        let cases: Vec<(bool, Vec<u8>)> = vec![
            // An index that binds children.
            (
                true,
                format!("{{\"schemaVersion\":2,\"manifests\":[{child}]}}").into_bytes(),
            ),
            // An index that binds none — `manifests` MUST be present and
            // "the size of the array MAY be zero".
            (true, br#"{"schemaVersion":2,"manifests":[]}"#.to_vec()),
            (
                true,
                br#"{"manifests":[],"annotations":{"a":"b"}}"#.to_vec(),
            ),
            // A single-image manifest.
            (
                false,
                format!("{{\"schemaVersion\":2,\"config\":{config},\"layers\":[]}}").into_bytes(),
            ),
            // The hybrid: image members beside an empty `manifests[]`. The
            // serve path reads it as the image it is, so its closure is not
            // empty and neither predicate claims it.
            (
                false,
                format!("{{\"schemaVersion\":2,\"config\":{config},\"manifests\":[]}}")
                    .into_bytes(),
            ),
            // A `manifests` member the index spec does not admit.
            (false, br#"{"manifests":"none"}"#.to_vec()),
            // Neither shape.
            (false, br#"{"schemaVersion":2}"#.to_vec()),
            // Not a JSON object — `false`, never a panic.
            (false, b"<html>404 not found</html>".to_vec()),
        ];
        for (expected, body) in &cases {
            assert_eq!(
                is_index_shaped(body),
                *expected,
                "{}",
                String::from_utf8_lossy(body)
            );
            // The union identity, per body: nothing is index-shaped that
            // neither half claims, and nothing either half claims is left
            // out.
            assert_eq!(
                is_index_shaped(body),
                is_image_index(body) || is_childless_image_index(body),
                "the pair and its union disagreed about {}",
                String::from_utf8_lossy(body)
            );
        }
        // Both verdicts are exercised, so neither assertion above can hold
        // vacuously over a corpus that is all one answer.
        assert_eq!(cases.iter().filter(|(e, _)| *e).count(), 3);
        assert_eq!(cases.iter().filter(|(e, _)| !*e).count(), 5);
    }

    /// `sha512:<128 hex>` — a digest that complies with the descriptor digest
    /// grammar and names an algorithm hort cannot address. The spec says such
    /// a digest SHOULD pass validation, which is why it is a different answer
    /// from an ungrammatical one.
    fn sha512_digest() -> String {
        format!("sha512:{}", "a".repeat(128))
    }

    #[test]
    fn index_child_descriptors_returns_all_sha256_children_in_order() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{ha}"), "size": 11 },
            { "digest": format!("sha256:{hb}"), "size": 22 }
        ]));
        let children = index_child_descriptors(&m).expect("valid index");
        assert_eq!(children.declared(), 2);
        let got = children.into_all_declared().expect("no faults");
        assert_eq!(
            got,
            vec![
                IndexChildDescriptor {
                    position: 0,
                    hash: ha.parse().expect("hex"),
                    declared_size: Some(11),
                },
                IndexChildDescriptor {
                    position: 1,
                    hash: hb.parse().expect("hex"),
                    declared_size: Some(22),
                },
            ]
        );
    }

    #[test]
    fn index_child_descriptors_reports_a_non_sha256_child_as_unsupported() {
        let hex = hex64('a');
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{hex}"), "size": 1 },
            { "digest": sha512_digest(), "size": 1 }
        ]));
        let children = index_child_descriptors(&m).expect("valid index");
        assert_eq!(children.declared(), 2);
        let fault = children
            .into_all_declared()
            .expect_err("a child hort cannot address must be reported, never dropped");
        assert_eq!(
            fault,
            IndexChildFault {
                position: 1,
                problem: DescriptorProblem::UnsupportedAlgorithm,
            }
        );
        assert!(
            fault.problem.is_well_formed_but_unsupported(),
            "a grammatical sha512 digest makes the index unservable, not invalid"
        );
    }

    #[test]
    fn index_child_descriptors_reports_malformed_hex_as_invalid_not_unsupported() {
        let m = index(&serde_json::json!([
            { "digest": "sha256:not-valid-hex", "size": 1 }
        ]));
        let fault = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect_err("a malformed child digest must be reported");
        assert_eq!(fault.problem, DescriptorProblem::MalformedSha256);
        assert!(!fault.problem.is_well_formed_but_unsupported());
    }

    #[test]
    fn index_child_descriptors_reports_an_unprefixed_digest_as_invalid() {
        let m = index(&serde_json::json!([
            { "digest": hex64('a'), "size": 1 }
        ]));
        let fault = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect_err("a digest with no `<algorithm>:` prefix must be reported");
        assert_eq!(fault.problem, DescriptorProblem::NoAlgorithmPrefix);
        assert!(
            !fault.problem.is_well_formed_but_unsupported(),
            "a digest matching no grammar is an invalid document, not an unsupported one"
        );
    }

    #[test]
    fn index_child_descriptors_reports_a_child_with_no_digest() {
        let m = index(&serde_json::json!([
            { "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "size": 1,
              "platform": { "architecture": "amd64", "os": "linux" } }
        ]));
        let fault = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect_err("`digest` is a REQUIRED descriptor property");
        assert_eq!(
            fault,
            IndexChildFault {
                position: 0,
                problem: DescriptorProblem::MissingDigest,
            }
        );
    }

    #[test]
    fn index_child_descriptors_fault_position_is_the_manifests_slot() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{ha}"), "size": 1 },
            { "digest": format!("sha256:{hb}"), "size": 1 },
            { "size": 1 }
        ]));
        let fault = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect_err("third child has no digest");
        assert_eq!(fault.position, 2);
        // The rendering names a slot a reader can find in the index bytes and
        // reproduces nothing the declarant supplied.
        assert_eq!(fault.to_string(), "manifests[2]: MissingDigest");
    }

    #[test]
    fn index_child_descriptors_into_all_declared_reports_the_first_fault_in_order() {
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{}", hex64('a')), "size": 1 },
            { "digest": sha512_digest(), "size": 1 },
            { "size": 1 }
        ]));
        let fault = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect_err("two faults");
        assert_eq!(fault.position, 1, "the first offender in manifests[] order");
    }

    #[test]
    fn index_child_descriptors_into_resolvable_keeps_the_rest_and_reports_each_fault() {
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{ha}"), "size": 1 },
            { "digest": sha512_digest(), "size": 1 },
            { "digest": format!("sha256:{hb}"), "size": 1 },
            { "size": 1 }
        ]));
        let children = index_child_descriptors(&m).expect("valid index");
        assert_eq!(children.declared(), 4);
        let mut reported = Vec::new();
        let got = children.into_resolvable(|fault| reported.push(fault));
        let hashes: Vec<&str> = got.iter().map(|c| c.hash.as_ref()).collect();
        assert_eq!(hashes, vec![ha.as_str(), hb.as_str()]);
        assert_eq!(
            reported,
            vec![
                IndexChildFault {
                    position: 1,
                    problem: DescriptorProblem::UnsupportedAlgorithm,
                },
                IndexChildFault {
                    position: 3,
                    problem: DescriptorProblem::MissingDigest,
                },
            ],
            "every skipped child is handed to the report hook"
        );
    }

    #[test]
    fn index_child_descriptors_position_survives_a_preceding_fault() {
        // The position is the slot in `manifests[]`, not the index into the
        // resolvable subset: a reader that reported a fault at 0 must still be
        // able to point at the right descriptor for the child at 1.
        let hb = hex64('b');
        let m = index(&serde_json::json!([
            { "size": 1 },
            { "digest": format!("sha256:{hb}"), "size": 7 }
        ]));
        let got = index_child_descriptors(&m)
            .expect("valid index")
            .into_resolvable(|_| {});
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].position, 1);
        assert_eq!(got[0].declared_size, Some(7));
    }

    #[test]
    fn index_child_descriptors_reads_the_declared_size() {
        let hex = hex64('a');
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{hex}"), "size": 528 }
        ]));
        let got = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect("no faults");
        assert_eq!(got[0].declared_size, Some(528));
    }

    #[test]
    fn index_child_descriptors_absent_size_is_none_not_a_refusal() {
        // `size` is REQUIRED per the spec, but a descriptor that omits it
        // declares nothing to hold the stored bytes against — the parse says
        // `None` and the caller decides. It is deliberately NOT a fault:
        // faults are about the digest, which is what identifies the child.
        let hex = hex64('a');
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{hex}") }
        ]));
        let got = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect("no faults");
        assert_eq!(got[0].declared_size, None);
    }

    #[test]
    fn index_child_descriptors_unreadable_size_is_none_not_a_document_error() {
        // A `size` that is not an exact i64 must not make the document
        // unparseable: four readers of ALREADY-STORED indexes go through this
        // projection, and an index admitted before `size` was read at all may
        // carry any of these. Each yields `None` — nothing to compare — not a
        // parse failure that would break the provenance cascade and the
        // deliverability walk over rows already in the catalog.
        let hex = hex64('a');
        for weird in [
            serde_json::json!(1.5),
            serde_json::json!("528"),
            serde_json::json!(null),
            serde_json::json!(99999999999999999999_u128
                .to_string()
                .parse::<f64>()
                .expect("f64")),
            serde_json::json!({ "bytes": 1 }),
            serde_json::json!([1, 2]),
        ] {
            let m = index(&serde_json::json!([
                { "digest": format!("sha256:{hex}"), "size": weird }
            ]));
            let got = index_child_descriptors(&m)
                .unwrap_or_else(|e| panic!("`size: {weird}` must still parse, got {e:?}"))
                .into_all_declared()
                .expect("no faults");
            assert_eq!(got[0].declared_size, None, "`size: {weird}`");
        }
    }

    #[test]
    fn index_child_descriptors_negative_size_is_read_verbatim() {
        // The spec says `size` MUST NOT be negative. It is read verbatim
        // rather than normalised to `None`, because a negative declaration is
        // a declaration: it can never equal a stored byte count, so the
        // comparison at the admission gate refuses it on its own. Mapping it
        // to `None` would turn a refusable lie into "nothing to compare".
        let hex = hex64('a');
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{hex}"), "size": -1 }
        ]));
        let got = index_child_descriptors(&m)
            .expect("valid index")
            .into_all_declared()
            .expect("no faults");
        assert_eq!(got[0].declared_size, Some(-1));
    }

    #[test]
    fn index_child_descriptors_empty_manifests_is_empty() {
        let m = index(&serde_json::json!([]));
        let children = index_child_descriptors(&m).expect("valid index");
        assert_eq!(children.declared(), 0);
        assert!(children.into_all_declared().expect("no faults").is_empty());
    }

    #[test]
    fn index_child_descriptors_single_image_manifest_is_empty() {
        // A single-image manifest has no `manifests[]` → empty (not an error).
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": [ { "digest": format!("sha256:{}", hex64('d')) } ]
        }));
        assert!(index_child_descriptors(&m)
            .expect("valid manifest")
            .into_all_declared()
            .expect("no faults")
            .is_empty());
    }

    #[test]
    fn index_child_descriptors_over_cap_is_rejected() {
        // Declaring MORE than the cap is REJECTED (never silently truncated),
        // mirroring the single-image reference-count rejection in the write path.
        let over: Vec<serde_json::Value> = (0..MAX_INDEX_CHILDREN + 5)
            .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
            .collect();
        let err = index_child_descriptors(&index(&serde_json::json!(over))).unwrap_err();
        assert!(
            matches!(err, DomainError::Validation(_)),
            "over-cap index must be a Validation error, got {err:?}"
        );

        // Exactly AT the cap succeeds (boundary).
        let at_cap: Vec<serde_json::Value> = (0..MAX_INDEX_CHILDREN)
            .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
            .collect();
        let got = index_child_descriptors(&index(&serde_json::json!(at_cap)))
            .expect("at-cap index")
            .into_all_declared()
            .expect("no faults");
        assert_eq!(got.len(), MAX_INDEX_CHILDREN);
    }

    #[test]
    fn index_child_descriptors_over_cap_is_rejected_before_any_child_is_classified() {
        // The cap is a statement about the array, so it answers ahead of the
        // per-descriptor verdict: an over-cap index whose children are ALSO
        // faulty is still the over-cap `Validation`, not a fault.
        let over: Vec<serde_json::Value> = (0..MAX_INDEX_CHILDREN + 1)
            .map(|_| serde_json::json!({}))
            .collect();
        let err = index_child_descriptors(&index(&serde_json::json!(over))).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn the_index_child_types_are_inspectable_and_cloneable() {
        // Same reflex as `the_composition_types_are_inspectable_and_cloneable`:
        // these travel through four callers' log lines and one HTTP envelope,
        // so the derives are part of the contract rather than decoration.
        let hex = hex64('a');
        let children = index_child_descriptors(&index(&serde_json::json!([
            { "digest": format!("sha256:{hex}"), "size": 3 },
            { "size": 3 }
        ])))
        .expect("valid index");
        assert_eq!(children.clone(), children);
        assert!(format!("{children:?}").contains("IndexChildren"));
        assert_eq!(children.declared(), 2);

        let fault = children
            .clone()
            .into_all_declared()
            .expect_err("the second child has no digest");
        assert_eq!(fault, fault);
        assert!(format!("{fault:?}").contains("MissingDigest"));

        let descriptor = children
            .into_resolvable(|_| {})
            .into_iter()
            .next()
            .expect("one resolvable child");
        assert_eq!(descriptor.clone(), descriptor);
        assert!(format!("{descriptor:?}").contains("IndexChildDescriptor"));
    }

    #[test]
    fn index_child_descriptors_malformed_json_is_validation_error() {
        let err = index_child_descriptors(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // manifest_blob_digests (provenance-cascade constituent derivation,
    // ADR 0039)
    // ----------------------------------------------------------------
    //
    // config digest first, then layer digests in manifest order;
    // sha256-only + bounded, skipping malformed descriptors (mirroring
    // `sigstore_bundle_layers`, NOT `index_child_descriptors`) and erroring
    // only on malformed JSON or an over-cap declaration.

    #[test]
    fn manifest_blob_digests_returns_config_then_layers_in_order() {
        let (hc, ha, hb) = (hex64('c'), hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": format!("sha256:{hc}"), "size": 7 },
            "layers": [
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{ha}") },
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                  "digest": format!("sha256:{hb}") }
            ]
        }));
        let got = manifest_blob_digests(&m).expect("valid manifest");
        let hashes: Vec<&str> = got.iter().map(AsRef::as_ref).collect();
        assert_eq!(hashes, vec![hc.as_str(), ha.as_str(), hb.as_str()]);
    }

    #[test]
    fn manifest_blob_digests_missing_config_returns_layers_only() {
        let ha = hex64('a');
        let m = manifest(&serde_json::json!({
            "layers": [ { "digest": format!("sha256:{ha}") } ]
        }));
        let got = manifest_blob_digests(&m).expect("valid manifest");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref(), ha.as_str());
    }

    #[test]
    fn manifest_blob_digests_skips_non_sha256_and_missing_digests() {
        let ha = hex64('a');
        let m = manifest(&serde_json::json!({
            "config": { "digest": format!("sha512:{}", "a".repeat(128)) },
            "layers": [
                { "digest": format!("sha256:{ha}") },
                { "digest": "sha256:not-valid-hex" },
                { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip" }
            ]
        }));
        let got = manifest_blob_digests(&m).expect("valid manifest");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref(), ha.as_str());
    }

    #[test]
    fn manifest_blob_digests_image_index_is_empty() {
        // An index carries no config/layers → empty (not an error): the
        // cascade's caller branches on `is_image_index` first, but the
        // function stays total over the other shape.
        let m = index(&serde_json::json!([
            { "digest": format!("sha256:{}", hex64('a')) }
        ]));
        assert!(manifest_blob_digests(&m).expect("valid").is_empty());
    }

    #[test]
    fn manifest_blob_digests_empty_object_is_empty() {
        assert!(manifest_blob_digests(b"{}").expect("valid").is_empty());
    }

    #[test]
    fn manifest_blob_digests_over_cap_is_rejected() {
        // config + layers together over the cap is REJECTED (never
        // truncated), mirroring `index_child_descriptors`. The config
        // descriptor counts toward the total: exactly MAX layers + a
        // config is one over.
        let at_cap_layers: Vec<serde_json::Value> = (0..MAX_MANIFEST_BLOBS)
            .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
            .collect();
        let over = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": at_cap_layers,
        }));
        let err = manifest_blob_digests(&over).unwrap_err();
        assert!(
            matches!(err, DomainError::Validation(_)),
            "over-cap manifest must be a Validation error, got {err:?}"
        );

        // Exactly AT the cap succeeds (boundary): MAX-1 layers + config.
        let under_layers: Vec<serde_json::Value> = (0..MAX_MANIFEST_BLOBS - 1)
            .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
            .collect();
        let at_cap = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": under_layers,
        }));
        let got = manifest_blob_digests(&at_cap).expect("at-cap manifest");
        assert_eq!(got.len(), MAX_MANIFEST_BLOBS);
    }

    #[test]
    fn manifest_blob_digests_malformed_json_is_validation_error() {
        let err = manifest_blob_digests(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn manifest_blob_digests_non_object_json_is_validation_error() {
        let err = manifest_blob_digests(b"[1, 2, 3]").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // manifest_blob_refs (role-tagged sibling of manifest_blob_digests)
    // ----------------------------------------------------------------

    #[test]
    fn manifest_blob_refs_tags_config_and_layers() {
        let (hc, ha, hb) = (hex64('c'), hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{hc}") },
            "layers": [
                { "digest": format!("sha256:{ha}") },
                { "digest": format!("sha256:{hb}") }
            ]
        }));
        let got = manifest_blob_refs(&m).expect("valid manifest");
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].role, ManifestBlobRole::Config);
        assert_eq!(got[0].hash.as_ref(), hc.as_str());
        assert_eq!(got[1].role, ManifestBlobRole::Layer);
        assert_eq!(got[1].hash.as_ref(), ha.as_str());
        assert_eq!(got[2].role, ManifestBlobRole::Layer);
        assert_eq!(got[2].hash.as_ref(), hb.as_str());
    }

    #[test]
    fn manifest_blob_refs_skips_malformed_descriptor_without_shifting_roles() {
        // The config digest is malformed (skipped); both layers are
        // well-formed. The surviving entries must still be tagged Layer,
        // not have the first surviving hash misread as Config by
        // position — this is the case `manifest_blob_digests`'s flat
        // hash list cannot express.
        let (ha, hb) = (hex64('a'), hex64('b'));
        let m = manifest(&serde_json::json!({
            "config": { "digest": "sha256:not-valid-hex" },
            "layers": [
                { "digest": format!("sha256:{ha}") },
                { "digest": format!("sha256:{hb}") }
            ]
        }));
        let got = manifest_blob_refs(&m).expect("valid manifest");
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|r| r.role == ManifestBlobRole::Layer));
        assert_eq!(got[0].hash.as_ref(), ha.as_str());
        assert_eq!(got[1].hash.as_ref(), hb.as_str());
    }

    #[test]
    fn manifest_blob_refs_over_cap_is_rejected() {
        let over_layers: Vec<serde_json::Value> = (0..=MAX_MANIFEST_BLOBS)
            .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
            .collect();
        let over = manifest(&serde_json::json!({ "layers": over_layers }));
        let err = manifest_blob_refs(&over).unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    #[test]
    fn index_child_descriptors_non_object_json_is_validation_error() {
        let err = index_child_descriptors(b"[1, 2, 3]").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // manifest_subject_digest (the referrer's own claim about what it
    // covers — ADR 0039 D8's membership walk reads it from the bytes)
    // ----------------------------------------------------------------

    #[test]
    fn manifest_subject_digest_returns_the_subject_descriptor_hash() {
        let hex = hex64('d');
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{hex}"),
                "size": 528
            },
            "layers": [
                { "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) }
            ]
        }));
        let got = manifest_subject_digest(&m).expect("valid manifest");
        assert_eq!(got.as_ref().map(AsRef::as_ref), Some(hex.as_str()));
    }

    #[test]
    fn manifest_subject_digest_absent_subject_is_none() {
        // A plain image manifest and an image index both carry no
        // `subject` — the legacy cosign tag-scheme `.sig` too.
        let image = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": [ { "digest": format!("sha256:{}", hex64('a')) } ]
        }));
        assert_eq!(manifest_subject_digest(&image).expect("valid"), None);
        let index = manifest(&serde_json::json!({
            "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": [ { "digest": format!("sha256:{}", hex64('b')) } ]
        }));
        assert_eq!(manifest_subject_digest(&index).expect("valid"), None);
        assert_eq!(manifest_subject_digest(b"{}").expect("valid"), None);
    }

    #[test]
    fn manifest_subject_digest_null_subject_is_none() {
        let m = manifest(&serde_json::json!({ "subject": serde_json::Value::Null }));
        assert_eq!(manifest_subject_digest(&m).expect("valid"), None);
    }

    #[test]
    fn manifest_subject_digest_subject_without_digest_is_none() {
        let m = manifest(&serde_json::json!({
            "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 7 }
        }));
        assert_eq!(manifest_subject_digest(&m).expect("valid"), None);
    }

    #[test]
    fn manifest_subject_digest_non_sha256_or_malformed_hex_is_none() {
        let other_algo = manifest(&serde_json::json!({
            "subject": { "digest": format!("sha512:{}", hex64('e')) }
        }));
        assert_eq!(manifest_subject_digest(&other_algo).expect("valid"), None);
        let short_hex = manifest(&serde_json::json!({
            "subject": { "digest": "sha256:dead" }
        }));
        assert_eq!(manifest_subject_digest(&short_hex).expect("valid"), None);
        let not_hex = manifest(&serde_json::json!({
            "subject": { "digest": format!("sha256:{}", std::iter::repeat_n('z', 64).collect::<String>()) }
        }));
        assert_eq!(manifest_subject_digest(&not_hex).expect("valid"), None);
    }

    #[test]
    fn manifest_subject_digest_malformed_json_is_validation_error() {
        let err = manifest_subject_digest(b"not json at all").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let err = manifest_subject_digest(b"[1, 2, 3]").unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ----------------------------------------------------------------
    // The strict parse's two stages (the composed scan unit's input,
    // ADR 0064 D1)
    // ----------------------------------------------------------------
    //
    // The deliberate opposite of `manifest_blob_refs` over the same
    // descriptors: every declared descriptor is accounted for, because a
    // dropped layer yields a strict subset of the image that a scanner would
    // analyse and report as the image.
    //
    // Two stages, and which one owns an outcome is part of the contract:
    // `strict_manifest_nomination` decides everything the **manifest bytes**
    // decide, and `ManifestNomination::complete_with_config` everything the
    // **config bytes** do. There is deliberately no form that takes both
    // documents at once — a caller holding one would reach for config bytes
    // before anything had established they exist, and on a pull-through
    // manifest the config blob is as absent as the layers are. So a
    // manifest-side case below has no config document in sight at all, which
    // is the property the composite scan stands on rather than a convenience.

    /// A layer media type **the image spec does not define**, spelled the way
    /// a real one would be so the refusal cannot be mistaken for a parse
    /// failure. Deliberately invented rather than `+xz` or a bzip2 spelling:
    /// those are not OCI layer media types either, and naming one would make
    /// the test read as a claim about xz that the spec does not support. What
    /// is under test is that an **unrecognised** container is withheld.
    const UNRECOGNISED_LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+brotli";

    /// The `nondistributable` zstd spelling — openable compression, bytes that
    /// by declaration are not in this registry.
    const NONDISTRIBUTABLE_ZSTD_MEDIA_TYPE: &str =
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd";

    /// A single-image manifest with `layers` as given and a well-formed
    /// config descriptor.
    fn image_manifest(layers: &serde_json::Value) -> Vec<u8> {
        manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", hex64('c')),
                "size": 7,
            },
            "layers": layers,
        }))
    }

    /// `n` gzip-tar layer descriptors with distinct digests.
    fn gzip_layers(n: usize) -> serde_json::Value {
        serde_json::json!((0..n)
            .map(|i| serde_json::json!({
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{i:064x}"),
                "size": 100,
            }))
            .collect::<Vec<_>>())
    }

    /// An image config declaring `n` `diff_ids` — values that deliberately do
    /// NOT match any layer digest, because a `diff_id` is the digest of the
    /// uncompressed tar and a layer digest the digest of the compressed blob.
    fn image_config(n: usize) -> Vec<u8> {
        manifest(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": (0..n)
                    .map(|i| format!("sha256:{:064x}", i + 0xd1ff_0000))
                    .collect::<Vec<_>>(),
            },
        }))
    }

    /// Both stages over a pair of documents that **compose**: nominate, then
    /// complete.
    ///
    /// Deliberately success-only. It cannot report *which* stage refused and
    /// it cannot be asked to classify, so it is not the two-document parse
    /// this module no longer has — it is the three lines every "and the
    /// layout looks like this" case would otherwise repeat.
    fn composed(manifest_json: &[u8], config_json: &[u8]) -> ImageLayout {
        strict_manifest_nomination(manifest_json)
            .expect("the manifest must nominate a composition")
            .complete_with_config(config_json)
            .expect("the config must complete the nomination")
    }

    /// What the manifest's own bytes refuse for — from the manifest bytes and
    /// nothing else, which is the whole of this stage's input.
    fn manifest_refusal(manifest_json: &[u8]) -> ManifestRefusal {
        strict_manifest_nomination(manifest_json)
            .expect_err("the manifest's own descriptors must refuse this")
    }

    /// What the config bytes refuse for, over a manifest that nominates.
    fn config_refusal(manifest_json: &[u8], config_json: &[u8]) -> ConfigRefusal {
        strict_manifest_nomination(manifest_json)
            .expect("the manifest must nominate a composition")
            .complete_with_config(config_json)
            .expect_err("the config must refuse to complete the nomination")
    }

    #[test]
    fn a_completed_composition_carries_config_and_layers_in_manifest_order() {
        let layout = composed(&image_manifest(&gzip_layers(2)), &image_config(2));
        assert_eq!(layout.config.as_ref(), hex64('c').as_str());
        let hashes: Vec<&str> = layout.layers.iter().map(|l| l.hash.as_ref()).collect();
        assert_eq!(hashes, vec![format!("{:064x}", 0), format!("{:064x}", 1)]);
        assert!(layout
            .layers
            .iter()
            .all(|l| l.media_type == OCI_LAYER_TAR_GZIP_MEDIA_TYPE));
    }

    #[test]
    fn the_layer_order_follows_the_manifest_not_the_digests() {
        // The layers are declared in descending digest order; the result must
        // keep the declared order, because that is the order they are applied
        // in and a tree assembled in any other order is a different tree.
        let (ha, hb) = (hex64('b'), hex64('a'));
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{ha}") },
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{hb}") },
        ]));
        let layout = composed(&m, &image_config(2));
        let hashes: Vec<&str> = layout.layers.iter().map(|l| l.hash.as_ref()).collect();
        assert_eq!(hashes, vec![ha.as_str(), hb.as_str()]);
    }

    #[test]
    fn the_strict_parse_accepts_uncompressed_and_docker_spelled_layers() {
        // The openable set is about the container, not the vocabulary: a
        // Docker-toolchain push and an uncompressed OCI layer compose too.
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
            { "mediaType": DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('b')) },
        ]));
        let layout = composed(&m, &image_config(2));
        assert_eq!(layout.layers[0].media_type, OCI_LAYER_TAR_MEDIA_TYPE);
        assert_eq!(
            layout.layers[1].media_type,
            DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE
        );
    }

    #[test]
    fn a_nomination_does_not_require_a_known_manifest_media_type() {
        // The `config` + `layers[]` shape is what is load-bearing: a
        // Docker-schema manifest and one that declares no `mediaType` at all
        // (legal before OCI made the field required) are both compositions.
        // Only an index is refused on its media type.
        // And whatever it declared travels with the layout, because the
        // layout's `index.json` descriptor has to state it: a declared type is
        // carried verbatim, and an absent one becomes the OCI image-manifest
        // type — which is what the parse has just proved the bytes are.
        let docker = "application/vnd.docker.distribution.manifest.v2+json";
        for (declared, expected) in [
            (serde_json::json!(docker), docker),
            (serde_json::Value::Null, OCI_IMAGE_MANIFEST_MEDIA_TYPE),
        ] {
            let m = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": declared,
                "config": { "digest": format!("sha256:{}", hex64('c')) },
                "layers": gzip_layers(1),
            }));
            let layout = composed(&m, &image_config(1));
            assert_eq!(layout.layers.len(), 1);
            assert_eq!(
                layout.manifest_media_type, expected,
                "the layout must describe the manifest bytes it will write"
            );
        }
    }

    #[test]
    fn a_missing_digest_names_the_descriptor_that_has_none() {
        let no_config_digest = manifest(&serde_json::json!({
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "size": 7 },
            "layers": gzip_layers(1),
        }));
        assert_eq!(
            manifest_refusal(&no_config_digest),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Config,
                problem: DescriptorProblem::MissingDigest,
            }
        );
        // A layer descriptor that names a container but no content: an
        // openable `mediaType` is not a licence to drop it.
        let no_layer_digest = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "size": 100 },
        ]));
        assert_eq!(
            manifest_refusal(&no_layer_digest),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(1),
                problem: DescriptorProblem::MissingDigest,
            }
        );
    }

    #[test]
    fn an_absent_config_descriptor_names_the_config() {
        // No `config` key at all — distinct from a config descriptor that
        // carries no digest, and an error either way: an image manifest
        // without a config is not an image manifest.
        let m = manifest(&serde_json::json!({ "layers": gzip_layers(1) }));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Config,
                problem: DescriptorProblem::Missing,
            }
        );
    }

    #[test]
    fn a_non_sha256_layer_digest_names_the_layer_index() {
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha512:{}", "a".repeat(128)) },
        ]));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(1),
                problem: DescriptorProblem::UnsupportedAlgorithm,
            }
        );
    }

    #[test]
    fn a_digest_without_an_algorithm_prefix_is_distinct_from_an_unsupported_one() {
        // A bare hex body names no algorithm, so it identifies no CAS object —
        // the same REFUSAL as another algorithm, but not the same problem: a
        // grammatical `sha512:` digest is a valid declaration hort cannot
        // address, while this one matches no digest grammar at all. The
        // composition refuses both; a protocol boundary must not.
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": hex64('a') },
        ]));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(0),
                problem: DescriptorProblem::NoAlgorithmPrefix,
            }
        );
        assert!(!DescriptorProblem::NoAlgorithmPrefix.is_well_formed_but_unsupported());
        assert!(DescriptorProblem::UnsupportedAlgorithm.is_well_formed_but_unsupported());
    }

    #[test]
    fn a_malformed_hex_digest_names_the_layer() {
        for bad in [
            "sha256:not-valid-hex",
            "sha256:dead",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha256:{}", "a".repeat(65)),
        ] {
            let m = image_manifest(&serde_json::json!([
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": bad },
            ]));
            assert_eq!(
                manifest_refusal(&m),
                ManifestRefusal::MalformedDescriptor {
                    slot: ImageDescriptorSlot::Layer(0),
                    problem: DescriptorProblem::MalformedSha256,
                },
                "{bad} must be refused as malformed, never skipped"
            );
        }
    }

    #[test]
    fn a_malformed_config_digest_names_the_config() {
        let m = manifest(&serde_json::json!({
            "config": { "digest": "sha256:not-valid-hex" },
            "layers": gzip_layers(1),
        }));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Config,
                problem: DescriptorProblem::MalformedSha256,
            }
        );
    }

    #[test]
    fn a_layer_without_a_media_type_names_the_layer() {
        // `mediaType` is required of a descriptor, and an absent one is a
        // defect in the manifest rather than an unsupported container — so it
        // is named as a descriptor fault, which keeps
        // `UnsupportedLayer.media_type` a value that was actually declared.
        let m = image_manifest(&serde_json::json!([
            { "digest": format!("sha256:{}", hex64('a')) },
        ]));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(0),
                problem: DescriptorProblem::MissingMediaType,
            }
        );
    }

    #[test]
    fn a_descriptor_fault_outranks_an_unopenable_container() {
        // Both refuse. The descriptor fault is reported because it is the more
        // precise statement: a layer whose digest names nothing is not a layer
        // whose container could be shown to compose later.
        let m = image_manifest(&serde_json::json!([
            { "mediaType": UNRECOGNISED_LAYER_MEDIA_TYPE, "digest": "sha256:dead" },
        ]));
        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(0),
                problem: DescriptorProblem::MalformedSha256,
            }
        );
    }

    /// **A BuildKit attestation manifest is an artifact manifest, decided from
    /// its own descriptors.** The shape in evidence: an index child whose
    /// config is image-shaped — `rootfs.type: layers` with one `diff_id` for
    /// one layer, which BuildKit synthesises — and whose single layer declares
    /// `application/vnd.in-toto+json`.
    ///
    /// Both halves are asserted, because only together do they say why this
    /// needed a second refusal rather than a wider config check:
    ///
    /// 1. the manifest stage refuses it, with **no config document in sight**;
    /// 2. the config it would have been completed with is one that *passes* —
    ///    exhibited by composing the identical manifest with a gzip layer
    ///    against the very same config bytes.
    ///
    /// Before this, (2) was what the row got: `rootfs` and arity both passed,
    /// the layer container was then found unopenable, and the result was
    /// `ConfigRefusal::UnsupportedLayer` — a runnable image hort holds an
    /// incomplete composition of, which gates. Eight such manifests from one
    /// proxied `redis:7-alpine` sat terminally `scan_indeterminate`.
    #[test]
    fn an_attestation_manifest_is_refused_from_the_manifest_bytes_alone() {
        let in_toto = serde_json::json!([{
            "mediaType": IN_TOTO_STATEMENT_MEDIA_TYPE,
            "digest": format!("sha256:{}", hex64('a')),
            "size": 1337,
            "annotations": { "in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2" },
        }]);
        assert_eq!(
            manifest_refusal(&image_manifest(&in_toto)),
            ManifestRefusal::NonFilesystemLayer,
            "an attestation payload is not a filesystem, and the manifest says so on its own"
        );

        // The config that would have completed it — and does complete the same
        // manifest with a filesystem layer in place of the attestation. So
        // nothing on the config side distinguishes the two documents, which is
        // why the discriminator cannot live there.
        let config = image_config(1);
        let layout = composed(&image_manifest(&gzip_layers(1)), &config);
        assert_eq!(layout.layers.len(), 1);
    }

    /// Every payload format the vocabulary names, over the same image-shaped
    /// config — an attestation, both cosign signature carriages, and both SBOM
    /// serialisations. One table, because the claim is about the set and not
    /// about in-toto: each of these is a document by its own specification, so
    /// a manifest declaring one as a layer was never an image.
    #[test]
    fn every_known_non_filesystem_payload_makes_the_manifest_an_artifact_manifest() {
        for media_type in [
            IN_TOTO_STATEMENT_MEDIA_TYPE,
            COSIGN_SIMPLESIGNING_MEDIA_TYPE,
            SIGSTORE_BUNDLE_MEDIA_TYPE,
            SPDX_JSON_MEDIA_TYPE,
            CYCLONEDX_JSON_MEDIA_TYPE,
        ] {
            let m = image_manifest(&serde_json::json!([
                { "mediaType": media_type, "digest": format!("sha256:{}", hex64('a')) },
            ]));
            assert_eq!(
                manifest_refusal(&m),
                ManifestRefusal::NonFilesystemLayer,
                "{media_type} is a document, so a manifest declaring it is not an image"
            );
        }
    }

    /// **The two refusals do not collapse, in either direction**, and this is
    /// the pair the whole distinction rests on. One manifest carries a
    /// `nondistributable` layer beside an ordinary one; the other carries an
    /// in-toto payload in exactly the same position. Same stage-one shape, same
    /// config, opposite answers:
    ///
    /// - the `nondistributable` one is a **runnable image** whose bytes live
    ///   behind the descriptor's `urls`, so hort holds an incomplete
    ///   composition of a real image and withholds fail-closed;
    /// - the in-toto one was **never an image**, so there is nothing to
    ///   withhold and nothing to wait for.
    ///
    /// Collapsing them either way loses something that cannot be recovered
    /// downstream: one direction holds every attestation manifest for ever, the
    /// other releases a real image whose filesystem nobody can read.
    #[test]
    fn a_non_filesystem_payload_and_an_unopenable_container_stay_separate_answers() {
        let with = |media_type: &str| {
            image_manifest(&serde_json::json!([
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
                { "mediaType": media_type, "digest": format!("sha256:{}", hex64('b')) },
            ]))
        };

        // Fail-closed, unchanged: a real image hort cannot finish composing.
        let nondistributable = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip";
        assert_eq!(
            config_refusal(&with(nondistributable), &image_config(2)),
            ConfigRefusal::UnsupportedLayer {
                index: 1,
                media_type: nondistributable.to_owned(),
            },
            "a foreign layer is still an image hort holds an incomplete composition of"
        );

        // Not an image at all — and refused a stage earlier, so the config is
        // never even read.
        assert_eq!(
            manifest_refusal(&with(IN_TOTO_STATEMENT_MEDIA_TYPE)),
            ManifestRefusal::NonFilesystemLayer,
            "an attestation payload beside a filesystem layer still makes this an artifact \
             manifest"
        );
    }

    /// And the precedence between them, on one manifest that carries both: a
    /// `nondistributable` layer first, an in-toto payload second. "This was
    /// never an image" outranks "this is an image hort cannot finish", because
    /// the second question is only meaningful about an artifact the first has
    /// admitted is an image — the same order the index refusal already has over
    /// every later check.
    #[test]
    fn being_an_artifact_manifest_outranks_an_unopenable_container() {
        let m = image_manifest(&serde_json::json!([
            { "mediaType": "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
              "digest": format!("sha256:{}", hex64('a')) },
            { "mediaType": IN_TOTO_STATEMENT_MEDIA_TYPE,
              "digest": format!("sha256:{}", hex64('b')) },
        ]));
        assert_eq!(manifest_refusal(&m), ManifestRefusal::NonFilesystemLayer);
    }

    /// The counter-assertion under both: the two sets are **disjoint**, so
    /// neither predicate can be widened into the other's territory by
    /// accident. A member of one that is also a member of the other would make
    /// the order of the two checks decide the answer, which is exactly the
    /// coupling the spec rules out — an image layer is a tar archive and every
    /// payload format here is, by its own specification, a JSON document.
    #[test]
    fn the_two_layer_media_type_sets_are_disjoint() {
        for openable in [
            OCI_LAYER_TAR_MEDIA_TYPE,
            OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
            OCI_LAYER_TAR_ZSTD_MEDIA_TYPE,
            DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE,
        ] {
            assert!(layer_media_type_is_openable(openable), "{openable}");
            assert!(
                !layer_media_type_is_non_filesystem_payload(openable),
                "{openable} is a filesystem container, not a payload document"
            );
        }
        for payload in [
            IN_TOTO_STATEMENT_MEDIA_TYPE,
            COSIGN_SIMPLESIGNING_MEDIA_TYPE,
            SIGSTORE_BUNDLE_MEDIA_TYPE,
            SPDX_JSON_MEDIA_TYPE,
            CYCLONEDX_JSON_MEDIA_TYPE,
        ] {
            assert!(
                layer_media_type_is_non_filesystem_payload(payload),
                "{payload}"
            );
            assert!(
                !layer_media_type_is_openable(payload),
                "{payload} is a document; nothing composes a root filesystem out of it"
            );
        }
        // And the fail-closed middle is still empty of both: a container
        // nobody has named belongs to neither set, which is what keeps it
        // withheld rather than released.
        assert!(!layer_media_type_is_openable(UNRECOGNISED_LAYER_MEDIA_TYPE));
        assert!(!layer_media_type_is_non_filesystem_payload(
            UNRECOGNISED_LAYER_MEDIA_TYPE
        ));
    }

    #[test]
    fn a_non_distributable_layer_is_withheld_with_its_media_type() {
        // A foreign / non-distributable layer's bytes are by declaration held
        // somewhere else, so the registry does not hold the composition at
        // all. Both spellings must be withheld, and the media type must travel
        // with the refusal so the caller can say what it withheld for.
        //
        // Withheld by the **config** stage: this is a genuine image — its
        // config says so — that hort holds an incomplete composition of.
        for (index, media_type) in [
            "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        ]
        .into_iter()
        .enumerate()
        {
            let m = image_manifest(&serde_json::json!([
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
                { "mediaType": media_type, "digest": format!("sha256:{}", hex64('b')) },
            ]));
            assert_eq!(
                config_refusal(&m, &image_config(2)),
                ConfigRefusal::UnsupportedLayer {
                    index: 1,
                    media_type: media_type.to_owned(),
                },
                "spelling {index} must be withheld, never dropped"
            );
        }
    }

    #[test]
    fn the_strict_parse_accepts_a_zstd_layer_the_scanner_composes() {
        // The third container the image spec defines, and one the pinned
        // scanner composes indistinguishably from gzip and plain tar — so
        // withholding it would be a refusal with no reason behind it. The
        // descriptor must survive in manifest order with its declared type, the
        // same as any other openable layer.
        let (lower, upper) = (hex64('a'), hex64('b'));
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{lower}") },
            { "mediaType": OCI_LAYER_TAR_ZSTD_MEDIA_TYPE, "digest": format!("sha256:{upper}") },
        ]));
        let layout = composed(&m, &image_config(2));
        let hashes: Vec<&str> = layout.layers.iter().map(|l| l.hash.as_ref()).collect();
        assert_eq!(hashes, vec![lower.as_str(), upper.as_str()]);
        assert_eq!(layout.layers[1].media_type, OCI_LAYER_TAR_ZSTD_MEDIA_TYPE);
    }

    #[test]
    fn an_unopenable_compression_is_withheld_with_its_media_type() {
        // A container the image spec does not define, so nothing can
        // legitimately produce it and nothing has stated it composes. Nothing
        // about the descriptor is malformed — which is exactly why dropping it
        // would be invisible.
        let m = image_manifest(&serde_json::json!([
            { "mediaType": UNRECOGNISED_LAYER_MEDIA_TYPE,
              "digest": format!("sha256:{}", hex64('a')) },
        ]));
        assert_eq!(
            config_refusal(&m, &image_config(1)),
            ConfigRefusal::UnsupportedLayer {
                index: 0,
                media_type: UNRECOGNISED_LAYER_MEDIA_TYPE.to_owned(),
            }
        );
    }

    #[test]
    fn a_nondistributable_zstd_is_withheld_though_zstd_is_openable() {
        // The two reasons for refusing a layer are independent, and narrowing
        // one must not collapse the other: `tar+zstd` composes, yet the
        // `nondistributable` zstd spelling is still withheld, because its bytes
        // by declaration live behind the descriptor's `urls` rather than in this
        // registry. "The scanner can open it" was never why a foreign layer was
        // refused.
        let m = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_ZSTD_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('a')) },
            { "mediaType": NONDISTRIBUTABLE_ZSTD_MEDIA_TYPE, "digest": format!("sha256:{}", hex64('b')) },
        ]));
        assert_eq!(
            config_refusal(&m, &image_config(2)),
            ConfigRefusal::UnsupportedLayer {
                index: 1,
                media_type: NONDISTRIBUTABLE_ZSTD_MEDIA_TYPE.to_owned(),
            }
        );
    }

    #[test]
    fn an_unknown_layer_media_type_is_withheld() {
        let m = image_manifest(&serde_json::json!([
            { "mediaType": "application/vnd.example.unknown.layer",
              "digest": format!("sha256:{}", hex64('a')) },
        ]));
        assert_eq!(
            config_refusal(&m, &image_config(1)),
            ConfigRefusal::UnsupportedLayer {
                index: 0,
                media_type: "application/vnd.example.unknown.layer".to_owned(),
            }
        );
    }

    #[test]
    fn an_image_index_is_not_an_image() {
        // Not an empty layer list: for a scan input, "no constituents" and
        // "this is not an image" must not look alike (ADR 0064 D5 sends this
        // caller to the index's children instead).
        let oci = index(&serde_json::json!([
            { "digest": format!("sha256:{}", hex64('a')) }
        ]));
        assert_eq!(manifest_refusal(&oci), ManifestRefusal::NotAnImage);
    }

    #[test]
    fn a_docker_manifest_list_is_not_an_image() {
        let list = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            "manifests": [ { "digest": format!("sha256:{}", hex64('a')) } ],
        }));
        assert_eq!(manifest_refusal(&list), ManifestRefusal::NotAnImage);
    }

    #[test]
    fn an_index_that_declares_no_media_type_is_recognised() {
        // Structural recognition, the same probe `is_image_index` applies: a
        // non-empty `manifests[]` is an index whatever its `mediaType` says.
        let headless = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [ { "digest": format!("sha256:{}", hex64('a')) } ],
        }));
        assert_eq!(manifest_refusal(&headless), ManifestRefusal::NotAnImage);
        // And an index shape that ALSO carries layers is still not an image:
        // the ambiguity resolves away from "composable", which is the safe
        // direction for a scan input.
        let both = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": gzip_layers(1),
            "manifests": [ { "digest": format!("sha256:{}", hex64('a')) } ],
        }));
        assert_eq!(manifest_refusal(&both), ManifestRefusal::NotAnImage);
    }

    #[test]
    fn zero_layers_is_refused() {
        // There is no composed filesystem to scan. Both spellings — an empty
        // array and an absent key — and never "fine, zero layers".
        let empty = image_manifest(&serde_json::json!([]));
        assert_eq!(manifest_refusal(&empty), ManifestRefusal::NoLayers);
        let absent = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
        }));
        assert_eq!(manifest_refusal(&absent), ManifestRefusal::NoLayers);
    }

    #[test]
    fn over_cap_is_rejected_and_at_cap_composes() {
        // Rejected, never truncated: a truncated layer list is exactly the
        // strict subset this parse exists to refuse. The config descriptor
        // counts toward the total, so MAX layers + a config is one over.
        let over = manifest(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": gzip_layers(MAX_MANIFEST_BLOBS),
        }));
        assert_eq!(
            manifest_refusal(&over),
            ManifestRefusal::TooManyDescriptors {
                declared: MAX_MANIFEST_BLOBS + 1,
                max: MAX_MANIFEST_BLOBS,
            }
        );

        // Exactly AT the cap composes (boundary): MAX-1 layers + config.
        let at_cap = image_manifest(&gzip_layers(MAX_MANIFEST_BLOBS - 1));
        let layout = composed(&at_cap, &image_config(MAX_MANIFEST_BLOBS - 1));
        assert_eq!(layout.layers.len(), MAX_MANIFEST_BLOBS - 1);
    }

    #[test]
    fn a_diff_id_arity_mismatch_is_refused() {
        // The manifest and the config describe the same stack from either
        // end; a length disagreement means at least one of them is not about
        // this image. Only the arity is checkable — the values are digests of
        // different bytes (uncompressed tar vs. compressed blob).
        let m = image_manifest(&gzip_layers(2));
        assert_eq!(
            config_refusal(&m, &image_config(1)),
            ConfigRefusal::DiffIdArity {
                layers: 2,
                diff_ids: 1,
            }
        );
        assert_eq!(
            config_refusal(&m, &image_config(3)),
            ConfigRefusal::DiffIdArity {
                layers: 2,
                diff_ids: 3,
            }
        );
    }

    #[test]
    fn a_rootfs_type_other_than_layers_is_refused() {
        let m = image_manifest(&gzip_layers(1));
        let foreign_type = manifest(&serde_json::json!({
            "rootfs": { "type": "ext4", "diff_ids": [format!("sha256:{}", hex64('d'))] },
        }));
        assert_eq!(
            config_refusal(&m, &foreign_type),
            ConfigRefusal::RootfsNotLayers
        );
        // An absent `rootfs.type` and an absent `rootfs` are the same
        // statement: this config does not describe a layered filesystem.
        let no_type = manifest(&serde_json::json!({
            "rootfs": { "diff_ids": [format!("sha256:{}", hex64('d'))] },
        }));
        assert_eq!(config_refusal(&m, &no_type), ConfigRefusal::RootfsNotLayers);
        assert_eq!(config_refusal(&m, b"{}"), ConfigRefusal::RootfsNotLayers);
    }

    #[test]
    fn a_caller_holding_no_config_bytes_still_gets_the_descriptor_refusal() {
        // The ordering that makes the split usable, and the reason the stages
        // are not one call: a caller that could not fetch a config blob
        // BECAUSE the descriptor naming it was malformed has no config bytes
        // to pass, and must still get the refusal that names that descriptor
        // rather than a complaint about bytes it had to invent. The manifest
        // stage's signature is what carries that now — there are no config
        // bytes to pass it — and the corpus below pins it for all six
        // manifest-side refusals.
        let bad_config_descriptor = manifest(&serde_json::json!({
            "config": { "digest": "sha256:not-valid-hex" },
            "layers": gzip_layers(1),
        }));
        assert_eq!(
            manifest_refusal(&bad_config_descriptor),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Config,
                problem: DescriptorProblem::MalformedSha256,
            }
        );
        // Same for a layer fault, and for the shapes decided even earlier.
        let bad_layer = image_manifest(&serde_json::json!([
            { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": "sha512:x" },
        ]));
        assert_eq!(
            manifest_refusal(&bad_layer),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(0),
                problem: DescriptorProblem::UnsupportedAlgorithm,
            }
        );
        assert_eq!(
            manifest_refusal(&image_manifest(&serde_json::json!([]))),
            ManifestRefusal::NoLayers
        );
    }

    #[test]
    fn an_unparseable_manifest_and_an_unparseable_config_are_distinct() {
        // Which document was junk is the difference between a bad push and a
        // bad blob, so the two refusals do not collapse into one — and since
        // the split they cannot, because they are variants of two different
        // types.
        let m = image_manifest(&gzip_layers(1));
        assert!(matches!(
            manifest_refusal(b"not json at all"),
            ManifestRefusal::NotParseable(_)
        ));
        assert!(matches!(
            manifest_refusal(b"[1, 2, 3]"),
            ManifestRefusal::NotParseable(_)
        ));
        assert!(matches!(
            config_refusal(&m, b"not json at all"),
            ConfigRefusal::NotParseable(_)
        ));
        assert!(matches!(
            config_refusal(&m, b"[1, 2, 3]"),
            ConfigRefusal::NotParseable(_)
        ));
        // A `rootfs` of the wrong JSON shape is a parse failure, not a
        // silently-zero arity.
        let rootfs_not_an_object = manifest(&serde_json::json!({ "rootfs": "layers" }));
        assert!(matches!(
            config_refusal(&m, &rootfs_not_an_object),
            ConfigRefusal::NotParseable(_)
        ));
    }

    #[test]
    fn manifest_blob_refs_still_skips_a_non_sha256_descriptor() {
        // The two postures are deliberate opposites over the SAME bytes, and a
        // future reader must find that stated rather than inferred:
        // `manifest_blob_refs` feeds the provenance-clearance cascade, where an
        // unresolved constituent is one that does not get cleared (safe), while
        // `strict_manifest_nomination` feeds a scan, where a dropped layer is a
        // strict subset analysed and reported as the whole image (unsafe).
        let (hc, ha) = (hex64('c'), hex64('a'));
        let m = manifest(&serde_json::json!({
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": format!("sha256:{hc}") },
            "layers": [
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "digest": format!("sha256:{ha}") },
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                  "digest": format!("sha512:{}", "a".repeat(128)) },
            ],
        }));

        let lenient = manifest_blob_refs(&m).expect("valid manifest");
        assert_eq!(
            lenient.len(),
            2,
            "the non-sha256 layer must still be SKIPPED here, not refused"
        );
        assert_eq!(lenient[0].role, ManifestBlobRole::Config);
        assert_eq!(lenient[1].hash.as_ref(), ha.as_str());

        assert_eq!(
            manifest_refusal(&m),
            ManifestRefusal::MalformedDescriptor {
                slot: ImageDescriptorSlot::Layer(1),
                problem: DescriptorProblem::UnsupportedAlgorithm,
            },
            "the same descriptor must be NAMED by the strict parse"
        );
    }

    #[test]
    fn the_composition_types_are_inspectable_and_cloneable() {
        // The layout is carried through orchestration and logged, so the
        // derives are part of the contract.
        let layout = composed(&image_manifest(&gzip_layers(1)), &image_config(1));
        assert_eq!(layout.clone(), layout);
        assert!(format!("{layout:?}").contains("ImageLayout"));
        assert!(format!("{:?}", layout.layers[0].clone()).contains("ImageLayoutLayer"));
        let slot = ImageDescriptorSlot::Layer(3);
        assert_eq!(slot, slot);
        assert!(format!("{slot:?}").contains('3'));
        assert!(format!("{:?}", ImageDescriptorSlot::Config).contains("Config"));
        assert_ne!(
            DescriptorProblem::Missing,
            DescriptorProblem::MissingMediaType
        );
        assert!(format!("{:?}", DescriptorProblem::MissingDigest).contains("MissingDigest"));
    }

    #[test]
    fn openable_layer_media_type_constants_are_the_registered_types() {
        // Pinned against the OCI image-spec / Docker schema2 registrations: a
        // typo here silently withholds every image in circulation.
        assert_eq!(
            OCI_LAYER_TAR_MEDIA_TYPE,
            "application/vnd.oci.image.layer.v1.tar"
        );
        assert_eq!(
            OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
            "application/vnd.oci.image.layer.v1.tar+gzip"
        );
        assert_eq!(
            DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE,
            "application/vnd.docker.image.rootfs.diff.tar.gzip"
        );
        assert_eq!(ROOTFS_TYPE_LAYERS, "layers");
        assert!(layer_media_type_is_openable(OCI_LAYER_TAR_MEDIA_TYPE));
        assert!(layer_media_type_is_openable(OCI_LAYER_TAR_GZIP_MEDIA_TYPE));
        assert!(layer_media_type_is_openable(
            DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE
        ));
        assert!(!layer_media_type_is_openable(""));
        assert!(!layer_media_type_is_openable(
            "application/vnd.oci.image.layer.nondistributable.v1.tar"
        ));
    }

    #[test]
    fn non_filesystem_payload_media_type_constants_are_the_registered_types() {
        // Pinned against the specifications that define each one — the
        // in-toto Attestation Framework's envelope type, cosign's two
        // signature carriages, and the two SBOM serialisations. A typo here
        // does **not** fail safe: it leaves the manifest on the fail-closed
        // arm, which is where the eight held attestation manifests came from.
        assert_eq!(IN_TOTO_STATEMENT_MEDIA_TYPE, "application/vnd.in-toto+json");
        assert_eq!(SPDX_JSON_MEDIA_TYPE, "application/spdx+json");
        assert_eq!(CYCLONEDX_JSON_MEDIA_TYPE, "application/vnd.cyclonedx+json");
        // The two the vocabulary already had, reused rather than re-spelled:
        // a second copy of either is a place for the provenance path and the
        // composition path to disagree about one manifest.
        assert_eq!(
            COSIGN_SIMPLESIGNING_MEDIA_TYPE,
            "application/vnd.dev.cosign.simplesigning.v1+json"
        );
        assert_eq!(
            SIGSTORE_BUNDLE_MEDIA_TYPE,
            "application/vnd.dev.sigstore.bundle.v0.3+json"
        );
        assert!(!layer_media_type_is_non_filesystem_payload(""));
    }

    // -- the two stages, and the eleven outcomes they own between them -----
    //
    // The split exists because a composition's **config is itself a
    // constituent**: on a pull-through manifest it is as absent as the layers
    // are, so a caller has to decide every manifest-side refusal before it
    // goes and acquires one, and only then read the config bytes. These tests
    // pin the seam — which stage owns which outcome, over a table that
    // reaches all eleven of them.

    /// Which stage decides a corpus entry's outcome, and which outcome that
    /// is.
    ///
    /// Compared by **variant**: two of the ten refusals quote serde's own
    /// complaint, which no test should spell out, and the values each refusal
    /// carries are pinned by its own test above. What this table is for is
    /// *reach* and *ownership*.
    #[derive(Debug)]
    enum Owned {
        /// The manifest's own descriptors settle it — from the manifest bytes
        /// alone, which is why every such entry's config document is `b""`.
        Manifest(ManifestRefusal),
        /// The config bytes settle it, over a nomination the manifest stage
        /// accepted.
        Config(ConfigRefusal),
        /// Both documents agree: the one outcome that is not a refusal.
        Composition,
    }

    /// Every outcome the two stages reach between them — six
    /// [`ManifestRefusal`]s, four [`ConfigRefusal`]s and a composition —
    /// with the documents that reach it and the stage that owns it.
    ///
    /// A manifest-side entry carries **no config document at all** (`b""`),
    /// and that is load-bearing rather than tidy: it is the state a cold
    /// pull-through manifest is actually in, so an entry that needed real
    /// config bytes to reach its refusal would be an entry the composite scan
    /// could not reproduce. One table, read by the ownership test and by the
    /// counter-assertion beside it.
    fn outcome_corpus() -> Vec<(&'static str, Vec<u8>, Vec<u8>, Owned)> {
        vec![
            (
                "a well-formed two-layer image",
                image_manifest(&gzip_layers(2)),
                image_config(2),
                Owned::Composition,
            ),
            (
                "an image index",
                index(&serde_json::json!([{
                    "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                    "digest": format!("sha256:{}", hex64('b')),
                    "size": 100,
                }])),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::NotAnImage),
            ),
            (
                "a manifest declaring no layers",
                image_manifest(&serde_json::json!([])),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::NoLayers),
            ),
            (
                "a BuildKit attestation manifest, whose config is image-shaped",
                image_manifest(&serde_json::json!([{
                    "mediaType": IN_TOTO_STATEMENT_MEDIA_TYPE,
                    "digest": format!("sha256:{}", hex64('1')),
                    "size": 1337,
                }])),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::NonFilesystemLayer),
            ),
            (
                "one descriptor over the cap",
                manifest(&serde_json::json!({
                    "config": { "digest": format!("sha256:{}", hex64('c')) },
                    "layers": gzip_layers(MAX_MANIFEST_BLOBS),
                })),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::TooManyDescriptors {
                    declared: MAX_MANIFEST_BLOBS + 1,
                    max: MAX_MANIFEST_BLOBS,
                }),
            ),
            (
                "a layer descriptor naming no content",
                manifest(&serde_json::json!({
                    "config": { "digest": format!("sha256:{}", hex64('c')) },
                    "layers": [{ "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE }],
                })),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::MalformedDescriptor {
                    slot: ImageDescriptorSlot::Layer(0),
                    problem: DescriptorProblem::MissingDigest,
                }),
            ),
            (
                "bytes that are not a manifest document",
                b"not json at all".to_vec(),
                b"".to_vec(),
                Owned::Manifest(ManifestRefusal::NotParseable(String::new())),
            ),
            (
                "bytes that are not an image config document",
                image_manifest(&gzip_layers(1)),
                b"not json at all".to_vec(),
                Owned::Config(ConfigRefusal::NotParseable(String::new())),
            ),
            (
                "a config describing no layered root filesystem",
                image_manifest(&gzip_layers(1)),
                manifest(&serde_json::json!({ "rootfs": { "type": "ext4", "diff_ids": [] } })),
                Owned::Config(ConfigRefusal::RootfsNotLayers),
            ),
            (
                "a config whose diff_ids do not match the layer list",
                image_manifest(&gzip_layers(2)),
                image_config(1),
                Owned::Config(ConfigRefusal::DiffIdArity {
                    layers: 2,
                    diff_ids: 1,
                }),
            ),
            (
                "a layer container nothing can open",
                image_manifest(&serde_json::json!([{
                    "mediaType": UNRECOGNISED_LAYER_MEDIA_TYPE,
                    "digest": format!("sha256:{}", hex64('1')),
                    "size": 100,
                }])),
                image_config(1),
                Owned::Config(ConfigRefusal::UnsupportedLayer {
                    index: 0,
                    media_type: UNRECOGNISED_LAYER_MEDIA_TYPE.to_owned(),
                }),
            ),
        ]
    }

    /// One corpus entry, run through the stage the table says owns it.
    struct CorpusRun {
        label: &'static str,
        /// What the table claims the owning stage answers.
        claimed: Owned,
        /// What that stage actually answered.
        reached: Owned,
        /// How large the entry's config document is — `0` for every
        /// manifest-side entry, which is the point.
        config_document_bytes: usize,
    }

    /// Run each corpus entry through **the stage the table says owns it**,
    /// and report what that stage answered.
    ///
    /// A manifest-side entry is run through the manifest stage alone and its
    /// config document is never passed to anything — which it cannot be,
    /// since that stage's signature does not take one. The two tests below
    /// read this one derivation: one checks it against what the table claims,
    /// the other counts what it covers.
    fn corpus_runs() -> Vec<CorpusRun> {
        outcome_corpus()
            .into_iter()
            .map(|(label, manifest_bytes, config_bytes, claimed)| {
                let reached = match claimed {
                    Owned::Manifest(_) => Owned::Manifest(
                        strict_manifest_nomination(&manifest_bytes).expect_err(label),
                    ),
                    Owned::Config(_) => Owned::Config(
                        strict_manifest_nomination(&manifest_bytes)
                            .expect(label)
                            .complete_with_config(&config_bytes)
                            .expect_err(label),
                    ),
                    Owned::Composition => {
                        assert!(
                            !composed(&manifest_bytes, &config_bytes).layers.is_empty(),
                            "{label}: a composition is never empty"
                        );
                        Owned::Composition
                    }
                };
                CorpusRun {
                    label,
                    claimed,
                    reached,
                    config_document_bytes: config_bytes.len(),
                }
            })
            .collect()
    }

    /// **Every outcome through the stage that owns it.** The manifest stage
    /// reaches each of its five refusals from the manifest bytes alone, with no
    /// config document in the entry at all — and the completion stage reaches
    /// its four only over a nomination the manifest stage accepted.
    ///
    /// An unopenable layer container sits on the **config** side, and its entry
    /// carrying a real config document is the proof: it is the one refusal
    /// about a manifest descriptor that cannot be reached without one, because
    /// an artifact manifest whose config describes no root filesystem must
    /// answer "never an image" instead.
    ///
    /// The first half is the property the composite scan stands on: it
    /// refuses with no config blob in hand, and no config bytes it might
    /// later acquire can change that answer.
    #[test]
    fn every_outcome_is_reached_through_the_stage_that_owns_it() {
        for run in corpus_runs() {
            let CorpusRun {
                label,
                claimed,
                reached,
                config_document_bytes,
            } = run;
            // Compared by variant, not by value — see `Owned`.
            let same_stage_and_variant = match (&claimed, &reached) {
                (Owned::Manifest(claimed), Owned::Manifest(reached)) => {
                    assert_eq!(
                        config_document_bytes, 0,
                        "{label}: a manifest-side refusal must be reached with no config bytes \
                         at all"
                    );
                    std::mem::discriminant(claimed) == std::mem::discriminant(reached)
                }
                (Owned::Config(claimed), Owned::Config(reached)) => {
                    std::mem::discriminant(claimed) == std::mem::discriminant(reached)
                }
                (Owned::Composition, Owned::Composition) => true,
                // The owning *stage* is already pinned inside
                // `corpus_runs`, which runs only that stage and panics if
                // it does not answer; this is the exhaustiveness fallback.
                _ => false,
            };
            assert!(
                same_stage_and_variant,
                "{label}: expected {claimed:?}, reached {reached:?}"
            );
        }
    }

    /// The counter-assertion the test above needs in order not to be vacuous:
    /// the corpus **reaches** all ten outcomes — five manifest-side refusals,
    /// four config-side, one composition. Without it a variant could leave
    /// the table, or be renamed out of reach, and the ownership test would
    /// still pass over whatever was left.
    #[test]
    fn the_corpus_reaches_every_outcome_of_both_stages() {
        let mut manifest_side = HashSet::new();
        let mut config_side = HashSet::new();
        let mut compositions = 0usize;
        for run in corpus_runs() {
            match run.reached {
                Owned::Manifest(refusal) => {
                    manifest_side.insert(std::mem::discriminant(&refusal));
                }
                Owned::Config(refusal) => {
                    config_side.insert(std::mem::discriminant(&refusal));
                }
                Owned::Composition => compositions += 1,
            }
        }
        assert_eq!(
            manifest_side.len(),
            6,
            "every ManifestRefusal variant must be reached by the corpus"
        );
        assert_eq!(
            config_side.len(),
            4,
            "every ConfigRefusal variant must be reached by the corpus"
        );
        assert_eq!(
            compositions, 1,
            "and the one outcome that is not a refusal must be reached too"
        );
    }

    /// What the manifest stage hands forward: the config digest to acquire,
    /// the layers in manifest order with the containers that were vetted, and
    /// the whole-image count — all from the manifest bytes alone.
    #[test]
    fn a_nomination_carries_the_config_the_ordered_layers_and_the_count() {
        let nomination = strict_manifest_nomination(&image_manifest(&gzip_layers(3)))
            .expect("a well-formed three-layer manifest nominates");
        assert_eq!(nomination.config().to_string(), hex64('c'));
        let digests: Vec<String> = nomination
            .layers()
            .iter()
            .map(|l| l.hash.to_string())
            .collect();
        assert_eq!(
            digests,
            (0..3).map(|i| format!("{i:064x}")).collect::<Vec<_>>(),
            "the order is the manifest's, and a tree assembled in another order is another tree"
        );
        assert!(nomination
            .layers()
            .iter()
            .all(|l| l.media_type == OCI_LAYER_TAR_GZIP_MEDIA_TYPE));
        assert_eq!(
            nomination.constituent_count(),
            5,
            "the manifest, the config and three layers"
        );
    }

    /// The count a whole-image bound is spent on is the **same** number
    /// before and after completion. It has to be: the bound is checked from
    /// the manifest bytes, before the config blob is acquired, and the layout
    /// writer re-checks it against the composition — so a nomination that
    /// counted differently would let an image through one bound that the
    /// other then refuses, having already paid for the fetch.
    #[test]
    fn the_nominated_count_is_the_composed_count() {
        use crate::ports::scanner::ComposedImage;

        for layers in [1, 2, 7] {
            let bytes = image_manifest(&gzip_layers(layers));
            let nomination = strict_manifest_nomination(&bytes).expect("nominates");
            let nominated = nomination.constituent_count();
            let layout = nomination
                .complete_with_config(&image_config(layers))
                .expect("completes");
            let composed = ComposedImage::new(hex64('a').parse().expect("sha256"), layout);
            assert_eq!(nominated, composed.constituent_count(), "{layers} layers");
        }
    }

    /// A completion consumes the nomination, so the layers the composition
    /// holds are the ones that were vetted — moved, not copied. Pinned
    /// through the one observable consequence: the layout's own fields.
    #[test]
    fn completing_a_nomination_moves_its_layers_into_the_layout() {
        let nomination =
            strict_manifest_nomination(&image_manifest(&gzip_layers(2))).expect("nominates");
        let expected = nomination.layers().to_vec();
        let config = nomination.config().clone();
        let layout = nomination
            .complete_with_config(&image_config(2))
            .expect("completes");
        assert_eq!(layout.layers, expected);
        assert_eq!(layout.config, config);
        assert_eq!(layout.manifest_media_type, OCI_IMAGE_MANIFEST_MEDIA_TYPE);
    }

    /// The refusal types are carried through the application layer's
    /// classification and logged, so the derives are part of the contract.
    #[test]
    fn the_stage_refusal_types_are_inspectable_and_cloneable() {
        let manifest_side = ManifestRefusal::MalformedDescriptor {
            slot: ImageDescriptorSlot::Config,
            problem: DescriptorProblem::Missing,
        };
        assert_eq!(manifest_side.clone(), manifest_side);
        assert!(format!("{manifest_side:?}").contains("MalformedDescriptor"));
        assert_ne!(ManifestRefusal::NotAnImage, ManifestRefusal::NoLayers);

        let config_side = ConfigRefusal::DiffIdArity {
            layers: 3,
            diff_ids: 2,
        };
        assert_eq!(config_side.clone(), config_side);
        assert!(format!("{config_side:?}").contains("DiffIdArity"));
        assert_ne!(ConfigRefusal::RootfsNotLayers, config_side);

        let nomination =
            strict_manifest_nomination(&image_manifest(&gzip_layers(1))).expect("nominates");
        assert_eq!(nomination.clone(), nomination);
        assert!(format!("{nomination:?}").contains("ManifestNomination"));
    }

    // -- the whole-image budget's own numbers ----------------------------

    /// The shipped bounds, pinned so a change to one is a deliberate edit of a
    /// stated number rather than a drift. Pinned here, in the one place the
    /// numbers live, rather than in each phase that reads them — a per-phase
    /// assertion is exactly the second copy this type exists to prevent.
    #[test]
    fn the_shipped_budget_is_the_whole_images_and_not_a_blobs() {
        let budget = ImageBudget::default_for_composite_scan();
        assert_eq!(budget.max_bytes, 8 * 1024 * 1024 * 1024);
        assert_eq!(budget.max_blobs, 256);
        assert_eq!(budget.max_duration, Duration::from_secs(300));
        // The point of the number: a 1024-descriptor manifest is well-formed
        // to the strict parse, so a per-blob bound reused here would have
        // multiplied by the layer count.
        assert!(
            budget.max_blobs < MAX_MANIFEST_BLOBS,
            "the whole-image bound must be tighter than what a manifest may declare"
        );
    }
    // -- the admission gate the budget derives ---------------------------

    /// **The derivation, stated once.** `max_blobs` counts constituents and a
    /// manifest's descriptors name every one but the manifest itself, so the
    /// two differ by exactly one — a change of unit, not a margin.
    #[test]
    fn the_admission_bound_is_the_constituent_ceiling_less_the_manifest() {
        let budget = ImageBudget::default_for_composite_scan();
        assert_eq!(budget.max_manifest_blob_references(), budget.max_blobs - 1);
        assert_eq!(budget.max_manifest_blob_references(), 255);

        // And it is the count a nomination at the bound actually reports: a
        // manifest declaring `max_manifest_blob_references()` descriptors
        // nominates exactly `max_blobs` constituents.
        let references = budget.max_manifest_blob_references();
        let at_bound = image_manifest(&gzip_layers(references - 1));
        let nomination = strict_manifest_nomination(&at_bound).expect("nominates");
        assert_eq!(nomination.constituent_count(), budget.max_blobs);
        refuse_manifest_past_assessment_budget(&at_bound, &budget)
            .expect("the largest composable image is admitted");
    }

    /// A budget tightened to nothing admits no manifest rather than panicking
    /// on the unit conversion. A budget is a plain struct a test may set to
    /// anything, so the honest answer is a bound of zero.
    #[test]
    fn a_budget_with_no_room_admits_no_manifest() {
        let none = ImageBudget {
            max_blobs: 0,
            ..ImageBudget::default_for_composite_scan()
        };
        assert_eq!(none.max_manifest_blob_references(), 0);
        assert_eq!(
            refuse_manifest_past_assessment_budget(&image_manifest(&gzip_layers(1)), &none),
            Err(AdmissionRefusal::TooManyBlobReferences {
                declared: 2,
                max: 0
            })
        );
    }

    /// The count bound is **not** deduplicated, because the bound it answers
    /// to is not either: both the acquisition and the layout writer spend
    /// theirs on `constituent_count()`, which counts declared descriptors.
    #[test]
    fn the_count_bound_counts_declared_descriptors_and_not_distinct_objects() {
        let repeated = hex64('1');
        let layers: Vec<serde_json::Value> = (0..4)
            .map(|_| {
                serde_json::json!({
                    "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                    "digest": format!("sha256:{repeated}"),
                    "size": 1,
                })
            })
            .collect();
        let m = image_manifest(&serde_json::json!(layers));
        let budget = ImageBudget {
            max_blobs: 5,
            ..ImageBudget::default_for_composite_scan()
        };
        // Four layers + config = five references against a bound of four.
        assert_eq!(
            refuse_manifest_past_assessment_budget(&m, &budget),
            Err(AdmissionRefusal::TooManyBlobReferences {
                declared: 5,
                max: 4
            }),
            "one distinct object, five declared descriptors — and the count is five"
        );
    }

    /// The **byte** bound *is* deduplicated, because the layout writer charges
    /// one file on disk once. A manifest repeating a large layer costs that
    /// layer once there, so an admission gate that charged it per occurrence
    /// would refuse an image the writer would have assembled — the one failure
    /// this gate must not introduce.
    #[test]
    fn the_byte_bound_charges_one_object_once() {
        let repeated = hex64('1');
        let layers: Vec<serde_json::Value> = (0..5)
            .map(|_| {
                serde_json::json!({
                    "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                    "digest": format!("sha256:{repeated}"),
                    "size": 1_000,
                })
            })
            .collect();
        let m = image_manifest(&serde_json::json!(layers));
        // Body + the config's 7 + one 1000-byte layer.
        let exact = m.len() as u64 + 7 + 1_000;
        refuse_manifest_past_assessment_budget(
            &m,
            &ImageBudget {
                max_bytes: exact,
                ..ImageBudget::default_for_composite_scan()
            },
        )
        .expect("five declarations of one object cost that object once");
        assert_eq!(
            refuse_manifest_past_assessment_budget(
                &m,
                &ImageBudget {
                    max_bytes: exact - 1,
                    ..ImageBudget::default_for_composite_scan()
                }
            ),
            Err(AdmissionRefusal::DeclaredBytes {
                declared: exact,
                max: exact - 1
            }),
            "and one byte less of budget refuses it, so the sum above is the real one"
        );
    }

    /// The manifest body is itself a constituent — the layout writer copies it
    /// first and charges it — so it is the first term of the sum.
    #[test]
    fn the_byte_bound_charges_the_manifest_body_itself() {
        let m = image_manifest(&serde_json::json!([]));
        // No layers at all: whatever is charged is the body plus the config.
        let budget = ImageBudget {
            max_bytes: m.len() as u64 + 6,
            ..ImageBudget::default_for_composite_scan()
        };
        assert_eq!(
            refuse_manifest_past_assessment_budget(&m, &budget),
            Err(AdmissionRefusal::DeclaredBytes {
                declared: m.len() as u64 + 7,
                max: m.len() as u64 + 6
            }),
            "the body is charged, and so is the config's declared 7"
        );
    }

    /// **A size hort cannot read is not a size of zero.** `size` is REQUIRED
    /// on every descriptor by the OCI image spec, so a declaration that is
    /// absent, not an exact integer, or negative is refused by slot rather
    /// than charged as nothing.
    ///
    /// Charging it zero is what let a manifest declaring **one** layer of
    /// unstated weight clear the byte bound whatever it really weighed — and
    /// the count bound does not catch that, because one enormous layer is one
    /// reference. The budget below is the shipped one, so each refusal here is
    /// about the declaration and not about a bound the fixture is near.
    #[test]
    fn a_size_hort_cannot_read_is_refused_rather_than_charged_as_zero() {
        for size in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("a lot")),
            Some(serde_json::json!(1.5)),
            Some(serde_json::json!(-4096)),
            // Past `i64`, so `lenient_i64`'s `as_i64` cannot read it either.
            Some(serde_json::json!(u64::MAX)),
        ] {
            let mut layer = serde_json::json!({
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{}", hex64('1')),
            });
            if let Some(size) = &size {
                layer["size"] = size.clone();
            }
            let m = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "config": { "digest": format!("sha256:{}", hex64('c')), "size": 7 },
                "layers": [layer],
            }));
            assert_eq!(
                refuse_manifest_past_assessment_budget(
                    &m,
                    &ImageBudget::default_for_composite_scan()
                ),
                Err(AdmissionRefusal::UnreadableDeclaredSize {
                    slot: ImageDescriptorSlot::Layer(0)
                }),
                "a `size` of {size:?} is a declaration the image spec forbids"
            );
        }
    }

    /// The refusal names **which** descriptor, in hort's own slot vocabulary,
    /// and reaches the `config` descriptor as well as a layer — the two
    /// descriptor kinds this gate is over. The first offender in manifest
    /// order is the one named, config before layers, so a document with
    /// several gets one actionable answer rather than a list.
    #[test]
    fn the_unreadable_size_refusal_names_the_offending_slot() {
        let sized_layer = |c: char| {
            serde_json::json!({
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{}", hex64(c)),
                "size": 10,
            })
        };
        let unsized_layer = |c: char| {
            serde_json::json!({
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{}", hex64(c)),
            })
        };

        // A layer in the middle of the list: the slot is its zero-based index
        // in manifest order.
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')), "size": 7 },
            "layers": [sized_layer('1'), sized_layer('2'), unsized_layer('3')],
        }));
        assert_eq!(
            refuse_manifest_past_assessment_budget(&m, &ImageBudget::default_for_composite_scan()),
            Err(AdmissionRefusal::UnreadableDeclaredSize {
                slot: ImageDescriptorSlot::Layer(2)
            })
        );

        // The config descriptor, which the index-child counterpart of this
        // refusal has no equivalent of.
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')) },
            "layers": [unsized_layer('1')],
        }));
        assert_eq!(
            refuse_manifest_past_assessment_budget(&m, &ImageBudget::default_for_composite_scan()),
            Err(AdmissionRefusal::UnreadableDeclaredSize {
                slot: ImageDescriptorSlot::Config
            }),
            "config is read before layers, so it is the slot named"
        );
    }

    /// **The counter-assertion: `size: 0` is readable, conformant and
    /// admitted.** The empty config blob weighs two bytes and a genuinely
    /// empty layer is describable, so refusing a zero would be an off-by-one
    /// into the valid range — and it is charged as the nothing it declares,
    /// asserted by a budget that leaves no room for anything else.
    #[test]
    fn a_zero_declared_size_is_conformant_and_admitted() {
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')), "size": 0 },
            "layers": [{
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{}", hex64('1')),
                "size": 0,
            }],
        }));
        refuse_manifest_past_assessment_budget(
            &m,
            &ImageBudget {
                max_bytes: m.len() as u64,
                ..ImageBudget::default_for_composite_scan()
            },
        )
        .expect("two conformant zero-byte declarations cost the body and nothing more");
    }

    /// **The conformance check is per descriptor, not per distinct object.**
    /// A repeated digest is charged once, but the repetition does not make the
    /// second descriptor conformant: the spec requires a `size` on each one,
    /// and a refusal that depended on which sibling came first would name a
    /// slot the declarant cannot predict from their own document.
    #[test]
    fn a_repeated_digest_does_not_excuse_a_missing_size() {
        let repeated = hex64('1');
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')), "size": 7 },
            "layers": [
                {
                    "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                    "digest": format!("sha256:{repeated}"),
                    "size": 10,
                },
                {
                    "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                    "digest": format!("sha256:{repeated}"),
                },
            ],
        }));
        assert_eq!(
            refuse_manifest_past_assessment_budget(&m, &ImageBudget::default_for_composite_scan()),
            Err(AdmissionRefusal::UnreadableDeclaredSize {
                slot: ImageDescriptorSlot::Layer(1)
            }),
            "the repeat contributes no bytes and is still a non-conformant descriptor"
        );
    }

    /// **The residual, stated as a test so it is not mistaken for a
    /// guarantee.** A descriptor that declares a *readable but false* size is
    /// admitted on its declaration: the byte bound is over declarations, not
    /// over bytes. Closing it means a catalog read per constituent on the
    /// manifest-`PUT` path and is a decision that has not been taken; what
    /// stands is the assessment's own accounting over the real bytes.
    #[test]
    fn an_understated_size_is_admitted_on_its_declaration() {
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')), "size": 1 },
            "layers": [{
                "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
                "digest": format!("sha256:{}", hex64('1')),
                // One byte claimed for what may weigh gigabytes. Nothing here
                // has read the blob, and that is what lets this gate run with
                // nothing fetched.
                "size": 1,
            }],
        }));
        refuse_manifest_past_assessment_budget(
            &m,
            &ImageBudget {
                max_bytes: m.len() as u64 + 2,
                ..ImageBudget::default_for_composite_scan()
            },
        )
        .expect("a readable declaration is taken at its word");
    }

    /// A descriptor naming no content cannot be shown to be the same object as
    /// any other, so it is charged on its own — the conservative reading of a
    /// document the digest grammar refuses one step later anyway.
    #[test]
    fn descriptors_with_no_digest_are_each_charged() {
        let m = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", hex64('c')), "size": 1 },
            "layers": [
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "size": 10 },
                { "mediaType": OCI_LAYER_TAR_GZIP_MEDIA_TYPE, "size": 10 },
            ],
        }));
        let charged = m.len() as u64 + 1 + 10 + 10;
        assert_eq!(
            refuse_manifest_past_assessment_budget(
                &m,
                &ImageBudget {
                    max_bytes: charged - 1,
                    ..ImageBudget::default_for_composite_scan()
                }
            ),
            Err(AdmissionRefusal::DeclaredBytes {
                declared: charged,
                max: charged - 1
            })
        );
    }

    /// An **image index** declares no composition: no `config`, no `layers[]`,
    /// so it costs its own body and nothing else, and each child it binds is
    /// admitted as its own scan unit. The gate is a no-op for it, and must be:
    /// an index is not the thing the whole-image budget is over.
    #[test]
    fn an_index_declares_no_composition_and_is_admitted() {
        let oci = index(&serde_json::json!([{
            "mediaType": OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            "digest": format!("sha256:{}", hex64('b')),
            "size": 100,
        }]));
        refuse_manifest_past_assessment_budget(
            &oci,
            &ImageBudget {
                max_blobs: 1,
                max_bytes: oci.len() as u64,
                ..ImageBudget::default_for_composite_scan()
            },
        )
        .expect("an index costs its own body and declares no constituents");
    }

    /// A body that declares nothing is `Ok(())`: this gate answers about a
    /// manifest that declares a composition, and whoever parses the body next
    /// answers for a body that is not one — a `MANIFEST_INVALID` on the push
    /// path, a mint with no membership edges on the pull-through path.
    #[test]
    fn a_body_that_is_not_a_manifest_is_not_this_gates_refusal() {
        for body in [b"not json at all".to_vec(), b"[1, 2, 3]".to_vec()] {
            assert_eq!(
                refuse_manifest_past_assessment_budget(
                    &body,
                    &ImageBudget::default_for_composite_scan()
                ),
                Ok(()),
                "a body declaring no composition is a question for the next parse"
            );
        }
    }

    /// The two **bound** refusals carry the actual, then the bound — the pair
    /// an operator acts on, since the bound alone says a wall exists and not
    /// how far past it they are. Pinned by value because two crates render
    /// them.
    ///
    /// The conformance refusal carries **neither**, and that is the assertion:
    /// there is no bound a missing field is past, and the declarant's value is
    /// not in the refusal to be rendered. A `Debug` over the whole enum is
    /// what a log line or a test failure prints, so it is where an accidental
    /// value field would show up.
    #[test]
    fn an_admission_refusal_carries_the_actual_and_the_bound() {
        let count = AdmissionRefusal::TooManyBlobReferences {
            declared: 256,
            max: 255,
        };
        assert_eq!(count, count);
        assert!(format!("{count:?}").contains("declared: 256"));
        let bytes = AdmissionRefusal::DeclaredBytes {
            declared: 9_000_000_000,
            max: 8 * 1024 * 1024 * 1024,
        };
        assert_ne!(
            bytes,
            AdmissionRefusal::DeclaredBytes {
                declared: 1,
                max: 2
            }
        );
        assert!(format!("{bytes:?}").contains("8589934592"));

        let unreadable = AdmissionRefusal::UnreadableDeclaredSize {
            slot: ImageDescriptorSlot::Layer(2),
        };
        assert_eq!(unreadable, unreadable);
        assert_ne!(
            unreadable,
            AdmissionRefusal::UnreadableDeclaredSize {
                slot: ImageDescriptorSlot::Config
            }
        );
        let rendered = format!("{unreadable:?}");
        assert!(rendered.contains("Layer(2)"), "{rendered}");
        assert!(
            !rendered.contains("declared") && !rendered.contains("max"),
            "a conformance refusal has no actual and no bound: {rendered}"
        );
    }

    /// The slot vocabulary every phase of a composite scan names a constituent
    /// by. Pinned because two phases in two crates render it, and a reader
    /// correlating their log lines is relying on the spelling matching.
    #[test]
    fn a_descriptor_slot_renders_config_and_a_layers_position() {
        assert_eq!(ImageDescriptorSlot::Config.to_string(), "config");
        assert_eq!(ImageDescriptorSlot::Layer(0).to_string(), "layers[0]");
        assert_eq!(ImageDescriptorSlot::Layer(12).to_string(), "layers[12]");
    }

    // ---------------- a document's own media-type declaration ----------------

    /// The recognition halves are exact and closed: the two index types, the
    /// two single-image types, and nothing else. Pinned because
    /// [`declared_media_type_contradicts_shape`] refuses a push on the
    /// strength of a declaration being recognised, so a type that drifted
    /// into or out of either set changes what the admission gates refuse.
    #[test]
    fn media_type_recognition_covers_the_two_index_and_two_image_types_only() {
        assert!(is_index_media_type(OCI_IMAGE_INDEX_MEDIA_TYPE));
        assert!(is_index_media_type(DOCKER_MANIFEST_LIST_MEDIA_TYPE));
        assert!(!is_index_media_type(OCI_IMAGE_MANIFEST_MEDIA_TYPE));
        assert!(!is_index_media_type(DOCKER_MANIFEST_V2_MEDIA_TYPE));
        assert!(!is_index_media_type("application/vnd.example.future+json"));

        assert!(is_image_manifest_media_type(OCI_IMAGE_MANIFEST_MEDIA_TYPE));
        assert!(is_image_manifest_media_type(DOCKER_MANIFEST_V2_MEDIA_TYPE));
        assert!(!is_image_manifest_media_type(OCI_IMAGE_INDEX_MEDIA_TYPE));
        assert!(!is_image_manifest_media_type(
            DOCKER_MANIFEST_LIST_MEDIA_TYPE
        ));
        // Docker schema 1 is in neither set: hort does not know its shape, so
        // it has no structure to be checked against.
        assert!(!is_image_manifest_media_type(
            "application/vnd.docker.distribution.manifest.v1+json"
        ));
    }

    /// A recognised declaration that agrees with the structure is not a
    /// contradiction — both directions, and both vendors on each side, since
    /// the recognition sets have two members each.
    #[test]
    fn a_declaration_agreeing_with_the_structure_is_no_contradiction() {
        let hex = hex64('a');
        for index_type in [OCI_IMAGE_INDEX_MEDIA_TYPE, DOCKER_MANIFEST_LIST_MEDIA_TYPE] {
            let with_children = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": index_type,
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }));
            assert!(
                !declared_media_type_contradicts_shape(&with_children),
                "{index_type} over a body binding children"
            );
            // A childless index is index-shaped too: `manifests` is REQUIRED
            // and its size MAY be zero, so the declaration is honest.
            let childless = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": index_type,
                "manifests": [],
            }));
            assert!(
                !declared_media_type_contradicts_shape(&childless),
                "{index_type} over a body binding no children"
            );
        }
        for image_type in [OCI_IMAGE_MANIFEST_MEDIA_TYPE, DOCKER_MANIFEST_V2_MEDIA_TYPE] {
            let image = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": image_type,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }));
            assert!(
                !declared_media_type_contradicts_shape(&image),
                "{image_type} over a config/layers body"
            );
        }
    }

    /// The refusal case: a recognised declaration against the other shape,
    /// in both directions and for both vendors.
    #[test]
    fn a_recognised_declaration_against_the_other_shape_contradicts() {
        let hex = hex64('b');
        for image_type in [OCI_IMAGE_MANIFEST_MEDIA_TYPE, DOCKER_MANIFEST_V2_MEDIA_TYPE] {
            let index_body = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": image_type,
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }));
            assert!(
                declared_media_type_contradicts_shape(&index_body),
                "{image_type} declared over an index-shaped body"
            );
        }
        for index_type in [OCI_IMAGE_INDEX_MEDIA_TYPE, DOCKER_MANIFEST_LIST_MEDIA_TYPE] {
            let image_body = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": index_type,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }));
            assert!(
                declared_media_type_contradicts_shape(&image_body),
                "{index_type} declared over a config/layers body"
            );
        }
    }

    /// A body carrying `config`/`layers` beside a non-empty `manifests[]` is
    /// index-shaped, because that is how every other reader of these bytes
    /// classifies it: [`is_image_index`] keys on the non-empty array and the
    /// constituent walk follows it. So an image declaration over it
    /// contradicts, and an index declaration does not — admission and the
    /// read must not disagree about the same bytes.
    #[test]
    fn children_beside_config_are_index_shaped_for_the_declaration_check() {
        let hex = hex64('c');
        let hybrid = |declared: &str| {
            manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": declared,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }))
        };
        assert!(declared_media_type_contradicts_shape(&hybrid(
            OCI_IMAGE_MANIFEST_MEDIA_TYPE
        )));
        assert!(!declared_media_type_contradicts_shape(&hybrid(
            OCI_IMAGE_INDEX_MEDIA_TYPE
        )));
        // The counterpart with an EMPTY `manifests[]` is image-shaped —
        // `is_childless_image_index` refuses a body declaring `config` — so
        // the verdicts invert.
        let empty_beside_config = |declared: &str| {
            manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": declared,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
                "manifests": [],
            }))
        };
        assert!(!declared_media_type_contradicts_shape(
            &empty_beside_config(OCI_IMAGE_MANIFEST_MEDIA_TYPE)
        ));
        assert!(declared_media_type_contradicts_shape(&empty_beside_config(
            OCI_IMAGE_INDEX_MEDIA_TYPE
        )));
    }

    /// No declaration, and a declaration hort does not recognise, are both
    /// conformant: `mediaType` is SHOULD in the image-manifest and
    /// image-index specs, and a future type is not something this registry
    /// can call wrong. Neither is a contradiction.
    #[test]
    fn an_absent_or_unrecognised_declaration_is_never_a_contradiction() {
        let hex = hex64('d');
        let bodies = [
            // No `mediaType` at all, over each shape.
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }),
            serde_json::json!({
                "schemaVersion": 2,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }),
            // A type hort does not know, over each shape.
            serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.example.future.index+json",
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }),
            serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.docker.distribution.manifest.v1+json",
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }),
            // A `mediaType` that is not a non-blank string declares nothing.
            serde_json::json!({ "schemaVersion": 2, "mediaType": "", "manifests": [] }),
            serde_json::json!({ "schemaVersion": 2, "mediaType": "   ", "manifests": [] }),
            serde_json::json!({ "schemaVersion": 2, "mediaType": 7, "manifests": [] }),
            serde_json::json!({
                "schemaVersion": 2,
                "mediaType": { "value": OCI_IMAGE_INDEX_MEDIA_TYPE },
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
            }),
        ];
        for body in bodies {
            let bytes = manifest(&body);
            assert!(!declared_media_type_contradicts_shape(&bytes), "{body}");
        }
    }

    /// A body that is not JSON, or not a JSON object, declares nothing and is
    /// never a contradiction — never a panic either. The caller's own parse is
    /// what refuses those bytes, and it names the failure.
    #[test]
    fn a_body_that_is_not_a_json_object_declares_nothing() {
        for bytes in [
            &b"<html>this was never a manifest</html>"[..],
            &b"[]"[..],
            &b"\"a string\""[..],
            &b"null"[..],
            &b""[..],
        ] {
            assert!(!declared_media_type_contradicts_shape(bytes));
            assert_eq!(
                stored_manifest_media_type(bytes),
                OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                "an unreadable body has no structure to derive from either"
            );
        }
    }

    /// The derivation: a declaration that says something is what gets stored,
    /// verbatim — including a type hort does not recognise. The document's own
    /// `mediaType` is part of the bytes that were hashed and digest-verified;
    /// substituting hort's own guess for it is the mislabelling this
    /// derivation exists to stop, whichever direction the guess runs in.
    #[test]
    fn the_derivation_stores_the_documents_own_declaration() {
        let hex = hex64('e');
        for declared in [
            OCI_IMAGE_INDEX_MEDIA_TYPE,
            DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            "application/vnd.example.future.index+json",
        ] {
            let body = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": declared,
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }));
            assert_eq!(stored_manifest_media_type(&body), declared);
        }
        for declared in [
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            DOCKER_MANIFEST_V2_MEDIA_TYPE,
            "application/vnd.docker.distribution.manifest.v1+json",
        ] {
            let body = manifest(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": declared,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }));
            assert_eq!(stored_manifest_media_type(&body), declared);
        }
    }

    /// With no usable declaration the structure decides, and the OCI type is
    /// the only honest answer: the shape cannot tell an OCI document from a
    /// Docker one, so the index-shaped body gets the OCI index type and
    /// everything else the OCI single-image type.
    #[test]
    fn the_derivation_falls_back_to_the_structure_when_nothing_is_declared() {
        let hex = hex64('f');
        let index_shaped = [
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{ "digest": format!("sha256:{hex}"), "size": 7 }],
            }),
            // Childless: index-shaped, so it keeps the index type rather than
            // degrading to single-image.
            serde_json::json!({ "schemaVersion": 2, "manifests": [] }),
            // A blank declaration is no declaration.
            serde_json::json!({ "schemaVersion": 2, "mediaType": "", "manifests": [] }),
        ];
        for body in index_shaped {
            assert_eq!(
                stored_manifest_media_type(&manifest(&body)),
                OCI_IMAGE_INDEX_MEDIA_TYPE,
                "{body}"
            );
        }
        let image_shaped = [
            serde_json::json!({
                "schemaVersion": 2,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "layers": [],
            }),
            // Neither shape: no `manifests` member at all and no `config`.
            serde_json::json!({ "schemaVersion": 2 }),
            // An empty `manifests[]` beside `config` is an image manifest,
            // which is how the constituent walk reads it.
            serde_json::json!({
                "schemaVersion": 2,
                "config": { "digest": format!("sha256:{hex}"), "size": 7 },
                "manifests": [],
            }),
        ];
        for body in image_shaped {
            assert_eq!(
                stored_manifest_media_type(&manifest(&body)),
                OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                "{body}"
            );
        }
    }

    /// The accessor the refusal diagnostics name the declaration with, pinned
    /// directly because it is what keeps a log line from reporting as a
    /// declaration something the predicate treated as absent.
    #[test]
    fn the_declaration_accessor_answers_only_for_a_non_blank_string() {
        let declared = |body: &serde_json::Value| declared_media_type(&manifest(body));
        assert_eq!(
            declared(&serde_json::json!({ "mediaType": OCI_IMAGE_INDEX_MEDIA_TYPE })).as_deref(),
            Some(OCI_IMAGE_INDEX_MEDIA_TYPE)
        );
        // Verbatim, padding included — `Accept` is matched against the stored
        // string, so a trimmed copy is a type the document did not write.
        assert_eq!(
            declared(&serde_json::json!({ "mediaType": " a/b " })).as_deref(),
            Some(" a/b ")
        );
        for nothing in [
            serde_json::json!({ "schemaVersion": 2 }),
            serde_json::json!({ "mediaType": "" }),
            serde_json::json!({ "mediaType": "\t " }),
            serde_json::json!({ "mediaType": 7 }),
            serde_json::json!({ "mediaType": serde_json::Value::Null }),
            serde_json::json!({ "mediaType": ["a/b"] }),
        ] {
            assert_eq!(declared(&nothing), None, "{nothing}");
        }
        assert_eq!(declared_media_type(b"not json"), None);
        assert_eq!(declared_media_type(b"[]"), None);
    }

    /// A declaration is stored verbatim rather than normalised: the document
    /// said it, and `Accept` negotiation compares the stored string to what
    /// the client sent. A whitespace-padded declaration is a declaration, and
    /// trimming one would make the stored type differ from the document's.
    #[test]
    fn a_declaration_is_stored_exactly_as_the_document_wrote_it() {
        let body = manifest(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": " application/vnd.oci.image.index.v1+json ",
            "manifests": [],
        }));
        assert_eq!(
            stored_manifest_media_type(&body),
            " application/vnd.oci.image.index.v1+json "
        );
        // And a padded spelling is not a recognised type, so it cannot
        // contradict anything either.
        assert!(!declared_media_type_contradicts_shape(&body));
    }
}
