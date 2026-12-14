//! OCI manifest write path — `PUT` + `DELETE /v2/:repo_key/*name/manifests/:ref`.
//!
//! Deliberately split from [`super::manifests`] (the read path) for
//! review cohesion — the PUT handler composes four use cases
//! ([`IngestUseCase`](hort_app::use_cases::ingest_use_case::IngestUseCase),
//! [`ArtifactGroupUseCase`](hort_app::use_cases::artifact_group_use_case::ArtifactGroupUseCase),
//! [`RefUseCase`](hort_app::use_cases::ref_use_case::RefUseCase), and
//! [`ContentReferenceIndex`](hort_domain::ports::content_reference_index::ContentReferenceIndex))
//! behind a causation-chain contract that the read path doesn't touch,
//! so keeping them in one file would bloat both. The read/write split
//! mirrors the separation in the OCI Distribution Spec read/write surface.
//!
//! # Workflow summary (PUT)
//!
//! 1. Parse `<name>/manifests/<ref>` from the `*tail` capture; reject
//!    malformed shapes as `NAME_UNKNOWN`.
//! 2. Validate `Content-Type` against
//!    [`SUPPORTED_MANIFEST_MEDIA_TYPES`]. Reject outside the allowlist
//!    as `MANIFEST_INVALID`. Single-image manifests and image indexes /
//!    manifest lists are both accepted; the blob/child parse (step 4)
//!    branches on the media type.
//! 3. Pre-compute the manifest body's SHA-256 **before** calling
//!    [`IngestUseCase::ingest`]. On a digest-reference PUT the declared
//!    digest is compared against the computed hash via
//!    `declared_sha256`; a mismatch surfaces as
//!    [`AppError::Domain`](hort_app::error::AppError::Domain) with
//!    [`DomainError::Conflict`](hort_domain::error::DomainError::Conflict)
//!    and rolls back the CAS blob — the handler maps it to 400
//!    `MANIFEST_INVALID`. On a tag PUT
//!    the computed hash is used to mint the response's `Location`
//!    header and `Docker-Content-Digest`.
//! 4. **Before** the ingest of step 6: parse the manifest JSON by
//!    media-type shape. A single-image manifest yields `config.digest` +
//!    `layers[*].digest`; an image index / manifest list yields
//!    `manifests[*].digest` (child **manifest** references). Resolve
//!    each one repo-scoped (cross-repo isolation) and require that the
//!    resolved row's quarantine status is not terminal (a row the blob
//!    read would refuse is not a satisfied reference). A config / layer
//!    reference resolves by the **blob path** under the pushing name,
//!    with a legacy name-free fallback; an index child resolves by the
//!    **manifest path** under that name. Those are the paths their own
//!    `GET` routes resolve, and the roles can share a digest.
//!
//!    For an index, then the **transitive** question
//!    ([`refuse_undeliverable_closure`]): the read path refuses a
//!    document whose closure carries a terminal verdict anywhere, so
//!    admission asks the same closure the same question, through the
//!    same walk, over the body in hand.
//!
//!    **Then the door** ([`refuse_misdeclared_signature_layers`]): when
//!    the manifest declares EVERY layer to be signature material hort
//!    recognises — the condition the scan/quarantine exemption of step 6
//!    fires on — each declared layer's blob is read back from CAS and
//!    must parse as the shape it was declared as. Unparseable ⇒ 400
//!    `MANIFEST_INVALID` naming the offending layer digest, **before**
//!    the mint, so a refused push leaves no artifact behind. Bytes that
//!    cannot be read are accepted and logged instead, and an
//!    unrecognised media type never reaches the door at all — see that
//!    function for why each of those is deliberate.
//! 5. Build the manifest's content-reference claim set from the resolved
//!    references — one [`ContentReferenceClaim`] per `oci_config` /
//!    `oci_layer` / `oci_index_member` edge, plus the `oci_subject`
//!    claim of step 2 — and hand the set to step 6's ingest so every
//!    edge commits in the manifest artifact's own transaction.
//!    Membership claims are built **only** when every reference
//!    resolved, so an edge can never name a blob this repository does
//!    not hold.
//! 6. Ingest the manifest bytes, carrying the claim set.
//! 7. Any blob / child that does not resolve to a **deliverable**
//!    same-repo row refuses the push, and **which** refusal follows from
//!    why it did not resolve: absent or foreign-repo — bytes hort has
//!    never ingested — is 400 `MANIFEST_BLOB_UNKNOWN` with its
//!    `detail.blobs` array, while a row carrying a terminal verdict
//!    answers the refusal the read routes give for that same row (403
//!    `DENIED` naming the constituent digest, or 503 `UNAVAILABLE`).
//!    Deliberately answered **after** the mint: the manifest artifact
//!    stays committed so the client's retry-after-pushing-blobs path is
//!    idempotent; the group is NOT created, and the manifest carries no
//!    membership claims.
//! 8. Attach the primary `manifest` member to the group, plus (single-
//!    image only) config + layers, via
//!    [`ArtifactGroupUseCase::add_member`]. Shared per-request
//!    `correlation_id`; every call threads `causation_id =
//!    Some(manifest_event_id)` — the audit-trail contract.
//! 9. Tag-reference PUTs call
//!    [`RefUseCase::set`](hort_app::use_cases::ref_use_case::RefUseCase::set)
//!    with `RefTarget::ContentHash(manifest_digest)`. Digest-reference
//!    PUTs skip this step (digest is self-naming).
//!
//! **No step records a [`ContentReference`] row after the ingest
//! returned, and that order is the contract.** A `content_references` row
//! is a claim on bytes — the storage GC deletes a CAS blob exactly when no
//! row targets its hash — so an edge written beside its referrer's
//! transaction rather than inside it is a window in which the manifest is
//! live and the bytes it claims carry one fewer claim. For `oci_subject`,
//! `oci_config`, `oci_layer` and `oci_index_member` the target is
//! *another* artifact's content and nothing repairs the gap afterwards: the
//! refcount-reconcile sweep derives `primary_content` / `metadata_blob`
//! from the artifact row, and no relational row records what a manifest
//! references. The parse and the resolve therefore run ahead of the mint
//! (both are reads, and both only ever used the manifest's id as a log
//! field), which is what makes every claim derivable before the
//! transaction that has to carry it.
//!
//! Response: 201 + `Location: /v2/<repo_key>/<name>/manifests/<ref>` +
//! `Docker-Content-Digest: sha256:<hex>`. Empty body.
//!
//! # DELETE
//!
//! Tag references route through [`RefUseCase::retire`]; digest
//! references look up the manifest artifact via `find_by_path`, remove
//! the artifact via [`ArtifactUseCase::delete`], and only then sweep its
//! `content_references` rows via
//! [`ContentReferenceIndex::delete_by_source`]. That order is an
//! invariant, not a detail: the sweep drops keepalive edges no reconcile
//! sweep re-creates, so running it first left a failed delete with a
//! live manifest whose blobs were collectable. CAS blob lifetime is GC's
//! concern — the DELETE handler never touches storage directly.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
#[cfg(test)]
use axum::Router;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use hort_app::error::AppError;
use hort_app::use_cases::ingest_use_case::{IngestOutcome, VerifiedIngestRequest};
use hort_app::use_cases::manifest_deliverability::ManifestDeliverability;
use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::entities::mutable_ref::RefTarget;
use hort_domain::entities::repository::Repository;
use hort_domain::error::DomainError;
use hort_domain::events::{Actor, ApiActor, RejectionReason};
use hort_domain::oci::{AdmissionRefusal, ImageBudget};
use hort_domain::ports::constituent_status::TerminalConstituent;
use hort_domain::ports::content_reference_index::ContentReferenceClaim;
use hort_domain::types::{ArtifactCoords, ContentHash};
use hort_formats::oci::OciFormatHandler;

use hort_http_core::authz::{DeleteRepoAccess, WriteRepoAccess};
use hort_http_core::context::AppContext;
use hort_http_core::limits::BoundedPath;

use super::coords::{oci_blob_path, oci_group_coords, oci_manifest_coords, oci_manifest_path};
use super::digest::{parse_digest, DigestParse, UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE};
use super::error::OciError;
use super::name::validate_oci_name;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Manifest media-types accepted on `PUT`. Anything outside the
/// allowlist is rejected as `MANIFEST_INVALID`.
///
/// Both single-image manifests and multi-arch indexes / manifest lists
/// are accepted. The blob/child parse branches on the media type: an
/// index / list media type routes to
/// [`parse_index_children_for_admission`] (child **manifest**
/// resolution); every other media type routes to the
/// single-image [`parse_manifest_blobs`] (`config` + `layers[]`).
const SUPPORTED_MANIFEST_MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v1+json",
];

/// Returns `true` iff `media_type` is an image-index / manifest-list
/// media type — the shape that carries `manifests[]` (child descriptors)
/// instead of `config` + `layers[]`. The write path dispatches the
/// blob/child parse on this predicate: an index resolves its child
/// manifests; every other media type runs the single-image parse.
///
/// Delegates to the domain rather than re-comparing the two constants,
/// because the same question decides whether a document's **own** declaration
/// contradicts its shape (`hort_domain::oci::declared_media_type_contradicts_shape`).
/// Two spellings that drifted would refuse a push for contradicting a shape
/// this dispatch did not agree it had.
pub(crate) fn is_index_media_type(media_type: &str) -> bool {
    hort_domain::oci::is_index_media_type(media_type)
}

/// Upper bound on the manifest body read into memory before parsing.
/// OCI manifests are typically a few KB; a 1 MiB ceiling accommodates
/// every real-world manifest while capping the memory cost of a
/// pathological client sending megabytes of junk. Exceeding this is a
/// `MANIFEST_INVALID` (not `SIZE_INVALID` — size applies to blobs).
const MANIFEST_BODY_MAX_BYTES: usize = 1024 * 1024;

/// The bounds a manifest `PUT` and a pull-through mint are both held to:
/// **the composite scan's own whole-image budget**, and nothing of this
/// crate's own.
///
/// hort must not accept an artifact it can never answer about. A manifest
/// the composition can never assemble is accepted, scanned, and then
/// refused deterministically before its config is even read — so its
/// composite verdict is permanently absent, the release authority never
/// arrives, and the resulting hold is deadline-less rather than "not yet".
/// The only exit is a curator override. A refusal at the push is honest and
/// immediately visible; a permanently stuck accepted image is not.
///
/// So this is a **reference to one declaration**, not a number. The write
/// path used to carry a `MAX_BLOB_REFERENCES = 1024` of its own, chosen
/// against a different cost — N repository lookups in
/// [`resolve_referenced_blobs`] — and noting only that "a real-world OCI
/// image carries tens of layers; 1024 is two orders of magnitude past
/// observed maxima". It said nothing about assessability, and it admitted
/// four times what the composition can compose. The lookup cost it was
/// chosen for is bounded a fortiori by the tighter bound, so nothing it
/// defended is given up.
const ASSESSMENT_BUDGET: ImageBudget = ImageBudget::default_for_composite_scan();

/// Render an admission refusal as the `detail.reason` of a 400
/// `MANIFEST_INVALID`.
///
/// The count refusal's wording is **unchanged** — it was already
/// OCI-conformant and already named the actual before the bound, and only the
/// number it prints has moved. The byte refusal copies that shape
/// deliberately: same code, same actual-then-bound phrasing, so an operator
/// reading either learns how far past the wall they are and not merely that
/// one exists.
///
/// The conformance refusal has no such pair and deliberately prints neither.
/// It names a **constant reason plus hort's own slot** — `config`,
/// `layers[N]`, which is what [`hort_domain::oci::ImageDescriptorSlot`]'s
/// `Display` renders —
/// and nothing the declarant supplied, the never-echo discipline
/// [`check_child_against_descriptor`] records for the index-child counterpart
/// of the same refusal. When the field is absent there is no value to
/// withhold; a negative one *is* a value, and it stays in the server log. The
/// slot is enough: the pusher holds the manifest, so a position in it is
/// everything needed to find the descriptor and fix it.
fn admission_refusal_reason(refusal: AdmissionRefusal) -> String {
    match refusal {
        AdmissionRefusal::TooManyBlobReferences { declared, max } => {
            format!("manifest references {declared} blobs; max is {max}")
        }
        AdmissionRefusal::DeclaredBytes { declared, max } => {
            format!("manifest declares {declared} bytes of content; max is {max}")
        }
        AdmissionRefusal::UnreadableDeclaredSize { slot } => {
            format!(
                "manifest descriptor {slot} declares no readable `size`, which the image \
                 spec requires"
            )
        }
    }
}

/// Refuse a manifest body whose declared composition the composite scan could
/// never assess — **the admission gate**, on both paths that mint a manifest
/// row.
///
/// The bound itself is
/// [`hort_domain::oci::refuse_manifest_past_assessment_budget`]; this spends
/// it against the one shipped budget. `Err` is the reason sentence, and the
/// two callers put it in their own envelope rather than sharing one, because
/// they are answering two different parties:
///
/// - The manifest `PUT` ([`parse_manifest_blobs`], which spends this before it
///   collects anything) renders it as the `detail.reason` of a 400
///   `MANIFEST_INVALID`. The client *sent* the manifest, so the numbers are
///   its own and naming them is how it learns what to change. The conformance
///   refusal has no numbers and names a slot instead — same code, same
///   envelope, and nothing the declarant supplied.
/// - The pull-through legs log it and answer a fixed message, because the
///   numbers there came out of an **upstream** response body. That is the
///   sanitisation discipline `DomainError::UpstreamMetadataInvalid` records:
///   the wire layer renders a fixed message and the cause goes to the server
///   log.
///
/// Spending it before the blob parse is what the retired `MAX_BLOB_REFERENCES`
/// cap's "enforced at parse time" note was protecting: the per-reference
/// lookup loop in [`resolve_referenced_blobs`] is never entered for a manifest
/// hort is going to refuse.
pub(crate) fn refuse_past_assessment_budget(body_bytes: &[u8]) -> Result<(), String> {
    hort_domain::oci::refuse_manifest_past_assessment_budget(body_bytes, &ASSESSMENT_BUDGET)
        .map_err(admission_refusal_reason)
}

/// `Retry-After` for a manifest write that lost to persistent storage
/// contention, in seconds.
///
/// Short on purpose. A contention abort is over by the time the client hears
/// about it — the writer that won committed before the storage engine raised
/// the error — so the only thing left to wait out is a co-writer queue that
/// drains in milliseconds. This is a "come straight back" hint, not the
/// quarantine-hold timescale [`OciError::Quarantined`] advertises, and an OCI
/// client that honours it re-pushes the same manifest and succeeds.
const MANIFEST_CONTENTION_RETRY_AFTER_SECS: i64 = 1;

/// Classify a failed write on the manifest-PUT path.
///
/// `Some(response)` when the failure is storage write contention that
/// outlived the adapter's own bounded retry ([`DomainError::Contended`]).
/// That case is emphatically not a 500: the manifest was valid, the
/// transaction rolled back whole so nothing was half-applied, and re-pushing
/// it is expected to work. A concurrent multi-architecture push is the
/// ordinary producer — sibling manifests share content-reference targets (an
/// image index's attestation manifests all reference the same empty-config
/// blob), so their edge writes contend on one row by construction. Answering
/// that with `INTERNAL` reports a healthy registry as broken, sends whoever
/// debugs the intermittent failure hunting a bug that is not there, and
/// withholds from the client the one instruction that would resolve it.
///
/// `None` for every other failure, so each caller keeps its own
/// rich-context `error!` and its `Internal` response untouched. The `warn`
/// here rather than at the call sites is deliberate: their logging is
/// `error!`, which is the right level for a genuine fault and the wrong one
/// for a registry that is merely busy.
fn manifest_write_contention(err: &AppError, stage: &'static str) -> Option<OciError> {
    matches!(err, AppError::Domain(DomainError::Contended(_))).then(|| {
        tracing::warn!(
            stage,
            error = %err,
            "manifest write lost to persistent storage contention; answering 503 + Retry-After"
        );
        OciError::Unavailable {
            retry_after_seconds: MANIFEST_CONTENTION_RETRY_AFTER_SECS,
        }
    })
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build a manifest write router for use INSIDE THIS CRATE'S TESTS.
///
/// Production routing flows through [`super::oci_routes_with_config`] →
/// the top-level `/v2/:repo_key/*tail` PUT dispatcher in `lib.rs`, which
/// peeks at the tail shape and forwards to either
/// [`put_manifest_dispatch`] (manifest PUT) or
/// [`super::uploads::put_upload_dispatch`] (blob PUT-finalize). DELETE
/// goes through [`delete_manifest_dispatch`] unconditionally because
/// the only DELETE on the OCI surface is on manifests. Production code
/// never invokes this builder — the test harness uses it to exercise
/// the manifest router in isolation.
#[cfg(test)]
fn router() -> Router<Arc<AppContext>> {
    Router::new().route(
        "/v2/{repo_key}/{*tail}",
        axum::routing::put(put_manifest_dispatch).delete(delete_manifest_dispatch),
    )
}

// ---------------------------------------------------------------------------
// Tail parsing
// ---------------------------------------------------------------------------

/// Parsed `<name>/manifests/<reference>` tail for PUT/DELETE.
///
/// Separate from [`super::tail::TailKind`] because the manifest write
/// path is method-specific — adding a write-only variant to the shared
/// pull tail parser would pollute the GET dispatcher with an
/// unreachable arm.
struct ManifestTail<'a> {
    name: &'a str,
    reference: &'a str,
}

/// Extract `(name, reference)` from the `*tail` capture. The shape is
/// `<name>/manifests/<reference>`; `name` may be multi-segment
/// (`library/nginx`) and `reference` is either a tag (no `:`) or a
/// digest (`sha256:<hex>`). `rsplit_once` matches on the rightmost
/// `/manifests/` — OCI's name grammar reserves the word and forbids it
/// inside a legitimate image name, so the rightmost rule is unambiguous
/// (matches the pull-tail parser's behaviour).
fn parse_manifest_tail(tail: &str) -> Option<ManifestTail<'_>> {
    let (name, reference) = tail.rsplit_once("/manifests/")?;
    if name.is_empty() || reference.is_empty() {
        return None;
    }
    Some(ManifestTail { name, reference })
}

// ---------------------------------------------------------------------------
// PUT dispatch
// ---------------------------------------------------------------------------

/// `<name>/manifests/<reference>` tail parse + OCI name-grammar validation,
/// BEFORE any storage, manifest, or upload action. Rejecting on the
/// pre-storage path keeps malformed names out of `Artifact.name`, metric
/// labels, log lines, and the manifest blob CAS commit.
fn parse_and_validate_manifest_tail(
    repo_key: &str,
    tail: &str,
) -> Result<(String, String), Box<Response>> {
    let Some(ManifestTail { name, reference }) = parse_manifest_tail(tail) else {
        return Err(Box::new(
            OciError::NameUnknown {
                repository: format!("{repo_key}/{tail}"),
            }
            .into_response(),
        ));
    };
    if let Err(e) = validate_oci_name(name) {
        return Err(Box::new(super::name_invalid_response(e)));
    }
    Ok((name.to_string(), reference.to_string()))
}

/// Pull headers + body up front. Body reading is the one unavoidable point
/// of no return; subsequent failures must treat the body as consumed. The 1
/// MiB cap applies here; axum's `to_bytes` returns an `Err` if the body
/// exceeds the limit — classified as `MANIFEST_INVALID` (not `SIZE_INVALID`,
/// which is reserved for blob-upload limits).
async fn read_manifest_body(request: Request<Body>) -> Result<(HeaderMap, Vec<u8>), Box<Response>> {
    let headers = request.headers().clone();
    match to_bytes(request.into_body(), MANIFEST_BODY_MAX_BYTES).await {
        Ok(b) => Ok((headers, b.to_vec())),
        Err(_) => Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "manifest body too large or unreadable",
                    "max_bytes": MANIFEST_BODY_MAX_BYTES,
                })),
            }
            .into_response(),
        )),
    }
}

/// Content-Type allowlist.
fn validate_manifest_media_type(headers: &HeaderMap) -> Result<String, Box<Response>> {
    let media_type = extract_media_type(headers)?;
    if !SUPPORTED_MANIFEST_MEDIA_TYPES.contains(&media_type.as_str()) {
        return Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "unsupported manifest media type",
                    "media_type": media_type,
                })),
            }
            .into_response(),
        ));
    }
    Ok(media_type)
}

/// Pre-parse the manifest JSON for `subject.digest` (used in
/// `payload_metadata`) and, later, `config.digest` + `layers[*].digest`.
/// Invalid JSON at this step → 400 `MANIFEST_INVALID` per OCI spec
/// (unparseable JSON is an envelope-shape violation, not UNSUPPORTED).
fn parse_manifest_json(body_bytes: &[u8]) -> Result<serde_json::Value, Box<Response>> {
    serde_json::from_slice(body_bytes).map_err(|e| {
        Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "manifest body is not valid JSON",
                    "error": e.to_string(),
                })),
            }
            .into_response(),
        )
    })
}

/// Cross-check the client-declared media type against the manifest's actual
/// shape BEFORE any state change. The blob/child parse dispatches on the
/// declared `Content-Type` (`is_index_media_type`);
/// [`hort_domain::oci::is_index_shaped`] is the structural shape probe. If
/// the two disagree the push is mislabeled and is rejected as
/// `MANIFEST_INVALID`:
///
///   * declared index / manifest-list, but the bytes are not an index
///     document (a single-image manifest sent under an index Content-Type) —
///     the index parse would find no `manifests[]` to walk; and
///   * declared single-image, but the bytes ARE an index — the single-image
///     parse would look for a `config` the index lacks, silently
///     mis-handling the children.
///
/// **The shape probe is the index-shaped pair, not the bare
/// [`hort_domain::oci::is_image_index`].** That predicate keys on a
/// *non-empty* `manifests[]`, and an index whose `manifests[]` is empty is a
/// conforming document — the image-index spec makes the property REQUIRED
/// and says in the same breath that "the size of the array MAY be zero" (ADR
/// 0011 puts the specification above the implementation). Asking the narrow
/// predicate here refused such a push as mislabeled and reported
/// `shape_is_index: false` about bytes that are index-shaped, while
/// [`refuse_self_contradicting_media_type`] immediately below — which asks
/// the pair — would have answered `true` for the same bytes, and the
/// pull-through admits them. One definition answering one question is what
/// keeps a document's classification from depending on which door it
/// arrived through.
///
/// Returns whether the declared **type** is an index/manifest-list, for
/// reuse by the blob/child parse dispatch — the header's answer, not the
/// shape's. The two are equal by the time this returns `Ok`, so either would
/// do today; it stays the header's because that is what the dispatch is
/// about, and because an admitted body whose shape the header did not
/// describe is a change to this function and not to its callers.
///
/// **This is the HEADER's check.** The document's own `mediaType` is checked
/// separately, by [`refuse_self_contradicting_media_type`] immediately after
/// this one, and the two are read together or neither makes sense: this one
/// gates the parse dispatch and is about one request, while that one is about
/// the bytes hort stores and serves. A header that merely disagrees with the
/// body's own honest declaration is not refused anywhere — it just stops
/// deciding what gets stored.
fn check_declared_media_type_matches_shape(
    media_type: &str,
    body_bytes: &[u8],
) -> Result<bool, Box<Response>> {
    let media_type_is_index = is_index_media_type(media_type);
    let bytes_are_index = hort_domain::oci::is_index_shaped(body_bytes);
    if media_type_is_index != bytes_are_index {
        return Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "declared media type does not match manifest shape",
                    "media_type": media_type,
                    "declared_index": media_type_is_index,
                    "shape_is_index": bytes_are_index,
                })),
            }
            .into_response(),
        ));
    }
    Ok(media_type_is_index)
}

/// Refuse a manifest whose **own** `mediaType` contradicts its own structure,
/// BEFORE any state change.
///
/// [`check_declared_media_type_matches_shape`] above checks the transport
/// header; this checks the document. They are different statements about
/// different things, and only this one travels with the bytes: the header
/// describes one HTTP request, while the `mediaType` inside the body is part
/// of what was hashed and is what hort stores and serves back. A document
/// declaring the other shape does not say what it claims to say, and
/// accepting it would make hort re-declare the mislabelling under its own
/// name on every later pull — a client that dispatches on the served
/// `Content-Type` then parses for the wrong members.
///
/// `MANIFEST_INVALID`, which is the code this path already answers for a
/// mislabelled push — no new status and nothing for a client to learn. The
/// `detail` deliberately does **not** echo the body's `mediaType` back:
/// manifest-JSON strings are client-controlled content and this handler keeps
/// them in the server log rather than in the response, exactly as
/// `validate_subject_digest` keeps a rejected digest out of its own detail.
/// So the `warn!` is where the declaration itself is recorded, and it is the
/// only record of it — a refusal whose log said only "there was a
/// contradiction" would leave an operator with no way to tell which of the
/// two sides a pusher got wrong.
///
/// The declaration in that log line comes from
/// [`hort_domain::oci::declared_media_type`], the same accessor the predicate
/// reads, so the line cannot report as a declaration something the predicate
/// treated as absent. It is reached only on the refusal path, so the extra
/// read costs an accepted push nothing.
///
/// The `shape_is_index` the log and the `detail` report is
/// [`hort_domain::oci::is_index_shaped`] — the same call
/// [`hort_domain::oci::declared_media_type_contradicts_shape`] reached its
/// verdict with, and the same one the header cross-check above asks. A second
/// spelling of the pair here could report a shape the verdict was not reached
/// over, which is the failure that reached the client from the check above.
///
/// An absent or unrecognised declaration is not a contradiction and is not
/// refused here — see
/// [`hort_domain::oci::declared_media_type_contradicts_shape`] for the
/// specification reading behind that.
fn refuse_self_contradicting_media_type(
    name: &str,
    body_bytes: &[u8],
) -> Result<(), Box<Response>> {
    if !hort_domain::oci::declared_media_type_contradicts_shape(body_bytes) {
        return Ok(());
    }
    let shape_is_index = hort_domain::oci::is_index_shaped(body_bytes);
    let declared = hort_domain::oci::declared_media_type(body_bytes);
    tracing::warn!(
        name = %name,
        declared_media_type = %declared.as_deref().unwrap_or("<absent>"),
        shape_is_index,
        "OCI manifest PUT refused: the manifest's own mediaType contradicts its \
         structure; nothing minted"
    );
    Err(Box::new(
        OciError::ManifestInvalid {
            detail: Some(serde_json::json!({
                "reason": "the manifest's own mediaType contradicts the manifest shape",
                "shape_is_index": shape_is_index,
            })),
        }
        .into_response(),
    ))
}

/// `subject.digest` / `artifactType`, when present. `serde_json` returns
/// `Null` for a missing key path, which is coerced to `None`.
fn extract_subject_and_artifact_type(
    parsed_manifest: &serde_json::Value,
) -> (Option<String>, Option<String>) {
    let subject_digest_str = parsed_manifest
        .get("subject")
        .and_then(|s| s.get("digest"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let artifact_type_opt = parsed_manifest
        .get("artifactType")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (subject_digest_str, artifact_type_opt)
}

/// N-5: pre-validate `subject.digest` BEFORE the manifest ingest commits.
/// The previous flow re-parsed the digest just before the
/// ContentReferenceIndex insert at the tail of the handler — by then the
/// manifest artifact + group + ref had already been committed, so a
/// malformed `subject.digest` produced a 500 with the manifest left
/// half-attached. Validating up front keeps the failure on the same
/// pre-commit path as config/layer digest validation: 400 MANIFEST_INVALID,
/// no state change.
fn validate_subject_digest(
    subject_digest_str: Option<&str>,
) -> Result<Option<ContentHash>, Box<Response>> {
    let Some(raw) = subject_digest_str else {
        return Ok(None);
    };
    match parse_digest(raw) {
        DigestParse::Ok(h) => Ok(Some(h)),
        DigestParse::Unsupported => {
            // Neither `algorithm` nor `message` is included in the detail —
            // both are attacker-controlled manifest-JSON content (mirrors
            // `parse_blob_digest`'s contract); the raw value is already
            // logged inside `parse_digest`.
            Err(Box::new(
                OciError::ManifestInvalid {
                    detail: Some(serde_json::json!({
                        "reason": "subject digest uses unsupported algorithm",
                        "field": "subject.digest",
                    })),
                }
                .into_response(),
            ))
        }
        DigestParse::Invalid { .. } => Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "subject digest malformed",
                    "field": "subject.digest",
                })),
            }
            .into_response(),
        )),
    }
}

/// The manifest body's computed content hash, whether the reference is
/// digest- or tag-shaped, and (for a digest reference) the client's
/// declared hash once cross-checked against the computed one.
struct ManifestHashDecision {
    computed_hash: ContentHash,
    declared_hash: Option<ContentHash>,
    reference_is_digest: bool,
}

/// Pre-compute the SHA-256 of the manifest body. Doing this before calling
/// `ingest` means (a) `declared_sha256` can be set on both digest-ref AND
/// tag-ref PUTs so mismatches are caught consistently, (b) coords carry the
/// real hash up front (no placeholder rewrite), and (c) the response
/// headers (`Location`, `Docker-Content-Digest`) can be formatted before
/// `ingest` runs so their construction never participates in a
/// partial-failure rollback.
///
/// On a digest-ref PUT, the declared digest is compared against the
/// computed one — mismatch is 400 `MANIFEST_INVALID` BEFORE any state
/// change. On a tag-ref PUT the tag is validated against the OCI grammar
/// (INJ-4) before it becomes a stored ref, mirroring the digest branch's
/// malformed-digest rejection.
fn resolve_manifest_hash(
    body_bytes: &[u8],
    reference: &str,
) -> Result<ManifestHashDecision, Box<Response>> {
    let computed_hash = compute_sha256(body_bytes);
    let reference_is_digest = reference.contains(':');

    let declared_hash = if reference_is_digest {
        match parse_digest(reference) {
            DigestParse::Ok(h) => {
                if h != computed_hash {
                    return Err(Box::new(
                        OciError::ManifestInvalid {
                            detail: Some(serde_json::json!({
                                "reason": "declared digest does not match manifest content",
                                "declared": format!("sha256:{}", h.as_ref()),
                                "computed": format!("sha256:{}", computed_hash.as_ref()),
                            })),
                        }
                        .into_response(),
                    ));
                }
                Some(h)
            }
            DigestParse::Unsupported => {
                // Well-formed but non-sha256 algorithm. The OCI spec pins
                // `UNSUPPORTED` for a digest whose algorithm is recognised
                // but can't be processed. This is the ONE path where
                // UNSUPPORTED is correct (vs DIGEST_INVALID).
                return Err(Box::new(
                    OciError::Unsupported {
                        message: UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE.to_string(),
                    }
                    .into_response(),
                ));
            }
            DigestParse::Invalid { message } => {
                return Err(Box::new(
                    OciError::ManifestInvalid {
                        detail: Some(serde_json::json!({
                            "reason": "malformed digest reference",
                            "error": message,
                        })),
                    }
                    .into_response(),
                ));
            }
        }
    } else {
        if let Err(e) = super::tag::validate_oci_tag(reference) {
            return Err(Box::new(super::tag_invalid_response(e)));
        }
        // Declare the computed hash so the ingest path has a consistent
        // post-storage check. `IngestUseCase::ingest` treats
        // `declared_sha256 = Some(computed)` as a tautology here, but
        // asserting it closes a latent window where a concurrent mutation
        // between compute and commit would slip through.
        Some(computed_hash.clone())
    };

    Ok(ManifestHashDecision {
        computed_hash,
        declared_hash,
        reference_is_digest,
    })
}

/// Route a pushed cosign **signature** manifest (a *pure* Sigstore-bundle
/// referrer) to the narrow `ingest_signature_manifest` path instead of the
/// generic `ingest_verified` pipeline. Quarantine is an observation window
/// for time-deferred safety uncertainty; a Sigstore signature's validity is
/// deterministic and immediate, so quarantining / scanning /
/// provenance-verifying it is a category error.
///
/// The exemption is gated on the manifest's declared media types, which a
/// write-authed pusher fully controls — so it is deliberately AIRTIGHT: it
/// fires **only** when the manifest carries a `subject.digest` AND EVERY
/// layer is signature material — either a Sigstore v0.3 bundle
/// (`is_pure_sigstore_bundle`, keyless) OR a cosign `simplesigning` layer
/// (`is_pure_simplesigning`, the keyed `cosign sign --key` shape, ADR 0039
/// §8). A mixed manifest (a signature layer plus a runnable `tar+gzip`
/// layer) does NOT match → it stays on `ingest_verified` and IS scanned.
/// "Exempted" ⟺ "carries no runnable content" — the anti-scan-evasion guard.
///
/// Both predicates parse the manifest JSON; a parse error is not expected
/// since the body already parsed cleanly upstream. On the off chance one
/// errors, fail safe → generic path (`unwrap_or(false)`), so the generic
/// path scans/quarantines it — never a wrongful exemption.
///
/// A manifest that matches then has to clear
/// [`refuse_misdeclared_signature_layers`] before it is minted: declaring a
/// layer to be signature material is one thing, the bytes behind it being
/// that thing is another, and only the second earns the exemption.
fn is_pure_signature_manifest(
    subject_digest_parsed: &Option<ContentHash>,
    body_bytes: &[u8],
) -> bool {
    subject_digest_parsed.is_some()
        && (hort_domain::oci::is_pure_sigstore_bundle(body_bytes).unwrap_or(false)
            || hort_domain::oci::is_pure_simplesigning(body_bytes).unwrap_or(false))
}

/// Upper bound on the bytes read back from CAS for one signature-layer shape
/// check. A Sigstore v0.3 bundle is a few KB of JSON (the checked-in real
/// cosign fixture is 11 KB) and a `simplesigning` payload is a few hundred
/// bytes, so 1 MiB is three orders of magnitude past real signature material
/// — the same generosity [`MANIFEST_BODY_MAX_BYTES`] applies to the manifest
/// itself.
///
/// **The direction of the cap is what matters, not its value.** A layer over
/// the cap reads as unreadable, which this door accepts and logs — so
/// lowering the cap can only ever move a layer from *refused* to *accepted*,
/// never the reverse, which keeps the door the narrowing-only check it claims
/// to be. Raising it past the verify path's own 16 MiB CAS ceiling would buy
/// nothing either: beyond that ceiling every verifier reads a truncated
/// prefix, so there is no material up there any of them could use.
const MAX_SIGNATURE_LAYER_READ_BYTES: usize = 1024 * 1024;

/// **The door.** When a manifest declares EVERY layer to be signature
/// material hort recognises — the condition
/// [`is_pure_signature_manifest`] grants the scan/quarantine exemption on —
/// the blob behind each declared layer must actually parse as the shape it was
/// declared as. Unparseable ⇒ the push is refused, before the mint, with 400
/// `MANIFEST_INVALID` naming the offending layer digest.
///
/// This narrows the exemption; it never widens it. The "every layer must be
/// signature material" rule above is the anti-scan-evasion guard and is
/// untouched: a mixed manifest (a signature layer plus a runnable `tar+gzip`
/// layer) still fails `is_pure_*`, still never reaches this function, and
/// still takes the generic scanned path.
///
/// # Shape, never validity
///
/// Whether a signature is *valid* needs the trust root and the subject's
/// bytes and stays in the verifiers (`hort-adapters-provenance-*`, which this
/// crate must not depend on — ADR 0008). The door answers one question: is
/// this the kind of thing it claims to be? A door that started verifying
/// would be both wrong — a signature can be well-formed and untrusted, which
/// is a verdict for the verify path to record against the subject — and a
/// denial-of-service surface on the write path.
///
/// # It is not total, and must not pretend to be
///
/// Two gaps, both deliberate, both covered by the complementary rule that
/// unreadable material contributes nothing to a verdict (ADR 0039 D4):
///
/// - **Unreadable bytes are accepted.** The resolution ahead of this call
///   establishes a same-repo, non-terminal **row** per referenced blob; a row
///   can exist while CAS does not hold the object, and a read can fail for
///   reasons that are nothing to do with the push. Refusing there would turn
///   a storage fault into a client error the client cannot act on, so the
///   read failure is logged and the push proceeds.
/// - **Referrers hort lands itself from an upstream proxy never come through
///   here.** The pull-through path mints them without a client PUT, so this
///   door has no say over them at all.
///
/// # Forward compatibility
///
/// An **unrecognised** layer media type fails both purity predicates, so such
/// a manifest is not a signature manifest at all and takes the generic ingest
/// path — scanned and quarantined like any other content. A future bundle
/// version carrying a new media type is therefore **not** refused here; it
/// simply is not treated as a signature, and an artifact relying on it holds
/// as unsigned. Only *recognised media type declared* **and** *bytes
/// unparseable as that shape* is refused.
async fn refuse_misdeclared_signature_layers(
    ctx: &AppContext,
    body_bytes: &[u8],
    manifest_digest: &ContentHash,
) -> Result<(), Box<Response>> {
    let layers = match hort_domain::oci::declared_signature_layers(body_bytes) {
        Ok(l) => l,
        Err(e) => {
            // Unreachable in practice: the body parsed as JSON upstream and
            // both purity predicates parsed it again to get here. Fail safe
            // the same way they do — no refusal out of a parse this code
            // could not perform.
            tracing::warn!(
                manifest_digest = %manifest_digest,
                error = %e,
                "signature-layer enumeration failed on a manifest the purity predicates \
                 accepted; the shape check is skipped for this push"
            );
            return Ok(());
        }
    };

    for layer in layers {
        // The echoed digest is rebuilt from the PARSED hash, never from the
        // manifest's raw string: `ContentHash` is 64 lowercase hex, so this
        // is byte-identical to what a client sent for any digest that got
        // this far, while carrying none of the client's bytes into the
        // response (the never-echo contract `parse_blob_digest` states).
        let layer_digest = format!("sha256:{}", layer.hash);
        let bytes = match ctx
            .artifact_use_case
            .read_content_for_projection(&layer.hash, MAX_SIGNATURE_LAYER_READ_BYTES)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    manifest_digest = %manifest_digest,
                    layer_digest = %layer_digest,
                    media_type = layer.carriage.media_type(),
                    error = %e,
                    "declared signature layer could not be read at push time; the push is \
                     accepted and the shape is not asserted — material a verifier cannot \
                     read contributes nothing to a verdict either"
                );
                continue;
            }
        };
        if !layer.carriage.accepts(&bytes) {
            tracing::warn!(
                manifest_digest = %manifest_digest,
                layer_digest = %layer_digest,
                media_type = layer.carriage.media_type(),
                "declared signature layer is not the shape its media type declares; \
                 refusing the push"
            );
            return Err(Box::new(
                OciError::ManifestInvalid {
                    detail: Some(serde_json::json!({
                        "reason": "layer is not well-formed as the signature media type it declares",
                        "layer_digest": layer_digest,
                        "media_type": layer.carriage.media_type(),
                    })),
                }
                .into_response(),
            ));
        }
    }

    Ok(())
}

/// Ingest the manifest bytes. A `Conflict` here is the declared-hash
/// mismatch. The wire mapping (Conflict -> ManifestInvalid) is preserved.
/// The signature path surfaces the same `Conflict` shape on a
/// put-vs-declared mismatch.
///
/// `claimed_edges` are the content-reference edges the manifest claims on
/// bytes it does not own: its `subject.digest`, and — when every declared
/// reference resolved in this repository — its `oci_config` / `oci_layer` /
/// `oci_index_member` membership edges. They are handed to the ingest
/// rather than written after it so they commit in the manifest artifact's
/// own transaction: a `content_references` row is what keeps the target's
/// bytes out of the storage GC, and an edge written afterwards is a window
/// in which the referrer is live and its target collectable. Both ingest
/// arms take them, so a pure-signature referrer is covered exactly like any
/// other manifest.
///
/// `is_pure_signature` is [`is_pure_signature_manifest`]'s answer, taken as a
/// parameter rather than re-derived here: the same decision selects the ingest
/// arm AND gates [`refuse_misdeclared_signature_layers`] ahead of the mint,
/// and two independently-computed copies of it could disagree — a manifest
/// whose layers were never shape-checked taking the exempt arm is exactly the
/// state the door exists to prevent.
#[allow(clippy::too_many_arguments)]
async fn run_manifest_ingest(
    ctx: &AppContext,
    repo: &Repository,
    name: &str,
    actor: &ApiActor,
    media_type: &str,
    subject_digest_str: Option<String>,
    subject_digest_parsed: &Option<ContentHash>,
    is_pure_signature: bool,
    claimed_edges: &[ContentReferenceClaim],
    hashes: &ManifestHashDecision,
    body_bytes: &[u8],
) -> Result<IngestOutcome, Box<Response>> {
    // Build the ingest request + stream. The body is an in-memory `Vec<u8>`
    // by the time we're here (the 1 MiB cap keeps this cheap); wrap in a
    // `Cursor` to get an `AsyncRead`.
    let manifest_coords = oci_manifest_coords(name, &hashes.computed_hash, &repo.format);
    let payload_metadata = serde_json::json!({
        // The DOCUMENT's media type, derived from the bytes being ingested —
        // not `media_type`, which is this request's `Content-Type` header.
        // This field is what `super::manifests::resolve_media_type` serves
        // back and negotiates `Accept` against, so storing the header meant a
        // vendor-mislabelled push was re-declared under hort's own name. The
        // header still rides the request as `content_type` below, which keeps
        // the transport record of what the client sent.
        "oci_media_type": hort_domain::oci::stored_manifest_media_type(body_bytes),
        "oci_subject_digest": subject_digest_str,
    });
    // Manifest write: digest from request body (when reference is a
    // digest) or computed from bytes. Either way ProtocolNative is correct
    // because OCI's protocol embeds the digest in the request itself (ADR
    // 0006).
    let upstream_digest = hashes
        .declared_hash
        .clone()
        .unwrap_or_else(|| hashes.computed_hash.clone());
    let stream: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
        Box::new(std::io::Cursor::new(body_bytes.to_vec()));

    let ingest_result = if is_pure_signature {
        ctx.ingest_use_case
            .ingest_signature_manifest(
                repo.id,
                manifest_coords,
                media_type.to_string(),
                actor.clone(),
                payload_metadata,
                upstream_digest,
                // S3 (design §2 S3): the subject image's content hash, so
                // the ingest use case can resolve the subject artifact and
                // enqueue a best-effort provenance-verify for it — clearing
                // a held image within seconds of `cosign sign`. Always
                // `Some` here (an `is_pure_signature` manifest carries a
                // `subject.digest`, gated at `is_pure_signature` above).
                subject_digest_parsed.clone(),
                claimed_edges,
                stream,
                // Same handler instance the sibling arm passes to
                // `ingest_verified`: the narrow signature path writes
                // `payload_metadata` too, so it resolves its cap from the
                // same source of truth for this request's format.
                &OciFormatHandler,
            )
            .await
    } else {
        let ingest_req = VerifiedIngestRequest::ProtocolNative {
            repository_id: repo.id,
            coords: manifest_coords,
            content_type: media_type.to_string(),
            actor: actor.clone(),
            payload_metadata,
            upstream_digest,
            upstream_published_at: None,
            // Manifest write is OCI-direct (`PUT /v2/<name>/manifests/<reference>`):
            // no serving `RepositoryUpstreamMapping`, opt-in cannot apply (ADR 0007).
            trust_upstream_publish_time: false,
        };
        ctx.ingest_use_case
            .ingest_verified(ingest_req, claimed_edges, stream, &OciFormatHandler)
            .await
    };

    match ingest_result {
        Ok(o) => Ok(o),
        Err(AppError::Domain(DomainError::Conflict(_))) => Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "manifest ingest rejected declared digest",
                })),
            }
            .into_response(),
        )),
        Err(err) => {
            if let Some(busy) = manifest_write_contention(&err, "manifest_ingest") {
                return Err(Box::new(busy.into_response()));
            }
            tracing::error!(error = %err, "OCI manifest ingest failed");
            Err(Box::new(OciError::Internal.into_response()))
        }
    }
}

/// Parse the referenced blobs / children by media-type shape.
///
/// - Image index / manifest list: `manifests[*].digest` child **manifest**
///   references (no `config`, no `layers`). An over-cap index is
///   `MANIFEST_INVALID`, mirroring the single-image reference-count
///   rejection.
/// - Single-image manifest: the unchanged `config` + `layers[]` parse.
///
/// A single-image parse failure lands as `MANIFEST_INVALID`. The index path
/// picks its own code: an index child whose digest matches the descriptor
/// grammar but names an algorithm hort cannot address is a valid index this
/// registry cannot store, so it answers `UNSUPPORTED` rather than
/// `MANIFEST_INVALID` — see [`parse_index_children_for_admission`]. That is
/// why this function forwards the index branch's error instead of wrapping
/// every failure in one envelope: wrapping is how the two answers used to
/// collapse into one.
/// `media_type_is_index` was computed up front (declared-vs-shape
/// cross-check); reused here to dispatch the blob/child parse.
///
/// **Runs before the mint**, which is why the diagnostic names the body's
/// computed digest rather than an artifact id: the manifest this body
/// describes does not exist yet, and a body this parse rejects never
/// becomes an artifact at all. That is a change from the ordering this
/// handler used to have — the parse ran after the ingest and a structurally
/// invalid manifest stayed committed — and it is the price of having the
/// membership claims in hand before the transaction that must carry them.
/// The client sees the same 400 `MANIFEST_INVALID` either way; what it no
/// longer leaves behind is an artifact row for a body hort refused.
fn parse_referenced_blobs(
    media_type_is_index: bool,
    body_bytes: &[u8],
    parsed_manifest: &serde_json::Value,
    manifest_digest: &ContentHash,
) -> Result<Vec<ReferencedBlob>, Box<Response>> {
    let result = if media_type_is_index {
        parse_index_children_for_admission(body_bytes)
    } else {
        parse_manifest_blobs(parsed_manifest, body_bytes).map_err(|detail| {
            OciError::ManifestInvalid {
                detail: Some(detail),
            }
        })
    };
    result.map_err(|err| {
        tracing::warn!(
            manifest_digest = %manifest_digest,
            "manifest parse failed pre-ingest; nothing minted"
        );
        Box::new(err.into_response())
    })
}

/// The outcome of resolving a manifest's declared references against the
/// repository, as it stands **before** the manifest is minted.
///
/// Three outcomes, because the mint happens between them, the claim set
/// depends on which one it is, and the two ways a reference fails to
/// resolve are different facts that owe the publisher different answers.
///
/// [`Self::Complete`] means every declared reference resolved to a
/// deliverable artifact in this repository, so the membership edges are
/// safe to claim: no claim can name bytes the repository does not hold.
///
/// [`Self::Absent`] carries the raw `sha256:<hex>` strings for the 400
/// `MANIFEST_BLOB_UNKNOWN` the caller answers **after** the mint — the
/// manifest still commits (unchanged contract: the client's
/// retry-after-pushing-the-blobs path is idempotent) and simply carries no
/// membership claims, which is exactly what the post-ingest insert loop
/// this replaced also left behind on that path.
///
/// [`Self::Terminal`] carries the one constituent whose verdict withholds
/// this push, for the refusal that names it. It is a separate variant and
/// not a second string in `Absent`'s list because the cause is the whole
/// of what the publisher needs — see
/// [`resolve_and_check_referenced_blobs`] for why the two answers differ.
enum ResolvedReferences {
    /// Boxed because an `Option<Artifact>` dwarfs the other two variants'
    /// payloads and `clippy::large_enum_variant` is right to object: a
    /// refused PUT should not carry an artifact-sized hole. Same reflex
    /// as this module's `Box<Response>` returns.
    Complete(Box<ResolvedReferenceSet>),
    Absent(Vec<String>),
    Terminal(TerminalReference),
}

impl ResolvedReferences {
    /// Whether every declared reference resolved to deliverable content.
    ///
    /// The two consumers — the membership claim set and the
    /// signature-layer door — both need exactly this bit, and asking for
    /// it here rather than with a `matches!` at each of them is what
    /// keeps the question wildcard-free: a fourth outcome is a compile
    /// error in this one match instead of silently taking the `false`
    /// branch at two call sites that never mentioned it.
    fn is_complete(&self) -> bool {
        match self {
            Self::Complete(_) => true,
            Self::Absent(_) | Self::Terminal(_) => false,
        }
    }
}

/// The one terminal constituent a refused manifest PUT answers about:
/// which bytes, and which verdict stands against them.
struct TerminalReference {
    /// The reference as the manifest declared it (`sha256:<hex>`), so the
    /// refusal names the digest the publisher can match against its own
    /// document.
    digest: String,
    verdict: TerminalVerdict,
}

/// Which terminal verdict a constituent carries — the two
/// [`QuarantineStatus::is_terminal`](hort_domain::entities::artifact::QuarantineStatus::is_terminal)
/// states, each with the data its own refusal envelope needs.
enum TerminalVerdict {
    /// `QuarantineStatus::Rejected`: a verdict was reached against those
    /// bytes. `axis` is `RejectionReason::wire_kind()`, hydrated onto the
    /// row by `ArtifactUseCase` during the resolution load, and `None` for
    /// the illegal state ADR 0039 D6 names (a `Rejected` projection with
    /// no `ArtifactRejected` behind it).
    Rejected { axis: Option<&'static str> },
    /// `QuarantineStatus::ScanIndeterminate`: no verdict was reached, and
    /// the fail-closed posture withholds until one is (ADR 0007).
    ScanIndeterminate,
}

impl TerminalVerdict {
    /// Which of two terminal constituents a manifest naming both answers
    /// about: the higher number wins.
    ///
    /// Same principle as terminal-over-absent one tier in. The refusal
    /// names the constituent the publisher has least power over, because
    /// naming a weaker one first walks them into a second refusal: an
    /// indeterminate hold can clear on a rescan that reaches a verdict, so
    /// a push blocked on it can succeed on a later attempt, while one
    /// blocked on a rejection cannot succeed until someone replaces the
    /// content or waives the verdict.
    ///
    /// Wildcard-free, so a third terminal state has to state its own
    /// place in this order rather than inherit `ScanIndeterminate`'s.
    fn refusal_precedence(&self) -> u8 {
        match self {
            Self::Rejected { .. } => 1,
            Self::ScanIndeterminate => 0,
        }
    }
}

impl TerminalReference {
    /// The refusal this constituent owes the publisher.
    ///
    /// Both arms reuse the envelope the **read** routes answer with for
    /// the same fact — a `Rejected` artifact's `403 DENIED` and an
    /// indeterminate one's `503 UNAVAILABLE` — so one fact has one answer
    /// whichever route asks it, and a client meets no shape it does not
    /// already know. No new error variant and no new OCI error code.
    ///
    /// **`Retry-After`: deliberately absent on the 503, and that is the
    /// decision this site owns.** A `503` invites a harder retry than the
    /// `400` this refusal used to be, so the header had to be chosen
    /// rather than inherited. There is no real quantity to put in it: an
    /// indeterminate hold has no self-resolving deadline — its exits are a
    /// curator's waive and a rescan that reaches a verdict, never the
    /// passage of time (ADR 0007, "a reached verdict supersedes an absent
    /// one") — so any number would tell a well-behaved client to come back
    /// forever on a schedule hort invented. `OciError::ScanIndeterminate`
    /// carries no `retry_after_seconds` for exactly that reason and
    /// `IntoResponse` emits no header for it; the status still says "not
    /// yet", which is the half of the answer that *is* true, and the
    /// envelope's code and message say the rest.
    ///
    /// **What the body discloses, and nothing more.** The `Rejected` arm
    /// names the **constituent** blob digest as `subject`, plus the axis.
    /// The subject is deliberately NOT the reference the client pushed:
    /// that document is fine, and naming it would state the refusal is
    /// about the wrong thing. No
    /// policy, no `curator_id`, no `rule_id`, no findings and no CVE
    /// identifiers; `OciError::ArtifactRejected`'s doc is the full list
    /// and this constituent-shaped subject does not widen it. The axis is
    /// omitted entirely when unknown rather than sent as a token, because
    /// a token would dress an inconsistency up as a verdict.
    ///
    /// The indeterminate arm names nothing: its envelope is the unit one
    /// the read route sends, and a hold's subject stays opaque there too.
    /// Which constituent it was reaches the operator through the
    /// resolution log line, and the publisher's next move does not depend
    /// on knowing — it is "wait for the verdict, or ask the operator" for
    /// every constituent in that state.
    fn into_refusal(self) -> Response {
        match self.verdict {
            TerminalVerdict::Rejected { axis } => OciError::ArtifactRejected {
                subject: self.digest,
                axis,
            }
            .into_response(),
            TerminalVerdict::ScanIndeterminate => OciError::ScanIndeterminate.into_response(),
        }
    }
}

/// The artifacts behind a [`ResolvedReferences::Complete`] resolution: the
/// config blob (single-image manifests only — an index has none) and the
/// layer blobs, in manifest order, as `attach_group_members` consumes them.
/// An index's children are resolved for existence only and so appear in
/// neither field.
struct ResolvedReferenceSet {
    config_artifact: Option<Artifact>,
    layer_artifacts: Vec<Artifact>,
}

/// Resolve each referenced blob / child manifest, and classify what the
/// repository has to say about each one.
///
/// Cross-repo isolation: a hash that exists in a foreign repo counts as
/// **absent** — the blob must live in the same repo as the manifest (mount
/// it across explicitly via
/// `POST /v2/.../blobs/uploads/?mount=...&from=...`). A hash whose
/// same-repo row carries a terminal verdict is neither resolved nor
/// absent: it is the [`ResolvedReferences::Terminal`] outcome — see
/// [`resolve_referenced_blobs`]. For an index the children are resolved
/// for **existence only** — an absent child is `MANIFEST_BLOB_UNKNOWN`,
/// exactly like an absent layer (clients push the platform manifests
/// before the index). A single-image manifest has a resolved `config`; an
/// index carries none — the config is required only on the single-image
/// path.
///
/// `Err` is reserved for the two failures that must abort before anything
/// is minted: an infrastructure error from the lookup, and the defensive
/// no-config assertion. An unresolved reference is not an error here — it
/// is one of the two refusal outcomes, answered after the mint so the
/// committed-manifest contract is preserved.
///
/// For an **index** this additionally asks the transitive question, over
/// the body in hand: see [`refuse_undeliverable_closure`]. The direct
/// refusals above run first, so a document naming a directly-terminal or
/// directly-absent constituent keeps the answer it already had and the
/// closure walk only speaks about what sits deeper.
///
/// The catalog reads here are pure — no mint, no write — which is what
/// makes the whole check runnable ahead of the mint. It used to take the
/// minted manifest's id and used it only as a log field; the pre-mint
/// diagnostics name the body's computed digest instead.
async fn resolve_and_check_referenced_blobs(
    ctx: &AppContext,
    repo_id: Uuid,
    name: &str,
    referenced: &[ReferencedBlob],
    media_type_is_index: bool,
    manifest_digest: &ContentHash,
    body_bytes: &[u8],
) -> Result<ResolvedReferences, Box<Response>> {
    let resolution = resolve_referenced_blobs(ctx, repo_id, name, referenced, manifest_digest)
        .await
        .inspect_err(|_| {
            tracing::error!("infrastructure error during blob resolution");
        })?;

    // One fact, one answer, whichever route asks it — so WHY a reference
    // did not resolve decides what the publisher is told, and the two
    // causes are not the same fact:
    //
    // - **A row in a terminal state.** Those bytes are *known*: hort
    //   holds them and has decided about them. Re-pushing them
    //   deduplicates onto the existing row and leaves its status
    //   untouched, so no retry can change the answer — leaving the state
    //   needs a deliberate act on that blob (a curator's waiver, an admin
    //   override, a re-scan that reaches a verdict) or different content.
    //   Calling that an unknown blob names a cause that does not apply
    //   and sends the publisher to push bytes hort already has, which is
    //   a loop with no exit in it. So this answers the refusal the READ
    //   routes give for the same row — `403` for a rejected constituent,
    //   `503` for a held one — and the publisher's next move is to take
    //   it up with the operator or wait for the verdict.
    // - **No row for the digest.** Nothing has been decided, because hort
    //   has never seen those bytes; the push is simply out of order (a
    //   client pushing a manifest before its layers, or an index before
    //   its platform children). Here `MANIFEST_BLOB_UNKNOWN` is exactly
    //   true, `detail.blobs` names what to send, and the retry does
    //   reconcile — which is why this tier keeps both its answer and its
    //   idempotent retry-after-push path.
    //
    // **A document naming both answers the terminal one.** The publisher
    // can fix an absent reference by pushing it and cannot fix a terminal
    // one, so naming the absent one first would walk them through a push
    // into a second refusal.
    //
    // Either way the group is NOT created and the mint carries no
    // membership claims — an edge must never name a blob the repository
    // cannot deliver.
    if let Some(terminal) = resolution.terminal {
        // Bound rather than written inline in the field set below. A
        // value expression inside the macro does not report as covered
        // even when a test asserts the field it produced: measured, with
        // `the_refusal_names_the_document_the_constituent_and_its_status_in_the_log`
        // reading this very count out of the emitted line while the
        // inline form showed as an uncovered line.
        let also_absent = resolution.absent.len();
        tracing::info!(
            manifest_digest = %manifest_digest,
            constituent = %terminal.digest,
            also_absent,
            "manifest references a constituent carrying a terminal verdict; refusing the push \
             with that constituent's own refusal (no retry changes this answer), and withholding \
             group attachment and membership claims"
        );
        return Ok(ResolvedReferences::Terminal(terminal));
    }

    if !resolution.absent.is_empty() {
        tracing::info!(
            manifest_digest = %manifest_digest,
            absent = ?resolution.absent,
            "manifest referenced blobs this repository does not hold; group attachment and \
             membership claims withheld (the client's push-then-retry path reconciles)"
        );
        return Ok(ResolvedReferences::Absent(resolution.absent));
    }

    if !media_type_is_index && resolution.config.is_none() {
        // Defensive: reachable only if `parse_manifest_blobs` accepted a
        // single-image manifest with no config AND this resolution found
        // every reference deliverable. The current parser rejects missing
        // config, so this branch is an assertion.
        tracing::error!(
            manifest_digest = %manifest_digest,
            "resolve_referenced_blobs returned None config with every reference resolved"
        );
        return Err(Box::new(OciError::Internal.into_response()));
    }

    if media_type_is_index {
        if let Some(terminal) =
            refuse_undeliverable_closure(ctx, repo_id, manifest_digest, body_bytes).await?
        {
            return Ok(ResolvedReferences::Terminal(terminal));
        }
    }

    Ok(ResolvedReferences::Complete(Box::new(
        ResolvedReferenceSet {
            config_artifact: resolution.config,
            layer_artifacts: resolution.layers,
        },
    )))
}

/// The transitive half of admission: **is everything this index binds, at
/// every depth, still deliverable?**
///
/// Admission and delivery must answer the same question about the same
/// closure. Checking only the direct children takes a cut the read path's
/// own resolver rejects in writing — an index over a child whose *layers*
/// are terminal would be admitted here, answer `201`, and then be refused
/// at every read, which is a push reporting success for an image this
/// registry can never serve (ADR 0062). So the question is asked of
/// `ManifestDeliverabilityUseCase` — the **same** walk the read path
/// takes, not a second traversal beside it. Two traversals that can
/// disagree is the defect one level up, and this inherits every bound the
/// read path has by inheriting its implementation: the depth cap
/// (`MAX_CHILD_INGEST_DEPTH`, counted from this document exactly as the
/// read path counts it from the stored one), the expansion budget, the
/// per-read CAS ceiling, and the single catalog call over the whole
/// closure.
///
/// Fed the **body in hand** rather than a CAS read, because the document
/// is not stored yet: `resolve_pending` is that entry point, and it is
/// what makes this runnable ahead of the mint.
///
/// # Only an index, and what that costs
///
/// A single-image manifest's constituents are blobs, and a blob binds
/// nothing — its closure is empty, so the transitive question has no
/// content beyond the direct one the resolution above already answered.
/// Running the walk for it would buy a second catalog round trip per push
/// and no additional refusal, so single-image pushes are byte-for-byte
/// unchanged. An index pays one CAS read per child plus one catalog call;
/// a real multi-arch index is a handful of children, and the alternative
/// is a success response for a broken image.
///
/// # Only on an otherwise-complete resolution
///
/// A direct constituent that is terminal or absent has already decided
/// the answer above, and that answer stays what it was: the direct
/// terminal refusal names the constituent in its own envelope, and an
/// absent one is `MANIFEST_BLOB_UNKNOWN` with the digests to send. The
/// walk also cannot speak for a document whose children are not all
/// resolvable — a child with no row has no bytes to read constituents
/// from — and the publisher's next move reruns this check with the full
/// closure. So the caller gates on the direct outcome and this runs only
/// where there is a transitive question left to ask.
///
/// # What the refusal is
///
/// A [`TerminalReference`], the same shape a *direct* terminal
/// constituent produces, so it rides the same envelope
/// ([`TerminalReference::into_refusal`]) and the same refusal point. One
/// fact has one answer whichever depth it was found at — and that answer
/// is the read path's answer for the same constituent, which is the whole
/// point. The digest it names is the constituent's own CAS hash, never
/// the document the client pushed: that document is fine.
///
/// `Err` is the fail-closed answer for a closure that could not be
/// resolved — unparseable bytes, a budget exceeded. Not knowing what a
/// document binds is not the same as knowing it is safe (ADR 0007), and
/// the read path refuses that case too.
async fn refuse_undeliverable_closure(
    ctx: &AppContext,
    repo_id: Uuid,
    manifest_digest: &ContentHash,
    body_bytes: &[u8],
) -> Result<Option<TerminalReference>, Box<Response>> {
    let resolved = ctx
        .manifest_deliverability_use_case
        .resolve_pending(repo_id, manifest_digest, body_bytes.to_vec())
        .await;
    match resolved {
        Ok(ManifestDeliverability::Deliverable) => Ok(None),
        Ok(ManifestDeliverability::TerminalConstituent(constituent)) => {
            // The decision itself is logged where it is made, naming the
            // repository, the document and the constituent's verdict.
            // This line adds the one fact that one cannot carry: the
            // refusal is happening on a push rather than on a read, so an
            // operator reading a refused `201` can tell the two apart.
            tracing::info!(
                manifest_digest = %manifest_digest,
                constituent = %constituent.content_hash,
                constituent_status = %constituent.status,
                "image index binds a constituent carrying a terminal verdict below its direct \
                 children; refusing the push with the refusal every read of this index would \
                 give it"
            );
            Ok(Some(TerminalReference {
                digest: format!("sha256:{}", constituent.content_hash.as_ref()),
                // The same status -> envelope mapping a *direct* terminal
                // constituent takes, so the refusal is neither
                // route-dependent nor depth-dependent.
                verdict: terminal_verdict_for(ctx, repo_id, &constituent, manifest_digest).await?,
            }))
        }
        Err(e) => {
            tracing::error!(
                manifest_digest = %manifest_digest,
                error = %e,
                "image index admission: constituent deliverability could not be resolved, so \
                 what the index binds is unknown; refusing the push"
            );
            Err(Box::new(OciError::Internal.into_response()))
        }
    }
}

/// Identifiers shared by the post-ingest writes left in the manifest-PUT
/// pipeline — the group attach and the tag-ref set — bundled to avoid
/// repeating the same argument list across both stages.
///
/// The content-reference inserts used to be in that list and are no longer:
/// every edge now rides the ingest transition as a
/// [`ContentReferenceClaim`], which is why nothing here carries a media
/// type any more (the claim metadata is built before the mint).
struct ManifestPostIngest<'a> {
    repo_id: Uuid,
    repo_key: &'a str,
    manifest_artifact: &'a Artifact,
    manifest_digest: &'a ContentHash,
    manifest_event_id: Uuid,
    correlation_id: Uuid,
    actor_any: Actor,
    group_coords: ArtifactCoords,
}

/// Attach members to the group. Order: manifest (primary) first, then
/// (single-image only) config, then every layer. An index attaches only
/// the primary `manifest` member — it has no config/layers and its child
/// manifests are NOT group members (the index→child linkage is a
/// content-reference edge, Item 3). The shared `correlation_id` +
/// `causation_id = Some(manifest_event_id)` is the load-bearing audit
/// contract — the causation-integrity test reads the recorded batches and
/// asserts this on every member event.
///
/// ADR 0060 contract (`hort_app::append_conflict`): a same-member replay
/// (same artifact_id + same role re-add) is an idempotent non-error — the
/// adapter's `ON CONFLICT DO NOTHING` absorbs it on the first attempt, or
/// `add_member`'s own retry cycle absorbs it after a conflict. A
/// different-member (or different-role) append that loses a real version
/// race is retried inside `add_member`, bounded; exhaustion surfaces
/// `DomainError::Contended`, mapped to 503 + `Retry-After` below — never
/// swallowed, never a bare 500. Any OTHER error reaching this site is a
/// genuine infrastructure failure and stays a logged 500.
async fn attach_group_members(
    ctx: &AppContext,
    m: &ManifestPostIngest<'_>,
    config_artifact: &Option<Artifact>,
    layer_artifacts: &[Artifact],
) -> Result<(), Box<Response>> {
    if let Err(e) = ctx
        .artifact_group_use_case
        .add_member(
            m.repo_id,
            m.group_coords.clone(),
            "manifest".into(),
            m.manifest_artifact.id,
            /* is_primary = */ true,
            m.actor_any.clone(),
            m.correlation_id,
            Some(m.manifest_event_id),
            Some(m.repo_key),
            "oci",
        )
        .await
    {
        if let Some(busy) = manifest_write_contention(&e, "group_attach_manifest") {
            return Err(Box::new(busy.into_response()));
        }
        tracing::error!(
            manifest_artifact_id = %m.manifest_artifact.id,
            manifest_digest = %m.manifest_digest,
            repo_key = %m.repo_key,
            stage = "group_attach_manifest",
            error = ?e,
            "manifest group-attach failed; not idempotent-shaped (see commit_member_added \
             contract) — this is a genuine error"
        );
        return Err(Box::new(OciError::Internal.into_response()));
    }

    if let Some(config_artifact) = config_artifact {
        if let Err(e) = ctx
            .artifact_group_use_case
            .add_member(
                m.repo_id,
                m.group_coords.clone(),
                "config".into(),
                config_artifact.id,
                /* is_primary = */ false,
                m.actor_any.clone(),
                m.correlation_id,
                Some(m.manifest_event_id),
                Some(m.repo_key),
                "oci",
            )
            .await
        {
            if let Some(busy) = manifest_write_contention(&e, "group_attach_config") {
                return Err(Box::new(busy.into_response()));
            }
            tracing::error!(
                manifest_artifact_id = %m.manifest_artifact.id,
                manifest_digest = %m.manifest_digest,
                config_digest = %config_artifact.sha256_checksum,
                repo_key = %m.repo_key,
                stage = "group_attach_config",
                error = ?e,
                "config group-attach failed; not idempotent-shaped (see commit_member_added \
                 contract) — this is a genuine error"
            );
            return Err(Box::new(OciError::Internal.into_response()));
        }
    }

    for layer in layer_artifacts {
        if let Err(e) = ctx
            .artifact_group_use_case
            .add_member(
                m.repo_id,
                m.group_coords.clone(),
                "layer".into(),
                layer.id,
                /* is_primary = */ false,
                m.actor_any.clone(),
                m.correlation_id,
                Some(m.manifest_event_id),
                Some(m.repo_key),
                "oci",
            )
            .await
        {
            if let Some(busy) = manifest_write_contention(&e, "group_attach_layer") {
                return Err(Box::new(busy.into_response()));
            }
            tracing::error!(
                manifest_artifact_id = %m.manifest_artifact.id,
                manifest_digest = %m.manifest_digest,
                layer_id = %layer.id,
                layer_digest = %layer.sha256_checksum,
                repo_key = %m.repo_key,
                stage = "group_attach_layer",
                error = ?e,
                "layer group-attach failed; not idempotent-shaped (see commit_member_added \
                 contract) — this is a genuine error"
            );
            return Err(Box::new(OciError::Internal.into_response()));
        }
    }

    Ok(())
}

/// Tag-ref PUT: set the ref. Digest-ref PUT: skip — the digest is
/// self-naming; creating a ref would be redundant.
///
/// ADR 0060 contract: `RefUseCase::set` short-circuits to `Ok` when the
/// target is unchanged, retries `RefCommitOutcome::RefAlreadyExists`
/// internally (never surfaced as `Err`), and now also retries a losing
/// append `Conflict` against the refreshed ref state, bounded; exhaustion
/// surfaces `DomainError::Contended`, mapped to 503 + `Retry-After` below.
/// Any OTHER error reaching here is a genuine infrastructure failure, not
/// an idempotency case to collapse.
async fn set_tag_ref(
    ctx: &AppContext,
    m: &ManifestPostIngest<'_>,
    name: &str,
    reference: &str,
    actor: &ApiActor,
) -> Result<(), Box<Response>> {
    if let Err(e) = ctx
        .ref_use_case
        .set(
            m.repo_id,
            /* namespace */ name,
            /* ref_name */ reference,
            RefTarget::ContentHash(m.manifest_digest.clone()),
            actor.clone(),
            Some(m.repo_key),
        )
        .await
    {
        if let Some(busy) = manifest_write_contention(&e, "ref_set") {
            return Err(Box::new(busy.into_response()));
        }
        tracing::error!(
            manifest_artifact_id = %m.manifest_artifact.id,
            manifest_digest = %m.manifest_digest,
            repo_key = %m.repo_key,
            reference = %reference,
            stage = "ref_set",
            error = ?e,
            "ref set failed; not idempotent-shaped (see RefUseCase::set contract) — \
             this is a genuine error"
        );
        return Err(Box::new(OciError::Internal.into_response()));
    }
    Ok(())
}

/// The content-reference claim the manifest carries when it declares a
/// `subject.digest`: `kind = "oci_subject"`, target the subject image's
/// content hash. `None` when the manifest had no `subject` field at all;
/// the digest itself was validated up front by `validate_subject_digest`.
///
/// **A claim, not a row.** The claim rides the manifest's own ingest
/// transition (see [`run_manifest_ingest`]), so the referrer and the row
/// that keeps its subject's bytes alive commit together or not at all. It
/// used to be a separate index write issued after the ingest had returned,
/// which is a window in which the manifest is live, servable through the
/// Referrers API, and its subject has one fewer claim against the storage
/// GC — the GC deletes a CAS blob exactly when no `content_references` row
/// targets its hash. Nothing repairs that afterwards: the refcount-reconcile
/// sweep derives `primary_content` and `metadata_blob` from the artifact row
/// and mints no tree edge, because no artifact row records one. The subject
/// is another artifact's content, so the failure mode is somebody else's
/// bytes going away.
///
/// A same-digest retry reconciles missing claims but preserves metadata on an
/// existing edge. The key `(repository_id, source_artifact_id,
/// target_content_hash, kind)` excludes the OCI name, and so does the
/// projection: the name is on the source artifact's identity path, which is
/// where the referrers read takes it from.
///
/// Keep the descriptor's declared inputs beside the edge, not an effective
/// `artifactType` verdict. A referrers request is client-waited and reads every
/// surviving edge without a row cap; re-reading each payload from CAS would
/// put unbounded I/O on that path (ADR 0066). Scan-time SBOM extraction can
/// read CAS because nobody waits for it (ADR 0056). The read path interprets
/// these inputs when needed, as evidence and policy stay separate in ADR 0041.
///
/// **Every key here is a cache of something derivable from the bytes, and
/// `projection_version` is what says so.** `config_media_type` and
/// `annotations` are derivable from the manifest document, so CAS stays their
/// source of truth, and the marker declares that their absence is known: an
/// index has no config descriptor, or the object has no annotations. Without
/// it, absence is a cache miss and the reader must read through to the
/// payload. `media_type` is derivable too — see below — and is written on
/// every row this path records, so the read side's single-image default for a
/// missing one only ever covers a row whose projection predates that key.
///
/// **The OCI name is deliberately NOT among them.** It is not derivable from
/// any payload, so a copy here would be a second source of truth for one
/// fact — and the first is the source artifact's own identity path
/// (`manifests/<name>/sha256:<hex>`), which the referrers read parses and
/// which is the only one of the two that cannot disagree with where the row
/// actually lives. Version 2 of this projection is version 1 without that
/// copy; both declare the cache keys, which is why the read side's
/// read-through still turns on the marker being present rather than on its
/// value.
///
/// **The media type is the DOCUMENT's, which is why this takes the bytes and
/// not a `&str`.** A Referrers consumer dispatches on a descriptor's
/// `mediaType` and `artifactType` to decide what a referrer *is* — a
/// signature, an SBOM, an attestation — before fetching it, which is the
/// whole point of the API and makes this the one field whose job is to be
/// trusted before the content is read. The `PUT`'s `Content-Type` is one
/// hop's statement about one request; the document's own `mediaType` is part
/// of the bytes that were hashed, digest-verified and stored. Storing the
/// header meant hort re-published a mislabelling under its own name on the
/// surface built to be trusted: a Docker `Content-Type` over a body declaring
/// the OCI type, or any unrecognised type a client sent, became the
/// referrer's advertised identity.
///
/// [`hort_domain::oci::stored_manifest_media_type`] is the single rule for
/// that — a present declaration verbatim, including one hort does not
/// recognise, else the type the structure implies — and it is the same call
/// [`run_manifest_ingest`]'s `oci_media_type` makes, so a descriptor cannot
/// name a type the pull of those same bytes would not answer with. Taking a
/// pre-derived string instead would let a caller hand the header back in;
/// taking the bytes is what makes that unexpressible.
fn subject_content_reference_claim(
    subject_digest_parsed: &Option<ContentHash>,
    body_bytes: &[u8],
    artifact_type_opt: &Option<String>,
    parsed_manifest: &serde_json::Value,
    is_index: bool,
) -> Option<ContentReferenceClaim> {
    subject_digest_parsed.clone().map(|subject_hash| {
        let mut metadata = serde_json::json!({
            "artifact_type": artifact_type_opt,
            "media_type": hort_domain::oci::stored_manifest_media_type(body_bytes),
            "projection_version": 2,
        });
        let config_media_type = if is_index {
            None
        } else {
            parsed_manifest
                .pointer("/config/mediaType")
                .and_then(serde_json::Value::as_str)
        };
        if let Some(config_media_type) = config_media_type {
            metadata["config_media_type"] = config_media_type.into();
        }
        if let Some(annotations) = parsed_manifest.get("annotations") {
            metadata["annotations"] = annotations.clone();
        }
        ContentReferenceClaim {
            target_content_hash: subject_hash,
            kind: "oci_subject".into(),
            metadata,
        }
    })
}

/// The manifest→blob / index→child membership claims a manifest body
/// declares: one [`ContentReferenceClaim`] per referenced blob, with
/// `kind = "oci_config"` (the config blob), `"oci_layer"` (each layer
/// blob) or `"oci_index_member"` (each child manifest of an image index /
/// manifest list). A single-image manifest declares the first two and no
/// third; an index declares only the third.
///
/// These are GC-ACTIVE keepalive claims, exactly like `oci_subject`: the
/// purge refcount counts rows of every kind against a target hash, so a
/// live manifest keeps its config / layer blobs and an index keeps every
/// child manifest's bytes. This does not double-count against the
/// [`ArtifactGroupUseCase::add_member`] calls in [`attach_group_members`] —
/// group membership is an orthogonal, GC-invisible axis (the
/// purge/refcount sweep never reads `artifact_group_members`). Manifest
/// DELETE's `delete_by_source` removes every kind for the source, so these
/// rows are cleaned up together; the manifest's own primary-content edge is
/// then re-derived by the storage-GC sweep from `artifacts.checksum_sha256`
/// when it collects the manifest bytes.
///
/// **A claim set, not a row set.** These used to be two post-ingest
/// index-write loops, which meant a failure left the manifest live
/// with its constituents holding one fewer claim against the storage GC and
/// no sweep able to re-derive a tree edge. They now ride the manifest's own
/// ingest transition. The ordering worry that kept them outside it — that a
/// claim made before the blob-existence gate could name a blob the
/// repository does not hold, and so hand the blob's own later ingest a
/// zero-window quarantine carve-out it did not earn once this manifest is
/// released (ADR 0007's carve-out needs a `Released` referencing parent,
/// which a clean scan of this manifest ordinarily produces) — is answered by
/// *resolving first and claiming second*: the caller builds this set only
/// from a [`ResolvedReferences::Complete`] resolution, and the
/// unknown-blob 400 still answers after the mint, so the committed-manifest
/// retry contract is untouched. Neither side of that trade-off had to be
/// paid.
///
/// The widened PK `(repository_id, source_artifact_id,
/// target_content_hash, kind)` (migration 013) lets N targets share one
/// `(source, kind)` — an index with N children, a manifest with N layers.
/// A manifest may legally repeat a layer digest, so the set may carry the
/// same `(target, kind)` twice; the adapter issues one upsert per claim, so
/// the repeat refreshes rather than tripping the primary key.
///
/// [`ArtifactGroupUseCase::add_member`]:
///     hort_app::use_cases::artifact_group_use_case::ArtifactGroupUseCase::add_member
pub(crate) fn membership_claims(
    referenced: &[ReferencedBlob],
    media_type: &str,
) -> Vec<ContentReferenceClaim> {
    referenced
        .iter()
        .map(|blob| match blob.role {
            BlobRole::ChildManifest { .. } => ContentReferenceClaim {
                target_content_hash: blob.hash.clone(),
                kind: "oci_index_member".into(),
                metadata: serde_json::json!({
                    "child_digest": blob.digest_raw,
                    "media_type": media_type,
                }),
            },
            BlobRole::Config | BlobRole::Layer => ContentReferenceClaim {
                target_content_hash: blob.hash.clone(),
                kind: if blob.role == BlobRole::Config {
                    "oci_config"
                } else {
                    "oci_layer"
                }
                .into(),
                metadata: serde_json::json!({
                    "digest": blob.digest_raw,
                    "media_type": media_type,
                }),
            },
        })
        .collect()
}

/// The complete content-reference claim set the manifest PUT hands to its
/// ingest: the `oci_subject` claim (when the body declares one) followed by
/// the membership claims.
///
/// The membership claims are gated on the resolution being
/// [`ResolvedReferences::Complete`], and that gate is the whole reason this
/// function exists rather than a bare `extend`. An `oci_config` /
/// `oci_layer` / `oci_index_member` row is a tree edge that
/// `hort_app`'s referenced-tree-descendant predicate counts, so a row
/// naming a blob the repository does not hold would let that blob's own
/// later ingest see itself already referenced and — once this manifest is
/// released — take the zero-window quarantine carve-out: an observation
/// window shortened on the strength of an edge written for content that
/// did not exist. Resolving before the
/// mint removes the possibility rather than mitigating it: on the
/// unknown-blob path there is no membership claim to be wrong about.
///
/// `oci_subject` is NOT gated the same way, and deliberately: the OCI
/// Referrers flow lets a referrer be pushed for a subject this repository
/// has not got, and the handler has always minted that referrer — gating
/// it would refuse a legitimate push.
///
/// What that costs is worth stating, because it is not nothing and the
/// opposite is easy to assume. `oci_subject` **is** a tree edge on the
/// descendant predicate: `is_referenced_tree_descendant` counts every
/// kind outside `{primary_content, metadata_blob}`, `oci_subject`
/// included. So a referrer for an absent subject does set the zero-window
/// carve-out for that subject's own later ingest, from the moment the
/// referrer itself is released. That is the pre-existing
/// shape of the Referrers flow and resolving the membership claims before
/// the mint neither introduces nor repairs it; the two are gated
/// differently because the push each one refuses is different, not
/// because one of them is harmless.
fn manifest_ingest_claims(
    subject_claim: Option<ContentReferenceClaim>,
    resolved: &ResolvedReferences,
    referenced: &[ReferencedBlob],
    media_type: &str,
) -> Vec<ContentReferenceClaim> {
    let mut claims: Vec<ContentReferenceClaim> = subject_claim.into_iter().collect();
    if resolved.is_complete() {
        claims.extend(membership_claims(referenced, media_type));
    }
    claims
}

/// Entry point for `PUT /v2/:repo_key/*tail`.
///
/// `WriteRepoAccess` runs as a `FromRequestParts` extractor before the
/// body is touched — resolving the repo and running the RBAC check up
/// front means an unauthorised caller never hits the manifest parser
/// (cheap-fail principle). The handler itself is a straight-line
/// composition of the workflow documented at the module head; each stage
/// below owns one pre-commit or post-ingest gate, and
/// [`put_manifest_dispatch_inner`]'s call order is the load-bearing
/// contract.
pub(crate) async fn put_manifest_dispatch(
    access: WriteRepoAccess<crate::OciProtocol>,
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, tail)): BoundedPath<(String, String)>,
    request: Request<Body>,
) -> Response {
    match put_manifest_dispatch_inner(access, &ctx, repo_key, tail, request).await {
        Ok(resp) => resp,
        Err(resp) => *resp,
    }
}

// `Box<Response>` per `clippy::result_large_err` (`http::Response<Body>` is
// > 128 bytes) — mirrors `extract_media_type` / `resolve_digest_reference`'s
// established boxing convention in this crate.
async fn put_manifest_dispatch_inner(
    access: WriteRepoAccess<crate::OciProtocol>,
    ctx: &AppContext,
    repo_key: String,
    tail: String,
    request: Request<Body>,
) -> Result<Response, Box<Response>> {
    let (name, reference) = parse_and_validate_manifest_tail(&repo_key, &tail)?;

    let repo_id = access.repository.id;
    let actor = ApiActor {
        user_id: access.principal.user_id,
    };
    // Shared per-request correlation_id threaded through every call the
    // handler issues downstream (ingest, add_member × N, ref set,
    // content_references insert). Load-bearing audit contract — see
    // audit-trail contract.
    let correlation_id = Uuid::new_v4();

    let (headers, body_bytes) = read_manifest_body(request).await?;
    let media_type = validate_manifest_media_type(&headers)?;
    let parsed_manifest = parse_manifest_json(&body_bytes)?;
    let media_type_is_index = check_declared_media_type_matches_shape(&media_type, &body_bytes)?;
    // The header against the shape above; the DOCUMENT against the shape
    // here. Second, so the header check keeps the precedence — and the
    // detail — it already had for a push both of them would refuse.
    refuse_self_contradicting_media_type(&name, &body_bytes)?;

    let (subject_digest_str, artifact_type_opt) =
        extract_subject_and_artifact_type(&parsed_manifest);
    let subject_digest_parsed = validate_subject_digest(subject_digest_str.as_deref())?;

    let hashes = resolve_manifest_hash(&body_bytes, &reference)?;

    // The subject claim is built from the parsed body, ahead of the mint,
    // and handed to the ingest: it is a claim on the SUBJECT image's bytes,
    // and the transaction that makes the referrer live is the only place it
    // can be recorded without leaving a window in which the subject has one
    // fewer claim against the storage GC.
    let subject_claim = subject_content_reference_claim(
        &subject_digest_parsed,
        &body_bytes,
        &artifact_type_opt,
        &parsed_manifest,
        media_type_is_index,
    );

    // Parse and resolve the declared references BEFORE the mint. Both are
    // reads over data already in hand (the body, and repository lookups)
    // and both only ever used the manifest's id as a log field, so neither
    // needs the artifact to exist. Running them here is what puts the
    // membership claims in the ingest's hands: a `content_references` row is
    // the claim that keeps bytes alive, and the manifest's own transaction is
    // the only place to record a claim on somebody else's bytes without
    // leaving a window in which the manifest is live and those bytes are
    // collectable.
    let referenced = parse_referenced_blobs(
        media_type_is_index,
        &body_bytes,
        &parsed_manifest,
        &hashes.computed_hash,
    )?;
    let resolved = resolve_and_check_referenced_blobs(
        ctx,
        repo_id,
        &name,
        &referenced,
        media_type_is_index,
        &hashes.computed_hash,
        &body_bytes,
    )
    .await?;

    // ONE decision, two consumers: it selects the ingest arm below and it
    // gates the door immediately after. See `run_manifest_ingest`.
    let is_pure_signature = is_pure_signature_manifest(&subject_digest_parsed, &body_bytes);

    // The door, before the mint. Gated on a COMPLETE resolution so the bytes
    // it parses are bytes this repository holds and will serve: on either
    // unresolved path there is nothing of ours to read behind at least one
    // declared layer — absent, or present and refused — and that push keeps
    // the answer its own cause earns below rather than acquiring a second
    // one.
    if is_pure_signature && resolved.is_complete() {
        refuse_misdeclared_signature_layers(ctx, &body_bytes, &hashes.computed_hash).await?;
    }

    let claims = manifest_ingest_claims(subject_claim, &resolved, &referenced, &media_type);

    let ingest_outcome = run_manifest_ingest(
        ctx,
        &access.repository,
        &name,
        &actor,
        &media_type,
        subject_digest_str,
        &subject_digest_parsed,
        is_pure_signature,
        &claims,
        &hashes,
        &body_bytes,
    )
    .await?;

    let manifest_artifact = ingest_outcome.artifact;
    let manifest_event_id = ingest_outcome.ingested_event_id;
    let manifest_digest = hashes.computed_hash.clone();

    // The unresolved-reference answer lands HERE — after the mint — and the
    // mint is the decided behaviour, not an inherited default: a principal
    // holding Write may execute a PUT and rely on the artifact existing
    // afterwards, so a refusal binds delivery and never ingest (ADR 0062).
    // For a merely ABSENT constituent that guarantee is also what makes the
    // retry-after-pushing path idempotent. For a TERMINAL one no re-push
    // changes the answer, and the mint is not conditioned on that:
    // deliverability is resolved from the manifest's own bytes on the next
    // read rather than from anything recorded here, so if curation ever
    // clears the constituent the manifest is already present to become
    // deliverable, with nothing pushed a second time.
    // Either way the manifest carries no membership claims, which is what
    // the post-ingest insert loop this replaced already left behind on this
    // path (its gate returned before the first insert).
    //
    // Which refusal, and why the two differ, is
    // `resolve_and_check_referenced_blobs`; the envelope each one answers in
    // is `TerminalReference::into_refusal`. Wildcard-free, so a fourth
    // resolution outcome has to be answered rather than silently served.
    let (config_artifact, layer_artifacts) = match resolved {
        ResolvedReferences::Complete(set) => (set.config_artifact, set.layer_artifacts),
        ResolvedReferences::Absent(blobs) => {
            return Err(Box::new(
                OciError::ManifestBlobUnknown { blobs }.into_response(),
            ));
        }
        ResolvedReferences::Terminal(terminal) => {
            return Err(Box::new(terminal.into_refusal()));
        }
    };

    let post_ingest = ManifestPostIngest {
        repo_id,
        repo_key: &repo_key,
        manifest_artifact: &manifest_artifact,
        manifest_digest: &manifest_digest,
        manifest_event_id,
        correlation_id,
        actor_any: Actor::Api(actor.clone()),
        group_coords: oci_group_coords(&name, &manifest_digest, &access.repository.format),
    };
    attach_group_members(ctx, &post_ingest, &config_artifact, &layer_artifacts).await?;

    if !hashes.reference_is_digest {
        set_tag_ref(ctx, &post_ingest, &name, &reference, &actor).await?;
    }

    Ok(created_manifest_response(
        &repo_key,
        &name,
        &reference,
        &manifest_digest,
    ))
}

// ---------------------------------------------------------------------------
// DELETE dispatch
// ---------------------------------------------------------------------------

/// Entry point for `DELETE /v2/:repo_key/*tail`.
///
/// Tag references route through [`RefUseCase::retire`]; digest
/// references delete the artifact + its content-reference rows. The
/// response is 202 (not 200) — OCI clients treat 200 and 202
/// identically here, but the spec prefers 202 for asynchronous cleanup
/// semantics.
///
/// Authorisation runs against [`DeleteRepoAccess`] rather than
/// `WriteRepoAccess`. Destroying a published manifest is the canonical
/// "I'm removing landed content visible to other readers" operation,
/// distinct from publishing (`PUT`-finalize) or cancelling an own-incomplete
/// upload. Operators who declared `permissions: [write]` grants in gitops
/// `PermissionGrant` manifests for OCI repositories must add a parallel
/// `permissions: [delete]` entry (or extend the existing array to
/// `permissions: [write, delete]`) if those roles should be able to delete
/// published manifests; the `admin` role bypasses per-permission
/// grants via the role-name short-circuit in
/// `hort_app::rbac::RbacEvaluator::authorize` (rbac.rs:104) and is
/// therefore unaffected.
pub(crate) async fn delete_manifest_dispatch(
    access: DeleteRepoAccess<crate::OciProtocol>,
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, tail)): BoundedPath<(String, String)>,
) -> Response {
    let Some(ManifestTail { name, reference }) = parse_manifest_tail(&tail) else {
        return OciError::NameUnknown {
            repository: format!("{repo_key}/{tail}"),
        }
        .into_response();
    };
    // Same name-grammar gate as the PUT path — validate the parsed
    // `<name>` against the OCI grammar before any ref retire,
    // content-reference delete, or artifact removal.
    // Closes the audit's "names with control bytes / mixed case
    // flow into find_in_repo_by_hash" finding for the DELETE side.
    if let Err(e) = validate_oci_name(name) {
        return super::name_invalid_response(e);
    }
    let name = name.to_string();
    let reference = reference.to_string();

    let repo_id = access.repository.id;
    let actor = ApiActor {
        user_id: access.principal.user_id,
    };

    if reference.contains(':') {
        delete_by_digest(
            &ctx,
            repo_id,
            &repo_key,
            &name,
            &reference,
            &access.principal,
            actor,
        )
        .await
    } else {
        // Tag-ref DELETE: validate the tag against the OCI grammar (INJ-4 —
        // same `validate_oci_tag` as the GET/serve and PUT paths) before the
        // `RefUseCase::retire`, via the shared `tag_invalid_response` mapping
        // (400 `MANIFEST_INVALID`, non-echoing reason).
        if let Err(e) = super::tag::validate_oci_tag(&reference) {
            return super::tag_invalid_response(e);
        }
        delete_by_tag(&ctx, repo_id, &repo_key, &name, &reference, actor).await
    }
}

async fn delete_by_tag(
    ctx: &AppContext,
    repo_id: Uuid,
    repo_key: &str,
    name: &str,
    tag: &str,
    actor: ApiActor,
) -> Response {
    match ctx
        .ref_use_case
        .retire(repo_id, name, tag, actor, Some(repo_key))
        .await
    {
        Ok(()) => (StatusCode::ACCEPTED, Body::empty()).into_response(),
        Err(AppError::Domain(DomainError::NotFound { .. })) => OciError::ManifestUnknown {
            reference: tag.to_string(),
        }
        .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "OCI manifest DELETE tag failed");
            OciError::Internal.into_response()
        }
    }
}

/// `principal` is the visibility subject for the path lookup; `actor` is
/// the same authenticated identity in event-attribution form, threaded
/// through to `ArtifactUseCase::delete` so the `ArtifactDeleted` event
/// names who removed the manifest.
#[allow(clippy::too_many_arguments)] // repo/name/digest coordinates + both actor forms.
async fn delete_by_digest(
    ctx: &AppContext,
    repo_id: Uuid,
    repo_key: &str,
    name: &str,
    digest_str: &str,
    principal: &hort_domain::entities::caller::CallerPrincipal,
    actor: ApiActor,
) -> Response {
    let hash = match parse_digest(digest_str) {
        DigestParse::Ok(h) => h,
        DigestParse::Unsupported => {
            return OciError::Unsupported {
                message: UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE.to_string(),
            }
            .into_response();
        }
        DigestParse::Invalid { .. } => {
            // A malformed digest on DELETE surfaces as 404
            // `MANIFEST_UNKNOWN` — the reference-shape is unusable for
            // a lookup and the spec pins the not-found envelope here.
            return OciError::ManifestUnknown {
                reference: digest_str.to_string(),
            }
            .into_response();
        }
    };
    let path = oci_manifest_path(name, &hash);
    // Visibility-aware path lookup (ADR 0008). `WriteRepoAccess`
    // already authorised the caller for Write on this repo (Write
    // implies Read in `RepositoryAccessUseCase::resolve` semantics),
    // so the use case's Read check is redundant for this principal —
    // but routing through it keeps the call shape uniform across the
    // crate and matches the enforcement guarantee.
    let artifact = match ctx
        .artifact_use_case
        .find_visible_by_path(crate::served(ctx), repo_key, &path, Some(principal))
        .await
    {
        Ok((_repo, a)) => a,
        Err(AppError::Domain(DomainError::NotFound { .. })) => {
            return OciError::ManifestUnknown {
                reference: digest_str.to_string(),
            }
            .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "OCI manifest DELETE find_visible_by_path failed");
            return OciError::Internal.into_response();
        }
    };

    // Artifact lifecycle delete FIRST, keepalive-edge sweep second. The
    // ORDER is the invariant here, not an incidental sequence.
    //
    // The sweep below drops every `content_references` row sourced from
    // this manifest — including the keepalive edges `oci_config`,
    // `oci_layer` and `oci_index_member`, which are what hold the
    // manifest's config/layer blobs and child manifests against storage
    // GC. `RefcountReconcileUseCase` re-creates only the single-target
    // `primary_content` / `metadata_blob` kinds, so nothing repairs the
    // keepalive kinds once they are gone. Sweeping BEFORE the state
    // change therefore left a failed delete with a live, servable
    // manifest whose blobs were collectable: at the next purge the bytes
    // vanish under an artifact every read path considers healthy.
    // Sweeping after the transition has committed makes that state
    // unreachable — a failed delete returns 500 with every edge intact,
    // and the client's retry is idempotent.
    //
    // `ArtifactUseCase::delete` is an event-sourced soft delete: the row
    // survives with `deleted_at` set and an `ArtifactDeleted` event lands
    // on the artifact's stream, attributed to this caller. The CAS blob is
    // NOT removed here (GC concern; multiple artifacts may share CAS
    // bytes) — the manifest's OWN bytes are released by the storage-GC
    // sweep, for which the `ArtifactDeleted` appended here is the work
    // item.
    if let Err(e) = ctx
        .artifact_use_case
        .delete(artifact.id, Actor::Api(actor))
        .await
    {
        tracing::error!(
            manifest_artifact_id = %artifact.id,
            error = %e,
            "OCI manifest DELETE artifact.delete failed"
        );
        return OciError::Internal.into_response();
    }

    // content_references cleanup, on the committed-transition side of the
    // ordering above. Idempotent — missing entries are `Ok(())` per the
    // port contract — and unaffected by the soft delete, since
    // `delete_by_source` keys on the source artifact id alone.
    //
    // This sweep is NOT redundant with the one `purge_artifact_refs`
    // performs inside the purge transaction, for two independent reasons:
    //
    // - Reachability. The purge is only ever offered an artifact whose
    //   `quarantine_status` lies outside the GC-protected set, so a
    //   manifest deleted while `quarantined` or `scan_indeterminate` is
    //   never purged and its edges would otherwise stand forever.
    // - Promptness. These edges feed live decisions — the OCI referrers
    //   projection, the referenced-tree-descendant quarantine anchor in
    //   `IngestUseCase`, and the release sweep's parent-gated-blob skip —
    //   each of which must stop seeing a tombstoned source now, not at
    //   the next purge interval. The parent-gated skip in particular
    //   relies on this sweep to resume the expiry backstop for a blob
    //   whose parent manifest has gone away.
    //
    // A failure here is logged and does NOT fail the request: the
    // transition is already durable, the projection is eventually
    // authoritative, and answering 500 after a committed delete would
    // invite a retry of something that has already happened. The
    // residual state — a tombstoned source with edges still standing —
    // is the same one the purge sweep is there to clear.
    //
    // Cleanup goes through the use case (ADR 0008). No-authz trust
    // contract: this handler already holds `WriteRepoAccess` for
    // `repo_id`, so the use case forwards without re-resolving
    // visibility. The explicit `repo_id` keeps the call site
    // semantically scoped even though the underlying port keys delete
    // by `source` alone.
    if let Err(e) = ctx
        .content_reference_use_case
        .delete_by_source_for_repo(repo_id, artifact.id)
        .await
    {
        tracing::warn!(
            manifest_artifact_id = %artifact.id,
            error = %e,
            "content_references delete_by_source failed after the manifest delete \
             committed; the edges stand until the purge sweep clears them"
        );
    }

    (StatusCode::ACCEPTED, Body::empty()).into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Small representation of a referenced blob extracted from manifest
/// JSON. Digest strings are kept raw (with the `sha256:` prefix) so
/// `MANIFEST_BLOB_UNKNOWN.detail.blobs` can echo them back verbatim —
/// clients match on the same form they sent.
#[derive(Debug, Clone)]
pub(crate) struct ReferencedBlob {
    pub(crate) digest_raw: String,
    pub(crate) hash: ContentHash,
    pub(crate) role: BlobRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlobRole {
    Config,
    Layer,
    /// A child manifest referenced by an image index / manifest list via
    /// `manifests[*].digest`. A missing child gets the same
    /// `MANIFEST_BLOB_UNKNOWN` outcome as a missing layer, but it resolves
    /// by manifest path within the index's name. It is not attached as a
    /// group member — the index lands as a plain
    /// primary `manifest` member; the index→child linkage is an
    /// `oci_index_member` content-reference edge, not a group role.
    ///
    /// **Existence is not identity**, which is why this variant carries
    /// data and the other two do not: a present row is also held against
    /// what the index's descriptor said about it. The declared `size` lives
    /// on the variant rather than beside `role` so there is no field that
    /// is meaningful for one role and inert for the others — the check site
    /// gets the value by destructuring the only role that has one.
    ChildManifest {
        /// Zero-based slot in the index's `manifests[]`. Carried so a refusal
        /// over this child names `manifests[N]` — the same thing the parse
        /// refusals name, and for the same reason: it is the only name for a
        /// descriptor that is not a reflection of what the declarant wrote.
        position: usize,
        /// The descriptor's declared `size` in bytes, when it declared one
        /// readable as an `i64`. `None` is a descriptor that stated nothing
        /// to compare (`size` is REQUIRED by the image spec, so this is a
        /// non-conformant child), never "the sizes agree".
        declared_size: Option<i64>,
    },
}

/// Parse the single-image manifest shape:
///
/// ```json
/// {
///   "schemaVersion": 2,
///   "config": { "digest": "sha256:...", ... },
///   "layers": [ { "digest": "sha256:...", ... }, ... ]
/// }
/// ```
///
/// Returns the config blob (required) followed by the layer blobs
/// (possibly empty) in manifest order. Order matters only for the
/// `add_member` call sequence — the event stream records it as the
/// audit trail; consumers of the group read unordered.
///
/// `body_bytes` is the manifest blob itself, beside the parse of it,
/// because the admission gate spent first is over two quantities and
/// one of them — the manifest's own weight as a constituent — is a
/// property of the bytes and not of any parse of them.
///
/// Error shape: returns an `Err(serde_json::Value)` carrying the
/// `detail` object for a 400 `MANIFEST_INVALID` so the caller can
/// surface it verbatim. This keeps all manifest-shape validation in
/// one place and avoids leaking parser internals into the handler.
pub(crate) fn parse_manifest_blobs(
    manifest: &serde_json::Value,
    body_bytes: &[u8],
) -> Result<Vec<ReferencedBlob>, serde_json::Value> {
    // The assessment budget, spent before anything is collected — so this
    // parse cannot hand back a reference set larger than a composition hort
    // would assemble, and the per-reference lookup loop in
    // `resolve_referenced_blobs` is never entered for a manifest that is
    // going to be refused. Inside this function rather than at its call
    // sites because the bound on what it *returns* is its own guarantee to
    // keep: both callers mint a manifest row on the strength of this list.
    refuse_past_assessment_budget(body_bytes)
        .map_err(|reason| serde_json::json!({ "reason": reason }))?;

    let mut out: Vec<ReferencedBlob> = Vec::new();

    // config.digest — REQUIRED by the single-image shape.
    let config_digest = manifest
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            serde_json::json!({
                "reason": "manifest missing required `config.digest`",
            })
        })?;
    let config_hash = parse_blob_digest(config_digest)?;
    out.push(ReferencedBlob {
        digest_raw: config_digest.to_string(),
        hash: config_hash,
        role: BlobRole::Config,
    });

    // layers[*].digest — OPTIONAL (some manifests are config-only).
    // Each entry must have a well-formed sha256 digest.
    if let Some(layers) = manifest.get("layers").and_then(|v| v.as_array()) {
        for (idx, layer) in layers.iter().enumerate() {
            let layer_digest = layer
                .get("digest")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    serde_json::json!({
                        "reason": format!("layer[{idx}] missing `digest` field"),
                    })
                })?;
            let layer_hash = parse_blob_digest(layer_digest)?;
            out.push(ReferencedBlob {
                digest_raw: layer_digest.to_string(),
                hash: layer_hash,
                role: BlobRole::Layer,
            });
        }
    }

    Ok(out)
}

/// Parse an image-index / manifest-list shape into the child **manifest**
/// references it declares via `manifests[*].digest`:
///
/// ```json
/// {
///   "schemaVersion": 2,
///   "mediaType": "application/vnd.oci.image.index.v1+json",
///   "manifests": [ { "digest": "sha256:...", "platform": {...} }, ... ]
/// }
/// ```
///
/// Delegates the JSON parse + bound + descriptor classification to the
/// domain helper
/// [`index_child_descriptors`](hort_domain::oci::index_child_descriptors).
/// An index declaring more than the domain cap is a
/// [`DomainError::Validation`](hort_domain::error::DomainError::Validation).
///
/// Each child becomes a [`ReferencedBlob`] with role
/// [`BlobRole::ChildManifest`], so the shared [`resolve_referenced_blobs`]
/// same-repo existence check treats an absent child exactly like an absent
/// layer — a `MANIFEST_BLOB_UNKNOWN`. Clients push the platform child
/// manifests before the index, so an unresolved child is the expected
/// out-of-order case, not a hard error. The descriptor's declared `size`
/// rides along on the role, because existence alone is not identity — see
/// [`resolve_referenced_blobs`].
///
/// # A child with no usable digest is a refusal, not a skip
///
/// This parse used to hand the domain's bare-hash projection straight
/// through, which meant a child descriptor with **no `digest`**, a
/// **non-`sha256` algorithm** or **malformed hex** simply was not in the
/// list: the index was admitted with a `201` and one graph edge fewer than
/// it claimed. `digest` is a REQUIRED property of an OCI Content
/// Descriptor, so such an entry does not describe a child this registry
/// failed to resolve — it is an index that does not say what it claims to
/// say, and the admission gate refuses it.
///
/// Which refusal depends on the descriptor, and the spec draws the line:
/// an unrecognised **algorithm** "SHOULD pass validation" if it matches the
/// digest grammar, so `sha512:<128 hex>` is a *valid* index naming content
/// hort's CAS keyspace cannot address — [`OciError::Unsupported`]
/// (`UNSUPPORTED`). A digest matching no grammar, or an absent one, is a
/// malformed manifest — [`OciError::ManifestInvalid`] (`MANIFEST_INVALID`).
/// This is the same three-way split [`parse_digest`] applies to a
/// request-line digest in this crate; the classification itself is the
/// domain's ([`DescriptorProblem`]), because the projection that reads the
/// field lives there and `hort-app`'s readers of stored indexes need the
/// same vocabulary (ADR 0008 — nothing in `hort-domain` or `hort-app` can
/// reach into this crate for it).
///
/// # Never-echo
///
/// Neither refusal reflects any part of the declaration — not the digest,
/// not the algorithm, not an inner message. All three are
/// attacker-controlled manifest-JSON content and reflecting them in a
/// response body is a response-reflection vector (the contract
/// [`parse_blob_digest`] and [`parse_digest`] record). What the client gets
/// is a constant reason plus `manifests[N]`, hort's own zero-based slot
/// number, so a publisher is not left searching for which child was
/// refused. The declaration itself goes to `tracing` server-side.
pub(crate) fn parse_index_children_for_admission(
    body: &[u8],
) -> Result<Vec<ReferencedBlob>, OciError> {
    let declared =
        hort_domain::oci::index_child_descriptors(body).map_err(|e| OciError::ManifestInvalid {
            detail: Some(serde_json::json!({
                "reason": format!("invalid image index: {e}"),
            })),
        })?;

    let children = declared.into_all_declared().map_err(|fault| {
        tracing::debug!(
            child = %fault,
            "OCI image index declares a child whose descriptor names no addressable content"
        );
        let descriptor = format!("manifests[{}]", fault.position);
        if fault.problem.is_well_formed_but_unsupported() {
            // A valid index this registry cannot store: the descriptor's
            // digest complies with the spec grammar and names an algorithm
            // outside hort's CAS keyspace. `UNSUPPORTED` carries no
            // `detail`, so the slot rides in the message — which stays a
            // constant plus hort's own integer.
            OciError::Unsupported {
                message: format!("{UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE} in {descriptor}"),
            }
        } else {
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "image index child descriptor does not name addressable content",
                    "descriptor": descriptor,
                })),
            }
        }
    })?;

    Ok(children
        .into_iter()
        .map(|child| ReferencedBlob {
            digest_raw: format!("sha256:{}", child.hash.as_ref()),
            hash: child.hash,
            role: BlobRole::ChildManifest {
                position: child.position,
                declared_size: child.declared_size,
            },
        })
        .collect())
}

/// The same projection for the **pull-through membership** derivation, which
/// skips a child it cannot address instead of refusing the whole index.
///
/// Separate from [`parse_index_children_for_admission`] rather than a flag on
/// it, because the two answers are not configuration — they are two different
/// questions, and a reader of either call site can see which one is being
/// asked. Both paths now refuse a body whose index *shape* does not parse (an
/// `Err` from here refuses the pull, see [`pull_admission_claims`]); what they
/// still answer differently is **one unaddressable descriptor** among
/// otherwise readable children.
///
/// The hosted `PUT` refuses it: the pusher is present, authored the
/// declaration, and can fix it. The pull-through skips it, because the
/// alternative costs the index's other children their membership edges — the
/// un-keepalived state `oci_membership_edge_backfill` exists to repair — over
/// a descriptor those siblings have nothing to do with, and a child hort could
/// never address is one no edge of this index could ever have named. The read
/// path draws the same line in the same place
/// (`hort_domain::oci::index_child_descriptors` + `into_resolvable`), so a
/// manifest admitted here is one the serve path can still resolve.
///
/// The claim set is therefore exactly what this path produced before — the
/// addressable children, no more and no fewer — with each skipped descriptor
/// named in the log instead of vanishing. The existence check this path
/// deliberately does not perform is unchanged; see
/// [`pull_admission_claims`].
fn parse_index_children_for_membership(
    body: &[u8],
) -> Result<Vec<ReferencedBlob>, serde_json::Value> {
    let declared = hort_domain::oci::index_child_descriptors(body).map_err(|e| {
        serde_json::json!({
            "reason": format!("invalid image index: {e}"),
        })
    })?;

    let children = declared.into_resolvable(|fault| {
        tracing::warn!(
            child = %fault,
            "OCI pull-through: an image-index child declares no addressable content; no \
             membership edge for it (its siblings are unaffected)"
        );
    });

    Ok(children
        .into_iter()
        .map(|child| ReferencedBlob {
            digest_raw: format!("sha256:{}", child.hash.as_ref()),
            hash: child.hash,
            role: BlobRole::ChildManifest {
                position: child.position,
                declared_size: child.declared_size,
            },
        })
        .collect())
}

/// Parse a `sha256:<hex>` digest into a `ContentHash`, returning the
/// `serde_json::Value` `detail` payload on failure. Separate from
/// [`parse_digest`] because this one produces the manifest-invalid
/// envelope shape rather than the blob-pull one — the handler-level
/// error codes differ.
///
/// Neither error arm echoes `raw` (the client-supplied manifest
/// `config.digest` / `layers[*].digest` field) or the inner
/// `message`/`algorithm` text into the `detail` payload — both are
/// attacker-controlled manifest-JSON content and reflecting them is a
/// response-reflection vector (mirrors [`parse_digest`]'s own
/// never-echo contract). The raw value stays available server-side via
/// `tracing::debug!`.
fn parse_blob_digest(raw: &str) -> Result<ContentHash, serde_json::Value> {
    match parse_digest(raw) {
        DigestParse::Ok(h) => Ok(h),
        DigestParse::Unsupported => {
            tracing::debug!(digest = %raw, "OCI manifest referenced an unsupported digest algorithm");
            Err(serde_json::json!({
                "reason": "unsupported digest algorithm in manifest",
            }))
        }
        DigestParse::Invalid { .. } => {
            tracing::debug!(digest = %raw, "OCI manifest referenced a malformed digest");
            Err(serde_json::json!({
                "reason": "malformed digest in manifest",
            }))
        }
    }
}

/// Everything one pass of the reference-resolution loop learned: the
/// artifacts it resolved, and both causes of a reference that did not
/// resolve. Carrying the two causes separately is what lets the caller —
/// and not this loop — decide which answer the document owes; see
/// [`resolve_and_check_referenced_blobs`].
struct ReferenceResolution {
    /// The config blob, on the single-image path (an index has none).
    config: Option<Artifact>,
    /// The layer blobs, in manifest order.
    layers: Vec<Artifact>,
    /// The raw `sha256:<hex>` of every reference with no row in this
    /// repository, in the client's own spelling so the response can echo
    /// it back verbatim.
    absent: Vec<String>,
    /// The terminal constituent the refusal names, if any — one,
    /// because the response answers about one.
    ///
    /// Which one, for a **blob** constituent, is the deliverability
    /// derivation's own first answer: it ranks by the same refusal
    /// precedence over the same rows the read path ranks, so admission
    /// cannot name a different constituent than a read of the document it
    /// is admitting. For an **index child** it is
    /// [`TerminalVerdict::refusal_precedence`] over the rows the
    /// path-keyed resolution returned, which is identity there and
    /// already the row a child `GET` resolves.
    terminal: Option<TerminalReference>,
}

/// Resolve every reference against the artifact repository, enforcing
/// cross-repo isolation (ADR 0008). Both lookups are repo-scoped at the
/// port boundary, so a cross-repo row sharing the same SHA-256 is never
/// a candidate.
///
/// **Which lookup depends on what the reference is**, and the loop body
/// records why: a config / layer reference asks for a blob row under the
/// pushing name, while an index child asks for a manifest row under that
/// same name. Both take `find_in_repo_by_path` at the role's
/// name-carrying path, as their respective GET routes do.
///
/// **A row is not enough: a terminal verdict against those bytes decides
/// too, and it decides which of two refusals the push gets.** A
/// constituent in a terminal state — the two states
/// [`QuarantineStatus::is_terminal`](hort_domain::entities::artifact::QuarantineStatus::is_terminal)
/// names, matched wildcard-free so a sixth status cannot inherit either
/// side — is not a satisfied reference, because the read refuses it
/// (`403 DENIED` naming the digest and the rejection axis for
/// `Rejected`, `503 UNAVAILABLE` with no `Retry-After` for
/// `ScanIndeterminate`). Accepting the manifest over it is how a push
/// reports success and the subsequent pull answers `not found` on a
/// layer.
///
/// Such a reference does **not** join the absent list: those bytes are
/// known, so no re-push changes the answer, and it travels out as a
/// [`TerminalReference`] carrying the verdict that refuses it. Neither
/// refusal is a 404 and neither is an unknown-blob 400: a terminal
/// verdict answers with its own envelope precisely so the refusal is
/// distinguishable from "no such blob", which is the one fact that ends a
/// caller's search (ADR 0055).
///
/// **And the verdict on a blob constituent is not read off the row the
/// path lookup returned**, because that lookup does not answer this
/// question. `artifacts` is unique on `(repository_id, path)` and not on
/// the checksum, so a repository legitimately holds a blob row and a
/// manifest row for one set of bytes with **independent** statuses, and
/// `find_in_repo_by_hash` is a `LIMIT 1` with no `ORDER BY` over them: it
/// answers "some row for these bytes". The path lookup below selects the
/// blob row for attachment, but its single status cannot replace the
/// pre-check over all rows carrying those bytes. With the blob row refused
/// and its manifest twin released, one selection admitted the push and the other
/// refused it, and the admitted manifest was one every read of it
/// refuses — an accepted document this registry cannot deliver (ADR
/// 0062). So the verdict comes from
/// [`ManifestDeliverabilityUseCase::terminal_constituents`](hort_app::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase::terminal_constituents),
/// the derivation the read path's own closure check asks: the strongest
/// terminal row per hash, ranked by the refusal precedence the domain
/// owns. One catalog call for every blob reference, so a push pays one
/// round trip for it and not one per reference, and the identity lookups
/// below stay what they are — presence, and the rows the group attach
/// consumes.
///
/// The **index-child** arm keeps reading its own row's status, and that
/// is not the same omission: the path-keyed resolution returns the one
/// row a child `GET` resolves, so there it is identity *and* the
/// deciding row, and its `rejection_reason` is the axis of the verdict
/// that actually refuses the child. An index additionally asks the
/// transitive question over its whole closure
/// ([`refuse_undeliverable_closure`]), which is the same derivation
/// again.
///
/// `Quarantined` still resolves as present — including a hold with no
/// self-resolving deadline. Hort quarantines at ingest and the manifest
/// PUT follows seconds later, so a hold-sensitive check would refuse
/// essentially every push; and under `provenance_mode: required` the
/// subject is held until its signature arrives, which ADR 0039 §10
/// exists to let the signer read and sign. Hence the status-only
/// predicate: widening it to the hydrated `provenance_hold_indefinite`
/// flag would break sign-after-push.
async fn resolve_referenced_blobs(
    ctx: &AppContext,
    repo: Uuid,
    name: &str,
    refs: &[ReferencedBlob],
    manifest_digest: &ContentHash,
) -> Result<ReferenceResolution, Box<Response>> {
    let mut config: Option<Artifact> = None;
    let mut layers: Vec<Artifact> = Vec::new();
    let mut absent: Vec<String> = Vec::new();

    // The verdict on every blob constituent, before any row is looked
    // up: one call, the read path's derivation, strongest first.
    let blob_verdicts = blob_constituent_verdicts(ctx, repo, refs).await?;
    // The refusal names the first of them, and the derivation already
    // ranked them — so the choice is not made a second time here. An
    // index has no blob constituents and so no entry.
    let mut terminal = match blob_verdicts.first() {
        Some(strongest) => Some(TerminalReference {
            digest: declared_spelling(refs, &strongest.content_hash),
            verdict: terminal_verdict_for(ctx, repo, strongest, manifest_digest).await?,
        }),
        None => None,
    };

    for r in refs {
        // A blob constituent the derivation has already judged: logged
        // here, per reference, because the refusal above names only one
        // of them and this line is the record of the others — digest AND
        // status, because without the status an operator has to compare
        // event timestamps to learn why the push was refused. It is
        // neither resolved nor absent: those bytes are known and decided
        // about, so no re-push changes the answer, and the identity
        // lookup below is not spent on it.
        if let Some(verdict) = blob_verdict_for(&blob_verdicts, r) {
            tracing::warn!(
                digest = %r.digest_raw,
                status = %verdict.status,
                role = ?r.role,
                "manifest references a terminally-blocked artifact; the push is refused \
                 with the refusal the read of this constituent would give"
            );
            continue;
        }
        // **A child manifest is resolved by a manifest path,
        // and a config / layer by a blob path.** Both use the pushing
        // name, but the roles are distinct: a repository can hold a
        // blob and a manifest at the same digest. Asking the hash-keyed
        // question for a child admitted an index over a row that is not a manifest at all:
        // arbitrary bytes pushed through the blob route leave a live row
        // under the same hash, the index committed, and the child `GET`
        // then answered `MANIFEST_UNKNOWN` — an advertised child this
        // registry will not serve (ADR 0062).
        //
        // The row's own layout is the fact in question and the only one
        // consulted: the manifest role prefix separates the two kinds
        // of row, and `(repository_id, path)` is unique. The
        // name-carrying path resolves one row, while the hash-keyed
        // lookup is a `LIMIT 1` with
        // no `ORDER BY` over a set a repository may legitimately hold
        // more than one member of. Nothing here reads the child's bytes;
        // a parse would be a second, weaker definition of "is this a
        // manifest" than the row delivery resolves.
        //
        // A child with no manifest row therefore joins `absent`, which
        // is the answer that was already true and already correct for
        // it: this name does not resolve that child manifest, the
        // refusal names the digest to send, and the push-then-retry path
        // reconciles once the child is pushed as a manifest.
        let constituent_path = match r.role {
            BlobRole::ChildManifest { .. } => oci_manifest_path(name, &r.hash),
            BlobRole::Config | BlobRole::Layer => oci_blob_path(name, &r.hash),
        };
        let lookup = ctx
            .artifact_use_case
            .find_in_repo_by_path(repo, &constituent_path)
            .await;
        let hit = match lookup {
            Ok(o) => o,
            Err(e) => {
                tracing::error!(error = %e, "referenced-constituent resolution failed");
                return Err(Box::new(OciError::Internal.into_response()));
            }
        };
        match hit {
            // The use case scopes each path lookup to `repo`; clients
            // cross-mount a blob into this name before pushing a manifest
            // that references it.
            //
            // Exhaustive on the status with no wildcard arm, so a sixth
            // `QuarantineStatus` variant is a compile error here rather
            // than a silent admission into the deliverable arm — which is
            // the direction that mints a manifest the registry cannot
            // deliver, and the one no test would notice.
            Some(a) => match a.quarantine_status {
                QuarantineStatus::Rejected | QuarantineStatus::ScanIndeterminate => {
                    // A terminal row is not a satisfied reference, and
                    // not an unknown blob either: the bytes are here and
                    // decided about. Logged per reference because the
                    // refusal names only one of them, so the record of
                    // the others is this line — digest AND status,
                    // because without the status an operator has to
                    // compare event timestamps to learn why the push was
                    // refused.
                    //
                    // **This is the index-child decision**, over the row
                    // a child `GET` resolves. A blob constituent reaches
                    // here only when its row was re-judged terminal
                    // between the derivation call above and this lookup,
                    // and taking the verdict then is the fail-closed
                    // answer for that race rather than a second place the
                    // blob question is decided.
                    tracing::warn!(
                        digest = %r.digest_raw,
                        status = %a.quarantine_status,
                        role = ?r.role,
                        "manifest references a terminally-blocked artifact; the push is refused \
                         with the refusal the read would give this row"
                    );
                    let verdict = if a.quarantine_status == QuarantineStatus::Rejected {
                        // The axis is a plain field here. `ArtifactUseCase`
                        // derives it from the artifact's own
                        // `ArtifactRejected` event during the load (the
                        // `artifacts` projection has no such column), so
                        // the format crate reads a field and never a
                        // stream (ADR 0008) — and it tells the two causes
                        // of an absent axis apart in its own log, which is
                        // why there is no second line for that here.
                        TerminalVerdict::Rejected {
                            axis: a.rejection_reason.as_ref().map(RejectionReason::wire_kind),
                        }
                    } else {
                        TerminalVerdict::ScanIndeterminate
                    };
                    let candidate = TerminalReference {
                        digest: r.digest_raw.clone(),
                        verdict,
                    };
                    if terminal.as_ref().is_none_or(|held| {
                        candidate.verdict.refusal_precedence() > held.verdict.refusal_precedence()
                    }) {
                        terminal = Some(candidate);
                    }
                }
                QuarantineStatus::None
                | QuarantineStatus::Quarantined
                | QuarantineStatus::Released => match r.role {
                    BlobRole::Config => {
                        if config.is_some() {
                            // Defensive — `parse_manifest_blobs` emits at
                            // most one config; two configs would be a
                            // parser regression.
                            tracing::warn!(
                                "multiple config blobs resolved; keeping first and ignoring extras"
                            );
                        } else {
                            config = Some(a);
                        }
                    }
                    BlobRole::Layer => layers.push(a),
                    // A child manifest of an image index is not attached as a
                    // group member (the index lands as a plain primary
                    // `manifest`; the index→child linkage is an
                    // `oci_index_member` content-reference edge, not a group
                    // role) — but it IS held against the descriptor that
                    // named it before being dropped.
                    BlobRole::ChildManifest {
                        position,
                        declared_size,
                    } => {
                        check_child_against_descriptor(r, position, declared_size, &a)
                            .map_err(|e| *e)?;
                    }
                },
            },
            None => {
                if matches!(r.role, BlobRole::ChildManifest { .. }) {
                    // Mirror the absent-layer path: a child pushed
                    // out-of-order (index before its platform manifests)
                    // is the expected retry case, surfaced as
                    // `MANIFEST_BLOB_UNKNOWN` at the call site.
                    tracing::warn!(
                        child_digest = %r.digest_raw,
                        "image index references an unknown child manifest; deferring until client retry"
                    );
                }
                absent.push(r.digest_raw.clone());
            }
        }
    }

    Ok(ReferenceResolution {
        config,
        layers,
        absent,
        terminal,
    })
}

/// The terminal verdict standing against each **blob** reference this
/// document declares, from the derivation the read path uses — strongest
/// first, one entry per hash, and nothing for a hash that is absent or
/// deliverable.
///
/// One call for the whole set. A per-reference fan-out would double the
/// round trips a push already spends on its identity lookups, and the
/// port says so in its own contract.
///
/// An **index** declares no blob references, so the slice is empty and
/// the call is not made: an index's constituents are documents, judged by
/// the path-keyed resolution and then by the closure walk, and asking
/// this question of its children would be asking about whatever row
/// happens to share their bytes.
///
/// `Err` is the fail-closed answer: not knowing whether a constituent is
/// deliverable is not the same as knowing it is (ADR 0007), and the read
/// path refuses the same failure.
async fn blob_constituent_verdicts(
    ctx: &AppContext,
    repo: Uuid,
    refs: &[ReferencedBlob],
) -> Result<Vec<TerminalConstituent>, Box<Response>> {
    let hashes: Vec<ContentHash> = refs
        .iter()
        .filter(|r| matches!(r.role, BlobRole::Config | BlobRole::Layer))
        .map(|r| r.hash.clone())
        .collect();
    if hashes.is_empty() {
        return Ok(Vec::new());
    }
    ctx.manifest_deliverability_use_case
        .terminal_constituents(repo, &hashes)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                constituent_count = hashes.len(),
                "manifest admission: the verdict on the declared blob constituents could not \
                 be resolved, so whether this manifest is deliverable is unknown; refusing \
                 the push"
            );
            Box::new(OciError::Internal.into_response())
        })
}

/// The verdict against `r`, if the derivation named its hash — and
/// [`None`] for every reference that is not a blob, because no entry can
/// name one.
fn blob_verdict_for<'a>(
    verdicts: &'a [TerminalConstituent],
    r: &ReferencedBlob,
) -> Option<&'a TerminalConstituent> {
    if !matches!(r.role, BlobRole::Config | BlobRole::Layer) {
        return None;
    }
    verdicts
        .iter()
        .find(|verdict| verdict.content_hash == r.hash)
}

/// The spelling the client used for `hash`, so a refusal names the digest
/// the publisher can match against its own document.
///
/// The derivation answers in CAS hashes; the declaration is what the
/// publisher holds. Falls back to the canonical `sha256:<hex>` form,
/// which is what the hash came from — a verdict can only name a hash this
/// document declared, so the fallback is unreachable rather than a
/// different answer, and it is here instead of an `expect` because a
/// refusal is a bad place to panic.
fn declared_spelling(refs: &[ReferencedBlob], hash: &ContentHash) -> String {
    refs.iter().find(|r| r.hash == *hash).map_or_else(
        || format!("sha256:{}", hash.as_ref()),
        |r| r.digest_raw.clone(),
    )
}

/// The refusal a terminal constituent earns, mapped from its status —
/// **one mapping** for every admission refusal the deliverability
/// derivation decides, direct constituent and closure constituent alike,
/// so the envelope a publisher meets is neither route-dependent nor
/// depth-dependent.
///
/// `context` is the document being pushed, which is what the axis
/// recovery logs its diagnosis against.
async fn terminal_verdict_for(
    ctx: &AppContext,
    repo_id: Uuid,
    constituent: &TerminalConstituent,
    context: &ContentHash,
) -> Result<TerminalVerdict, Box<Response>> {
    match constituent.status {
        // The axis comes from the one definition the read route's refusal
        // of the same constituent uses
        // (`manifests::terminal_constituent_axis`), so the disclosure is
        // the same one a read of this document would make.
        QuarantineStatus::Rejected => Ok(TerminalVerdict::Rejected {
            axis: crate::manifests::terminal_constituent_axis(
                ctx,
                repo_id,
                &constituent.content_hash,
                context.as_ref(),
            )
            .await,
        }),
        QuarantineStatus::ScanIndeterminate => Ok(TerminalVerdict::ScanIndeterminate),
        // Not reachable: `ConstituentStatusReader` can only name a status
        // `QuarantineStatus::is_terminal` holds for, and the two arms
        // above are that set, matched without a wildcard so a sixth
        // variant is a compile error here. A port that broke its own
        // contract is an answer hort cannot map, so it fails closed
        // rather than admitting the push.
        QuarantineStatus::None | QuarantineStatus::Quarantined | QuarantineStatus::Released => {
            tracing::error!(
                manifest_digest = %context,
                constituent = %constituent.content_hash,
                constituent_status = %constituent.status,
                "constituent-status reader named a non-terminal status as a terminal \
                 constituent; refusing the push"
            );
            Err(Box::new(OciError::Internal.into_response()))
        }
    }
}

/// Hold a **present** index child against the descriptor that named it.
///
/// Existence used to be the whole check: a row under the child's digest was
/// confirmed and dropped, so the descriptor's own statements about that
/// content were never read. The descriptor spec says they must be: "Before
/// consuming content targeted by a descriptor from untrusted sources, the byte
/// content SHOULD be verified against the digest string. Before calculating
/// the digest, the size of the content SHOULD be verified to reduce hash
/// collision space." — and of `size` itself, "If the length of the retrieved
/// content does not match the specified length, the content SHOULD NOT be
/// trusted."
///
/// Hort already has the digest half for free, and more strongly than the spec
/// asks: the child is resolved at the manifest path its own digest names, and
/// CAS reads are hash-verified on the way out (ADR 0003). What it did not have
/// is the size half — so that is what this adds, and it is cheap: `size_bytes`
/// arrives on the row the resolution already returned, so the check costs no
/// port call and no I/O.
///
/// # What is compared, and what is not
///
/// **`size`**: both a disagreement and an *absence* are a `MANIFEST_INVALID`
/// refusal of the index, before anything is minted. A disagreement is the
/// index making a false statement about content this registry would then
/// serve under it. An absence is the same document failing to make the
/// statement at all: the image spec lists `size` as REQUIRED in the same
/// wording it uses for `digest` — "This REQUIRED property specifies the size,
/// in bytes, of the raw content" — and a child whose `digest` does not
/// resolve is already refused, so there is no reading of the spec under which
/// one REQUIRED property is a hard refusal and its neighbour a log line. An
/// unreadable `size` (a float, a string, out of `i64` range) arrives here as
/// the same `None` and takes the same answer: the declaration hort cannot
/// read is a declaration it cannot hold the stored bytes against.
///
/// **The refusal is this function's and stays this function's.** It is
/// deliberately NOT a [`hort_domain::oci::DescriptorProblem`] variant, and
/// `index_child_descriptors` still projects an absent `size` as
/// `declared_size: None` rather than a fault. A fault is seen by **both**
/// constructors of `IndexChildren`: the admission constructor refuses on the
/// first one, which is what is wanted here, but the reader constructor
/// *skips* each one — and its caller derives the `oci_index_member`
/// content-reference edges that keep the storage GC off a member's bytes. A
/// missing `size` promoted to a fault would therefore make an
/// already-stored index silently drop that child's keepalive edge and leave
/// the bytes collectable. Admission may refuse the document; a reader of
/// already-stored bytes must not.
///
/// **`mediaType`**: deliberately NOT compared — and the question it looks
/// like it would answer is answered one step earlier instead. *Whether the
/// child is a manifest at all* is settled by the resolution that produced
/// `stored`: an index child is looked up at the name-carrying manifest path,
/// so a row reaching here is a manifest row by construction. What a
/// `mediaType` comparison would add on top is the *finer* distinction — index
/// versus single image, OCI versus Docker schema — and its apparent
/// counterpart cannot carry it: `Artifact::content_type` is not the
/// descriptor's `mediaType` but the `Content-Type` header whoever wrote that
/// row supplied, a pusher's manifest `PUT` or an upstream's response.
/// `size_bytes` is in a different class — a property of the bytes, so it is
/// the same number whichever row carries them.
///
/// The one sound check of that finer distinction would be against the child's
/// **own stored bytes** (`is_image_index` over them) rather than against a
/// header — the same "the body decides, never the declared media type" rule
/// [`pull_admission_claims`] records. It is not done here because it would
/// put one CAS read per child on the manifest `PUT` path, and this resolution
/// being a pure catalog read is what lets it run ahead of the mint at all.
///
/// Returns the refusal `Box`ed, the same reflex as this module's other
/// `Box<Response>` returns: an `axum` `Response` dwarfs the `()` success here.
fn check_child_against_descriptor(
    r: &ReferencedBlob,
    position: usize,
    declared_size: Option<i64>,
    stored: &Artifact,
) -> Result<(), Box<Response>> {
    let Some(declared) = declared_size else {
        tracing::warn!(
            child_digest = %r.digest_raw,
            descriptor = %format_args!("manifests[{position}]"),
            "image index child descriptor declares no readable `size`, which the image \
             spec requires; refusing the index"
        );
        // Never-echo, for the reason the size-disagreement arm below records:
        // the response carries a constant reason plus hort's own slot number
        // and nothing the declarant supplied — here there is not even a value
        // to withhold, because the field is absent or unreadable.
        return Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "image index child descriptor declares no readable `size`",
                    "descriptor": format!("manifests[{position}]"),
                })),
            }
            .into_response(),
        ));
    };
    if declared == stored.size_bytes {
        return Ok(());
    }
    tracing::warn!(
        child_digest = %r.digest_raw,
        descriptor = %format_args!("manifests[{position}]"),
        declared_size = declared,
        stored_size = stored.size_bytes,
        "image index child descriptor disagrees with the stored child's size; refusing \
         the index"
    );
    // Never-echo: both sizes are a declaration and a stored fact about the
    // client's own content, so they stay in the log line above and out of the
    // response. What the client gets is a constant reason plus hort's own slot
    // number — the publisher of the index is the publisher of the child, so it
    // can compare the two itself once it knows which child.
    Err(Box::new(
        OciError::ManifestInvalid {
            detail: Some(serde_json::json!({
                "reason": "image index child descriptor disagrees with the stored child's size",
                "descriptor": format!("manifests[{position}]"),
            })),
        }
        .into_response(),
    ))
}

/// The `content_references` membership claims a **pull-through** manifest
/// declares, derived from its body: `oci_index_member` per child for an
/// image index, `oci_config` + `oci_layer` per referenced blob for a
/// single-image manifest. `target =` each declared child/blob digest.
///
/// **This is the pull-through admission gate, and the claim set is its
/// success value — one parse, two uses.** `Err` is the refusal reason and
/// every leg that mints a pull-through manifest row must answer it by
/// refusing the pull *before* the mint. A caller spends no separate
/// [`refuse_past_assessment_budget`] beside this call: the bound and the
/// derivation decide the same question — may these bytes become a manifest
/// row here — and asking it twice over the same body is how the two answers
/// came to differ, one requiring `config.digest` while the other skipped a
/// descriptor it could not read.
///
/// The reason is upstream-derived text and exists for the leader's `warn!`
/// alone. The wire gets the one fixed admission message and nothing out of
/// the document — the sanitisation discipline
/// `DomainError::UpstreamMetadataInvalid` records.
///
/// **Register by digest, no existence check — and that is the mechanism,
/// not an omission.** A proxy descendant's edge is what makes it eligible
/// for the zero-window quarantine carve-out on its own later ingest
/// (ADR 0007, `referenced_descendant.rs`): the target-check reads exactly
/// these kinds, and before these edges were written at all, every proxy
/// descendant's check missed and took the full observation window. The
/// edge is necessary and not sufficient — the carve-out also needs this
/// manifest to be `Released`, so on a cold pull the whole closure is held
/// for the window and the edge pays off on the next touch. The hosted PUT path
/// gates its claims on in-repo resolution because ADR 0043 makes it
/// reject an unknown-blob manifest in the same breath; a pull-through
/// manifest's constituents legitimately are not here yet — the worker
/// fetches an index's children off the request path — so gating here would
/// mean never claiming them.
///
/// **The body decides whether this is an index, never the declared media
/// type.** `media_type` is the upstream's `Content-Type`, which an upstream
/// can get wrong; the body is the bytes that were hashed, verified against
/// the digest and stored, and it is what every other consumer of a pulled
/// manifest dispatches on. Deciding here on the header instead would mean a
/// structurally-index body served under an image-manifest `Content-Type`
/// gets its children ingested while its `oci_index_member` rows are never
/// written — the incomplete-membership defect the membership-edge backfill
/// exists to repair, and one digest verification cannot catch because the
/// bytes match their digest and only the header lies. A disagreement is
/// still worth knowing about, so it is logged; it just does not decide.
///
/// # A body this cannot parse is not mirrored at all
///
/// A parse failure refuses the pull. It used to yield **no** claims and let
/// the caller mint the manifest anyway, reasoning that the bytes matched the
/// digest the upstream declared — but a manifest body that does not parse is
/// one this registry can never serve, so nothing was being preserved by
/// storing it. Three things followed from storing it, and all three are
/// closed by refusing instead:
///
/// - It could never be served. `ManifestDeliverabilityUseCase` derives a
///   manifest's closure from the manifest's own bytes and fails closed when
///   the document being served is the body that will not parse, so such a row
///   answered `500` on every `GET` and `HEAD` for as long as it existed.
/// - A tag-mode pull wrote the tag onto it, publishing a reference that
///   resolves and then permanently fails — the thing ADR 0062 is named after.
/// - Its constituents got no claim against the storage GC, and nothing
///   re-derives a tree edge: the refcount reconcile reads `primary_content` /
///   `metadata_blob` off the artifact row and no relational row records what a
///   manifest references.
///
/// The hosted `PUT` path has refused exactly these bodies pre-mint all along
/// ([`parse_referenced_blobs`]), and the spec agrees independently: `config`
/// is REQUIRED on an image manifest and `manifests` on an index, so a body
/// this parse rejects is not a valid manifest to begin with (ADR 0011 — the
/// spec outranks the implementation).
///
/// What is **not** refused is an individual index-child descriptor that names
/// no addressable content: that is skipped, reported and costs its siblings
/// nothing — see [`parse_index_children_for_membership`]. The refusal here is
/// over a body whose shape does not parse at all.
///
/// One refusal here is not about the composition: a document whose **own
/// `mediaType` contradicts its own structure**
/// ([`hort_domain::oci::declared_media_type_contradicts_shape`]) is refused
/// too, and hort reads it perfectly well. A manifest's media type tells a
/// client how to parse the bytes, and a document that declares the other
/// shape does not say what it claims to say — mirroring it would make hort
/// the author of the mislabelling on every later pull, over content it
/// digest-verified. It shares this function's refusal rather than getting one
/// of its own because the caller has exactly one answer for "these bytes are
/// not mirrored", and this is not a second decision for a client to learn.
/// An absent or unrecognised declaration is **not** a contradiction and is
/// admitted; `mediaType` is SHOULD in both spec documents and a future type
/// is not one hort can call wrong.
///
/// Nor is an **index that binds no children** — `manifests: []`. The same
/// ADR 0011 reading that refuses the bodies above admits this one: the image
/// spec makes `manifests` REQUIRED and says "the size of the array MAY be
/// zero", so it is a valid document, and hort reads it perfectly well. It is
/// not one of [`hort_domain::oci::is_image_index`]'s hits — that predicate
/// keys on a non-empty array, and its criterion is what the deliverability
/// walk, the child ingest and the provenance cascade read as "there are
/// children to descend into" — so
/// [`hort_domain::oci::is_childless_image_index`] is the other half, and the
/// `oci-index-child-ingest` handler's own derivation asks it the same
/// question through the same call. The claim set is empty because the
/// document binds nothing, which is the state no edge is missing from: the
/// serve path answers `Deliverable` over an empty closure.
///
/// A body declaring `config` or `layers` **beside** an empty `manifests[]` is
/// not that document and is not admitted as one: the serve path reads those
/// bytes as an image (`is_image_index` is false, so the constituent walk
/// takes the single-image arm) and derives a closure that is not empty, so
/// minting it with no claims would leave its config and layers with no
/// membership claim from the manifest referencing them. It falls to
/// [`parse_manifest_blobs`] below, which derives the claims the serve path
/// also derives — admission and the read classify the same bytes the same
/// way.
///
/// An **insert** failure is a different animal and no longer reachable
/// here: there is no insert left in this function. The claims this returns
/// ride the referrer's own ingest transition, so a failed edge fails the
/// mint and the client's retry of the GET re-runs the whole pull. This was
/// a post-ingest index-write loop with a `warn!`-and-continue arm per edge,
/// which left the manifest committed and servable while a blob it
/// references carried one fewer claim against the storage GC — and nothing
/// repairs a tree edge afterwards, because the refcount-reconcile sweep
/// derives `primary_content` / `metadata_blob` from the artifact row and no
/// relational row records what a manifest references. A committed manifest
/// with no claim was not retriable; a failed GET is.
///
/// Idempotency is unchanged and now belongs to the transition: the upsert is
/// on `(repository_id, source_artifact_id, target_content_hash, kind)`, so a
/// re-pull of the same manifest refreshes the same rows.
pub(crate) fn pull_admission_claims(
    repo_id: Uuid,
    manifest_digest: &ContentHash,
    media_type: &str,
    body: &[u8],
) -> Result<Vec<ContentReferenceClaim>, String> {
    // The composition bound first, before any reference is collected: a
    // manifest declaring more than the composite scan can assemble is
    // refused without the per-descriptor work, exactly as on the PUT path.
    refuse_past_assessment_budget(body)?;

    // Two predicates, because `is_image_index` keys on a NON-EMPTY
    // `manifests[]` and an index may legitimately declare an empty one. The
    // first is "has children to enumerate"; the two together are "this body
    // is an index document and nothing else", which is the shape the
    // media-type cross-check and the claim derivation both mean. `||`
    // short-circuits, so a body with children is not parsed a second time to
    // learn it.
    let body_binds_children = hort_domain::oci::is_image_index(body);
    let body_is_index = body_binds_children || hort_domain::oci::is_childless_image_index(body);
    // The document against ITSELF, before the upstream's header is even
    // looked at, and ahead of the header observation below because an
    // observation about a document nothing will mirror is noise. A body whose
    // own `mediaType` names the other shape does not say what it claims to
    // say: the type tells a client how to parse these bytes, and these bytes
    // are not that shape. Mirroring it would make hort the author of the
    // mislabelling for every later pull, under its own name and over content
    // it digest-verified. An absent or unrecognised declaration is not a
    // contradiction and is admitted — see the predicate.
    if hort_domain::oci::declared_media_type_contradicts_shape(body) {
        return Err(format!(
            "the manifest's own mediaType {} contradicts its structure (the body is \
             {}index-shaped)",
            hort_domain::oci::declared_media_type(body).unwrap_or_default(),
            if body_is_index { "" } else { "not " }
        ));
    }
    if is_index_media_type(media_type) != body_is_index {
        tracing::warn!(
            %repo_id,
            manifest_digest = %manifest_digest,
            media_type,
            body_is_index,
            "OCI pull-through: upstream media type disagrees with the manifest body's \
             shape; membership edges follow the body"
        );
    }
    let referenced = if body_binds_children {
        parse_index_children_for_membership(body)
            .map_err(|detail| format!("image-index children did not parse: {detail}"))?
    } else {
        let parsed: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| format!("manifest body did not parse as JSON: {e}"))?;
        if body_is_index {
            // An index that binds no children, admitted with no claims.
            // Reaching here means its `manifests[]` is empty — a non-empty
            // one took the arm above — and that it declares no `config` and
            // no `layers`, so the serve path's single-image arm derives an
            // empty closure over the same bytes. The image spec permits
            // exactly that: `manifests` MUST be present and "the size of the
            // array MAY be zero" (ADR 0011 — the spec outranks the
            // implementation). So this is a document hort reads rather than
            // one it cannot: its closure is empty, which is why the serve
            // path answers `Deliverable` over it, and it binds nothing, so
            // an empty claim set is the whole truth about it. Falling
            // through to the single-image parse instead would refuse it for
            // a missing `config` it is not required to carry.
            Vec::new()
        } else {
            parse_manifest_blobs(&parsed, body)
                .map_err(|detail| format!("manifest blob descriptors did not parse: {detail}"))?
        }
    };

    Ok(membership_claims(&referenced, media_type))
}

/// Extract the `Content-Type` header as an owned `String`. Missing or
/// non-ASCII values land as `MANIFEST_INVALID` — the manifest push
/// path requires a valid media-type from the supported allowlist.
fn extract_media_type(headers: &HeaderMap) -> Result<String, Box<Response>> {
    let Some(value) = headers.get(CONTENT_TYPE) else {
        return Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "missing required Content-Type header",
                })),
            }
            .into_response(),
        ));
    };
    let Ok(s) = value.to_str() else {
        return Err(Box::new(
            OciError::ManifestInvalid {
                detail: Some(serde_json::json!({
                    "reason": "Content-Type header is not valid ASCII",
                })),
            }
            .into_response(),
        ));
    };
    // Strip any `;params` suffix. The allowlist keys on the type/subtype
    // only; `application/vnd.oci.image.manifest.v1+json; charset=utf-8`
    // must round-trip to the same allowlist hit.
    let trimmed = s.split(';').next().unwrap_or("").trim().to_string();
    Ok(trimmed)
}

/// Compute the SHA-256 of the manifest body. The returned
/// [`ContentHash`] parses the lowercase hex — this matches the `ingest`
/// path's `declared_sha256` column, which is also `ContentHash`-typed.
fn compute_sha256(bytes: &[u8]) -> ContentHash {
    let hex = hex::encode(Sha256::digest(bytes));
    hex.parse()
        .expect("sha2::Sha256::digest produces valid 64-char lowercase hex")
}

/// Build the 201 response for a successful manifest PUT. `Location`
/// echoes the request URL with the client's reference form (tag or
/// digest); `Docker-Content-Digest` carries the computed hash
/// regardless of reference form.
fn created_manifest_response(
    repo_key: &str,
    name: &str,
    reference: &str,
    hash: &ContentHash,
) -> Response {
    let location = format!("/v2/{repo_key}/{name}/manifests/{reference}");
    // `repo_key` / `name` / `reference` come from the request URL
    // captures; CRLF or other non-ASCII bytes in any segment produce
    // an `InvalidHeaderValue` from `from_str`. Routing through the
    // shared helper returns the canonical `NAME_UNKNOWN` 404 envelope
    // instead of panicking (which would degrade to 500 — a DoS
    // primitive).
    let location_header = match super::header_value_or_bad_request(&location) {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    let mut headers = HeaderMap::new();
    headers.insert(LOCATION, location_header);
    headers.insert(
        "Docker-Content-Digest",
        HeaderValue::from_str(&format!("sha256:{}", hash.as_ref()))
            .expect("sha256:<hex> is valid ASCII"),
    );
    (StatusCode::CREATED, headers, Body::empty()).into_response()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::to_bytes;
    use axum::http::Request as HttpRequest;
    use chrono::Utc;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    use crate::test_tracing::{capture_tracing, events_at};

    use hort_app::use_cases::test_support::{
        sample_artifact, sample_repository, GroupCommitInjection, MockArtifactGroupLifecyclePort,
        MockArtifactGroupRepository, MockArtifactLifecycle, MockArtifactMetadataRepository,
        MockArtifactRepository, MockConstituentStatusReader, MockContentReferenceIndex,
        MockEventStore, MockPolicyProjectionRepository, MockRefLifecyclePort, MockRefRegistryPort,
        MockRepositoryRepository, MockStoragePort,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::artifact_group::ArtifactGroup;
    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::mutable_ref::MutableRef;
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use hort_domain::events::DomainEvent;
    use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
    use hort_domain::ports::artifact_repository::ArtifactRepository;
    use hort_domain::ports::content_reference_index::{ContentReference, ContentReferenceIndex};
    use hort_domain::ports::ref_registry::RefRegistryPort;

    use hort_http_core::test_support::build_mock_ctx;

    /// The OCI name every PUT in this module pushes under. Named because the
    /// identity path carries it: a constituent seeded under another name is
    /// not the one the push resolves, which is what the name-scoping cases
    /// turn on.
    const PUSHED_NAME: &str = "library/nginx";

    // -------------------- Harness --------------------

    struct Harness {
        ctx: Arc<AppContext>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
        storage: Arc<MockStoragePort>,
        refs: Arc<MockRefRegistryPort>,
        #[allow(dead_code)]
        ref_lifecycle: Arc<MockRefLifecyclePort>,
        #[allow(dead_code)]
        artifact_groups: Arc<MockArtifactGroupRepository>,
        group_lifecycle: Arc<MockArtifactGroupLifecyclePort>,
        content_references: Arc<MockContentReferenceIndex>,
        // Only the provenance-hold fixture seeds a policy; every other
        // test runs on the harness's permissive global seed.
        policy_projections: Arc<MockPolicyProjectionRepository>,
        // Observe which ingest path ran via `lifecycle.scan_enqueues()`:
        // a normal / mixed / non-bundle manifest routes via `ingest_verified`,
        // which enqueues a scan ATOMICALLY with the transition (the seeded
        // HTTP-test policy carries `scan_backends: ["trivy"]`); a pure
        // Sigstore-bundle referrer routes via `ingest_signature_manifest` →
        // NO scan enqueued.
        lifecycle: Arc<MockArtifactLifecycle>,
        #[allow(dead_code)]
        events: Arc<MockEventStore>,
        /// The catalog read behind the ADR 0062 closure question, for the
        /// admission tests that drive its fail-closed arm.
        constituent_status: Arc<MockConstituentStatusReader>,
        /// Where `payload_metadata` lands — the mock lifecycle is wired
        /// through this repo exactly as the Postgres adapter's atomic
        /// artifact + metadata write is. The media-type tests read
        /// `oci_media_type` back out of it, because that one field is what
        /// the serve path turns into a `Content-Type`.
        artifact_metadata: Arc<MockArtifactMetadataRepository>,
    }

    fn harness() -> Harness {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = build_mock_ctx(handle);
        Harness {
            ctx,
            artifacts: mocks.artifacts,
            repositories: mocks.repositories,
            storage: mocks.storage,
            refs: mocks.refs,
            ref_lifecycle: mocks.ref_lifecycle,
            artifact_groups: mocks.artifact_groups,
            group_lifecycle: mocks.artifact_group_lifecycle,
            content_references: mocks.content_references,
            policy_projections: mocks.policy_projections,
            lifecycle: mocks.lifecycle,
            events: mocks.events,
            constituent_status: mocks.constituent_status,
            artifact_metadata: mocks.artifact_metadata,
        }
    }

    fn oci_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.format = RepositoryFormat::Oci;
        r
    }

    fn run<F, T>(f: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn test_principal() -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            // `claims` is the resolved set from the token (ADR 0012);
            // an empty set is the under-privileged shape these tests
            // start from and override per-case via
            // [`principal_with_claims`].
            claims: Vec::new(),
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn with_principal(mut req: axum::http::Request<Body>) -> axum::http::Request<Body> {
        // Wrap in `AuthenticatedPrincipal` via the test-support helper.
        hort_http_core::middleware::auth::test_support::inject_principal(
            &mut req,
            test_principal(),
        );
        req
    }

    /// Seed a blob artifact at `blobs/sha256:<hex>` with CAS content.
    /// Returns the hash for wiring into manifest JSON.
    fn seed_blob(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        content: &[u8],
    ) -> ContentHash {
        seed_blob_with_status(artifacts, storage, repo_id, content, QuarantineStatus::None)
    }

    /// [`seed_blob`] with an explicit quarantine status, for the
    /// reference-resolution cases that turn on the row's state rather
    /// than its existence.
    fn seed_blob_with_status(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        content: &[u8],
        status: QuarantineStatus,
    ) -> ContentHash {
        let hash = seed_blob_row_without_content(artifacts, repo_id, content, status);
        storage.insert_content(hash.clone(), content.to_vec());
        hash
    }

    fn seed_scoped_blob(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        name: &str,
        content: &[u8],
    ) -> ContentHash {
        let hash: ContentHash = hex::encode(Sha256::digest(content)).parse().unwrap();
        let mut artifact = sample_artifact(QuarantineStatus::None);
        artifact.repository_id = repo_id;
        artifact.path = oci_blob_path(name, &hash);
        artifact.sha256_checksum = hash.clone();
        artifact.size_bytes = content.len() as i64;
        artifacts.insert(artifact);
        storage.insert_content(hash.clone(), content.to_vec());
        hash
    }

    /// A seeded child manifest as an index fixture needs to declare it: the
    /// row's hash **and** the byte count that row carries.
    ///
    /// The two travel together from the seeding site rather than being
    /// re-derived where the index JSON is built, because the admission gate
    /// holds the descriptor's `size` against the stored row's. A fixture that
    /// builds the two independently can declare a size the child does not
    /// have — which is a refusal test, and must be written as one on purpose
    /// rather than reached by accident. (The fixture declared `"size": 0` for
    /// every child before that check existed, so every index in this corpus
    /// was non-conformant and nothing noticed.)
    #[derive(Clone, Debug)]
    struct SeededIndexChild {
        hash: ContentHash,
        size: i64,
    }

    /// A child manifest an index may legitimately name: a **manifest row**
    /// at the manifest path, whose CAS bytes are a real single-image
    /// manifest, over a config blob this repository holds.
    ///
    /// Every one of those halves is load-bearing, and the fixture used to
    /// have none of them — it wrapped [`seed_blob`], so it seeded a *blob*
    /// row with opaque bytes. Fifteen index tests in this module were green
    /// over that shape, including the positive
    /// `put_image_index_with_present_children_is_committed_as_manifest`,
    /// which therefore asserted that an index over blob rows commits: the
    /// exact push that makes this registry advertise a child it answers
    /// `MANIFEST_UNKNOWN` for. A fixture that keeps passing after admission
    /// starts asking the delivery question has not demonstrated the fix.
    ///
    /// - The **row at `manifests/<name>/sha256:<hex>`** is the identity
    ///   admission resolves, under [`PUSHED_NAME`] — the name every PUT in
    ///   this module uses, so a child seeded here belongs to the index that
    ///   binds it. [`seed_scoped_index_child`] is the form that takes
    ///   another name, which is how the name-scoping cases are stated.
    /// - The **parseable manifest body** is what the closure walk reads to
    ///   learn the child's own constituents. Opaque bytes are a legal state
    ///   (the walk warns and judges the child alone), but a corpus made
    ///   entirely of them never exercises the transitive step.
    /// - The **seeded config** makes the child genuinely deliverable rather
    ///   than deliverable-by-absence.
    ///
    /// `label` only has to be unique per child; the stored bytes are derived
    /// from it.
    fn seed_index_child(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        label: &[u8],
    ) -> SeededIndexChild {
        seed_index_child_with_status(artifacts, storage, repo_id, label, QuarantineStatus::None)
    }

    /// A child manifest row at the **name-free** path rows carried before the
    /// name moved into the identity key, which
    /// `migrations/047_oci_artifact_paths_carry_the_name.sql` rewrote. Seeded
    /// only to assert that admission no longer resolves one: its namespace is
    /// unknown, and unknown is not the pushing name.
    fn seed_name_free_index_child(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        label: &[u8],
    ) -> SeededIndexChild {
        let config = seed_blob(artifacts, storage, repo_id, &[label, b"-config"].concat());
        let body = build_manifest_json(&config, &[]);
        let hex = hex::encode(Sha256::digest(&body));
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = format!("manifests/sha256:{hex}");
        a.sha256_checksum = hash.clone();
        a.size_bytes = body.len() as i64;
        artifacts.insert(a);
        storage.insert_content(hash.clone(), body.clone());
        SeededIndexChild {
            hash,
            size: body.len() as i64,
        }
    }

    /// [`seed_index_child`] with an explicit status on the **child's own
    /// row** — for the admission cases that turn on the child's state
    /// rather than on its existence.
    fn seed_index_child_with_status(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        label: &[u8],
        status: QuarantineStatus,
    ) -> SeededIndexChild {
        // `seed_child_manifest` seeds under `PUSHED_NAME`.
        let config = seed_blob(artifacts, storage, repo_id, &[label, b"-config"].concat());
        seed_child_manifest(
            artifacts,
            storage,
            repo_id,
            &build_manifest_json(&config, &[]),
            status,
        )
    }

    /// [`seed_index_child`] under an explicit OCI name — the form the
    /// name-scoping cases take, where the child belongs to a name other than
    /// the one the index is pushed under.
    fn seed_scoped_index_child(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        name: &str,
        label: &[u8],
    ) -> SeededIndexChild {
        let config = seed_blob(artifacts, storage, repo_id, &[label, b"-config"].concat());
        seed_child_manifest_under_name(
            artifacts,
            storage,
            repo_id,
            &build_manifest_json(&config, &[]),
            QuarantineStatus::None,
            name,
        )
    }

    /// The one seeding site for a child manifest: a row at the **manifest**
    /// path under [`PUSHED_NAME`] carrying `status`, and `body` in CAS under
    /// the same hash.
    fn seed_child_manifest(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        body: &[u8],
        status: QuarantineStatus,
    ) -> SeededIndexChild {
        seed_child_manifest_under_name(artifacts, storage, repo_id, body, status, PUSHED_NAME)
    }

    fn seed_child_manifest_under_name(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        body: &[u8],
        status: QuarantineStatus,
        name: &str,
    ) -> SeededIndexChild {
        let hex = hex::encode(Sha256::digest(body));
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(status);
        a.repository_id = repo_id;
        a.path = oci_manifest_path(name, &hash);
        a.sha256_checksum = hash.clone();
        a.size_bytes = body.len() as i64;
        artifacts.insert(a);
        storage.insert_content(hash.clone(), body.to_vec());
        SeededIndexChild {
            hash,
            size: body.len() as i64,
        }
    }

    /// A blob row for `content` at the **blob** path and nothing else — no
    /// manifest row for those bytes. The shape an index child must not be
    /// satisfied by: the push route that produces it is the blob upload, so
    /// a client can leave one under any digest it likes.
    fn seed_blob_only_child(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        content: &[u8],
    ) -> SeededIndexChild {
        SeededIndexChild {
            hash: seed_blob(artifacts, storage, repo_id, content),
            size: content.len() as i64,
        }
    }

    /// An artifact **row** for `content`'s hash with **no CAS object behind
    /// it**. Reference resolution finds a same-repo, non-terminal row, and a
    /// read of the bytes behind it then fails — the state a storage fault
    /// leaves, and the branch the signature-layer door accepts rather than
    /// refuses.
    fn seed_blob_row_without_content(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        content: &[u8],
        status: QuarantineStatus,
    ) -> ContentHash {
        let hash: ContentHash = hex::encode(Sha256::digest(content)).parse().unwrap();
        let mut a = sample_artifact(status);
        a.repository_id = repo_id;
        a.path = oci_blob_path(PUSHED_NAME, &hash);
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        artifacts.insert(a);
        hash
    }

    /// Seed a blob in the `provenance_mode: required` hold-until-signed
    /// shape (ADR 0039 D4): `Quarantined`, with the observation-window
    /// **anchor** aged well past any window the caller's policy sets.
    ///
    /// The transient pair is NOT stamped here, deliberately: the schema
    /// stores only the anchor and
    /// `ArtifactUseCase::hydrate_quarantine_deadline` recomputes
    /// `quarantine_deadline` / `provenance_hold_indefinite` on every
    /// read, so a stamped value would be overwritten and reading it back
    /// would prove nothing. What makes the hold indefinite is this aged
    /// anchor plus a `Required` policy plus no `ProvenanceVerified` on
    /// the artifact's stream — see
    /// `put_with_indefinitely_held_layer_still_succeeds`.
    fn seed_indefinitely_held_blob(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        content: &[u8],
    ) -> ContentHash {
        let hash: ContentHash = hex::encode(Sha256::digest(content)).parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::Quarantined);
        a.repository_id = repo_id;
        a.path = oci_blob_path(PUSHED_NAME, &hash);
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::seconds(3600));
        artifacts.insert(a);
        storage.insert_content(hash.clone(), content.to_vec());
        hash
    }

    /// Build a minimal single-image manifest JSON pointing at the
    /// supplied config + layer digests. Returns the raw bytes (the
    /// handler computes the SHA of these).
    fn build_manifest_json(config_hash: &ContentHash, layer_hashes: &[ContentHash]) -> Vec<u8> {
        let layers: Vec<serde_json::Value> = layer_hashes
            .iter()
            .map(|h| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{}", h.as_ref()),
                    "size": 0,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", config_hash.as_ref()),
                "size": 0,
            },
            "layers": layers,
        });
        serde_json::to_vec(&body).unwrap()
    }

    /// Build a manifest with a `subject.digest` reference. Used for
    /// the content_references insert test.
    fn build_manifest_with_subject(
        config_hash: &ContentHash,
        layer_hashes: &[ContentHash],
        subject_hash: &ContentHash,
    ) -> Vec<u8> {
        let layers: Vec<serde_json::Value> = layer_hashes
            .iter()
            .map(|h| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{}", h.as_ref()),
                    "size": 0,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": "application/vnd.example.test",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", config_hash.as_ref()),
                "size": 0,
            },
            "layers": layers,
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{}", subject_hash.as_ref()),
                "size": 0,
            },
        });
        serde_json::to_vec(&body).unwrap()
    }

    #[test]
    fn subject_claim_projects_declared_descriptor_inputs() {
        let subject: ContentHash = "11".repeat(32).parse().unwrap();
        let image = serde_json::json!({
            "config": { "mediaType": "application/vnd.example.config+json" },
            "annotations": { "org.example.note": "present" },
        });
        // One document, parsed and raw: the claim reads its declared
        // descriptor inputs from the parse and its media type from the bytes,
        // so a fixture that let the two drift would be asserting over a
        // document that cannot exist.
        let body = serde_json::to_vec(&image).unwrap();
        let claim =
            subject_content_reference_claim(&Some(subject.clone()), &body, &None, &image, false)
                .unwrap();
        assert_eq!(claim.target_content_hash, subject);
        assert!(
            claim.metadata.get("name").is_none(),
            "the OCI name lives on the source artifact's identity path; a copy here \
             would be a second source of truth for one fact"
        );
        assert_eq!(
            claim.metadata["config_media_type"],
            "application/vnd.example.config+json"
        );
        assert_eq!(claim.metadata["annotations"], image["annotations"]);
        assert!(claim.metadata["artifact_type"].is_null());
        assert_eq!(claim.metadata["projection_version"], 2);
        assert_eq!(
            claim.metadata["media_type"],
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            "a config/layers body declaring nothing gets the type its structure implies"
        );
    }

    #[test]
    fn subject_claim_keeps_index_config_and_missing_annotations_absent() {
        let subject: ContentHash = "22".repeat(32).parse().unwrap();
        // An index that also carries a `config` member — the only shape that
        // can demonstrate the gate, and an admissible one: it binds a child,
        // so its own index declaration agrees with its structure and
        // `refuse_self_contradicting_media_type` lets it through.
        let index = serde_json::json!({
            "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": [{ "digest": format!("sha256:{}", "44".repeat(32)), "size": 7 }],
            "config": { "mediaType": "application/vnd.example.must-not-fallback" },
        });
        let index_body = serde_json::to_vec(&index).unwrap();
        let claim = subject_content_reference_claim(
            &Some(subject),
            &index_body,
            &Some("application/vnd.example.index".into()),
            &index,
            true,
        )
        .unwrap();
        assert!(claim.metadata.get("config_media_type").is_none());
        assert!(claim.metadata.get("annotations").is_none());
        assert_eq!(claim.metadata["projection_version"], 2);
        assert_eq!(
            claim.metadata["artifact_type"],
            "application/vnd.example.index"
        );
        assert_eq!(
            claim.metadata["media_type"],
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            "and the document's own declaration is what the claim carries"
        );

        let no_config = serde_json::json!({ "annotations": {} });
        let absent_config = subject_content_reference_claim(
            &Some("33".repeat(32).parse().unwrap()),
            &serde_json::to_vec(&no_config).unwrap(),
            &None,
            &no_config,
            false,
        )
        .unwrap();
        assert!(absent_config.metadata.get("config_media_type").is_none());
        assert_eq!(absent_config.metadata["annotations"], serde_json::json!({}));
    }

    /// Construct a PUT request with the right media-type + body.
    fn put_request(uri: &str, body: Vec<u8>) -> axum::http::Request<Body> {
        let req = HttpRequest::put(uri)
            .header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .body(Body::from(body))
            .unwrap();
        with_principal(req)
    }

    // -------------------- parse_manifest_tail --------------------

    #[test]
    fn parse_tail_accepts_tag_reference() {
        let t = parse_manifest_tail("library/nginx/manifests/v1").unwrap();
        assert_eq!(t.name, "library/nginx");
        assert_eq!(t.reference, "v1");
    }

    #[test]
    fn parse_tail_accepts_digest_reference() {
        let t = parse_manifest_tail("nginx/manifests/sha256:abc").unwrap();
        assert_eq!(t.name, "nginx");
        assert_eq!(t.reference, "sha256:abc");
    }

    #[test]
    fn parse_tail_rejects_missing_manifests_literal() {
        assert!(parse_manifest_tail("nginx/blobs/sha256:abc").is_none());
    }

    #[test]
    fn parse_tail_rejects_empty_name_or_reference() {
        assert!(parse_manifest_tail("/manifests/v1").is_none());
        assert!(parse_manifest_tail("nginx/manifests/").is_none());
    }

    // -------------------- PUT — happy path --------------------

    #[test]
    fn put_by_tag_commits_ingested_group_and_ref() {
        let (status, headers, group_count, ref_count) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            // Gather assertions from mocks after dispatch.
            let group_count = h.group_lifecycle.commit_call_count();
            let ref_count = h.refs.list(repo_id, "library/nginx").await.unwrap().len();
            // Also prove the manifest artifact got committed.
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let got = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap();
            assert!(got.is_some(), "manifest artifact must be committed");
            (status, headers, group_count, ref_count)
        });
        assert_eq!(status, StatusCode::CREATED);
        let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(loc, "/v2/myrepo/library/nginx/manifests/v1");
        let dcd = headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            dcd.starts_with("sha256:") && dcd.len() == "sha256:".len() + 64,
            "Docker-Content-Digest shape: {dcd}"
        );
        // Three add_member calls (manifest + config + 1 layer).
        assert_eq!(group_count, 3);
        assert_eq!(ref_count, 1, "ref count for library/nginx namespace");
    }

    /// INJ-4: a PUT to an out-of-grammar tag is rejected 400 `MANIFEST_INVALID`
    /// BEFORE any ingest / ref write — the tag validator runs before the state
    /// change, so a malformed tag can never become a stored ref. The body is a
    /// well-formed manifest over unseeded blobs (never resolved, because the
    /// tag check rejects first); the 400 with an `oci.tag:` reason proves the
    /// validator fired pre-ingest, and `group_count`/`ref_count` staying 0
    /// proves no state change. The response never echoes the offending bytes.
    #[test]
    fn put_manifest_out_of_grammar_tag_rejected_400_before_ingest() {
        let over_cap = "a".repeat(129);
        let cases: [(&str, &str); 4] = [
            ("..", "double-dot path traversal"),
            (".leadingdot", "leading dot"),
            ("-leadinghyphen", "leading hyphen"),
            (&over_cap, "129-byte over-cap tag"),
        ];
        for (uri_tag, label) in cases {
            let (status, body, group_count, ref_count) = run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                // Well-formed manifest body over UNSEEDED blobs — never
                // resolved, because the tag check rejects before blob
                // resolution / ingest.
                let config_hash: ContentHash = hex::encode(Sha256::digest(b"cfg")).parse().unwrap();
                let layer_hash: ContentHash =
                    hex::encode(Sha256::digest(b"layer")).parse().unwrap();
                let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));

                let router = router().with_state(h.ctx.clone());
                let uri = format!("/v2/myrepo/library/nginx/manifests/{uri_tag}");
                let resp = router.oneshot(put_request(&uri, body)).await.unwrap();
                let status = resp.status();
                let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                let group_count = h.group_lifecycle.commit_call_count();
                let ref_count = h.refs.list(repo_id, "library/nginx").await.unwrap().len();
                (status, rbody, group_count, ref_count)
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "case: {label}");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["errors"][0]["code"], "MANIFEST_INVALID",
                "case: {label}"
            );
            let reason = parsed["errors"][0]["detail"]["reason"]
                .as_str()
                .unwrap_or("");
            assert!(
                reason.starts_with("oci.tag: "),
                "case {label}: reason must be tagged `oci.tag:` ({reason})"
            );
            assert_eq!(
                group_count, 0,
                "case {label}: no ingest before tag rejection"
            );
            assert_eq!(
                ref_count, 0,
                "case {label}: no ref written before tag rejection"
            );
        }
    }

    // -------------------- PUT — causation integrity --------------------

    #[test]
    fn put_causation_integrity() {
        // Post-ingest events (group member × 3) MUST all:
        //   (a) carry causation_id = Some(manifest_event_id) —
        //       the event_id minted by the `ArtifactIngested` commit,
        //   (b) share a SINGLE correlation_id (the handler's per-
        //       request UUID).
        //
        // This is the load-bearing audit-trail contract (C1). The
        // ingest use case has its own internal correlation_id (a
        // separate scope — ingest orchestrates its own set of
        // transitions); post-ingest events use the handler's
        // correlation_id, a common ancestor the handler generated
        // up front.
        let (ok, cross_check) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);

            let router = router().with_state(h.ctx.clone());
            router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();

            // 1. Find the ArtifactIngested event_id via the lifecycle commits.
            let transitions = h.lifecycle.committed_transitions();
            let manifest_event_id = transitions
                .iter()
                .find_map(|(_, batch, _)| {
                    batch
                        .events
                        .iter()
                        .find(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
                        .map(|e| e.event_id)
                })
                .expect("ArtifactIngested must have been committed");

            // 2. Walk every group-commit batch. All must share the
            //    SAME correlation_id (proves the handler threaded
            //    one UUID through every call). All must have
            //    causation_id = Some(manifest_event_id).
            let group_commits = h.group_lifecycle.recorded_commits();
            assert!(
                group_commits.len() >= 3,
                "expected at least 3 add_member calls (manifest + config + layer), got {}",
                group_commits.len()
            );
            let handler_correlation_id = group_commits[0].batch.correlation_id;
            let mut violations: Vec<String> = Vec::new();
            for c in &group_commits {
                if c.batch.correlation_id != handler_correlation_id {
                    violations.push(format!(
                        "group batch role={} correlation_id {} != first {}",
                        c.member_role, c.batch.correlation_id, handler_correlation_id
                    ));
                }
                if c.batch.causation_id != Some(manifest_event_id) {
                    violations.push(format!(
                        "group batch role={} causation_id {:?} != Some({})",
                        c.member_role, c.batch.causation_id, manifest_event_id
                    ));
                }
            }

            // Also cross-check: the handler's correlation_id is
            // DIFFERENT from the ingest batch's internal correlation_id
            // (separate orchestration scopes). Not a correctness
            // invariant, but asserting it documents the split.
            let ingest_correlation_id = transitions
                .iter()
                .find_map(|(_, batch, _)| {
                    batch
                        .events
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
                        .then_some(batch.correlation_id)
                })
                .unwrap();

            (
                violations,
                (
                    handler_correlation_id,
                    ingest_correlation_id,
                    manifest_event_id,
                ),
            )
        });
        assert!(ok.is_empty(), "causation/correlation violations: {ok:?}");
        // Handler + ingest correlation_ids are distinct scopes.
        assert_ne!(
            cross_check.0, cross_check.1,
            "handler and ingest correlation_ids are independent"
        );
    }

    // -------------------- PUT — idempotence --------------------

    #[test]
    fn put_idempotence_second_put_emits_zero_new_events() {
        // First PUT commits a known set of events; an identical second
        // PUT must NOT emit new domain events. The invariant covers
        // three event families:
        //
        // 1. ArtifactIngested — `IngestUseCase::ingest` dedups on
        //    `(repo, path, hash)` via `find_by_path`. The mock
        //    `MockArtifactLifecycle.committed_transitions()` ticks once
        //    per accepted commit, so a stable count proves the dedup
        //    happened.
        //
        // 2. RefMoved — `RefUseCase::set` short-circuits at the use
        //    case layer when the new target equals the existing
        //    target (see `ref_use_case.rs` "no-op short-circuit").
        //    `MockRefLifecyclePort.recorded_moves()` grows ONLY on
        //    accepted commits, so a stable count proves the
        //    short-circuit fired.
        //
        // 3. ArtifactGroupMemberAdded — adapter-level invariant via
        //    `INSERT ON CONFLICT DO NOTHING` in the postgres adapter
        //    The use case ALWAYS delegates to `commit_member_added`
        //    and the mock's outcome path is
        //    Committed-by-default (it does not model ON CONFLICT). At
        //    the mock-router-test layer we therefore CANNOT assert
        //    "member event count stable" — that's an integration-test
        //    invariant. We DO assert `commit_call_count` grew by
        //    exactly the per-PUT delta (3: manifest + config + layer)
        //    so a regression that drops the delegation entirely would
        //    fail. The "zero new events" property for member-added
        //    must be re-asserted at the postgres adapter level.
        let (
            first_lifecycle,
            second_lifecycle,
            first_moves,
            second_moves,
            first_group_calls,
            second_group_calls,
        ) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";

            let resp1 = router
                .clone()
                .oneshot(put_request(uri, body.clone()))
                .await
                .unwrap();
            assert_eq!(resp1.status(), StatusCode::CREATED);
            let first_lifecycle = h.lifecycle.committed_transitions().len();
            let first_moves = h.ref_lifecycle.recorded_moves().len();
            let first_group_calls = h.group_lifecycle.commit_call_count();

            let resp2 = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp2.status(), StatusCode::CREATED);
            let second_lifecycle = h.lifecycle.committed_transitions().len();
            let second_moves = h.ref_lifecycle.recorded_moves().len();
            let second_group_calls = h.group_lifecycle.commit_call_count();
            (
                first_lifecycle,
                second_lifecycle,
                first_moves,
                second_moves,
                first_group_calls,
                second_group_calls,
            )
        });
        // 1. ArtifactIngested dedup — count unchanged.
        assert_eq!(
            first_lifecycle, second_lifecycle,
            "manifest ArtifactIngested must dedup; lifecycle commits grew from {first_lifecycle} to {second_lifecycle}"
        );
        // 2. RefMoved short-circuit — count unchanged. First PUT
        //    creates the tag (1 move); second PUT with same target
        //    must short-circuit (still 1).
        assert_eq!(
            first_moves, 1,
            "first tag-PUT must create exactly one ref move, got {first_moves}"
        );
        assert_eq!(
            first_moves, second_moves,
            "RefMoved must short-circuit on same-target PUT; recorded_moves grew from {first_moves} to {second_moves}"
        );
        // 3. ArtifactGroupMemberAdded delegation — adapter contract.
        //    Use case always delegates; mock cannot witness ON CONFLICT
        //    DO NOTHING. Assert the per-PUT delegation delta so a
        //    regression that breaks the delegation entirely is caught.
        let group_delta_per_put = 3; // manifest + config + layer
        assert_eq!(
            first_group_calls, group_delta_per_put,
            "first PUT must delegate add_member 3× (manifest + config + layer), got {first_group_calls}"
        );
        assert_eq!(
            second_group_calls,
            2 * group_delta_per_put,
            "second PUT must also delegate 3× (adapter-level ON CONFLICT DO NOTHING is the no-op guard); commit_call_count={second_group_calls}"
        );
    }

    // -------------------- #73 step 1: diagnosability --------------------
    //
    // `put_idempotence_second_put_emits_zero_new_events` above (and the
    // `*_idempotent_on_repush` / `oci_manifest_put_idempotent_*` tests
    // elsewhere in this module) already exercise the idempotent-success
    // path end to end and continue to pass unchanged — confirming no
    // behaviour change on the success path. The tests below cover the
    // NEW diagnosability behaviour: a genuine (non-idempotent) Conflict
    // from `add_member` is logged at `error!` with rich context, not
    // silently folded into an unlogged 500.

    /// #73 step 1 acceptance: a genuine (non-idempotent) `Conflict` from
    /// `add_member`'s manifest-attach call is logged at `error!` with
    /// the manifest digest, repo key, stage, and the full `DomainError`
    /// (variant + message) — not folded into a silent `warn!` the way
    /// it used to be. The response stays a 500 (no wire-behaviour
    /// change, per the directive's diagnosability-first scope); what
    /// changed is that the failure is now legible from the logs.
    #[test]
    fn divergent_add_member_conflict_is_logged_at_error_not_swallowed() {
        let (status, records) = capture_tracing(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
                let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
                let body = build_manifest_json(&config_hash, &[layer_hash]);

                // Force the FIRST add_member call (the "manifest" primary
                // attach) to observe a genuine divergence — mirrors the
                // real `commit_member_added` "primary role mismatch" /
                // "already belongs with a different role" Conflict shapes,
                // neither of which is idempotent-collapsible (see the
                // `group_attach_manifest` call site's own comment).
                h.group_lifecycle.inject(GroupCommitInjection::Conflict {
                    reason: "primary role mismatch: existing `config`, requested `manifest`".into(),
                });

                let router = router().with_state(h.ctx.clone());
                let resp = router
                    .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                    .await
                    .unwrap();
                resp.status()
            })
        });

        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "no wire-behaviour change: a genuine Conflict is still a 500"
        );

        let errors = events_at(
            &records,
            tracing::Level::ERROR,
            "hort_http_oci::manifests_write",
        );
        let error_event = errors
            .iter()
            .find(|e| {
                e.fields.contains("group-attach failed") && e.fields.contains("genuine error")
            })
            .map(|e| e.fields.clone());
        assert!(
            error_event.is_some(),
            "expected an ERROR-level log naming the group-attach failure as genuine; \
             captured records: {records:?}"
        );
        let msg = error_event.unwrap();
        assert!(
            msg.contains("stage=group_attach_manifest"),
            "expected the stage field in the log line, got: {msg}"
        );
        assert!(
            msg.contains("error=Domain(Conflict"),
            "expected the full DomainError (variant + message) via Debug formatting, got: {msg}"
        );
        // No pre-existing WARN-level "partial attachment" line for this
        // failure — confirms the old silent-warn path is gone, not just
        // supplemented.
        assert!(
            !events_at(
                &records,
                tracing::Level::WARN,
                "hort_http_oci::manifests_write"
            )
            .iter()
            .any(|e| e.fields.contains("partial attachment")),
            "the old warn!-level 'partial attachment' message must be fully replaced, not \
             merely supplemented"
        );
    }

    // -------------------- PUT — digest ref --------------------

    #[test]
    fn put_by_digest_does_not_emit_ref_moved() {
        // A digest-reference PUT must NOT create a tag ref. Two
        // independent witnesses for the same invariant:
        //
        // - Projection level (`refs.list().len() == 0`) — proves no
        //   ref row landed.
        // - Lifecycle level (`recorded_moves().len() == 0`) — proves
        //   the use case never even called `move_ref`. This is the
        //   tighter assertion: a future bug that emits a RefMoved
        //   event but rolls back the projection write would slip past
        //   the projection check, but `recorded_moves` would still
        //   tick. Both checks together guard the audit-trail integrity
        //   the OCI spec mandates for digest-self-naming PUTs.
        let (ref_count, recorded_moves_count) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{manifest_hex}");
            let resp = router.oneshot(put_request(&uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            (
                h.refs.list(repo_id, "library/nginx").await.unwrap().len(),
                h.ref_lifecycle.recorded_moves().len(),
            )
        });
        assert_eq!(
            ref_count, 0,
            "digest-reference PUT must not create a ref row"
        );
        assert_eq!(
            recorded_moves_count, 0,
            "digest-reference PUT must not invoke move_ref (no RefMoved event)"
        );
    }

    // -------------------- PUT — mismatched declared digest --------------------

    #[test]
    fn put_by_digest_with_mismatched_declared_returns_400_manifest_invalid() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let body = build_manifest_json(&config_hash, &[]);
            // Use the WRONG digest in the URL — any 64-char hex that
            // isn't the real body's SHA.
            let wrong_hex = "a".repeat(64);
            let router = router().with_state(h.ctx.clone());
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{wrong_hex}");
            let resp = router.oneshot(put_request(&uri, body)).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Must be MANIFEST_INVALID (NOT UNSUPPORTED).
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
    }

    // -------------------- PUT — subject --------------------

    #[test]
    fn put_with_subject_inserts_content_reference() {
        // Every ArtifactIngested also writes a `kind = "primary_content"`
        // refcount row (ADR 0020). So a PUT-with-subject now produces TWO
        // content_references rows: one `oci_subject` (from the OCI write
        // path, asserted here) and one `primary_content` (from the ingest
        // path, covered by dedicated tests in `hort-app::ingest_use_case`).
        // This test counts only `oci_subject` rows so the OCI Referrers
        // contract stays load-bearing without coupling to the ingest-path
        // refcount surface.
        let (status, oci_subject_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-bytes");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            // Count `oci_subject` rows specifically — the row pointing
            // at `subject_hash` from the manifest source artifact.
            let oci_subject_rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap()
                .len();
            (status, oci_subject_rows)
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            oci_subject_rows, 1,
            "content_references must carry one oci_subject row after PUT with subject"
        );
    }

    #[test]
    fn put_with_subject_reference_carries_expected_metadata() {
        // Sanity-check the metadata shape stored — the Referrers API
        // depends on `artifact_type` + `media_type` being present on
        // the row so the response body can rebuild the descriptor.
        let (kind, artifact_type_ok, media_type_ok) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-bytes");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);
            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            router.oneshot(put_request(uri, body)).await.unwrap();

            let rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "one row per subject");
            let r = &rows[0];
            (
                r.kind.clone(),
                r.metadata.get("artifact_type").is_some(),
                r.metadata.get("media_type").is_some(),
            )
        });
        assert_eq!(kind, "oci_subject");
        assert!(artifact_type_ok, "metadata.artifact_type must be present");
        assert!(media_type_ok, "metadata.media_type must be present");
    }

    /// **The acceptance for the `oci_subject` edge.** A failed subject edge
    /// takes the whole manifest PUT with it: no manifest artifact, no event
    /// on its stream, no edge — and a 500, not a 201 over a referrer that
    /// never recorded its claim.
    ///
    /// `oci_subject` targets the SUBJECT image's bytes, so this is not the
    /// referrer's own bookkeeping going missing — it is somebody else's
    /// bytes losing a claim. The storage GC deletes a CAS blob exactly when
    /// no `content_references` row targets its hash, and no sweep
    /// re-derives a tree edge (the refcount reconcile converges
    /// `primary_content` / `metadata_blob` from the artifact row, which
    /// records nothing about what a manifest references). A failed PUT is
    /// retriable; a committed referrer with no subject row was not
    /// repairable from the request path at all.
    #[test]
    fn put_with_failing_subject_edge_rolls_back_the_manifest() {
        let (status, subject_rows, manifest_present, event_batches) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-bytes");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            // Baseline: the two seeded blobs each committed their own
            // `primary_content` edge through the ingest, so count the
            // batches already recorded rather than assuming zero.
            let batches_before = h.events.appended_batches().len();

            h.content_references.fail_next_insert_for_kind(
                "oci_subject",
                DomainError::Invariant("simulated oci_subject insert failure".into()),
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();

            let subject_rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap()
                .len();
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let manifest_present = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            let event_batches = h.events.appended_batches().len() - batches_before;
            (status, subject_rows, manifest_present, event_batches)
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a failed claim on the subject's bytes must fail the PUT"
        );
        assert_eq!(subject_rows, 0, "no oci_subject row landed");
        assert!(
            !manifest_present,
            "no manifest artifact may survive the rolled-back PUT"
        );
        assert_eq!(
            event_batches, 0,
            "no event may survive the rolled-back PUT — not even ArtifactIngested"
        );
    }

    /// The counter-assertion: on the happy path ONE lifecycle call carries
    /// the manifest artifact AND its whole claim set — its own content, its
    /// `oci_subject`, and its `oci_config` membership claim. Without it the
    /// rollback test above would pass equally against a PUT that recorded no
    /// edge at all.
    ///
    /// The `oci_config` claim riding the same call is the point of the
    /// membership-edge conversion: this used to be a second write issued
    /// after the transition returned.
    #[test]
    fn put_with_subject_commits_the_edge_with_the_manifest_transition() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-bytes");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);

            let manifest = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .expect("manifest minted");

            // The manifest's own transition — the last recorded one, after
            // the two seeded blobs' mints — carries its own content claim,
            // the subject claim and the config membership claim.
            let manifest_edges: Vec<(String, String)> = h
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == manifest.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            assert_eq!(
                manifest_edges,
                vec![
                    (
                        "primary_content".to_string(),
                        manifest.sha256_checksum.as_ref().to_owned()
                    ),
                    ("oci_subject".to_string(), subject_hash.as_ref().to_owned()),
                    ("oci_config".to_string(), config_hash.as_ref().to_owned()),
                ],
                "the manifest's claim on its own bytes, on its subject's and on its \
                 config blob's, in one call"
            );
            let carrying: Vec<_> = h
                .lifecycle
                .ingest_edges()
                .into_iter()
                .filter(|(id, _)| *id == manifest.id)
                .collect();
            assert_eq!(
                carrying.len(),
                1,
                "one transition carries the manifest's whole edge set"
            );
            let rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0].metadata.get("name").is_none(),
                "the edge records no name: the source artifact's identity path carries it"
            );
            assert_eq!(
                rows[0].metadata["config_media_type"],
                "application/vnd.oci.image.config.v1+json"
            );
            assert!(rows[0].metadata.get("annotations").is_none());
        });
    }

    #[test]
    fn two_names_for_one_manifest_have_distinct_rows_and_subject_edges() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // The config is a constituent, so it has to exist UNDER EACH
            // pushing name — same bytes, one row per name, which is what the
            // name-scoped identity means and what cross-repo blob mount
            // exists to arrange.
            let names = ["first/image", "second/image"];
            let config_hash = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                names[0],
                b"config-multiname",
            );
            assert_eq!(
                config_hash,
                seed_scoped_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    names[1],
                    b"config-multiname"
                ),
                "one content hash, two names"
            );
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-multiname");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            for name in names {
                let uri = format!("/v2/myrepo/{name}/manifests/v1");
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_request(&uri, body.clone()))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::CREATED);
            }

            let first = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/first/image/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .expect("first name row");
            let second = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/second/image/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .expect("second name row");
            assert_ne!(first.id, second.id);
            let rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 2);
            let sources: std::collections::HashSet<_> =
                rows.iter().map(|row| row.source_artifact_id).collect();
            assert_eq!(sources, [first.id, second.id].into_iter().collect());
        });
    }

    /// **The acceptance for the single-image membership edges.** A failed
    /// `oci_layer` claim takes the whole manifest PUT with it: no manifest
    /// artifact, no event on its stream, and the `oci_config` claim the
    /// transition had already applied rolled back with it.
    ///
    /// These claim the CONFIG and LAYER blobs' bytes — other artifacts'
    /// content. The storage GC deletes a CAS blob exactly when no
    /// `content_references` row targets its hash, and no sweep re-derives a
    /// tree edge (the refcount reconcile converges `primary_content` /
    /// `metadata_blob` from the artifact row, which records nothing about
    /// what a manifest references). Before the conversion this was two
    /// post-ingest insert loops: a failure left a live, servable manifest
    /// whose layers were collectable and nothing in the request path could
    /// repair it. A failed PUT is retriable.
    #[test]
    fn put_with_failing_layer_edge_rolls_back_the_manifest() {
        let (status, config_rows, layer_rows, manifest_present, event_batches) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));
            let manifest_hex = hex::encode(Sha256::digest(&body));

            // The two seeded blobs each committed their own
            // `primary_content` edge through the ingest, so count the
            // batches already recorded rather than assuming zero.
            let batches_before = h.events.appended_batches().len();

            // Target the LAYER claim, which the transition applies AFTER
            // the config claim — so this is about the rollback of an
            // earlier edge, not about a single-edge failure.
            h.content_references.fail_next_insert_for_kind(
                "oci_layer",
                DomainError::Invariant("simulated oci_layer insert failure".into()),
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();

            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap()
                .len();
            let layer_rows = h
                .content_references
                .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                .await
                .unwrap()
                .len();
            let manifest_present = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let event_batches = h.events.appended_batches().len() - batches_before;
            (
                status,
                config_rows,
                layer_rows,
                manifest_present,
                event_batches,
            )
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a failed claim on a layer's bytes must fail the PUT"
        );
        assert_eq!(layer_rows, 0, "no oci_layer row landed");
        assert_eq!(
            config_rows, 0,
            "the oci_config claim the transition applied first rolled back with it"
        );
        assert!(
            !manifest_present,
            "no manifest artifact may survive the rolled-back PUT"
        );
        assert_eq!(
            event_batches, 0,
            "no event may survive the rolled-back PUT — not even ArtifactIngested"
        );
    }

    /// **The acceptance for the image-index membership edges.** A failed
    /// `oci_index_member` claim takes the whole index PUT with it: no index
    /// artifact, no event on its stream, no row.
    ///
    /// An index's claim is on its CHILDREN's bytes, and a live index is the
    /// only thing keeping them out of the storage GC — the refcount query
    /// counts rows of every kind against a target hash.
    #[test]
    fn put_image_index_with_failing_member_edge_rolls_back_the_index() {
        let (status, member_rows, index_present, event_batches) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"amd64-child-manifest");
            let media = "application/vnd.oci.image.index.v1+json";
            let body = build_index_json(std::slice::from_ref(&child), media);
            let index_hex = hex::encode(Sha256::digest(&body));

            let batches_before = h.events.appended_batches().len();
            h.content_references.fail_next_insert_for_kind(
                "oci_index_member",
                DomainError::Invariant("simulated oci_index_member insert failure".into()),
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(uri, body, media))
                .await
                .unwrap();
            let status = resp.status();

            let member_rows = h
                .content_references
                .find_by_target(repo_id, &child.hash, Some("oci_index_member"))
                .await
                .unwrap()
                .len();
            let index_present = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let event_batches = h.events.appended_batches().len() - batches_before;
            (status, member_rows, index_present, event_batches)
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a failed claim on a child manifest's bytes must fail the PUT"
        );
        assert_eq!(member_rows, 0, "no oci_index_member row landed");
        assert!(
            !index_present,
            "no index artifact may survive the rolled-back PUT"
        );
        assert_eq!(event_batches, 0, "no event may survive the rolled-back PUT");
    }

    /// The counter-assertion for the index case: ONE lifecycle call carries
    /// the index artifact AND an `oci_index_member` claim per declared
    /// child. Without it the rollback test above would pass equally against
    /// a PUT that claimed nothing.
    #[test]
    fn put_image_index_commits_member_claims_with_the_index_transition() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child_a =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"amd64-child-manifest");
            let child_b =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"arm64-child-manifest");
            let media = "application/vnd.oci.image.index.v1+json";
            let body = build_index_json(&[child_a.clone(), child_b.clone()], media);
            let index_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(uri, body, media))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);

            let index = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .expect("index minted");

            let index_edges: Vec<(String, String)> = h
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == index.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            assert_eq!(
                index_edges,
                vec![
                    (
                        "primary_content".to_string(),
                        index.sha256_checksum.as_ref().to_owned()
                    ),
                    (
                        "oci_index_member".to_string(),
                        child_a.hash.as_ref().to_owned()
                    ),
                    (
                        "oci_index_member".to_string(),
                        child_b.hash.as_ref().to_owned()
                    ),
                ],
                "the index's claim on its own bytes and on both children's, in one call"
            );
            let carrying: Vec<_> = h
                .lifecycle
                .ingest_edges()
                .into_iter()
                .filter(|(id, _)| *id == index.id)
                .collect();
            assert_eq!(
                carrying.len(),
                1,
                "one transition carries the index's whole edge set"
            );
        });
    }

    /// The gate that makes claiming-before-resolving safe: a manifest whose
    /// layer the client has not pushed yet is still minted — unchanged
    /// contract, the retry-after-pushing path stays idempotent — and it
    /// carries NO membership claim.
    ///
    /// This is the pin on the ordering worry that previously kept these
    /// edges outside the transition. `oci_config` / `oci_layer` /
    /// `oci_index_member` are tree-edge kinds that the
    /// referenced-tree-descendant predicate counts, so a claim naming a
    /// blob the repository does not hold would hand that blob's own later
    /// ingest the zero-window quarantine carve-out — once this manifest is
    /// released — on the strength of an edge written for content that did
    /// not exist. Resolving before the
    /// mint removes the possibility instead of mitigating it: there is no
    /// membership claim on this path to be wrong about. The `oci_subject`
    /// claim is deliberately NOT gated this way — a referrer for a subject
    /// this repository lacks is legitimate OCI Referrers usage and
    /// `oci_subject` is not on the descendant predicate.
    #[test]
    fn put_with_missing_blob_mints_the_manifest_with_no_membership_claims() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            // Never pushed — the layer the client still owes.
            let missing_hash: ContentHash = hex::encode(Sha256::digest(b"never-pushed-layer"))
                .parse()
                .unwrap();
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&missing_hash));
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

            let manifest = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .expect("manifest must persist so client retry reconciles");

            let manifest_edges: Vec<(String, String)> = h
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == manifest.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            assert_eq!(
                manifest_edges,
                vec![(
                    "primary_content".to_string(),
                    manifest.sha256_checksum.as_ref().to_owned()
                )],
                "an unknown-blob manifest claims its own bytes and nothing else — no \
                 oci_config for the blob that DID resolve either, because the resolution \
                 as a whole was incomplete"
            );
            assert_eq!(
                h.content_references.entry_count(),
                // The manifest's own `primary_content` row and nothing
                // else. `seed_blob` inserts the config blob's artifact row
                // directly, so that blob never ran an ingest and has no row
                // of its own here.
                1,
                "no membership row exists anywhere for an unknown-blob manifest"
            );
        });
    }

    // ----------------------------------------------------------------
    // Signature manifest routing: signatures are NOT quarantined —
    // route a pure Sigstore-bundle referrer to the narrow
    // `ingest_signature_manifest` path; everything else stays on
    // `ingest_verified`. The distinguishing observable is the scan-job
    // enqueue: `ingest_verified` enqueues a scan (the seeded HTTP-test
    // policy carries `scan_backends: ["trivy"]`); the narrow path does
    // NOT. The `oci_subject` content-reference write is unchanged on
    // both paths.
    // ----------------------------------------------------------------

    const SIGSTORE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

    /// Build a referrer manifest whose layers all carry `layer_media_types`
    /// (in order), with a `subject.digest` pointing at `subject_hash` and a
    /// declared `artifactType`. The config + every layer digest are seeded
    /// blobs so the OCI write path's blob resolution succeeds.
    fn build_referrer_manifest(
        config_hash: &ContentHash,
        layers: &[(&str, &ContentHash)],
        subject_hash: &ContentHash,
        artifact_type: &str,
    ) -> Vec<u8> {
        let layer_values: Vec<serde_json::Value> = layers
            .iter()
            .map(|(mt, h)| {
                serde_json::json!({
                    "mediaType": mt,
                    "digest": format!("sha256:{}", h.as_ref()),
                    "size": 0,
                })
            })
            .collect();
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": artifact_type,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", config_hash.as_ref()),
                "size": 0,
            },
            "layers": layer_values,
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{}", subject_hash.as_ref()),
                "size": 0,
            },
        });
        serde_json::to_vec(&body).unwrap()
    }

    /// A cosign signature manifest pushed to a repository whose format the
    /// OCI handler does not declare commits nothing, leaves no manifest
    /// bytes in CAS, and answers exactly as a push to a key naming nothing.
    /// The OCI protocol serves only `oci`, so the write extractor resolves
    /// the `podman` repository as missing, before the manifest body is read
    /// and long before the signature path's own ingest could refuse it.
    #[test]
    fn a_signature_manifest_into_a_podman_repository_answers_as_a_missing_key() {
        use hort_http_core::test_support::protocol_gate::sorted_headers;

        let push = |with_repo: bool| {
            run(async {
                let h = harness();
                let mut repo = oci_repo("myrepo");
                repo.format = RepositoryFormat::Podman;
                let repo_id = repo.id;
                if with_repo {
                    h.repositories.insert(repo);
                }
                let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sig-config-bytes");
                let bundle_hash = seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &well_formed_bundle_bytes("the-signing-key"),
                );
                let subject_hash =
                    seed_blob(&h.artifacts, &h.storage, repo_id, b"the-signed-image");
                let body = build_referrer_manifest(
                    &config_hash,
                    &[(SIGSTORE_BUNDLE_MEDIA_TYPE, &bundle_hash)],
                    &subject_hash,
                    SIGSTORE_BUNDLE_MEDIA_TYPE,
                );
                let manifest_hash: ContentHash =
                    hex::encode(Sha256::digest(&body)).parse().unwrap();

                let router = router().with_state(h.ctx.clone());
                let uri = "/v2/myrepo/library/nginx/manifests/sha256.sig";
                let resp = router.oneshot(put_request(uri, body)).await.unwrap();
                let status = resp.status();
                let headers = sorted_headers(resp.headers());
                let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let manifest_row = h
                    .artifacts
                    .find_by_path(
                        repo_id,
                        &format!("manifests/library/nginx/sha256:{}", manifest_hash.as_ref()),
                    )
                    .await
                    .unwrap()
                    .is_some();
                let in_cas = h.storage.stored_hashes().contains(&manifest_hash);
                (
                    (
                        status,
                        headers,
                        String::from_utf8_lossy(&bytes).into_owned(),
                    ),
                    (h.lifecycle.committed_transitions().len(), in_cas),
                    manifest_row,
                )
            })
        };
        let (wrong, stored, manifest_row) = push(true);
        let (missing, ..) = push(false);
        assert_eq!(
            wrong, missing,
            "a `podman` repository answered differently from no repository"
        );
        assert_eq!(wrong.0, StatusCode::NOT_FOUND, "{wrong:?}");
        assert!(!wrong.2.contains("podman"), "{wrong:?}");
        assert_eq!((stored, manifest_row), ((0, false), false));
    }

    /// (a) A PUT of a PURE Sigstore-bundle referrer (subject.digest set,
    /// single bundle layer) routes to `ingest_signature_manifest`:
    /// the artifact is status `None`, NO scan job is enqueued, and the
    /// `oci_subject` content-reference row is still written.
    ///
    /// **The readable-and-well-formed branch of the door.** The layer blob
    /// carries a genuine Sigstore-bundle shape, so the shape check passes and
    /// the narrow signature path still fires — the exemption is narrowed by
    /// the door, not broken by it. The bytes used to be an opaque
    /// `b"the-cosign-bundle-json"` placeholder, which is material no verifier
    /// in the system could read; a fixture standing on it was asserting an
    /// exemption for a push hort now refuses.
    #[test]
    fn put_pure_sigstore_bundle_referrer_is_not_quarantined_or_scanned() {
        let (status, scan_calls, oci_subject_rows, artifact_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sig-config-bytes");
            let bundle_hash = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &well_formed_bundle_bytes("the-signing-key"),
            );
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-signed-image");
            let body = build_referrer_manifest(
                &config_hash,
                &[(SIGSTORE_BUNDLE_MEDIA_TYPE, &bundle_hash)],
                &subject_hash,
                SIGSTORE_BUNDLE_MEDIA_TYPE,
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/sha256.sig";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();

            let scan_calls = h.lifecycle.scan_enqueues().len();
            let oci_subject_rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap()
                .len();
            // The committed manifest artifact must be status None.
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let artifact_status = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .map(|a| a.quarantine_status);
            (status, scan_calls, oci_subject_rows, artifact_status)
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            scan_calls, 0,
            "a pure Sigstore-bundle referrer must NOT enqueue a scan job (narrow path)"
        );
        assert_eq!(
            oci_subject_rows, 1,
            "the oci_subject content-reference row must still be written"
        );
        assert_eq!(
            artifact_status,
            Some(QuarantineStatus::None),
            "the signature manifest artifact must be status None (not quarantined)"
        );
    }

    /// (b) THE SECURITY GUARD — a MIXED manifest (one bundle layer + one
    /// runnable `tar+gzip` layer, subject.digest set) is NOT exempted: it
    /// stays on `ingest_verified` and IS scanned. A pusher cannot smuggle a
    /// runnable layer past the scanner by labelling one layer a bundle.
    ///
    /// Also pins that the signature-layer door runs strictly INSIDE the
    /// exemption and never widens it: this manifest's bundle layer carries
    /// `b"a-real-bundle"`, which is not a well-formed bundle, and the push is
    /// still accepted — because a mixed manifest is not a signature manifest
    /// at all, so the door never sees it and the generic scanned path owns
    /// the outcome.
    #[test]
    fn put_mixed_bundle_plus_tar_gzip_referrer_is_still_scanned() {
        let scan_calls = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"mixed-config-bytes");
            let bundle_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"a-real-bundle");
            let malware_hash =
                seed_blob(&h.artifacts, &h.storage, repo_id, b"runnable-malware-layer");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"victim-image");
            let body = build_referrer_manifest(
                &config_hash,
                &[
                    (SIGSTORE_BUNDLE_MEDIA_TYPE, &bundle_hash),
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &malware_hash),
                ],
                &subject_hash,
                SIGSTORE_BUNDLE_MEDIA_TYPE,
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/sha256.sig";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            h.lifecycle.scan_enqueues().len()
        });
        assert_eq!(
            scan_calls, 1,
            "a MIXED manifest carrying a runnable tar+gzip layer must NOT be exempted — it stays scanned (anti-scan-evasion guard)"
        );
    }

    /// (c) A normal image manifest (NO subject, tar+gzip layers) is
    /// unchanged: it routes via `ingest_verified` and IS scanned.
    #[test]
    fn put_normal_image_manifest_is_scanned_unchanged() {
        let scan_calls = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            h.lifecycle.scan_enqueues().len()
        });
        assert_eq!(
            scan_calls, 1,
            "a normal image manifest must stay on ingest_verified and be scanned"
        );
    }

    /// (d) A non-Sigstore referrer (subject.digest set, single SBOM-typed
    /// layer) is NOT exempted — only PURE Sigstore-bundle referrers are.
    /// It stays on `ingest_verified` and IS scanned.
    #[test]
    fn put_non_sigstore_sbom_referrer_is_still_scanned() {
        let (scan_calls, oci_subject_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sbom-config-bytes");
            let sbom_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-spdx-sbom");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"described-image");
            let body = build_referrer_manifest(
                &config_hash,
                &[("application/spdx+json", &sbom_hash)],
                &subject_hash,
                "application/spdx+json",
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/sha256.sbom";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let scan_calls = h.lifecycle.scan_enqueues().len();
            // The oci_subject row is still written (the referrer machinery
            // is unchanged) — only the lifecycle treatment differs.
            let oci_subject_rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap()
                .len();
            (scan_calls, oci_subject_rows)
        });
        assert_eq!(
            scan_calls, 1,
            "a non-Sigstore (SBOM) referrer must stay on ingest_verified and be scanned"
        );
        assert_eq!(
            oci_subject_rows, 1,
            "oci_subject row still written for the SBOM referrer"
        );
    }

    // ----------------------------------------------------------------
    // The door: a layer declared as signature material must BE that
    // material. Four branches, named explicitly on each test — bytes
    // readable and unparseable (refuse), bytes readable and well-formed
    // (accept, narrow path still fires), bytes unreadable from CAS
    // (accept, logged), and an unrecognised media type (never reaches
    // the door at all — the generic scanned path).
    // ----------------------------------------------------------------

    const COSIGN_SIMPLESIGNING_MEDIA_TYPE: &str =
        "application/vnd.dev.cosign.simplesigning.v1+json";

    /// Bytes that are **well-formed** as a Sigstore v0.3 bundle: the
    /// structural members the door requires, and nothing more.
    ///
    /// Deliberately not a *valid* signature. The door checks shape, never
    /// validity — a test that wired a real signature in here would be
    /// asserting the verify path's job on the push path, which is precisely
    /// the thing the door must not start doing. `hint` varies the bytes so
    /// two layers of one manifest get two different CAS hashes.
    fn well_formed_bundle_bytes(hint: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": { "publicKey": { "hint": hint } },
            "dsseEnvelope": {
                "payload": "e30=",
                "payloadType": "application/vnd.in-toto+json",
                "signatures": [ { "sig": "AA==" } ],
            },
        }))
        .unwrap()
    }

    /// Bytes that are **well-formed** as a cosign `simplesigning` payload:
    /// the one field the keyed verifier binds. Same shape-not-validity rule
    /// as [`well_formed_bundle_bytes`] — the digest is not even required to
    /// name this push's subject, because a payload binding the wrong digest
    /// is readable material whose binding fails, which is a finding for the
    /// verify path and not a reason to refuse a push.
    fn well_formed_simplesigning_bytes(digest_hex: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "critical": {
                "identity": { "docker-reference": "example.com/app" },
                "image": { "docker-manifest-digest": format!("sha256:{digest_hex}") },
                "type": "cosign container image signature",
            },
            "optional": serde_json::Value::Null,
        }))
        .unwrap()
    }

    /// Read the `errors[0]` object out of an OCI error response body.
    async fn error_envelope(resp: Response) -> serde_json::Value {
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        parsed["errors"][0].clone()
    }

    /// **Bytes readable and unparseable → REFUSE** (keyless carriage).
    ///
    /// A manifest declaring two Sigstore-bundle layers, the first a genuine
    /// bundle and the second unparseable rubbish. The push is refused with
    /// 400 `MANIFEST_INVALID` naming the SECOND layer — so the check runs
    /// over every declared layer, not just the first — and nothing is
    /// committed: no manifest artifact, no scan, no `oci_subject` row.
    ///
    /// `MANIFEST_INVALID` rather than the neighbouring
    /// `MANIFEST_BLOB_UNKNOWN`: the blob is present and merely is not what
    /// it claims, which is the manifest being invalid rather than a
    /// reference being unsatisfiable. It is also the code this path already
    /// answers for "declared media type does not match manifest shape" one
    /// level up, in `check_declared_media_type_matches_shape`.
    #[test]
    fn put_signature_referrer_with_an_unparseable_bundle_layer_is_refused() {
        let (status, envelope, scan_calls, minted, oci_subject_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sig-config-bytes");
            let good_hash = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &well_formed_bundle_bytes("key-a"),
            );
            let junk_hash = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                b"not a sigstore bundle at all",
            );
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-victim-image");
            let body = build_referrer_manifest(
                &config_hash,
                &[
                    (SIGSTORE_BUNDLE_MEDIA_TYPE, &good_hash),
                    (SIGSTORE_BUNDLE_MEDIA_TYPE, &junk_hash),
                ],
                &subject_hash,
                SIGSTORE_BUNDLE_MEDIA_TYPE,
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/sha256.sig",
                    body,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let envelope = error_envelope(resp).await;
            let minted = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let oci_subject_rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap()
                .len();
            (
                status,
                envelope,
                h.lifecycle.scan_enqueues().len(),
                minted,
                oci_subject_rows,
            )
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(envelope["code"], "MANIFEST_INVALID");
        assert_eq!(
            envelope["detail"]["layer_digest"],
            format!(
                "sha256:{}",
                hex::encode(Sha256::digest(b"not a sigstore bundle at all"))
            ),
            "the detail must name the offending layer digest — and it is the SECOND \
             layer, so the check covers every declared layer"
        );
        assert_eq!(envelope["detail"]["media_type"], SIGSTORE_BUNDLE_MEDIA_TYPE);
        assert!(
            !minted,
            "a refused push must leave no manifest artifact behind — the door runs \
             before the mint"
        );
        assert_eq!(
            scan_calls, 0,
            "nothing was ingested, so nothing was scanned"
        );
        assert_eq!(
            oci_subject_rows, 0,
            "no content-reference edge may survive a refused push"
        );
    }

    /// **Bytes readable and unparseable → REFUSE** (keyed carriage): the
    /// same rule for a `simplesigning` layer whose blob is not a
    /// simplesigning payload. The door's predicate here IS the keyed
    /// verifier's readability test (`simplesigning_subject_digest`), so it
    /// cannot refuse a payload that verifier could have read.
    #[test]
    fn put_signature_referrer_with_an_unparseable_simplesigning_layer_is_refused() {
        let (status, envelope, minted) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"keyed-config-bytes");
            let junk_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"{\"critical\":{}}");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"keyed-victim-image");
            let body = build_referrer_manifest(
                &config_hash,
                &[(COSIGN_SIMPLESIGNING_MEDIA_TYPE, &junk_hash)],
                &subject_hash,
                COSIGN_SIMPLESIGNING_MEDIA_TYPE,
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/sha256.sig",
                    body,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let envelope = error_envelope(resp).await;
            let minted = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            (status, envelope, minted)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(envelope["code"], "MANIFEST_INVALID");
        assert_eq!(
            envelope["detail"]["media_type"],
            COSIGN_SIMPLESIGNING_MEDIA_TYPE
        );
        assert!(!minted, "a refused push leaves no manifest artifact behind");
    }

    /// **Bytes readable and well-formed → ACCEPT, and the narrow signature
    /// path still fires** (keyed carriage): the keyed counterpart of test
    /// (a). A genuine `simplesigning` payload is exempted exactly as before
    /// the door existed — no scan enqueued, status `None`.
    #[test]
    fn put_pure_simplesigning_referrer_with_a_real_payload_is_still_exempted() {
        let (status, scan_calls, artifact_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"keyed-config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-keyed-image");
            let payload_hash = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &well_formed_simplesigning_bytes(subject_hash.as_ref()),
            );
            let body = build_referrer_manifest(
                &config_hash,
                &[(COSIGN_SIMPLESIGNING_MEDIA_TYPE, &payload_hash)],
                &subject_hash,
                COSIGN_SIMPLESIGNING_MEDIA_TYPE,
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/sha256.sig",
                    body,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let artifact_status = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .map(|a| a.quarantine_status);
            (status, h.lifecycle.scan_enqueues().len(), artifact_status)
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            scan_calls, 0,
            "a pure keyed simplesigning referrer whose payload IS a simplesigning payload \
             keeps the narrow path"
        );
        assert_eq!(artifact_status, Some(QuarantineStatus::None));
    }

    /// **Bytes unreadable from CAS → ACCEPT, logged.** Reference resolution
    /// establishes a same-repo, non-terminal **row** per layer; it does not
    /// establish that CAS holds the object. When the read behind a declared
    /// layer fails, the push is accepted and the reason is logged — refusing
    /// there would turn a storage fault into a client error the client cannot
    /// act on, and the complementary rule (unreadable material contributes
    /// nothing to a verdict) already covers the material itself.
    #[test]
    fn put_signature_referrer_with_unreadable_layer_bytes_is_accepted_and_logged() {
        let ((status, scan_calls), records) = capture_tracing(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sig-config-bytes");
                // A row, but no CAS object behind it.
                let bundle_hash = seed_blob_row_without_content(
                    &h.artifacts,
                    repo_id,
                    b"bundle-bytes-that-storage-lost",
                    QuarantineStatus::None,
                );
                let subject_hash =
                    seed_blob(&h.artifacts, &h.storage, repo_id, b"the-signed-image");
                let body = build_referrer_manifest(
                    &config_hash,
                    &[(SIGSTORE_BUNDLE_MEDIA_TYPE, &bundle_hash)],
                    &subject_hash,
                    SIGSTORE_BUNDLE_MEDIA_TYPE,
                );

                let router = router().with_state(h.ctx.clone());
                let resp = router
                    .oneshot(put_request(
                        "/v2/myrepo/library/nginx/manifests/sha256.sig",
                        body,
                    ))
                    .await
                    .unwrap();
                (resp.status(), h.lifecycle.scan_enqueues().len())
            })
        });
        assert_eq!(
            status,
            StatusCode::CREATED,
            "an unreadable layer must NOT refuse the push"
        );
        assert_eq!(
            scan_calls, 0,
            "the exemption still applies — the door asserts nothing about material it \
             could not read"
        );
        let warned = events_at(
            &records,
            tracing::Level::WARN,
            "hort_http_oci::manifests_write",
        )
        .iter()
        .any(|e| {
            e.fields.contains("could not be read at push time")
                && e.fields.contains("the push is accepted")
        });
        assert!(
            warned,
            "the accepted-unreadable branch must say so in the log; captured: {records:?}"
        );
    }

    /// **An unrecognised layer media type is NOT refused** — the forward
    /// compatibility the whole shape rests on. A future bundle version
    /// carrying a new media type fails both purity predicates, so such a
    /// manifest is not a signature manifest at all: it takes the generic
    /// ingest path and IS scanned. Its layer bytes are rubbish here and that
    /// changes nothing, because the door is never consulted for a media type
    /// it does not recognise.
    #[test]
    fn put_referrer_with_a_future_bundle_media_type_is_not_refused() {
        let (status, scan_calls) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"future-config");
            let blob_hash = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                b"a v0.4 bundle this build cannot parse",
            );
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"future-image");
            let future_media_type = "application/vnd.dev.sigstore.bundle.v0.4+json";
            let body = build_referrer_manifest(
                &config_hash,
                &[(future_media_type, &blob_hash)],
                &subject_hash,
                future_media_type,
            );

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/sha256.sig",
                    body,
                ))
                .await
                .unwrap();
            (resp.status(), h.lifecycle.scan_enqueues().len())
        });
        assert_eq!(
            status,
            StatusCode::CREATED,
            "a future bundle media type must not be refused — it is simply not treated \
             as a signature"
        );
        assert_eq!(
            scan_calls, 1,
            "and because it is not treated as a signature it takes the generic scanned path"
        );
    }

    /// The door is gated on a COMPLETE reference resolution, so a signature
    /// manifest with a layer this repository does not hold keeps its
    /// established answer — the post-mint 400 `MANIFEST_BLOB_UNKNOWN` — and
    /// does not acquire a second one. There are no bytes of ours behind that
    /// layer to parse, so there is nothing for the door to say.
    #[test]
    fn put_signature_referrer_with_an_unresolvable_layer_keeps_the_blob_unknown_answer() {
        let (status, envelope) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"sig-config-bytes");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-signed-image");
            // Never seeded at all: no row, no CAS object.
            let absent_hash: ContentHash = hex::encode(Sha256::digest(b"never-pushed-bundle"))
                .parse()
                .unwrap();
            let body = build_referrer_manifest(
                &config_hash,
                &[(SIGSTORE_BUNDLE_MEDIA_TYPE, &absent_hash)],
                &subject_hash,
                SIGSTORE_BUNDLE_MEDIA_TYPE,
            );

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/sha256.sig",
                    body,
                ))
                .await
                .unwrap();
            let status = resp.status();
            (status, error_envelope(resp).await)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            envelope["code"], "MANIFEST_BLOB_UNKNOWN",
            "an unresolvable layer is still answered as an unsatisfiable reference, not \
             as a misdeclared shape"
        );
    }

    /// Idempotency regression guard: pushing the same manifest with the same
    /// `subject.digest` twice must produce exactly ONE `oci_subject`
    /// row. Pins the `(repo, source, kind)` upsert shape against
    /// future PK drift — a regression that flipped the conflict target
    /// to `(repo, source)` (without `kind`) would silently start
    /// replacing the `primary_content` row with the `oci_subject` row
    /// on the second PUT, breaking the refcount projection (ADR 0020).
    #[test]
    fn oci_manifest_put_idempotent_single_oci_subject_row() {
        let (status_first, status_second, oci_subject_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes-idem");
            let subject_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"subject-bytes-idem");
            let body = build_manifest_with_subject(&config_hash, &[], &subject_hash);

            let uri = "/v2/myrepo/library/nginx/manifests/v1";

            // First PUT — establishes both rows (oci_subject + primary_content).
            let r1 = router().with_state(h.ctx.clone());
            let resp1 = r1.oneshot(put_request(uri, body.clone())).await.unwrap();
            let status_first = resp1.status();

            // Second PUT, same manifest body — must upsert the
            // existing `oci_subject` row, not append a new one.
            // Build a fresh router because Service<Request> is consumed
            // by `oneshot`.
            let r2 = router().with_state(h.ctx.clone());
            let resp2 = r2.oneshot(put_request(uri, body)).await.unwrap();
            let status_second = resp2.status();

            // Count `oci_subject` rows pointing at the subject from
            // the manifest source — should be exactly one regardless
            // of how many PUTs landed.
            let rows = h
                .content_references
                .find_by_target(repo_id, &subject_hash, Some("oci_subject"))
                .await
                .unwrap();
            (status_first, status_second, rows.len())
        });
        assert_eq!(status_first, StatusCode::CREATED);
        assert_eq!(status_second, StatusCode::CREATED);
        assert_eq!(
            oci_subject_rows, 1,
            "idempotent re-push must upsert the oci_subject row, not append"
        );
    }

    // -------------------- PUT — malformed subject digest (N-5) --------

    #[test]
    fn put_with_malformed_subject_digest_returns_400_manifest_invalid_pre_ingest() {
        // Subject digest pre-validation runs BEFORE manifest ingest.
        // A malformed `subject.digest` must surface as 400
        // MANIFEST_INVALID with no state change — no manifest artifact
        // committed, no group attached, no content_references row
        // inserted. (Previously this was a 500 returned at the tail of
        // the handler, after the manifest had already been committed,
        // leaving a half-attached state.)
        let (status, body, manifest_present, content_ref_count, lifecycle_commits) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");

            // Construct a manifest body whose subject.digest is a
            // syntactically broken string (no algorithm prefix).
            let body = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "artifactType": "application/vnd.example.test",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": format!("sha256:{}", config_hash.as_ref()),
                    "size": 0,
                },
                "layers": [],
                "subject": {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "this-is-not-a-valid-digest",
                    "size": 0,
                },
            });
            let body_bytes = serde_json::to_vec(&body).unwrap();
            let manifest_hex = hex::encode(Sha256::digest(&body_bytes));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body_bytes)).await.unwrap();
            let status = resp.status();
            let resp_body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();

            // The manifest artifact must NOT be committed — pre-ingest
            // validation rejected the request.
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let manifest_present = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            let content_ref_count = h.content_references.entry_count();
            let lifecycle_commits = h.lifecycle.committed_transitions().len();
            (
                status,
                resp_body,
                manifest_present,
                content_ref_count,
                lifecycle_commits,
            )
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        let detail = &parsed["errors"][0]["detail"];
        assert_eq!(detail["field"], "subject.digest");
        assert!(
            !manifest_present,
            "malformed subject.digest must reject pre-ingest; manifest artifact must NOT land"
        );
        assert_eq!(
            content_ref_count, 0,
            "no content_references row may be inserted on the rejection path"
        );
        assert_eq!(
            lifecycle_commits, 0,
            "no ArtifactIngested event must be committed on the rejection path"
        );
    }

    #[test]
    fn put_with_unsupported_subject_digest_algo_returns_400_manifest_invalid() {
        // sha512 (or any non-sha256) on subject.digest is treated the
        // same as a malformed digest at this layer — rejected pre-
        // ingest with MANIFEST_INVALID. The detail must NOT echo the
        // requested algorithm string — it's attacker-controlled
        // manifest-JSON content (never-echo-rejected-input rule).
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");

            let body = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": format!("sha256:{}", config_hash.as_ref()),
                    "size": 0,
                },
                "layers": [],
                "subject": {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha512:{}", "f".repeat(128)),
                    "size": 0,
                },
            });
            let body_bytes = serde_json::to_vec(&body).unwrap();
            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body_bytes,
                ))
                .await
                .unwrap();
            (
                resp.status(),
                to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec(),
            )
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert_eq!(parsed["errors"][0]["detail"]["field"], "subject.digest");
        assert!(parsed["errors"][0]["detail"]["algorithm"].is_null());
        assert!(
            !String::from_utf8_lossy(&body).contains("sha512"),
            "response body must not echo the rejected subject.digest algorithm"
        );
    }

    // -------------------- PUT — missing blob --------------------

    #[test]
    fn manifest_admits_config_and_layer_blobs_scoped_to_its_name() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo.clone());
            let config = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "library/nginx",
                b"scoped-config",
            );
            let layer = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "library/nginx",
                b"scoped-layer",
            );
            let response = router()
                .with_state(h.ctx)
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    build_manifest_json(&config, &[layer]),
                ))
                .await
                .unwrap();
            (
                response.status(),
                to_bytes(response.into_body(), 4096).await.unwrap(),
            )
        });
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    #[test]
    fn manifest_refuses_config_blob_scoped_only_to_another_name() {
        let (status, body, digest) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo.clone());
            let config = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "another/name",
                b"other-name-config",
            );
            let response = router()
                .with_state(h.ctx)
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    build_manifest_json(&config, &[]),
                ))
                .await
                .unwrap();
            (
                response.status(),
                to_bytes(response.into_body(), 4096).await.unwrap(),
                format!("sha256:{config}"),
            )
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(
            envelope["errors"][0]["detail"],
            serde_json::json!({"blobs": [digest]})
        );
    }

    #[test]
    fn manifest_refuses_layer_blob_scoped_only_to_another_name() {
        let (status, body, digest) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo.clone());
            let config = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "library/nginx",
                b"same-name-config",
            );
            let layer = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "another/name",
                b"other-name-layer",
            );
            let response = router()
                .with_state(h.ctx)
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    build_manifest_json(&config, std::slice::from_ref(&layer)),
                ))
                .await
                .unwrap();
            (
                response.status(),
                to_bytes(response.into_body(), 4096).await.unwrap(),
                format!("sha256:{layer}"),
            )
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(
            envelope["errors"][0]["detail"],
            serde_json::json!({"blobs": [digest]})
        );
    }

    #[test]
    fn manifest_retry_succeeds_after_layer_is_pushed_under_its_name() {
        let (first_status, first_body, retry_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo.clone());
            let config = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "library/nginx",
                b"retry-config",
            );
            let layer: ContentHash = hex::encode(Sha256::digest(b"retry-layer")).parse().unwrap();
            let body = build_manifest_json(&config, std::slice::from_ref(&layer));
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let first = router()
                .with_state(h.ctx.clone())
                .oneshot(put_request(uri, body.clone()))
                .await
                .unwrap();
            let first_status = first.status();
            let first_body = to_bytes(first.into_body(), 4096).await.unwrap();
            let seeded = seed_scoped_blob(
                &h.artifacts,
                &h.storage,
                repo.id,
                "library/nginx",
                b"retry-layer",
            );
            assert_eq!(seeded, layer);
            let retry_status = router()
                .with_state(h.ctx)
                .oneshot(put_request(uri, body))
                .await
                .unwrap()
                .status();
            (first_status, first_body, retry_status)
        });
        assert_eq!(first_status, StatusCode::BAD_REQUEST);
        let first: serde_json::Value = serde_json::from_slice(&first_body).unwrap();
        assert_eq!(first["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(retry_status, StatusCode::CREATED);
    }

    #[test]
    fn manifest_admits_legacy_name_free_blob_during_expand_window() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo.clone());
            let config = seed_blob(&h.artifacts, &h.storage, repo.id, b"legacy-config");
            let layer = seed_blob(&h.artifacts, &h.storage, repo.id, b"legacy-layer");
            let response = router()
                .with_state(h.ctx)
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    build_manifest_json(&config, &[layer]),
                ))
                .await
                .unwrap();
            (
                response.status(),
                to_bytes(response.into_body(), 4096).await.unwrap(),
            )
        });
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    #[test]
    fn put_with_missing_blob_returns_400_manifest_blob_unknown() {
        let (status, body, group_count) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Seed config but NOT the layer.
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            // Build a "missing" layer hash — never seeded.
            let missing_content = b"never-pushed-layer";
            let missing_hex = hex::encode(Sha256::digest(missing_content));
            let missing_hash: ContentHash = missing_hex.parse().unwrap();
            let body = build_manifest_json(&config_hash, &[missing_hash]);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            // Assert the manifest artifact IS committed — the client
            // retries after pushing the blob.
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let found = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap();
            assert!(
                found.is_some(),
                "manifest artifact must persist so client retry reconciles"
            );
            // Group must NOT have been created.
            let group_count = h.group_lifecycle.commit_call_count();
            (status, body, group_count)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        let blobs = parsed["errors"][0]["detail"]["blobs"].as_array().unwrap();
        assert_eq!(blobs.len(), 1);
        assert!(
            blobs[0].as_str().unwrap().starts_with("sha256:"),
            "blobs detail must echo raw sha256:<hex> shape"
        );
        assert_eq!(
            group_count, 0,
            "group must NOT be created on missing-blob path"
        );
    }

    #[test]
    fn put_with_foreign_repo_blob_digest_returns_400_manifest_blob_unknown() {
        // Cross-repo isolation: a blob that exists in repo_B is
        // invisible to repo_A's manifest push. The handler must
        // treat the hit as missing and surface MANIFEST_BLOB_UNKNOWN.
        let status = run(async {
            let h = harness();
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            let repo_a_id = repo_a.id;
            let repo_b_id = repo_b.id;
            h.repositories.insert(repo_a);
            h.repositories.insert(repo_b);
            // Seed the config in repo_A.
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_a_id, b"config-bytes");
            // Seed the layer ONLY in repo_B.
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_b_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);

            let router = router().with_state(h.ctx.clone());
            // PUT to repo_A — layer lives in repo_B and must count
            // as missing.
            let uri = "/v2/repo-a/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            resp.status()
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// Blob resolution cross-repo isolation regression guard (ADR 0008).
    ///
    /// When the same SHA-256 lives in two repos, a cross-repo
    /// `find_by_checksum` followed by `repository_id == repo` post-filter
    /// returns rows in adapter-defined order — if the foreign-repo row
    /// comes first, the filter spuriously rejects a same-repo-present blob
    /// as `MANIFEST_BLOB_UNKNOWN`. The correct path routes through
    /// `ArtifactUseCase::find_in_repo_by_path` which scopes the SQL
    /// query to the target repo and blob path at the port boundary.
    ///
    /// Test shape: seed identical SHA in repo_a (config + layer) AND
    /// repo_b (layer only — different artifact rows, same hash).
    /// Push the manifest to repo_a. Pre-fix outcome was probabilistic
    /// (depends on adapter ordering); post-fix outcome is always 201.
    #[test]
    fn put_with_same_sha_in_two_repos_resolves_to_target_repo_blob() {
        let (status, body) = run(async {
            let h = harness();

            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            let repo_a_id = repo_a.id;
            let repo_b_id = repo_b.id;
            h.repositories.insert(repo_a);
            h.repositories.insert(repo_b);

            // Seed the config + layer in repo_a (legitimate blobs the
            // manifest references).
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_a_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_a_id, b"layer-bytes");

            // Seed an additional row with the SAME layer SHA in
            // repo_b — different artifact id, identical content hash.
            // This is the scenario where pre-fix `find_by_checksum`
            // could return repo_b's row first and incorrectly reject
            // the manifest push to repo_a.
            let mut foreign = sample_artifact(QuarantineStatus::None);
            foreign.repository_id = repo_b_id;
            foreign.path = oci_blob_path(PUSHED_NAME, &layer_hash);
            foreign.sha256_checksum = layer_hash.clone();
            foreign.size_bytes = b"layer-bytes".len() as i64;
            h.artifacts.insert(foreign);

            let body = build_manifest_json(&config_hash, &[layer_hash]);
            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/repo-a/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        // Post-fix: the use case scopes the SHA lookup to repo_a's id
        // at the port boundary, returns the right row, manifest is
        // accepted with 201 Created.
        assert_eq!(
            status,
            StatusCode::CREATED,
            "manifest PUT must succeed when its blobs are present in the target repo, \
             regardless of foreign-repo rows sharing the same SHA-256: body = {}",
            String::from_utf8_lossy(&body)
        );
    }

    // -------------------- PUT — terminal reference --------------------
    //
    // A referenced blob / child whose same-repo row exists but carries a
    // terminal verdict (`Rejected` / `ScanIndeterminate`) is not a
    // satisfied reference: the blob GET refuses that exact row, so
    // accepting the manifest is how a push reports success and the pull
    // then answers `not found` on a layer. It is not an *unknown* blob
    // either — those bytes are here and decided about — so it answers the
    // refusal the read route gives for the same row, and the absent tier
    // keeps `MANIFEST_BLOB_UNKNOWN` to itself.

    /// Which reference of the pushed document carries the seeded status.
    #[derive(Clone, Copy, Debug)]
    enum SeededRole {
        Config,
        Layer,
        IndexChild,
    }

    /// Outcome of a push whose `role` reference resolves to a row in the
    /// seeded status: the response status + body, the number of group
    /// commits, whether the pushed document itself was committed, and the
    /// two digests the refusal has to be told apart by.
    struct PushOutcome {
        status: StatusCode,
        body: Vec<u8>,
        group_calls: usize,
        document_committed: bool,
        /// The `sha256:<hex>` of the seeded constituent — what a
        /// constituent-scoped refusal must name.
        reference_digest: String,
        /// The `sha256:<hex>` of the document the client pushed — what it
        /// must NOT name.
        document_digest: String,
        /// `Retry-After` as the client received it, if at all.
        retry_after: Option<String>,
    }

    impl PushOutcome {
        /// The envelope's single error object.
        fn envelope(&self) -> serde_json::Value {
            let parsed: serde_json::Value = serde_json::from_slice(&self.body).unwrap();
            parsed["errors"][0].clone()
        }
    }

    /// Push a document one of whose references resolves to an existing
    /// same-repo row in `status`. Every other reference is seeded
    /// `QuarantineStatus::None` (plainly deliverable), so the only thing
    /// under test is the seeded row's state.
    ///
    /// `axis` is read only when `status` is `Rejected`, and then it seeds
    /// the row's **stream** with an `ArtifactRejected` carrying that
    /// reason — `None` leaves the stream empty, which is the ADR 0039 D6
    /// illegal state (a `Rejected` projection with no rejection on the
    /// record). The fixture entity's `rejection_reason` is never set:
    /// `MockArtifactRepository` clears it on read exactly as
    /// `hort-adapters-postgres`'s one `row -> Artifact` mapper does, so
    /// only `ArtifactUseCase`'s hydration can put it back — which is why
    /// every push here goes through `with_provenance_hold_hydration`
    /// rather than reading an axis a harness handed it.
    fn push_with_referenced_status(
        role: SeededRole,
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) -> PushOutcome {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);

            let (body, content_type, reference) = match role {
                SeededRole::Config => {
                    let config = seed_blob_with_status(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        b"config-bytes",
                        status,
                    );
                    let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
                    (
                        build_manifest_json(&config, &[layer]),
                        "application/vnd.oci.image.manifest.v1+json",
                        config,
                    )
                }
                SeededRole::Layer => {
                    let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
                    let layer = seed_blob_with_status(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        b"layer-bytes",
                        status,
                    );
                    (
                        build_manifest_json(&config, std::slice::from_ref(&layer)),
                        "application/vnd.oci.image.manifest.v1+json",
                        layer,
                    )
                }
                SeededRole::IndexChild => {
                    let present =
                        seed_index_child(&h.artifacts, &h.storage, repo_id, b"present-child");
                    // A terminal index child is a terminal **manifest**
                    // row: that is the row a child `GET` resolves, so it
                    // is the row admission asks about. A blob row under
                    // the same digest is a different fixture entirely —
                    // see `an_index_child_whose_only_row_is_a_blob_is_refused`.
                    let seeded = seed_index_child_with_status(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        b"seeded-child",
                        status,
                    );
                    let child = seeded.hash.clone();
                    (
                        build_index_json(
                            &[present, seeded],
                            "application/vnd.oci.image.index.v1+json",
                        ),
                        "application/vnd.oci.image.index.v1+json",
                        child,
                    )
                }
            };
            if status == QuarantineStatus::Rejected {
                seed_rejection_axis(&h, repo_id, &reference, axis).await;
            }
            let document_hex = hex::encode(Sha256::digest(&body));

            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let router = router().with_state(ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(uri, body, content_type))
                .await
                .unwrap();
            push_outcome(&h, repo_id, resp, &reference, &document_hex).await
        })
    }

    /// Everything a [`PushOutcome`] reads off a finished push: the
    /// response, what the registry recorded, and the two digests the
    /// refusal has to be told apart by.
    ///
    /// One reader for every fixture that drives a push, so a second
    /// fixture cannot come to a different conclusion about what the
    /// registry did — and so the group-commit count and the
    /// document-committed probe are taken at the same point after the
    /// request in all of them.
    async fn push_outcome(
        h: &Harness,
        repo_id: Uuid,
        resp: Response,
        reference: &ContentHash,
        document_hex: &str,
    ) -> PushOutcome {
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get("Retry-After")
            .map(|v| v.to_str().unwrap().to_string());
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
        let document_committed = h
            .artifacts
            .find_by_path(
                repo_id,
                &format!("manifests/library/nginx/sha256:{document_hex}"),
            )
            .await
            .unwrap()
            .is_some();
        PushOutcome {
            status,
            body,
            group_calls: h.group_lifecycle.commit_call_count(),
            document_committed,
            reference_digest: format!("sha256:{}", reference.as_ref()),
            document_digest: format!("sha256:{document_hex}"),
            retry_after,
        }
    }

    /// Put an `ArtifactRejected` on the seeded row's own stream, so the
    /// axis the refusal reports is hydrated from the record rather than
    /// stamped on the fixture. `None` leaves the stream empty on purpose.
    async fn seed_rejection_axis(
        h: &Harness,
        repo_id: Uuid,
        hash: &ContentHash,
        axis: Option<RejectionReason>,
    ) {
        let artifact_id = h
            .artifacts
            .find_by_repo_and_checksum(repo_id, hash)
            .await
            .unwrap()
            .expect("the seeded reference must have a row to carry a stream")
            .id;
        h.events.set_stream(
            &hort_domain::events::StreamId::artifact(artifact_id),
            axis.map(|reason| {
                vec![
                    hort_app::use_cases::test_support::persisted_artifact_rejected(
                        artifact_id,
                        reason,
                        1,
                    ),
                ]
            })
            .unwrap_or_default(),
        );
    }

    /// What every terminal-constituent refusal shares, whichever verdict
    /// it carries: the document still committed (the mint behaviour this
    /// change deliberately left alone), no group, and **nothing from
    /// `ArtifactRejected`'s excluded list anywhere on the wire** — no
    /// policy, no `curator_id`, no `rule_id`, no findings, no CVE
    /// identifiers. The exclusion is asserted on both arms because a
    /// hold's envelope has the same discipline to keep as a verdict's.
    ///
    /// The tokens below are those identifiers and deliberately not the
    /// axis vocabulary: `scanner` and `curator` ARE legitimate axis
    /// values, so banning the words would ban the one disclosure this
    /// refusal is supposed to make. What bounds that disclosure instead
    /// is the exact key-set assertion in
    /// [`assert_rejected_constituent_refusal`].
    fn assert_constituent_refusal_discloses_no_more(out: &PushOutcome, case: &str) {
        let wire = String::from_utf8_lossy(&out.body).to_lowercase();
        for leak in [
            "curator_id",
            "rule_id",
            "policy",
            "finding",
            "cve",
            "severity",
            "reason",
        ] {
            assert!(
                !wire.contains(leak),
                "{case}: the envelope must not widen the disclosure (found {leak:?} in {wire})"
            );
        }
        assert!(
            out.document_committed,
            "{case}: the post-mint answer is unchanged — the document stays committed"
        );
        assert_eq!(
            out.group_calls, 0,
            "{case}: no group attachment on the unresolved-reference path"
        );
    }

    /// The whole refusal shape for a **rejected** constituent: `403
    /// DENIED` through `ArtifactRejected`, naming the constituent digest
    /// as `subject` and the expected axis, and naming nothing else.
    fn assert_rejected_constituent_refusal(
        out: &PushOutcome,
        expected_axis: Option<&str>,
        case: &str,
    ) {
        let rendered = String::from_utf8_lossy(&out.body);
        assert_eq!(
            out.status,
            StatusCode::FORBIDDEN,
            "{case}: a rejected constituent answers the read route's own 403: body = {rendered}"
        );
        let envelope = out.envelope();
        assert_eq!(
            envelope["code"], "DENIED",
            "{case}: the read route's envelope for this fact"
        );
        assert_eq!(
            envelope["message"], "artifact is rejected",
            "{case}: one wording for one fact across every route"
        );
        // The subject is the CONSTITUENT, not the reference the client
        // pushed. Both assertions are load-bearing: the first is the
        // disclosure, the second is what makes it a statement about the
        // blob rather than about the document.
        assert_eq!(
            envelope["detail"]["subject"], out.reference_digest,
            "{case}: the subject must name the constituent blob digest"
        );
        assert_ne!(
            envelope["detail"]["subject"], out.document_digest,
            "{case}: the subject must NOT be the manifest the client pushed"
        );
        match expected_axis {
            Some(axis) => assert_eq!(
                envelope["detail"]["axis"], axis,
                "{case}: the axis comes from the constituent's own ArtifactRejected"
            ),
            // No `unknown` token and no null — an absent axis emits no
            // field at all, so a client cannot read "the server does not
            // know why" as a reason of its own.
            None => assert!(
                envelope["detail"].get("axis").is_none(),
                "{case}: an unrecoverable axis emits no axis field: {envelope}"
            ),
        }
        // Axis plus subject and NOTHING else — asserted as the exact key
        // set rather than as a list of absent names, so a field nobody
        // thought to ban fails this too.
        let mut keys: Vec<&str> = envelope["detail"]
            .as_object()
            .expect("the rejection detail is an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let expected: &[&str] = if expected_axis.is_some() {
            &["axis", "subject"]
        } else {
            &["subject"]
        };
        assert_eq!(keys, expected, "{case}: axis plus subject, and no more");
        assert!(
            out.retry_after.is_none(),
            "{case}: a verdict is not a hold — nothing to come back for"
        );
        assert_constituent_refusal_discloses_no_more(out, case);
    }

    /// The whole refusal shape for an **indeterminate** constituent: the
    /// `503 UNAVAILABLE` the read route sends, and — the decision this
    /// change had to make deliberately — **no `Retry-After`**. A `503`
    /// invites a harder retry than the `400` this used to be, and the
    /// incident behind the change was already seventy pushes against that
    /// `400`; the header is omitted because this hold has no
    /// self-resolving deadline to put in it, so any number would be a
    /// schedule hort invented. The status still says "not yet", which is
    /// the true half.
    fn assert_indeterminate_constituent_refusal(out: &PushOutcome, case: &str) {
        let rendered = String::from_utf8_lossy(&out.body);
        assert_eq!(
            out.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{case}: a held constituent answers the read route's own 503: body = {rendered}"
        );
        let envelope = out.envelope();
        assert_eq!(
            envelope["code"], "UNAVAILABLE",
            "{case}: the read route's envelope for this fact"
        );
        assert_eq!(
            envelope["message"], "artifact scan result is indeterminate",
            "{case}: one wording for one fact across every route"
        );
        assert!(
            envelope["detail"].is_null(),
            "{case}: a hold's subject stays opaque, exactly as on the read route: {envelope}"
        );
        assert_eq!(
            out.retry_after, None,
            "{case}: this hold has no self-resolving deadline, so it advertises no schedule"
        );
        assert_constituent_refusal_discloses_no_more(out, case);
    }

    /// Every role a terminal constituent can hold — a layer, the config,
    /// and an index child, which is resolved for existence only and so
    /// could only ever be caught in the resolution loop.
    const TERMINAL_ROLES: [SeededRole; 3] = [
        SeededRole::Config,
        SeededRole::Layer,
        SeededRole::IndexChild,
    ];

    #[test]
    fn put_with_rejected_constituent_returns_403_naming_that_constituent() {
        for role in TERMINAL_ROLES {
            let out = push_with_referenced_status(
                role,
                QuarantineStatus::Rejected,
                Some(RejectionReason::Scanner),
            );
            assert_rejected_constituent_refusal(&out, Some("scanner"), &format!("{role:?}"));
        }
    }

    /// A rejection the record cannot explain (ADR 0039 D6's illegal
    /// state) still refuses, still names the constituent, and reports no
    /// axis rather than an invented one.
    #[test]
    fn put_with_rejected_constituent_lacking_an_axis_still_names_the_subject() {
        let out = push_with_referenced_status(SeededRole::Layer, QuarantineStatus::Rejected, None);
        assert_rejected_constituent_refusal(&out, None, "axis-less rejected layer");
    }

    /// A non-scanner axis reaches the wire as its own token, so the
    /// assertion above is about the hydration rather than about one
    /// hard-coded string — and the variant chosen is one carrying a
    /// payload, so the same case proves the payload stays behind: the
    /// `curator_id` is in the event the axis was derived from and must
    /// appear nowhere in the response.
    #[test]
    fn the_reported_axis_is_the_constituents_own_and_carries_none_of_its_payload() {
        let curator_id = Uuid::new_v4();
        let out = push_with_referenced_status(
            SeededRole::Layer,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Curator { curator_id }),
        );
        assert_rejected_constituent_refusal(&out, Some("curator"), "curator-rejected layer");
        assert!(
            !String::from_utf8_lossy(&out.body).contains(&curator_id.to_string()),
            "an actor is not a diagnosis of an artifact — the curator id must not ship"
        );
    }

    #[test]
    fn put_with_scan_indeterminate_constituent_returns_503_with_no_retry_after() {
        for role in TERMINAL_ROLES {
            let out = push_with_referenced_status(role, QuarantineStatus::ScanIndeterminate, None);
            assert_indeterminate_constituent_refusal(&out, &format!("{role:?}"));
        }
    }

    // -- two live rows for one hash: the verdict, not the plan ----------
    //
    // `artifacts` is unique on `(repository_id, path)` and not on the
    // checksum, so one repository legitimately holds a blob row and a
    // manifest row for one set of bytes, with independent statuses. The
    // hash-keyed identity lookup over them is a `LIMIT 1` with no
    // `ORDER BY`: it answers "some row for these bytes", and which one is
    // the plan's choice. Admission used to read its verdict off that row,
    // so with the blob row refused and its manifest twin released the
    // same push was accepted on one selection and refused on the other —
    // and the accepted manifest was one every read of it refuses.

    /// Seed the two-row constellation for `content`: a **blob** row at
    /// the blob path carrying `blob_status`, and a **manifest** row at
    /// the manifest path for the same bytes carrying `manifest_status`.
    ///
    /// Both rows are seeded explicitly and the count is asserted, because
    /// a fixture with one row proves nothing about a selection between
    /// two — which is the whole subject here.
    fn seed_twinned_rows(
        h: &Harness,
        repo_id: Uuid,
        content: &[u8],
        blob_status: QuarantineStatus,
        manifest_status: QuarantineStatus,
    ) -> ContentHash {
        let hash = seed_blob_with_status(&h.artifacts, &h.storage, repo_id, content, blob_status);
        let twin = seed_child_manifest(&h.artifacts, &h.storage, repo_id, content, manifest_status);
        assert_eq!(
            twin.hash, hash,
            "the premise is one hash held by two rows; the fixture must not have made two hashes"
        );
        let live = h.artifacts.live_statuses_in_repo(repo_id, &hash);
        assert_eq!(
            live.len(),
            2,
            "both rows must be live for the selection to be in question; found {live:?}"
        );
        hash
    }

    /// Push a single-image manifest whose `role` reference is a digest
    /// held by **two** live rows — a terminally-blocked blob row and a
    /// `Released` manifest twin. The other reference is plainly
    /// deliverable, so the seeded digest is the only thing under test.
    ///
    /// No rejection axis is seeded: the axis is recovered by the hash
    /// lookup both routes share, which over two rows can land on either
    /// of them, so an axis assertion here would be asserting the plan's
    /// choice. The subject, the status and the envelope are what this
    /// constellation decides, and they are what is asserted.
    fn push_with_twinned_reference(
        role: SeededRole,
        blob_status: QuarantineStatus,
        manifest_status: QuarantineStatus,
    ) -> PushOutcome {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let twinned =
                seed_twinned_rows(&h, repo_id, b"twinned-bytes", blob_status, manifest_status);
            let plain = seed_blob(&h.artifacts, &h.storage, repo_id, b"plain-bytes");
            // Two roles, so an `if`: `SeededRole::IndexChild` has its own
            // fixture (a child is a document and resolved as one), and a
            // match arm for it here would be one no caller can take.
            let body = if matches!(role, SeededRole::Config) {
                build_manifest_json(&twinned, &[plain])
            } else {
                build_manifest_json(&plain, std::slice::from_ref(&twinned))
            };
            let document_hex = hex::encode(Sha256::digest(&body));
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let resp = router()
                .with_state(ctx)
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                ))
                .await
                .unwrap();
            push_outcome(&h, repo_id, resp, &twinned, &document_hex).await
        })
    }

    /// The refusal names the digest **as the client wrote it**, and the
    /// fallback is the canonical spelling of the same bytes rather than a
    /// different answer — a verdict can only name a hash the document
    /// declared, so the fallback is unreachable through the handler and
    /// asserted here instead.
    #[test]
    fn a_refusal_names_the_declared_spelling_of_the_constituent() {
        let hash: ContentHash = "a".repeat(64).parse().unwrap();
        let other: ContentHash = "b".repeat(64).parse().unwrap();
        let refs = [ReferencedBlob {
            // Upper-case hex is the same digest differently written; the
            // publisher matches the refusal against its own document, so
            // it gets its own spelling back.
            digest_raw: format!("sha256:{}", "A".repeat(64)),
            hash: hash.clone(),
            role: BlobRole::Layer,
        }];
        assert_eq!(
            declared_spelling(&refs, &hash),
            format!("sha256:{}", "A".repeat(64)),
            "the client's own spelling"
        );
        assert_eq!(
            declared_spelling(&refs, &other),
            format!("sha256:{}", other.as_ref()),
            "and a hash no reference declared still names those bytes"
        );
    }

    /// The rejected twin decides, in both blob roles — which is the
    /// verdict standing against those bytes, and not the row an identity
    /// lookup happened to return.
    #[test]
    fn put_naming_a_digest_whose_rejected_row_has_a_released_twin_is_refused() {
        for role in [SeededRole::Config, SeededRole::Layer] {
            let out = push_with_twinned_reference(
                role,
                QuarantineStatus::Rejected,
                QuarantineStatus::Released,
            );
            assert_rejected_constituent_refusal(&out, None, &format!("twinned {role:?}"));
        }
    }

    /// The same for the other terminal class, and here the envelope is
    /// the proof on its own: a `503 UNAVAILABLE` cannot be produced by
    /// reading the `Released` twin, so the answer came from the verdict
    /// over both rows.
    #[test]
    fn put_naming_a_digest_whose_indeterminate_row_has_a_released_twin_succeeds() {
        for role in [SeededRole::Config, SeededRole::Layer] {
            let out = push_with_twinned_reference(
                role,
                QuarantineStatus::Released,
                QuarantineStatus::ScanIndeterminate,
            );
            assert_eq!(out.status, StatusCode::CREATED, "twinned {role:?}");
            assert!(out.document_committed, "twinned {role:?}");
        }
    }

    /// An **index child** in the same constellation: unchanged, and
    /// unchanged means refused. The child is resolved at its manifest
    /// path, which is identity there — the row a later child `GET`
    /// resolves — and that row is `Released`; what refuses the push is
    /// the closure walk over the index's constituents, which asks the
    /// same derivation the blob arm now asks and finds the rejected twin.
    ///
    /// So the index path already had the property this change gives the
    /// blob path, and this is the regression lock on it.
    #[test]
    fn an_index_child_whose_released_row_has_a_terminal_twin_is_still_refused() {
        let (status, envelope, child_digest) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // The child's own row is the `Released` manifest twin; the
            // rejected row for the same bytes is the blob one.
            let child_body = {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"child-config");
                build_manifest_json(&config, &[])
            };
            let child = seed_twinned_rows(
                &h,
                repo_id,
                &child_body,
                QuarantineStatus::Rejected,
                QuarantineStatus::Released,
            );
            let declared = SeededIndexChild {
                hash: child.clone(),
                size: child_body.len() as i64,
            };
            let body = build_index_json(
                std::slice::from_ref(&declared),
                "application/vnd.oci.image.index.v1+json",
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let resp = router()
                .with_state(ctx)
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (
                status,
                parsed["errors"][0].clone(),
                format!("sha256:{}", child.as_ref()),
            )
        });
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a rejected verdict over the child's bytes refuses the index: {envelope}"
        );
        assert_eq!(envelope["code"], "DENIED", "the read route's envelope");
        assert_eq!(
            envelope["detail"]["subject"], child_digest,
            "and it names the child, which is the constituent carrying the verdict"
        );
    }

    /// **The promise this change restores, asserted on both sides at
    /// once:** over one constellation, the manifest `PUT` that admits a
    /// document and the `GET` that delivers it refuse it identically —
    /// same status, same envelope, byte for byte.
    ///
    /// Asserted in one test rather than trusted across two, because the
    /// defect was precisely that the two sides resolved the same
    /// constituent by different selections while each side's own tests
    /// stayed green.
    #[test]
    fn admission_refuses_a_twinned_constituent_exactly_as_a_read_of_the_document_does() {
        let (push_status, push_body, read_status, read_body, constituent) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let twinned = seed_twinned_rows(
                &h,
                repo_id,
                b"twinned-bytes",
                QuarantineStatus::Rejected,
                QuarantineStatus::Released,
            );
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"plain-config");
            let body = build_manifest_json(&config, std::slice::from_ref(&twinned));
            // The document itself, stored and `Released`, so the read
            // reaches its closure rather than its own gate. The push
            // below re-pushes the same bytes, which is the state a client
            // retrying into this refusal is in.
            let document = seed_child_manifest(
                &h.artifacts,
                &h.storage,
                repo_id,
                &body,
                QuarantineStatus::Released,
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let reference = format!("sha256:{}", document.hash.as_ref());
            let read = crate::manifests::serve(
                ctx.clone(),
                "myrepo",
                "library/nginx",
                &reference,
                &HeaderMap::new(),
                /* head = */ false,
                /* actor = */ None,
            )
            .await;
            let read_status = read.status();
            let read_body = to_bytes(read.into_body(), 4 * 1024).await.unwrap().to_vec();
            let push = router()
                .with_state(ctx)
                .oneshot(put_index_request(
                    &format!("/v2/myrepo/library/nginx/manifests/{reference}"),
                    body,
                    "application/vnd.oci.image.manifest.v1+json",
                ))
                .await
                .unwrap();
            let push_status = push.status();
            let push_body = to_bytes(push.into_body(), 4 * 1024).await.unwrap().to_vec();
            (
                push_status,
                push_body,
                read_status,
                read_body,
                format!("sha256:{}", twinned.as_ref()),
            )
        });
        assert_eq!(
            push_status,
            StatusCode::FORBIDDEN,
            "the push is refused: {}",
            String::from_utf8_lossy(&push_body)
        );
        assert_eq!(
            push_status,
            read_status,
            "admission and delivery must agree on the status; push = {}, read = {}",
            String::from_utf8_lossy(&push_body),
            String::from_utf8_lossy(&read_body)
        );
        assert_eq!(
            String::from_utf8_lossy(&push_body),
            String::from_utf8_lossy(&read_body),
            "and on the refusal itself — one constituent, one answer, whichever side asks"
        );
        // Equal is not enough: both must name the **constituent**, or
        // two refusals about the pushed document would satisfy the
        // comparison above while saying the wrong thing on both sides.
        let envelope: serde_json::Value = serde_json::from_slice(&push_body).unwrap();
        assert_eq!(
            envelope["errors"][0]["detail"]["subject"], constituent,
            "the subject is the constituent carrying the verdict, not the document pushed"
        );
    }

    #[test]
    fn a_released_constituent_with_an_indeterminate_twin_is_served() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let twinned = seed_twinned_rows(
                &h,
                repo_id,
                b"twinned-bytes",
                QuarantineStatus::Released,
                QuarantineStatus::ScanIndeterminate,
            );
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"plain-config");
            let body = build_manifest_json(&config, std::slice::from_ref(&twinned));
            let document = seed_child_manifest(
                &h.artifacts,
                &h.storage,
                repo_id,
                &body,
                QuarantineStatus::Released,
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let reference = format!("sha256:{}", document.hash.as_ref());
            let read = crate::manifests::serve(
                ctx,
                "myrepo",
                "library/nginx",
                &reference,
                &HeaderMap::new(),
                false,
                None,
            )
            .await;
            let status = read.status();
            let bytes = to_bytes(read.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, bytes)
        });
        assert_eq!(status, StatusCode::OK);
        assert!(!body.is_empty());
    }

    /// A document naming **both** an absent and a terminal constituent
    /// answers the terminal one.
    ///
    /// The publisher can fix the absent reference by pushing it and
    /// cannot fix the terminal one, so answering `MANIFEST_BLOB_UNKNOWN`
    /// first would send them through a push into a second refusal — which
    /// is the loop this whole change exists to end.
    ///
    /// Returns the response status and the envelope, plus the proof that
    /// the absent reference really has no row: without that the test
    /// could pass on a fixture where there was only ever one cause.
    fn push_with_absent_and_terminal(status: QuarantineStatus) -> (StatusCode, bool) {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let terminal =
                seed_blob_with_status(&h.artifacts, &h.storage, repo_id, b"terminal-layer", status);
            if status == QuarantineStatus::Rejected {
                seed_rejection_axis(&h, repo_id, &terminal, Some(RejectionReason::Scanner)).await;
            }
            // Never seeded in any state: the absent cause.
            let absent: ContentHash = hex::encode(Sha256::digest(b"never-pushed-layer"))
                .parse()
                .unwrap();
            // Absent FIRST in manifest order, so a loop that answered
            // about whichever cause it met first would answer 400 here.
            let body = build_manifest_json(&config, &[absent.clone(), terminal]);

            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let router = router().with_state(ctx);
            let resp = router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            let row_absent = h
                .artifacts
                .find_by_repo_and_checksum(repo_id, &absent)
                .await
                .unwrap()
                .is_none();
            (resp.status(), row_absent)
        })
    }

    #[test]
    fn a_document_naming_an_absent_and_a_rejected_constituent_answers_the_rejected_one() {
        let (status, row_absent) = push_with_absent_and_terminal(QuarantineStatus::Rejected);
        assert!(
            row_absent,
            "fixture integrity: the absent reference must have no catalog row, or this test \
             has only one cause in it"
        );
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the terminal cause is the one the publisher cannot fix, so it is the one named"
        );
    }

    #[test]
    fn a_document_naming_an_absent_and_a_held_constituent_answers_the_held_one() {
        let (status, row_absent) =
            push_with_absent_and_terminal(QuarantineStatus::ScanIndeterminate);
        assert!(
            row_absent,
            "fixture integrity: the absent reference must have no catalog row, or this test \
             has only one cause in it"
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A document naming **two** terminal constituents answers the one
    /// whose cause the publisher has least power over: an indeterminate
    /// hold can clear on a rescan that reaches a verdict, so a push
    /// blocked on it can succeed later, while one blocked on a rejection
    /// cannot. The held layer is declared first, so a first-wins loop
    /// would answer `503` here.
    #[test]
    fn a_document_naming_a_held_and_a_rejected_constituent_answers_the_rejected_one() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let held = seed_blob_with_status(
                &h.artifacts,
                &h.storage,
                repo_id,
                b"held-layer",
                QuarantineStatus::ScanIndeterminate,
            );
            let rejected = seed_blob_with_status(
                &h.artifacts,
                &h.storage,
                repo_id,
                b"rejected-layer",
                QuarantineStatus::Rejected,
            );
            seed_rejection_axis(&h, repo_id, &rejected, Some(RejectionReason::Scanner)).await;
            let rejected_digest = format!("sha256:{}", rejected.as_ref());
            let body = build_manifest_json(&config, &[held, rejected]);

            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let router = router().with_state(ctx);
            let resp = router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, (body, rejected_digest))
        });
        let (body, rejected_digest) = body;
        let rendered = String::from_utf8_lossy(&body);
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the rejection is the refusal no later attempt resolves: body = {rendered}"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"], rejected_digest,
            "and it is the rejected constituent that is named"
        );
    }

    /// The client's `503` names no constituent at all, so the operator's
    /// record is the only place the cause survives — and it has to carry
    /// the whole of it: the document pushed, the constituent that
    /// withheld it, that constituent's status, and how many other
    /// references were merely absent (so a reader knows the refusal chose
    /// between two causes rather than having only one).
    ///
    /// This is the half that was already right before the refusal was:
    /// the diagnosis was in the log while the client was told the wrong
    /// cause. It is pinned here so an edit cannot quietly trade one for
    /// the other.
    #[test]
    fn the_refusal_names_the_document_the_constituent_and_its_status_in_the_log() {
        let ((status, held_hex, document_hex), records) = capture_tracing(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
                let held = seed_blob_with_status(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    b"held-layer",
                    QuarantineStatus::ScanIndeterminate,
                );
                let absent: ContentHash = hex::encode(Sha256::digest(b"never-pushed-layer"))
                    .parse()
                    .unwrap();
                let held_hex = held.as_ref().to_string();
                let body = build_manifest_json(&config, &[absent, held]);
                let document_hex = hex::encode(Sha256::digest(&body));

                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
                let router = router().with_state(ctx);
                let resp = router
                    .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                    .await
                    .unwrap();
                (resp.status(), held_hex, document_hex)
            })
        });

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "premise: the push is refused for the held constituent"
        );
        // The per-reference line: which blob, and in which state. Without
        // the status an operator has to compare event timestamps to learn
        // why the push was refused.
        let warns = events_at(
            &records,
            tracing::Level::WARN,
            "hort_http_oci::manifests_write",
        );
        assert!(
            warns.iter().any(|e| {
                e.fields.contains(&format!("sha256:{held_hex}"))
                    && e.fields.contains("scan_indeterminate")
                    && e.fields.contains("terminally-blocked")
            }),
            "expected a WARN naming the held constituent and its status; captured: {warns:?}"
        );
        // The decision line: which document, which constituent decided
        // it, and that a second, absent cause was passed over.
        let infos = events_at(
            &records,
            tracing::Level::INFO,
            "hort_http_oci::manifests_write",
        );
        assert!(
            infos.iter().any(|e| {
                e.fields.contains(&document_hex)
                    && e.fields.contains(&format!("sha256:{held_hex}"))
                    && e.fields.contains("also_absent=1")
            }),
            "expected an INFO naming the document, the deciding constituent and the \
             passed-over absent count; captured: {infos:?}"
        );
    }

    /// The resolution loop keeps the FIRST config and ignores a second,
    /// rather than overwriting or failing.
    ///
    /// `parse_manifest_blobs` emits at most one config, so the handler
    /// cannot put this loop in that state — which is exactly why the
    /// branch is tested against the loop directly. It is a defensive arm
    /// guarding a parser regression, and the behaviour it guards (keep
    /// the first, warn, carry on) is the whole of what a reader needs to
    /// know it does.
    #[test]
    fn two_config_references_keep_the_first_and_warn() {
        let (kept, warned) = capture_tracing(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let first = seed_blob(&h.artifacts, &h.storage, repo_id, b"first-config");
                let second = seed_blob(&h.artifacts, &h.storage, repo_id, b"second-config");
                let refs = [&first, &second].map(|hash| ReferencedBlob {
                    digest_raw: format!("sha256:{}", hash.as_ref()),
                    hash: hash.clone(),
                    role: BlobRole::Config,
                });
                // The document digest is only the axis-recovery log's
                // label here; these configs are deliverable, so nothing
                // reads it.
                let resolution = resolve_referenced_blobs(
                    &h.ctx,
                    repo_id,
                    "library/nginx",
                    &refs,
                    &first.clone(),
                )
                .await
                .expect("both configs resolve; this is not an infrastructure failure");
                (
                    resolution
                        .config
                        .expect("a config resolved")
                        .sha256_checksum
                        .as_ref()
                        .to_string(),
                    first.as_ref().to_string(),
                )
            })
        });
        let (kept_hex, first_hex) = kept;
        assert_eq!(
            kept_hex, first_hex,
            "the first config wins; the extra is dropped, not swapped in"
        );
        let warns = events_at(
            &warned,
            tracing::Level::WARN,
            "hort_http_oci::manifests_write",
        );
        assert!(
            warns
                .iter()
                .any(|e| e.fields.contains("multiple config blobs resolved")),
            "a parser regression must leave a record, not pass silently: {warns:?}"
        );
    }

    /// `Quarantined` is NOT terminal and must keep resolving as present.
    /// Hort quarantines at ingest and the manifest PUT follows seconds
    /// later, so a hold-sensitive reference check would refuse
    /// essentially every push.
    #[test]
    fn put_with_quarantined_layer_still_succeeds() {
        for role in [SeededRole::Layer, SeededRole::Config] {
            let out = push_with_referenced_status(role, QuarantineStatus::Quarantined, None);
            assert_eq!(
                out.status,
                StatusCode::CREATED,
                "a held ({role:?}) reference is an outstanding evaluation, not a verdict: \
                 body = {}",
                String::from_utf8_lossy(&out.body)
            );
        }
    }

    /// Item 7's named case: **absence is not a hold.** A referenced blob
    /// with no catalog row at all is "not local yet" — the ordinary state
    /// of a cold pull-through reference — and must keep answering exactly
    /// as it did before the status read existed: 400
    /// `MANIFEST_BLOB_UNKNOWN`, the document committed so the retry after
    /// pushing the blob reconciles, no group. This is the one place where
    /// the fail-closed reflex gives the wrong answer; folding absence into
    /// the terminal arm would break every cold pull-through.
    #[test]
    fn a_referenced_blob_with_no_row_is_not_local_yet_not_terminal() {
        let (status, body, group_calls, manifest_committed, row_absent) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            // Never seeded in ANY state — no row, so there is no status
            // for the terminality predicate to read.
            let absent_hex = hex::encode(Sha256::digest(b"never-pushed-layer"));
            let absent: ContentHash = absent_hex.parse().unwrap();
            let body = build_manifest_json(&config, std::slice::from_ref(&absent));
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let manifest_committed = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let row_absent = h
                .artifacts
                .find_by_repo_and_checksum(repo_id, &absent)
                .await
                .unwrap()
                .is_none();
            (
                status,
                rbody,
                h.group_lifecycle.commit_call_count(),
                manifest_committed,
                row_absent,
            )
        });
        assert!(
            row_absent,
            "fixture integrity: the reference under test must have no catalog row"
        );
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(
            parsed["errors"][0]["detail"]["blobs"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            manifest_committed,
            "an absent reference is the retry case: the manifest must stay committed so the \
             client's push-the-blob-then-retry path reconciles"
        );
        assert_eq!(group_calls, 0);
    }

    /// A layer held with **no self-resolving deadline** — the
    /// `provenance_mode: required` hold-until-signed state (ADR 0039 D4)
    /// — still pushes.
    ///
    /// This is the regression the status-only predicate exists to
    /// prevent. ADR 0039 §10 exists so a held subject can be read and
    /// signed; a client re-pushing that manifest after the observation
    /// window elapsed would be refused if the reference check keyed on
    /// `provenance_hold_indefinite`, which breaks sign-after-push. Widen
    /// `QuarantineStatus::is_terminal`'s call site to consult that
    /// hydrated flag and this test goes red — that inversion is what it
    /// is here to catch.
    ///
    /// The hold is built through the real read path, not stamped on the
    /// row: `hydrate_quarantine_deadline` recomputes the transient pair
    /// on every read, so the fixture needs a `Required` policy, an anchor
    /// already past the window, no `ProvenanceVerified` on the stream,
    /// and the opt-in hydration wiring.
    #[test]
    fn put_with_indefinitely_held_layer_still_succeeds() {
        let (status, body, hold_indefinite) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            crate::test_authz::seed_required_provenance_policy(
                &h.policy_projections,
                repo_id,
                /* window */ 1,
            );

            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer = seed_indefinitely_held_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                b"held-until-signed-layer",
            );
            let body = build_manifest_json(&config, std::slice::from_ref(&layer));

            // Opt the read-path hydration into the real policy +
            // clearance resolution, so the layer the handler resolves
            // genuinely carries `provenance_hold_indefinite = true`
            // rather than the mapper's `false` default.
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            // Fixture integrity: assert the flag the predicate must NOT
            // consult is actually set on the row the handler will see. A
            // harness that quietly hydrates `false` would make this test
            // pass for the wrong reason.
            let hold_indefinite = ctx
                .artifact_use_case
                .find_in_repo_by_hash(repo_id, &layer)
                .await
                .unwrap()
                .expect("seeded layer")
                .provenance_hold_indefinite;

            let router = router().with_state(ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, rbody, hold_indefinite)
        });
        assert!(
            hold_indefinite,
            "fixture integrity: the layer must hydrate as an indefinite provenance hold, \
             otherwise this test cannot catch a predicate that consults the flag"
        );
        assert_eq!(
            status,
            StatusCode::CREATED,
            "a hold with no self-resolving deadline is still an outstanding evaluation; \
             refusing it here breaks ADR 0039 §10 sign-after-push: body = {}",
            String::from_utf8_lossy(&body)
        );
    }

    // -------------------- PUT — unsupported content-type --------------------

    #[test]
    fn put_unsupported_content_type_returns_400_manifest_invalid() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo);
            let router = router().with_state(h.ctx.clone());
            let req = with_principal(
                HttpRequest::put("/v2/myrepo/library/nginx/manifests/v1")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(b"{}".to_vec()))
                    .unwrap(),
            );
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
    }

    // -------------------- PUT — image index / manifest list --------------------
    //
    // An image index / manifest list is accepted on PUT (issue #15, Item
    // 2). Its `manifests[*].digest` children are resolved as **manifests**
    // via the same same-repo existence path a layer uses; a missing child
    // → `MANIFEST_BLOB_UNKNOWN` (clients push children before the index).
    // The index lands as a plain primary `manifest` group member (no
    // config, no layers). Single-image PUTs are byte-for-byte unchanged.

    /// Build a minimal image-index JSON referencing the supplied child
    /// **manifest** digests via `manifests[*]`. `media_type` selects the
    /// OCI-index or Docker-manifest-list shape.
    fn build_index_json(children: &[SeededIndexChild], media_type: &str) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> = children
            .iter()
            .map(|c| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{}", c.hash.as_ref()),
                    "size": c.size,
                    "platform": { "architecture": "amd64", "os": "linux" },
                })
            })
            .collect();
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": media_type,
            "manifests": manifests,
        });
        serde_json::to_vec(&body).unwrap()
    }

    /// Build an index declaring exactly `manifests`, verbatim — for the cases
    /// whose subject IS a descriptor [`build_index_json`] cannot express: a
    /// child with no `digest`, a digest hort cannot address, a `size` that
    /// disagrees with the stored child.
    fn build_index_json_from_descriptors(
        manifests: &[serde_json::Value],
        media_type: &str,
    ) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": media_type,
            "manifests": manifests,
        }))
        .unwrap()
    }

    /// A child descriptor in [`build_index_json_from_descriptors`] form whose
    /// `digest` and `size` both agree with a seeded row — the conformant
    /// baseline a one-bad-descriptor fixture puts its good siblings in.
    fn good_child_descriptor(child: &SeededIndexChild) -> serde_json::Value {
        serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", child.hash.as_ref()),
            "size": child.size,
            "platform": { "architecture": "amd64", "os": "linux" },
        })
    }

    /// Build a PUT request with an image-index Content-Type + body.
    fn put_index_request(uri: &str, body: Vec<u8>, media_type: &str) -> axum::http::Request<Body> {
        let req = HttpRequest::put(uri)
            .header(CONTENT_TYPE, media_type)
            .body(Body::from(body))
            .unwrap();
        with_principal(req)
    }

    // -------- the stored media type is the document's own --------

    /// Build an image-index body declaring `declared` as its own `mediaType`
    /// (or declaring none), binding `children`.
    fn index_json_declaring(children: &[SeededIndexChild], declared: Option<&str>) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> =
            children.iter().map(good_child_descriptor).collect();
        let mut body = serde_json::json!({
            "schemaVersion": 2,
            "manifests": manifests,
        });
        if let Some(d) = declared {
            body["mediaType"] = serde_json::json!(d);
        }
        serde_json::to_vec(&body).unwrap()
    }

    /// Build a single-image body declaring `declared` as its own `mediaType`
    /// (or declaring none), pointing at `config_hash`.
    fn manifest_json_declaring(config_hash: &ContentHash, declared: Option<&str>) -> Vec<u8> {
        let mut body = serde_json::json!({
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", config_hash.as_ref()),
                "size": 0,
            },
            "layers": [],
        });
        if let Some(d) = declared {
            body["mediaType"] = serde_json::json!(d);
        }
        serde_json::to_vec(&body).unwrap()
    }

    /// Drive one hosted manifest `PUT` and read back what it stored: the
    /// response status and, when a row was minted, the `oci_media_type` that
    /// landed in its metadata — the field the serve path turns into the
    /// response `Content-Type` and negotiates `Accept` against.
    ///
    /// `build` is handed the harness and the repository id so it can seed the
    /// blobs or child manifests the body references before the push.
    fn put_stored_media_type(
        header: &str,
        build: impl FnOnce(&Harness, Uuid) -> Vec<u8>,
    ) -> (StatusCode, Option<String>) {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let body = build(&h, repo_id);
            // The pushed body's own digest is the minted row's identity, so
            // the read back does not depend on the path shape.
            let manifest_hash = compute_sha256(&body);
            let resp = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    header,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let minted = h
                .artifacts
                .find_by_checksum(&manifest_hash)
                .await
                .expect("the artifact lookup answers");
            let stored = match minted {
                None => None,
                Some(a) => h
                    .artifact_metadata
                    .find_by_artifact_id(a.id)
                    .await
                    .expect("the metadata lookup answers")
                    .and_then(|m| {
                        m.metadata
                            .get("oci_media_type")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    }),
            };
            (status, stored)
        })
    }

    /// **A hosted `PUT` whose document contradicts itself is refused with
    /// `MANIFEST_INVALID`, and nothing is minted** — both directions.
    ///
    /// The `Content-Type` header agrees with the body's shape in each case,
    /// so `check_declared_media_type_matches_shape` passes and the refusal
    /// here is the document's own declaration being checked against its own
    /// bytes. `MANIFEST_INVALID` is the answer this path already gives for a
    /// mislabelled push; no new code and nothing for a client to learn.
    ///
    /// Positive controls on this same site:
    /// `put_stores_the_documents_own_media_type_over_the_header`,
    /// `put_stores_the_structures_type_when_the_document_declares_none` and
    /// `put_stores_an_unrecognised_declaration_verbatim` — a gate that
    /// refused every document carrying a `mediaType` would pass this test
    /// and fail all three.
    #[test]
    fn put_refuses_a_document_whose_media_type_contradicts_its_shape() {
        // An index type declared over a config/layers body, pushed under the
        // single-image Content-Type the shape really is.
        for declared in [
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
        ] {
            let (status, stored) = put_stored_media_type(
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                |h, repo_id| {
                    let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"contradiction-cfg");
                    manifest_json_declaring(&config, Some(declared))
                },
            );
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{declared} declared over a config/layers body must be refused"
            );
            assert_eq!(
                stored, None,
                "{declared}: the refusal is before the mint, so no row and no stored type"
            );
        }
        // And an image type declared over a body binding children, pushed
        // under the index Content-Type the shape really is.
        for declared in [
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
        ] {
            let (status, stored) = put_stored_media_type(
                hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                |h, repo_id| {
                    let child =
                        seed_index_child(&h.artifacts, &h.storage, repo_id, b"contra-child");
                    index_json_declaring(std::slice::from_ref(&child), Some(declared))
                },
            );
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{declared} declared over a body binding children must be refused"
            );
            assert_eq!(stored, None, "{declared}: nothing minted");
        }
    }

    /// The refusal's envelope and its log line, asserted together: 400
    /// `MANIFEST_INVALID`, a `detail` that states what was wrong **without**
    /// echoing the body's own `mediaType` back — a manifest-JSON string is
    /// client-controlled content, and this path's sanitisation discipline
    /// keeps such values in the server log rather than in the response — and
    /// a `warn!` that carries the declaration, because the response not
    /// carrying it makes the log the only record of which side the pusher
    /// got wrong.
    #[test]
    fn the_put_media_type_contradiction_answers_manifest_invalid() {
        let (envelope, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"envelope-cfg");
                let body = manifest_json_declaring(
                    &config,
                    Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
                );
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body,
                        hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                    ))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
                error_envelope(resp).await
            })
        });
        assert_eq!(envelope["code"], "MANIFEST_INVALID");
        let rendered = envelope.to_string();
        assert!(
            rendered.contains("contradicts"),
            "the detail must say what was wrong: {rendered}"
        );
        assert!(
            !rendered.contains(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "and must not echo the body's own declaration back: {rendered}"
        );
        assert!(
            events.iter().any(|e| {
                e.level == tracing::Level::WARN
                    && e.fields.contains("mediaType contradicts its structure")
                    && e.fields
                        .contains(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE)
            }),
            "the declaration the response withholds must be in the log: {events:?}"
        );
    }

    /// **The document's declaration is what gets stored, not the `PUT`'s
    /// `Content-Type`.** The push here is vendor-mislabelled in its
    /// transport header — a Docker manifest-list `Content-Type` over a body
    /// whose own `mediaType` is the OCI index type — and the shape agrees
    /// with both, so nothing is refused. What hort serves afterwards is the
    /// document's statement.
    #[test]
    fn put_stores_the_documents_own_media_type_over_the_header() {
        let (status, stored) = put_stored_media_type(
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            |h, repo_id| {
                let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"honest-child");
                index_json_declaring(
                    std::slice::from_ref(&child),
                    Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
                )
            },
        );
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            stored.as_deref(),
            Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "the document's own mediaType is stored, not the transport header"
        );
    }

    /// **No declaration → the structure decides.** `mediaType` is SHOULD in
    /// both spec documents, so a body without one is conformant and is
    /// admitted. The index case is pushed under a Docker manifest-list
    /// header, so the stored OCI index type cannot be the header having been
    /// copied.
    #[test]
    fn put_stores_the_structures_type_when_the_document_declares_none() {
        let (status, stored) = put_stored_media_type(
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            |h, repo_id| {
                let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"silent-child");
                index_json_declaring(std::slice::from_ref(&child), None)
            },
        );
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            stored.as_deref(),
            Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "an index-shaped body with no declaration gets the index type the \
             structure implies — the OCI one, because structure cannot tell OCI \
             from Docker"
        );

        let (status, stored) = put_stored_media_type(
            hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
            |h, repo_id| {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"silent-cfg");
                manifest_json_declaring(&config, None)
            },
        );
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            stored.as_deref(),
            Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
            "and a config/layers body with no declaration gets the OCI single-image \
             type — the same value the serve path falls back to for a row with no \
             stored type at all"
        );
    }

    /// **A declaration hort does not recognise is stored as written.** A
    /// future type is not a contradiction this registry can assert, and
    /// replacing it with hort's own structural guess would be the same
    /// mislabelling one source further in.
    #[test]
    fn put_stores_an_unrecognised_declaration_verbatim() {
        let future = "application/vnd.example.future.manifest+json";
        let (status, stored) = put_stored_media_type(
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            |h, repo_id| {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"future-cfg");
                manifest_json_declaring(&config, Some(future))
            },
        );
        assert_eq!(
            status,
            StatusCode::CREATED,
            "a type hort cannot judge is not a type it refuses"
        );
        assert_eq!(stored.as_deref(), Some(future));
    }

    // -------- an index that binds no children, on the hosted PUT --------
    //
    // The whole block stands on one specification sentence, of an index's
    // `manifests` property: "This REQUIRED property contains a list of
    // manifests for specific platforms. While this property MUST be present,
    // the size of the array MAY be zero." So `manifests: []` is a conforming
    // document, and ADR 0011 puts the specification above the implementation.
    //
    // Read the four tests together: two admit and two refuse, and each pair
    // is the other pair's positive control. A gate that refused every body
    // declaring `manifests` would pass both refusal tests and fail both
    // admissions; a gate that admitted everything index-typed would pass both
    // admissions and fail both refusals. Neither half means anything alone.

    /// Build an image-index body that binds **no** children: `manifests` as
    /// an empty array, no `config`, no `layers`.
    ///
    /// `marker` rides in an annotation so each fixture's bytes — and so its
    /// content hash, which is the minted row's identity — stay distinct from
    /// its neighbours'.
    fn childless_index_json(declared: Option<&str>, marker: &str) -> Vec<u8> {
        let mut body = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [],
            "annotations": { "org.hort.fixture": marker },
        });
        if let Some(d) = declared {
            body["mediaType"] = serde_json::json!(d);
        }
        serde_json::to_vec(&body).unwrap()
    }

    /// A router carrying the hosted `PUT` **and** the serve `GET`, for the
    /// one assertion that needs both doors in one process: that what a push
    /// stored is what a later pull hands back, byte for byte.
    ///
    /// Separate from [`router`] rather than folded into it: every other write
    /// test asserts about what the push *stored*, and a serve route they
    /// never call would put the read path's own gates behind their failures.
    fn push_and_serve_router(ctx: Arc<AppContext>) -> Router {
        Router::new()
            .route(
                "/v2/{repo_key}/{*tail}",
                axum::routing::put(put_manifest_dispatch).get(super::super::get_pull),
            )
            .with_state(ctx)
    }

    /// **A conforming index that binds no children is admitted on the hosted
    /// `PUT`** — under either index `Content-Type` — stores the document's
    /// own `mediaType`, and is served back byte-identically.
    ///
    /// The bytes are index-shaped: `hort_domain::oci::is_image_index` keys on
    /// a NON-empty `manifests[]` and so does not claim them, and
    /// `is_childless_image_index` does. The header check asks
    /// `hort_domain::oci::is_index_shaped` — the named pair of the two — so
    /// an index `Content-Type` over these bytes agrees with them.
    ///
    /// Byte-identity is the part that could not be asserted from the stored
    /// metadata alone: the document hort serves is the document that was
    /// hashed, so a push that rewrote the body would change the digest the
    /// client addressed it by.
    #[test]
    fn put_admits_an_index_that_binds_no_children() {
        for header in [
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
        ] {
            let body = childless_index_json(Some(header), header);
            assert!(
                !hort_domain::oci::is_image_index(&body)
                    && hort_domain::oci::is_childless_image_index(&body),
                "the fixture's whole point: these bytes fall to the childless half \
                 of the pair, so admitting them is the narrow predicate NOT being \
                 the one asked"
            );
            let hex = hex::encode(Sha256::digest(&body));
            let (stored, served, serve_status) = run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let router = push_and_serve_router(h.ctx.clone());
                let resp = router
                    .clone()
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body.clone(),
                        header,
                    ))
                    .await
                    .unwrap();
                // Asserted here rather than after the block: a refused push
                // mints no row, so every read below would be about a document
                // that does not exist.
                assert_eq!(
                    resp.status(),
                    StatusCode::CREATED,
                    "{header}: `manifests` MUST be present and its size MAY be zero, \
                     so this is a conforming push"
                );
                let minted = h
                    .artifacts
                    .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                    .await
                    .expect("the artifact lookup answers")
                    .expect("an admitted push minted a row");
                let stored = h
                    .artifact_metadata
                    .find_by_artifact_id(minted.id)
                    .await
                    .expect("the metadata lookup answers")
                    .and_then(|m| {
                        m.metadata
                            .get("oci_media_type")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    });
                let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
                let resp = router
                    .oneshot(
                        HttpRequest::get(&uri)
                            .header(axum::http::header::ACCEPT, header)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let serve_status = resp.status();
                let served = to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                (stored, served, serve_status)
            });
            assert_eq!(
                stored.as_deref(),
                Some(header),
                "{header}: the document's own declaration is what gets stored"
            );
            assert_eq!(serve_status, StatusCode::OK, "{header}: and it serves");
            assert_eq!(
                served, body,
                "{header}: byte-identical to what was pushed — the bytes that were \
                 hashed are the bytes served"
            );
        }
    }

    /// **The admitted childless index mints no membership claim.** Its only
    /// content-reference edge is the claim on its own bytes.
    ///
    /// Not an omission but the document's content: it binds nothing, so there
    /// is no member for an edge to name. An `oci_index_member` row here would
    /// be a claim over an empty array — which is why the claim dispatch keeps
    /// asking the narrow `hort_domain::oci::is_image_index` while the header
    /// cross-check asks the pair.
    #[test]
    fn the_admitted_childless_index_claims_only_its_own_bytes() {
        let body = childless_index_json(
            Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "no-member-claim",
        );
        let hex = hex::encode(Sha256::digest(&body));
        let (status, edges) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            h.repositories.insert(repo);
            let resp = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body.clone(),
                    hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let manifest = h
                .artifacts
                .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                .await
                .expect("the artifact lookup answers")
                .expect("a conforming index is minted");
            let edges: Vec<(String, String)> = h
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == manifest.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            (status, edges)
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            edges,
            vec![("primary_content".to_string(), hex.clone())],
            "a document that binds nothing claims nothing beyond its own bytes"
        );
    }

    /// **An empty `manifests[]` beside `config` or `layers` is still refused
    /// under an index `Content-Type`**, and the refusal reports
    /// `shape_is_index: false` — which is true of those bytes.
    ///
    /// That body is an image manifest whatever else it declares: the serve
    /// path reads it through the single-image arm and derives a closure
    /// containing its config and its layers, so neither half of the
    /// index-shaped pair claims it. An index `Content-Type` over it is a
    /// genuine mislabel and the push that carries it is wrong about its own
    /// content.
    ///
    /// Positive control for this direction:
    /// [`put_admits_an_index_that_binds_no_children`] — a check that refused
    /// every body declaring `manifests` would pass this test and fail that
    /// one.
    #[test]
    fn put_refuses_an_empty_manifests_array_beside_image_members() {
        let config_hex = hex::encode(Sha256::digest(b"hybrid-config"));
        let layer_hex = hex::encode(Sha256::digest(b"hybrid-layer"));
        let with_config = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{config_hex}"), "size": 7 },
            "layers": [{ "digest": format!("sha256:{layer_hex}"), "size": 9 }],
            "manifests": [],
        }))
        .unwrap();
        let layers_only = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": [{ "digest": format!("sha256:{layer_hex}"), "size": 9 }],
            "manifests": [],
        }))
        .unwrap();
        for (case, body) in [("config+layers", with_config), ("layers", layers_only)] {
            assert!(
                !hort_domain::oci::is_index_shaped(&body),
                "{case}: a body carrying image members is not index-shaped under \
                 either predicate"
            );
            let envelope = run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body,
                        hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                    ))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{case}");
                error_envelope(resp).await
            });
            assert_eq!(envelope["code"], "MANIFEST_INVALID", "{case}");
            assert_eq!(
                envelope["detail"]["reason"], "declared media type does not match manifest shape",
                "{case}"
            );
            assert_eq!(
                envelope["detail"]["shape_is_index"], false,
                "{case}: the reported shape must be true of the bytes"
            );
        }
    }

    /// **A header that genuinely disagrees with the body's shape is refused,
    /// and the reported `shape_is_index` matches the bytes** — both
    /// directions, and on the index side both index shapes.
    ///
    /// The childless row on the index side is the one that moved: it used to
    /// take the single-image arm and die on a `config` an index is not
    /// required to carry, reporting `shape_is_index: false` about bytes that
    /// are index-shaped. Now the cross-check sees the disagreement itself and
    /// says so.
    ///
    /// Positive control for this direction:
    /// [`put_admits_an_index_that_binds_no_children`] and
    /// [`put_stores_the_documents_own_media_type_over_the_header`] — a check
    /// that refused every header/shape pairing would pass this test and fail
    /// both of those.
    #[test]
    fn put_refuses_a_header_that_disagrees_with_the_bodys_shape() {
        // An index Content-Type over a single-image body: the bytes are not
        // index-shaped and the refusal says so.
        let single_image = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"mislabel-cfg");
            let body = manifest_json_declaring(&config, None);
            let resp = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            error_envelope(resp).await
        });
        assert_eq!(single_image["code"], "MANIFEST_INVALID");
        assert_eq!(single_image["detail"]["declared_index"], true);
        assert_eq!(
            single_image["detail"]["shape_is_index"], false,
            "a config/layers body is not index-shaped"
        );

        // A single-image Content-Type over an index body — both index
        // shapes, because the childless one is the shape the narrow
        // predicate misses.
        for (case, build) in [
            (
                "binds children",
                Box::new(|h: &Harness, repo_id: Uuid| {
                    let child =
                        seed_index_child(&h.artifacts, &h.storage, repo_id, b"mislabel-kid");
                    index_json_declaring(std::slice::from_ref(&child), None)
                }) as Box<dyn FnOnce(&Harness, Uuid) -> Vec<u8>>,
            ),
            (
                "binds nothing",
                Box::new(|_h: &Harness, _repo_id: Uuid| childless_index_json(None, "mislabelled")),
            ),
        ] {
            let envelope = run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let body = build(&h, repo_id);
                assert!(
                    hort_domain::oci::is_index_shaped(&body),
                    "{case}: the fixture must be index-shaped"
                );
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body,
                        hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                    ))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{case}");
                error_envelope(resp).await
            });
            assert_eq!(envelope["code"], "MANIFEST_INVALID", "{case}");
            assert_eq!(
                envelope["detail"]["reason"], "declared media type does not match manifest shape",
                "{case}: the header cross-check is the refusal, not a missing `config`"
            );
            assert_eq!(envelope["detail"]["declared_index"], false, "{case}");
            assert_eq!(
                envelope["detail"]["shape_is_index"], true,
                "{case}: an index body IS index-shaped, whether or not it binds \
                 children"
            );
        }
    }

    /// **One body, both doors, one classification.** The same bytes reach the
    /// hosted `PUT` and the pull-through admission gate, and both admit them
    /// as an index document that binds nothing: `201` with no membership edge
    /// on the push, an empty claim set on the proxy.
    ///
    /// Asserted over shared bytes in one test on purpose. Two tests that
    /// happen to agree are what the divergence this closes looked like for as
    /// long as it lasted — each door had a passing suite, and nothing
    /// compared them. A single `body` that both calls read makes the
    /// comparison the test itself rather than a property of two fixtures
    /// somebody has to notice drifting apart.
    #[test]
    fn the_push_and_the_pull_through_classify_one_childless_index_alike() {
        let body = childless_index_json(
            Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "one-body-two-doors",
        );
        let digest = compute_sha256(&body);

        // The shape question itself, asked once — the predicate both doors
        // now stand on.
        assert!(
            hort_domain::oci::is_index_shaped(&body),
            "the body is an index document and nothing else"
        );

        // Door one: the pull-through's admission gate.
        let proxy_claims = pull_admission_claims(
            Uuid::new_v4(),
            &digest,
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            &body,
        )
        .expect("the proxy admits a conforming index that binds nothing");
        assert!(
            proxy_claims.is_empty(),
            "the proxy mints it with no membership claim, got {:?}",
            claim_kinds(&proxy_claims)
        );

        // Door two: the hosted PUT, over the same bytes.
        let edges = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let resp = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body.clone(),
                    hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::CREATED,
                "the push admits what the proxy admits, over the same bytes"
            );
            let manifest = h
                .artifacts
                .find_by_checksum(&digest)
                .await
                .expect("the artifact lookup answers")
                .expect("an admitted push minted a row");
            h.lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, kind, _)| *id == manifest.id && kind != "primary_content")
                .map(|(_, kind, _)| kind)
                .collect::<Vec<String>>()
        });
        assert!(
            edges.is_empty(),
            "and binds the same nothing the proxy did, got {edges:?}"
        );
    }

    /// A PUT of an image index whose children are all present in-repo is
    /// accepted (201) and lands as a committed `manifest` artifact with a
    /// single primary group member (no config / layer members).
    #[test]
    fn put_image_index_with_present_children_is_committed_as_manifest() {
        let (status, headers, group_calls, manifest_present, manifest_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Seed the two platform child manifests as artifacts in-repo.
            let child_a =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"amd64-child-manifest");
            let child_b =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"arm64-child-manifest");
            let body = build_index_json(
                &[child_a, child_b],
                "application/vnd.oci.image.index.v1+json",
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            // ONE add_member call — the primary manifest. No config /
            // layer members for an index.
            let group_calls = h.group_lifecycle.commit_call_count();
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let a = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap();
            let manifest_status = a.as_ref().map(|a| a.quarantine_status);
            (status, headers, group_calls, a.is_some(), manifest_status)
        });
        assert_eq!(status, StatusCode::CREATED);
        assert!(manifest_present, "index must commit as a manifest artifact");
        // The index rides the generic `ingest_verified` manifest lifecycle
        // (NOT the narrow signature path). Under this crate's permissive
        // HTTP-test policy (`quarantine_duration_secs = 0`) ingest does not
        // auto-quarantine, so the committed status is `None` — the same
        // result a single-image manifest gets here. (The generic
        // quarantine-on-ingest posture of Design §2 D4 is asserted at
        // Item 4 with a quarantine-fired policy.)
        assert_eq!(
            manifest_status,
            Some(QuarantineStatus::None),
            "the index rides the generic ingest_verified path (permissive fixture → None)"
        );
        let dcd = headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            dcd.starts_with("sha256:") && dcd.len() == "sha256:".len() + 64,
            "Docker-Content-Digest shape: {dcd}"
        );
        assert_eq!(
            group_calls, 1,
            "an index attaches ONLY the primary manifest member (no config / layers)"
        );
    }

    /// A PUT of an image index records exactly one `oci_index_member`
    /// content-reference row per parsed child manifest: `source =` the
    /// index artifact, `target =` the child's own content hash,
    /// `kind = "oci_index_member"` — no more, no fewer. This pins the D3
    /// membership-write loop at the handler layer: a regression that
    /// writes the wrong `kind`/`target`, skips a child, or writes a member
    /// row for a hash the index did not name fails here. Inspection is via
    /// the mock's `find_by_target` (keyed by target hash + kind), the same
    /// accessor the `oci_subject` test uses — each child hash is a
    /// distinct target, so the widened-PK mock keeps all N rows.
    #[test]
    fn put_image_index_records_oci_index_member_rows_for_each_child() {
        let (
            status,
            member_rows_a,
            member_rows_b,
            source_a,
            source_b,
            index_artifact_id,
            spurious_member_rows,
        ) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child_a =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"amd64-child-manifest");
            let child_b =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"arm64-child-manifest");
            let body = build_index_json(
                &[child_a.clone(), child_b.clone()],
                "application/vnd.oci.image.index.v1+json",
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();

            // The index artifact is the source of every member row.
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let index_artifact_id = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .expect("index committed as artifact")
                .id;

            // One `oci_index_member` row per child, keyed by the child's
            // own content hash as the target.
            let rows_a = h
                .content_references
                .find_by_target(repo_id, &child_a.hash, Some("oci_index_member"))
                .await
                .unwrap();
            let rows_b = h
                .content_references
                .find_by_target(repo_id, &child_b.hash, Some("oci_index_member"))
                .await
                .unwrap();
            let source_a = rows_a.first().map(|r| r.source_artifact_id);
            let source_b = rows_b.first().map(|r| r.source_artifact_id);

            // No `oci_index_member` row for a hash the index never named —
            // proves the loop wrote members for exactly the parsed children
            // (a spurious/mis-targeted write would surface here). We probe a
            // hash that IS present in-repo (the index's own manifest digest)
            // but is not one of the two child descriptors.
            let index_own_hash: ContentHash = manifest_hex.parse().unwrap();
            let spurious = h
                .content_references
                .find_by_target(repo_id, &index_own_hash, Some("oci_index_member"))
                .await
                .unwrap();
            (
                status,
                rows_a.len(),
                rows_b.len(),
                source_a,
                source_b,
                index_artifact_id,
                spurious.len(),
            )
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(member_rows_a, 1, "one oci_index_member row for child A");
        assert_eq!(member_rows_b, 1, "one oci_index_member row for child B");
        assert_eq!(
            source_a,
            Some(index_artifact_id),
            "child A member row's source is the index artifact"
        );
        assert_eq!(
            source_b,
            Some(index_artifact_id),
            "child B member row's source is the index artifact"
        );
        assert_eq!(
            spurious_member_rows, 0,
            "no oci_index_member row is written for a hash the index did not name as a child"
        );
    }

    /// #46 Item 1: a single-image manifest PUT with N layers + 1 config
    /// writes N+1 `content_references` blob edges — one `oci_config` row
    /// (`target = config hash`) and one `oci_layer` row per layer
    /// (`target = layer hash`), all `source = manifest artifact`. Mirrors
    /// `put_image_index_records_oci_index_member_rows_for_each_child`.
    #[test]
    fn put_single_image_manifest_records_oci_config_and_oci_layer_rows() {
        let (
            status,
            config_rows,
            layer_a_rows,
            layer_b_rows,
            source_config,
            source_layer_a,
            source_layer_b,
            manifest_artifact_id,
        ) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_a = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-a-bytes");
            let layer_b = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-b-bytes");
            let body = build_manifest_json(&config_hash, &[layer_a.clone(), layer_b.clone()]);
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router.oneshot(put_request(uri, body)).await.unwrap();
            let status = resp.status();

            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let manifest_artifact_id = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .expect("manifest committed as artifact")
                .id;

            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap();
            let layer_a_rows = h
                .content_references
                .find_by_target(repo_id, &layer_a, Some("oci_layer"))
                .await
                .unwrap();
            let layer_b_rows = h
                .content_references
                .find_by_target(repo_id, &layer_b, Some("oci_layer"))
                .await
                .unwrap();
            let source_config = config_rows.first().map(|r| r.source_artifact_id);
            let source_layer_a = layer_a_rows.first().map(|r| r.source_artifact_id);
            let source_layer_b = layer_b_rows.first().map(|r| r.source_artifact_id);
            (
                status,
                config_rows.len(),
                layer_a_rows.len(),
                layer_b_rows.len(),
                source_config,
                source_layer_a,
                source_layer_b,
                manifest_artifact_id,
            )
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(config_rows, 1, "one oci_config row for the config blob");
        assert_eq!(layer_a_rows, 1, "one oci_layer row for layer A");
        assert_eq!(layer_b_rows, 1, "one oci_layer row for layer B");
        assert_eq!(
            source_config,
            Some(manifest_artifact_id),
            "oci_config row's source is the manifest artifact"
        );
        assert_eq!(
            source_layer_a,
            Some(manifest_artifact_id),
            "oci_layer row (layer A)'s source is the manifest artifact"
        );
        assert_eq!(
            source_layer_b,
            Some(manifest_artifact_id),
            "oci_layer row (layer B)'s source is the manifest artifact"
        );
    }

    // -----------------------------------------------------------------
    // Write contention on the manifest-PUT path.
    //
    // The reported symptom was an intermittent 500 on concurrent hosted
    // manifest PUTs. The storage adapter now classifies a Postgres
    // concurrency abort as `DomainError::Contended` and retries the write
    // itself, bounded; these two cases pin what the OCI edge does with the
    // classification once that budget is spent, and — just as importantly —
    // what it does NOT do to everything else.
    // -----------------------------------------------------------------

    /// Persistent write contention on a content-reference edge answers
    /// **503 + `Retry-After`**, not 500.
    ///
    /// The client's manifest was valid and nothing was half-applied, so the
    /// correct instruction is "ask again shortly". A 500 tells it, and the
    /// operator's alerting, that the registry is broken — which is how this
    /// class of failure came to be reported as an intermittent server bug in
    /// the first place.
    #[test]
    fn edge_write_contention_returns_503_with_retry_after_not_500() {
        let (status, retry_after) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer]);

            // The config edge is the one sibling manifests of a single push
            // share by construction (every attestation manifest in a
            // buildkit index references the same empty-config blob), so it
            // is the realistic contention point.
            h.content_references.fail_next_insert_for_kind(
                "oci_config",
                DomainError::Contended(
                    "content-reference upsert aborted by concurrent write contention \
                     (SQLSTATE 40P01)"
                        .into(),
                ),
            );

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (status, retry_after)
        });
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent write contention is a busy registry, not a broken one"
        );
        assert_eq!(
            retry_after.as_deref(),
            Some(MANIFEST_CONTENTION_RETRY_AFTER_SECS.to_string().as_str()),
            "a contention 503 must tell the client when to come back — without it \
             the client has no instruction it can act on"
        );
    }

    /// The complement, and the reason the retry classification has to be
    /// narrow: a genuine adapter failure on the same edge still answers
    /// **500**. Widening the contention arm to any error would silently
    /// convert real faults into "retry shortly" and hide them behind
    /// clients that dutifully do.
    #[test]
    fn edge_write_genuine_failure_still_returns_500() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer]);

            h.content_references.fail_next_insert_for_kind(
                "oci_config",
                DomainError::Invariant("database error: connection reset".into()),
            );

            let router = router().with_state(h.ctx.clone());
            router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap()
                .status()
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "only a contention abort is retryable; a real fault must stay a 500"
        );
    }

    /// ADR 0060 adoption: a member-append `Conflict` that survives
    /// every retry attempt inside `ArtifactGroupUseCase::add_member`
    /// surfaces as `DomainError::Contended`, which the
    /// `group_attach_manifest` site must map to 503 + `Retry-After` —
    /// never a bare 500. Pre-seeding the group with the SAME primary
    /// role the manifest attach claims means `decide_primary_role`
    /// resolves to `None` (already primary, no assignment), so the
    /// injected `Conflict`s land on the retry-eligible member-append
    /// path rather than the unretried primary-role-claim path.
    #[test]
    fn group_attach_exhausted_contention_returns_503_not_500() {
        let (status, retry_after) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);
            let manifest_digest = compute_sha256(&body);

            h.artifact_groups.insert(ArtifactGroup {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                coords: oci_group_coords("library/nginx", &manifest_digest, &RepositoryFormat::Oci),
                primary_role: "manifest".into(),
                members: Vec::new(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
            // Comfortably more than hort-app's retry bound (5) so
            // exhaustion is reached regardless of the exact count.
            for _ in 0..10 {
                h.group_lifecycle.inject(GroupCommitInjection::Conflict {
                    reason: "persistent member-append contention".into(),
                });
            }

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (status, retry_after)
        });
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "exhausted member-append contention is a busy registry, not a broken one"
        );
        assert_eq!(
            retry_after.as_deref(),
            Some(MANIFEST_CONTENTION_RETRY_AFTER_SECS.to_string().as_str()),
            "a contention 503 must tell the client when to come back"
        );
    }

    /// ADR 0060 adoption: an append `Conflict` that survives every
    /// retry attempt inside `RefUseCase::set` surfaces as
    /// `DomainError::Contended`, which the `ref_set` site must map to
    /// 503 + `Retry-After` — never a bare 500.
    #[test]
    fn ref_set_exhausted_contention_returns_503_not_500() {
        let (status, retry_after) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);

            // Seed the tag at a target the PUT's digest will differ
            // from, so `RefUseCase::set` actually dispatches a move
            // (not a same-target no-op) and reaches `move_ref`.
            h.refs.insert(MutableRef {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                namespace: "library/nginx".into(),
                ref_name: "v1".into(),
                target: RefTarget::Version("stale".into()),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
            // Comfortably more than hort-app's retry bound (5).
            for _ in 0..10 {
                h.ref_lifecycle
                    .inject_move_conflict("persistent ref-append contention");
            }

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (status, retry_after)
        });
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "exhausted ref-append contention is a busy registry, not a broken one"
        );
        assert_eq!(
            retry_after.as_deref(),
            Some(MANIFEST_CONTENTION_RETRY_AFTER_SECS.to_string().as_str()),
            "a contention 503 must tell the client when to come back"
        );
    }

    /// The classifier itself, over the whole error surface it has to
    /// discriminate. The router cases above prove the two ends are wired;
    /// this pins the middle so a future variant cannot quietly join the
    /// retryable side.
    #[test]
    fn manifest_write_contention_classifies_only_contended() {
        assert!(
            manifest_write_contention(
                &AppError::Domain(DomainError::Contended("x".into())),
                "test"
            )
            .is_some(),
            "Contended is the retryable class"
        );
        for other in [
            DomainError::Conflict("duplicate".into()),
            DomainError::Invariant("boom".into()),
            DomainError::Validation("bad".into()),
            DomainError::NotFound {
                entity: "Artifact",
                id: "x".into(),
            },
            DomainError::InvalidState("held".into()),
        ] {
            assert!(
                manifest_write_contention(&AppError::Domain(other.clone()), "test").is_none(),
                "{other:?} must not be answered as retryable contention"
            );
        }
    }

    /// An image **index** PUT writes **zero** `oci_config`/`oci_layer`
    /// blob edges — an index has no config/layers (only child manifests,
    /// covered by `oci_index_member` above). Pins the "index unchanged"
    /// half of the #46 Item 1 acceptance.
    #[test]
    fn put_image_index_records_zero_oci_config_or_oci_layer_rows() {
        let (status, config_rows, layer_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"child-manifest-bytes");
            let body = build_index_json(
                std::slice::from_ref(&child),
                "application/vnd.oci.image.index.v1+json",
            );

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();

            // No `oci_config`/`oci_layer` row for the child hash, nor for
            // any other kind our test can probe — the loop is a no-op on
            // the index path (the `referenced` list carries only
            // `ChildManifest` entries there).
            let config_rows = h
                .content_references
                .find_by_target(repo_id, &child.hash, Some("oci_config"))
                .await
                .unwrap();
            let layer_rows = h
                .content_references
                .find_by_target(repo_id, &child.hash, Some("oci_layer"))
                .await
                .unwrap();
            (status, config_rows.len(), layer_rows.len())
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(config_rows, 0, "an index PUT writes no oci_config rows");
        assert_eq!(layer_rows, 0, "an index PUT writes no oci_layer rows");
    }

    /// Re-PUTting the identical single-image manifest is idempotent: the
    /// `oci_config`/`oci_layer` rows are upserted (refreshed), not
    /// duplicated — same idempotency contract as `oci_index_member` /
    /// `oci_subject`, backed by the widened PK `(repository_id,
    /// source_artifact_id, target_content_hash, kind)`.
    #[test]
    fn put_single_image_manifest_blob_edges_idempotent_on_repush() {
        let (status_first, status_second, config_rows, layer_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let status_first = router
                .clone()
                .oneshot(put_request(uri, body.clone()))
                .await
                .unwrap()
                .status();
            // Second PUT of the identical bytes — same digest, same tag.
            let status_second = router
                .oneshot(put_request(uri, body))
                .await
                .unwrap()
                .status();

            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap();
            let layer_rows = h
                .content_references
                .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                .await
                .unwrap();
            (
                status_first,
                status_second,
                config_rows.len(),
                layer_rows.len(),
            )
        });
        assert_eq!(status_first, StatusCode::CREATED);
        assert_eq!(status_second, StatusCode::CREATED);
        assert_eq!(
            config_rows, 1,
            "idempotent re-push must upsert, not duplicate, oci_config"
        );
        assert_eq!(
            layer_rows, 1,
            "idempotent re-push must upsert, not duplicate, oci_layer"
        );
    }

    // ---------------------------------------------------------------------
    // `pull_admission_claims` direct unit tests. The pull-through call
    // sites (`manifests.rs`) are exercised at the HTTP level in that
    // module's own test suite; these tests pin the shared derivation's own
    // contract (what it derives, the refusal of a body it cannot parse, and
    // that the BODY decides index-versus-image) directly.
    //
    // The function this replaced wrote the rows itself, and these tests
    // read them back out of the mock index. There is nothing to read back
    // now: the derivation takes no port, no `AppContext` and no artifact
    // id, so it CANNOT write — the claims it returns are carried into the
    // referrer's own ingest transition by the caller. "No edge is written
    // beside the transition here" is therefore a property of the
    // signature, not an assertion a future change could quietly falsify.
    // ---------------------------------------------------------------------

    /// Flattened `(kind, target_hex)` for a claim set, in derivation
    /// order — the shape these assertions want, since the per-claim
    /// `metadata` is pinned separately below.
    fn claim_kinds(claims: &[ContentReferenceClaim]) -> Vec<(String, String)> {
        claims
            .iter()
            .map(|c| (c.kind.clone(), c.target_content_hash.as_ref().to_owned()))
            .collect()
    }

    /// A single-image body yields exactly one `oci_config` claim and one
    /// `oci_layer` claim per layer, in manifest order, each targeting the
    /// blob's own content hash.
    #[test]
    fn pull_admission_claims_derives_config_and_layer_claims() {
        let config_hash: ContentHash = hex::encode(Sha256::digest(b"pull-config")).parse().unwrap();
        let layer_hash: ContentHash = hex::encode(Sha256::digest(b"pull-layer")).parse().unwrap();
        let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));
        let media_type = "application/vnd.oci.image.manifest.v1+json";

        let claims =
            pull_admission_claims(Uuid::new_v4(), &compute_sha256(&body), media_type, &body)
                .expect("a well-formed single-image manifest is admitted");

        assert_eq!(
            claim_kinds(&claims),
            vec![
                ("oci_config".to_string(), config_hash.as_ref().to_owned()),
                ("oci_layer".to_string(), layer_hash.as_ref().to_owned()),
            ],
            "config first, then layers in manifest order"
        );
        assert_eq!(
            claims[0].metadata["digest"],
            format!("sha256:{}", config_hash.as_ref()),
            "the claim metadata echoes the raw digest form the body declared"
        );
        assert_eq!(claims[0].metadata["media_type"], media_type);
        assert_eq!(
            claims[1].metadata["digest"],
            format!("sha256:{}", layer_hash.as_ref())
        );
    }

    /// A body that fails to parse — malformed JSON, or a body neither
    /// `parse_manifest_blobs` nor `parse_index_children_for_membership` can
    /// enumerate — is a **refusal**, and the caller must not mint it. Such a
    /// manifest's closure is underivable from its own bytes, so the serve path
    /// fails closed on it forever: storing it buys a row that answers `500`,
    /// a tag that resolves onto that row, and constituents with no claim
    /// against the storage GC.
    ///
    /// The reason travels as text for the leader's log; the client gets the
    /// fixed admission message, so nothing out of the upstream document
    /// reaches the wire.
    #[test]
    fn pull_admission_claims_refuses_a_body_that_does_not_parse() {
        let body = b"this is not json";
        let reason = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(body),
            "application/vnd.oci.image.manifest.v1+json",
            body,
        )
        .expect_err("a body hort cannot parse is refused, not minted without edges");
        assert!(
            reason.contains("did not parse"),
            "the refusal names the parse as the cause, got {reason:?}"
        );
    }

    /// The same refusal for each shape-specific arm.
    ///
    /// The index arm: an index whose `manifests[]` the domain refuses to
    /// enumerate. Over the per-index child cap is the reachable form of it —
    /// `is_image_index` and `index_child_descriptors` share one deserialize,
    /// so a body whose index shape does not deserialize at all is not an index
    /// body here and lands in the image arm below instead.
    ///
    /// The image arm: a body that parses as JSON and declares no
    /// `config.digest`. `config` is REQUIRED by the image spec and `manifests`
    /// by the index spec, so neither body is a valid manifest hort could
    /// serve — and the hosted `PUT` path has refused both pre-mint all along.
    #[test]
    fn pull_admission_claims_refuses_each_unparsable_shape() {
        // One past the domain's per-index child cap, which is a private
        // constant there; the same literal pins the handler-side refusal in
        // `oci_index_child_ingest`.
        let children: Vec<serde_json::Value> = (0..1_025u32)
            .map(|i| {
                serde_json::json!({
                    "digest": format!("sha256:{i:016x}{}", "0".repeat(48)),
                    "size": 7,
                })
            })
            .collect();
        let index_body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": children,
        }))
        .expect("fixture serialises");
        assert!(
            hort_domain::oci::is_image_index(&index_body),
            "the fixture must take the index arm for the assertion below to mean anything"
        );
        let index_reason = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(&index_body),
            "application/vnd.oci.image.index.v1+json",
            &index_body,
        )
        .expect_err("an index whose children do not enumerate is refused");
        assert!(
            index_reason.contains("image-index children did not parse"),
            "got {index_reason:?}"
        );

        let image_body = br#"{"schemaVersion":2,"layers":[]}"#;
        let image_reason = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(image_body),
            "application/vnd.oci.image.manifest.v1+json",
            image_body,
        )
        .expect_err("a single-image manifest with no `config.digest` is refused");
        assert!(
            image_reason.contains("manifest blob descriptors did not parse"),
            "got {image_reason:?}"
        );
    }

    /// An index that binds no children is **admitted**, with an empty claim
    /// set — under either index media type and under a single-image one,
    /// because the body decides.
    ///
    /// `manifests` is REQUIRED on an index and "the size of the array MAY be
    /// zero", so this is a valid document (ADR 0011) and hort reads it: there
    /// is no member to claim and nothing for the serve path to withhold. It
    /// is not an [`hort_domain::oci::is_image_index`] hit — that predicate
    /// keys on a non-empty array — so it arrives in the single-image arm,
    /// where falling through to [`parse_manifest_blobs`] would refuse it for
    /// a `config` an index is not required to carry.
    #[test]
    fn pull_admission_claims_admits_an_index_that_binds_no_children() {
        let body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
        assert!(
            !hort_domain::oci::is_image_index(body),
            "the fixture must reach the single-image arm for this test to mean anything"
        );
        for media_type in [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            // The declared type is irrelevant: the body decides.
            "application/vnd.oci.image.manifest.v1+json",
        ] {
            let claims =
                pull_admission_claims(Uuid::new_v4(), &compute_sha256(body), media_type, body)
                    .expect("an index declaring zero children is a valid document");
            assert!(
                claims.is_empty(),
                "{media_type}: a document that binds nothing claims nothing, got \
                 {:?}",
                claim_kinds(&claims)
            );
        }
    }

    /// The counterweight to the arm above: a body declaring **neither**
    /// `config` nor `manifests` is still refused, so the childless-index
    /// admission cannot be read as "anything that parses as JSON is fine".
    #[test]
    fn pull_admission_claims_refuses_a_body_declaring_neither_config_nor_manifests() {
        let body = br#"{"schemaVersion":2}"#;
        let reason = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(body),
            "application/vnd.oci.image.manifest.v1+json",
            body,
        )
        .expect_err("a body of neither shape is not a manifest hort could serve");
        assert!(
            reason.contains("manifest blob descriptors did not parse"),
            "got {reason:?}"
        );
    }

    /// The other counterweight to the childless-index arm, and the sharper
    /// one: a body declaring `config` / `layers` **beside** an empty
    /// `manifests[]` is admitted as the **image** it is, with its config and
    /// layer claims — not as a childless index with none.
    ///
    /// The serve path reads these bytes that way:
    /// [`hort_domain::oci::is_image_index`] is `false` over them, so the
    /// constituent walk takes the single-image arm and
    /// `manifest_blob_refs` returns config + layers. A "declares an empty
    /// `manifests[]`" admission would have minted it with zero claims over a
    /// closure that is not empty, leaving both blobs with no claim against a
    /// storage GC that re-derives no tree edge — admission saying "binds
    /// nothing" where the read says "binds config and layers".
    #[test]
    fn pull_admission_claims_derives_image_claims_for_an_empty_manifests_array_beside_config() {
        let config_hash: ContentHash = hex::encode(Sha256::digest(b"hybrid-config"))
            .parse()
            .unwrap();
        let layer_hash: ContentHash = hex::encode(Sha256::digest(b"hybrid-layer"))
            .parse()
            .unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{}", config_hash.as_ref()), "size": 7 },
            "layers": [{ "digest": format!("sha256:{}", layer_hash.as_ref()), "size": 9 }],
            "manifests": [],
        }))
        .expect("fixture serialises");
        assert!(
            !hort_domain::oci::is_image_index(&body)
                && !hort_domain::oci::is_childless_image_index(&body),
            "neither predicate claims a hybrid body — it is the single-image arm's"
        );
        let claims = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(&body),
            "application/vnd.oci.image.manifest.v1+json",
            &body,
        )
        .expect("a hybrid body parses as the image manifest it is");
        assert_eq!(
            claim_kinds(&claims),
            vec![
                ("oci_config".to_string(), config_hash.as_ref().to_owned()),
                ("oci_layer".to_string(), layer_hash.as_ref().to_owned()),
            ],
            "the claims the serve path's own closure over these bytes contains"
        );
    }

    /// The gate spends the composition bound itself, so a caller holds one
    /// call rather than a budget check beside a derivation that disagreed with
    /// it about what is acceptable.
    #[test]
    fn pull_admission_claims_spends_the_assessment_budget() {
        let references = ImageBudget::default_for_composite_scan().max_manifest_blob_references();
        let layers: Vec<serde_json::Value> = (0..references)
            .map(|i| {
                serde_json::json!({
                    "digest": format!("sha256:{i:016x}{}", "0".repeat(48)),
                    "size": 64,
                })
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": format!("sha256:{}", "c".repeat(64)), "size": 7 },
            "layers": layers,
        }))
        .expect("fixture serialises");
        let reason = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(&body),
            "application/vnd.oci.image.manifest.v1+json",
            &body,
        )
        .expect_err("one reference past the bound is refused");
        assert!(reason.contains("max is"), "got {reason:?}");
    }

    /// An upstream serving a structurally-index body under a SINGLE-IMAGE
    /// `Content-Type` still yields `oci_index_member` claims: the claim
    /// derivation, the eager child-ingest enqueue and the child-ingest
    /// handler all decide on the body, so the feature has exactly one answer
    /// to index-versus-image. Deciding on the header here would ingest the
    /// children while never claiming the index's membership, and digest
    /// verification cannot catch that — the bytes match, the header lies.
    #[test]
    fn pull_admission_claims_index_body_under_image_media_type_yields_member_claims() {
        // Nothing is seeded on the pull-through path: it registers edges by
        // digest with no existence check, so the declared size has nothing to
        // be held against here. It still states the truth about the bytes.
        let child = SeededIndexChild {
            hash: hex::encode(Sha256::digest(b"pull-child")).parse().unwrap(),
            size: b"pull-child".len() as i64,
        };
        let body = build_index_json(
            std::slice::from_ref(&child),
            "application/vnd.oci.image.index.v1+json",
        );

        let claims = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(&body),
            // The lie: an index body announced as a single-image manifest.
            "application/vnd.oci.image.manifest.v1+json",
            &body,
        )
        .expect("the body's own shape parses, so the manifest is admitted");

        assert_eq!(
            claim_kinds(&claims),
            vec![(
                "oci_index_member".to_string(),
                child.hash.as_ref().to_owned()
            )],
            "the body's shape decides: an index body yields oci_index_member claims \
             whatever Content-Type the upstream declared, and nothing else — the \
             single-image parse must not have run"
        );
        assert_eq!(
            claims[0].metadata["child_digest"],
            format!("sha256:{}", child.hash.as_ref()),
            "an index member's metadata key is `child_digest`, not `digest`"
        );
    }

    /// The mirror case: a single-image body announced as an index yields the
    /// `oci_config`/`oci_layer` claims the bytes actually call for, not the
    /// zero child claims the declared type would have produced.
    #[test]
    fn pull_admission_claims_image_body_under_index_media_type_yields_blob_claims() {
        let config_hash: ContentHash = hex::encode(Sha256::digest(b"pull-config")).parse().unwrap();
        let layer_hash: ContentHash = hex::encode(Sha256::digest(b"pull-layer")).parse().unwrap();
        let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));

        let claims = pull_admission_claims(
            Uuid::new_v4(),
            &compute_sha256(&body),
            "application/vnd.oci.image.index.v1+json",
            &body,
        )
        .expect("the body's own shape parses, so the manifest is admitted");

        assert_eq!(
            claim_kinds(&claims),
            vec![
                ("oci_config".to_string(), config_hash.as_ref().to_owned()),
                ("oci_layer".to_string(), layer_hash.as_ref().to_owned()),
            ]
        );
    }

    /// A Docker manifest-list media type routes down the same index path.
    #[test]
    fn put_docker_manifest_list_with_present_children_is_committed() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"child-manifest-bytes");
            let media = "application/vnd.docker.distribution.manifest.list.v2+json";
            let body = build_index_json(std::slice::from_ref(&child), media);

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            router
                .oneshot(put_index_request(uri, body, media))
                .await
                .unwrap()
                .status()
        });
        assert_eq!(status, StatusCode::CREATED);
    }

    /// A push whose Content-Type declares an image index / manifest list
    /// but whose bytes are a SINGLE-image manifest (no `manifests[]`) is a
    /// declared-vs-shape mismatch → 400 `MANIFEST_INVALID`, rejected
    /// pre-ingest (no artifact committed). This is the production consumer
    /// of `hort_domain::oci::is_image_index` as a cross-check on the
    /// client-declared media type.
    #[test]
    fn put_index_content_type_with_single_image_bytes_returns_400_manifest_invalid() {
        let (status, body, manifest_present) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            // Single-image manifest bytes (config + layers, NO manifests[]).
            let single_image_body = build_manifest_json(&config, &[]);
            let manifest_hex = hex::encode(Sha256::digest(&single_image_body));
            // ...but declared under an index Content-Type.
            let media = "application/vnd.oci.image.index.v1+json";

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(uri, single_image_body, media))
                .await
                .unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let present = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            (status, rbody, present)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert!(
            !manifest_present,
            "a declared/shape mismatch must reject pre-ingest; no artifact may land"
        );
    }

    /// The mirror case: a push whose Content-Type declares a SINGLE-image
    /// manifest but whose bytes ARE an image index (non-empty
    /// `manifests[]`) is a declared-vs-shape mismatch → 400
    /// `MANIFEST_INVALID`, rejected pre-ingest.
    #[test]
    fn put_single_image_content_type_with_index_bytes_returns_400_manifest_invalid() {
        let (status, body, manifest_present) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"a-child-manifest");
            // Index bytes (non-empty manifests[]) ...
            let index_body = build_index_json(
                std::slice::from_ref(&child),
                "application/vnd.oci.image.index.v1+json",
            );
            let manifest_hex = hex::encode(Sha256::digest(&index_body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            // ...but declared under the single-image Content-Type
            // (`put_request` sets `application/vnd.oci.image.manifest.v1+json`).
            let resp = router.oneshot(put_request(uri, index_body)).await.unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let present = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            (status, rbody, present)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert!(
            !manifest_present,
            "an index sent under a single-image Content-Type must reject pre-ingest"
        );
    }

    /// The matching cases are unaffected by the cross-check: a
    /// single-image manifest under the single-image Content-Type, and an
    /// index under an index Content-Type, both still commit (201). This
    /// pins that the mismatch guard fires ONLY on a genuine
    /// declared-vs-shape disagreement.
    #[test]
    fn put_matching_declared_type_and_shape_are_unaffected_by_cross_check() {
        let (single_status, index_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);

            // Single-image bytes under the single-image Content-Type.
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"cfg-match");
            let single_body = build_manifest_json(&config, &[]);
            let single_router = router().with_state(h.ctx.clone());
            let single_status = single_router
                .oneshot(put_request(
                    "/v2/myrepo/library/nginx/manifests/single",
                    single_body,
                ))
                .await
                .unwrap()
                .status();

            // Index bytes under the index Content-Type.
            let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"child-match");
            let media = "application/vnd.oci.image.index.v1+json";
            let index_body = build_index_json(std::slice::from_ref(&child), media);
            let index_router = router().with_state(h.ctx.clone());
            let index_status = index_router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/idx",
                    index_body,
                    media,
                ))
                .await
                .unwrap()
                .status();
            (single_status, index_status)
        });
        assert_eq!(
            single_status,
            StatusCode::CREATED,
            "matching single-image push is unaffected"
        );
        assert_eq!(
            index_status,
            StatusCode::CREATED,
            "matching index push is unaffected"
        );
    }

    /// A scoped child is admitted only under the parent index's name. The
    /// unknown-blob detail identifies the second descriptor by its digest.
    #[test]
    fn index_child_scoped_to_another_name_is_unknown_at_its_descriptor() {
        let config_hash: ContentHash = hex::encode(Sha256::digest(b"other-name-child-config"))
            .parse()
            .unwrap();
        let child_body = build_manifest_json(&config_hash, &[]);
        let child_digest = format!("sha256:{}", hex::encode(Sha256::digest(child_body)));
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let same_name = seed_scoped_index_child(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    "library/nginx",
                    b"same-name-child",
                );
                let child = seed_scoped_index_child(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    "another/name",
                    b"other-name-child",
                );
                build_index_json(
                    &[same_name, child],
                    "application/vnd.oci.image.index.v1+json",
                )
            })
        });
        assert_eq!(out.status, StatusCode::BAD_REQUEST, "{}", out.rendered());
        assert_eq!(envelope_code(&out.body), "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(
            out.envelope()["detail"]["blobs"],
            serde_json::json!([child_digest]),
        );
    }

    /// A name-free child — a row from before the identity rewrite — does not
    /// satisfy a descriptor. Its namespace is unknown, and unknown is not the
    /// pushing name, so the index is refused at that descriptor exactly as it
    /// is for a child scoped to another name. The push-then-retry path is the
    /// remedy: pushing the child under this name mints the row admission
    /// resolves.
    #[test]
    fn index_refuses_a_name_free_child_at_its_descriptor() {
        let config_hash: ContentHash = hex::encode(Sha256::digest(b"name-free-config"))
            .parse()
            .unwrap();
        let child_digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(build_manifest_json(&config_hash, &[])))
        );
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let child =
                    seed_name_free_index_child(&h.artifacts, &h.storage, repo_id, b"name-free");
                build_index_json(
                    std::slice::from_ref(&child),
                    "application/vnd.oci.image.index.v1+json",
                )
            })
        });
        assert_eq!(out.status, StatusCode::BAD_REQUEST, "{}", out.rendered());
        assert_eq!(envelope_code(&out.body), "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(
            out.envelope()["detail"]["blobs"],
            serde_json::json!([child_digest]),
        );
    }

    /// An out-of-order index push commits the index for retry. Publishing its
    /// child under the same name then turns that retry into an admitted push.
    #[test]
    fn index_retry_succeeds_after_scoped_child_is_pushed() {
        let (first_status, first_body, retry_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"retry-config");
            let child_body = build_manifest_json(&config, &[]);
            let child = SeededIndexChild {
                hash: hex::encode(Sha256::digest(&child_body)).parse().unwrap(),
                size: child_body.len() as i64,
            };
            let body = build_index_json(
                std::slice::from_ref(&child),
                "application/vnd.oci.image.index.v1+json",
            );
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let media = "application/vnd.oci.image.index.v1+json";
            let first = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(uri, body.clone(), media))
                .await
                .unwrap();
            let first_status = first.status();
            let first_body = to_bytes(first.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();
            let seeded = seed_child_manifest_under_name(
                &h.artifacts,
                &h.storage,
                repo_id,
                &child_body,
                QuarantineStatus::None,
                PUSHED_NAME,
            );
            assert_eq!(seeded.hash, child.hash);
            let retry_status = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(uri, body, media))
                .await
                .unwrap()
                .status();
            (first_status, first_body, retry_status)
        });
        assert_eq!(first_status, StatusCode::BAD_REQUEST);
        let first: serde_json::Value = serde_json::from_slice(&first_body).unwrap();
        assert_eq!(first["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        assert_eq!(retry_status, StatusCode::CREATED);
    }

    /// An index referencing a child manifest that is NOT present in-repo
    /// → 400 `MANIFEST_BLOB_UNKNOWN` (mirroring a missing layer). The
    /// index artifact stays committed for client retry; the group is not
    /// created.
    #[test]
    fn put_image_index_with_missing_child_returns_400_manifest_blob_unknown() {
        let (status, body, group_calls, manifest_present) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // A present child + a NEVER-seeded child.
            let present = seed_index_child(&h.artifacts, &h.storage, repo_id, b"present-child");
            let missing_hex = hex::encode(Sha256::digest(b"never-pushed-child"));
            let missing = SeededIndexChild {
                hash: missing_hex.parse().unwrap(),
                size: b"never-pushed-child".len() as i64,
            };
            let body = build_index_json(
                &[present, missing],
                "application/vnd.oci.image.index.v1+json",
            );
            let manifest_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let group_calls = h.group_lifecycle.commit_call_count();
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");
            let present = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            (status, rbody, group_calls, present)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_BLOB_UNKNOWN");
        let blobs = parsed["errors"][0]["detail"]["blobs"].as_array().unwrap();
        assert_eq!(blobs.len(), 1, "exactly the one missing child echoed");
        assert!(
            blobs[0].as_str().unwrap().starts_with("sha256:"),
            "blobs detail must echo raw sha256:<hex> shape"
        );
        assert!(
            manifest_present,
            "index artifact must persist so client retry (after pushing the child) reconciles"
        );
        assert_eq!(
            group_calls, 0,
            "group must NOT be created on the missing-child path"
        );
    }

    /// A cross-repo child manifest counts as missing (same-repo isolation,
    /// via the path lookup) → `MANIFEST_BLOB_UNKNOWN`.
    #[test]
    fn put_image_index_with_foreign_repo_child_returns_400_manifest_blob_unknown() {
        let status = run(async {
            let h = harness();
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            let repo_b_id = repo_b.id;
            h.repositories.insert(repo_a);
            h.repositories.insert(repo_b);
            // Seed the child ONLY in repo_b.
            let child =
                seed_index_child(&h.artifacts, &h.storage, repo_b_id, b"child-in-other-repo");
            let body = build_index_json(
                std::slice::from_ref(&child),
                "application/vnd.oci.image.index.v1+json",
            );

            let router = router().with_state(h.ctx.clone());
            // PUT to repo-a — the child lives in repo-b, so it's missing.
            let uri = "/v2/repo-a/library/nginx/manifests/v1";
            router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap()
                .status()
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// An index declaring MORE than the domain cap of children →
    /// `MANIFEST_INVALID` (the domain `index_child_descriptors` returns
    /// `Validation`; the handler maps it to the same shape the
    /// single-image over-cap rejection produces). No group is created.
    ///
    /// **And nothing is minted.** The reference parse moved ahead of the
    /// ingest — it has to, because the membership claims it produces must
    /// ride the mint's transaction — so a body this parse rejects no longer
    /// leaves an artifact row behind. That is a deliberate change from the
    /// previous ordering, in which the parse ran post-ingest and the
    /// docstring here recorded the manifest as still committed; the client
    /// sees the same 400 either way. It does not touch the *unknown-blob*
    /// contract, which is a resolution outcome rather than a parse failure
    /// and still mints (see
    /// `put_with_missing_blob_mints_the_manifest_with_no_membership_claims`).
    #[test]
    fn put_image_index_over_child_cap_returns_400_manifest_invalid() {
        // MAX_INDEX_CHILDREN in hort-domain is 1024; declare 1025 children
        // (synthetic sha256 digests — never resolved, the cap rejects
        // before resolution).
        let over_cap = 1025usize;
        let (status, body, group_calls, index_present) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let manifests: Vec<serde_json::Value> = (0..over_cap)
                .map(|i| {
                    serde_json::json!({
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": format!("sha256:{i:064x}"),
                        "size": 0,
                    })
                })
                .collect();
            let index = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": manifests,
            });
            let body = serde_json::to_vec(&index).unwrap();
            let index_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let group_calls = h.group_lifecycle.commit_call_count();
            let index_present = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            (status, rbody, group_calls, index_present)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed["errors"][0]["code"], "MANIFEST_INVALID",
            "an over-cap index must map to MANIFEST_INVALID"
        );
        assert_eq!(
            group_calls, 0,
            "no group created for an over-cap index (rejected pre-attach)"
        );
        assert!(
            !index_present,
            "a body the reference parse rejects is not minted: the parse runs ahead of \
             the ingest so its claims can ride the transition"
        );
    }

    // -------------------- PUT — an index child is a descriptor --------------
    //
    // `digest` is a REQUIRED property of an OCI Content Descriptor, so a
    // `manifests[]` entry with no usable digest is not a child the registry
    // failed to resolve — it is an index that does not say what it claims to
    // say. Admission refuses it. Which refusal depends on the descriptor, and
    // the image spec draws the line: a digest complying with the digest
    // grammar but naming an unrecognised algorithm "SHOULD pass validation",
    // so `sha512:<128 hex>` is a VALID index hort cannot store (`UNSUPPORTED`),
    // while a digest matching no grammar, or an absent one, is a malformed
    // manifest (`MANIFEST_INVALID`).
    //
    // Before this, all three were dropped inside the domain projection's
    // `filter_map`: the index was admitted `201` carrying one `oci_index_member`
    // edge fewer than it declared, and nothing said so.

    /// Outcome of a PUT of an index carrying `manifests`, verbatim.
    struct IndexRefusal {
        status: StatusCode,
        body: Vec<u8>,
        index_minted: bool,
        member_edges: usize,
    }

    /// PUT an index declaring exactly `manifests` alongside one good child,
    /// and report what came back and what it left behind.
    ///
    /// The good sibling is the point: a refusal has to be the refusal of the
    /// *index*, not an empty enumeration. Before the correction the sibling's
    /// edge was written and the index was `201` — the bad descriptor simply
    /// was not there.
    fn put_index_with_descriptors(
        extra: impl Fn(&SeededIndexChild) -> Vec<serde_json::Value>,
    ) -> IndexRefusal {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let good = seed_index_child(&h.artifacts, &h.storage, repo_id, b"good-child-manifest");
            let mut manifests = vec![good_child_descriptor(&good)];
            manifests.extend(extra(&good));
            let body = build_index_json_from_descriptors(
                &manifests,
                "application/vnd.oci.image.index.v1+json",
            );
            let index_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let index_minted = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let member_edges = h
                .content_references
                .find_by_target(repo_id, &good.hash, Some("oci_index_member"))
                .await
                .unwrap()
                .len();
            IndexRefusal {
                status,
                body,
                index_minted,
                member_edges,
            }
        })
    }

    /// The wire envelope's `code`, for an assertion that names the spec code
    /// rather than a message.
    fn envelope_code(body: &[u8]) -> String {
        let parsed: serde_json::Value = serde_json::from_slice(body).unwrap();
        parsed["errors"][0]["code"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn a_body_that_cannot_project_as_an_index_never_reaches_the_child_parse() {
        // `parse_index_children_for_admission` interpolates the domain error
        // into `detail.reason` for a `Validation`, and one of the two
        // `Validation` shapes carries a serde message ABOUT the body — which
        // would be declarant content in a response body if it could get here.
        // It cannot, and this test is why: the index branch is only entered
        // when the declared media type agrees with `is_image_index(body)`, and
        // `is_image_index` is the same `from_slice::<OciImageIndex>` over the
        // same bytes. A body whose projection fails makes that probe `false`,
        // so `check_declared_media_type_matches_shape` refuses first with its
        // own envelope, which names only the media type the client sent in a
        // header and hort's own `shape_is_index` verdict.
        //
        // That leaves exactly one reachable `Validation` behind the
        // interpolation — the over-cap refusal, whose message is hort's own
        // counts (asserted below). Reorder these two checks and the serde
        // message becomes reflectable; that is what this pins.
        for body in [
            br#"{"schemaVersion":2,"manifests":"CANARY-abc123"}"#.to_vec(),
            br#"{"schemaVersion":2,"manifests":[{"digest":"CANARY-abc123"}],"#.to_vec(),
            br#"{"schemaVersion":2,"manifests":[{"digest":42}]}"#.to_vec(),
        ] {
            let (status, rbody) = run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let router = router().with_state(h.ctx.clone());
                let resp = router
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body.clone(),
                        "application/vnd.oci.image.index.v1+json",
                    ))
                    .await
                    .unwrap();
                let st = resp.status();
                let b = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (st, b)
            });
            let text = String::from_utf8_lossy(&rbody);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
            assert!(
                !text.contains("CANARY"),
                "a response reflected declarant manifest content: {text}"
            );
        }

        // The counter-half: the one `Validation` that IS reachable behind the
        // interpolation, carrying hort's own numbers and nothing of the body's.
        let over_cap = 1025usize;
        let (status, rbody) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let manifests: Vec<serde_json::Value> = (0..over_cap)
                .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}"), "size": 1 }))
                .collect();
            let body = build_index_json_from_descriptors(
                &manifests,
                "application/vnd.oci.image.index.v1+json",
            );
            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let st = resp.status();
            let b = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (st, b)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&rbody).unwrap();
        let reason = parsed["errors"][0]["detail"]["reason"]
            .as_str()
            .unwrap_or_default();
        assert!(
            reason.contains("invalid image index") && reason.contains(&over_cap.to_string()),
            "the over-cap refusal reaches the interpolation and states hort's own \
             counts: {reason}"
        );
    }

    #[test]
    fn put_index_with_a_child_carrying_no_digest_is_refused_not_swept_up() {
        let out = put_index_with_descriptors(|_| {
            vec![serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": 7,
                "platform": { "architecture": "arm64", "os": "linux" },
            })]
        });
        assert_eq!(out.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            envelope_code(&out.body),
            "MANIFEST_INVALID",
            "`digest` is a REQUIRED descriptor property, so its absence is a malformed \
             manifest"
        );
        assert!(
            !out.index_minted,
            "the parse runs ahead of the ingest: a refused index leaves no artifact row"
        );
        assert_eq!(
            out.member_edges, 0,
            "and no edge for the sibling either — this used to be a 201 carrying exactly \
             this one edge and claiming two children"
        );
    }

    #[test]
    fn put_index_with_a_malformed_child_digest_is_refused() {
        for bad in [
            "sha256:not-valid-hex",
            "sha256:dead",
            &format!("sha256:{}", "A".repeat(64)),
        ] {
            let out = put_index_with_descriptors(|_| {
                vec![serde_json::json!({
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": bad,
                    "size": 7,
                })]
            });
            assert_eq!(out.status, StatusCode::BAD_REQUEST, "digest {bad}");
            assert_eq!(
                envelope_code(&out.body),
                "MANIFEST_INVALID",
                "a `sha256:` body that is not 64 lowercase hex matches no digest hort can \
                 read: digest {bad}"
            );
            assert!(!out.index_minted, "digest {bad}");
            assert_eq!(out.member_edges, 0, "digest {bad}");
        }
    }

    #[test]
    fn put_index_with_an_unprefixed_child_digest_is_refused_as_manifest_invalid() {
        // No `<algorithm>:` at all — ungrammatical, so malformed rather than
        // unsupported. This is the half of the old `NotSha256` collapse that
        // must NOT answer `UNSUPPORTED`.
        let out = put_index_with_descriptors(|_| {
            vec![serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "a".repeat(64),
                "size": 7,
            })]
        });
        assert_eq!(out.status, StatusCode::BAD_REQUEST);
        assert_eq!(envelope_code(&out.body), "MANIFEST_INVALID");
        assert!(!out.index_minted);
    }

    #[test]
    fn put_index_with_a_sha512_child_is_refused_as_unsupported() {
        let out = put_index_with_descriptors(|_| {
            vec![serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha512:{}", "a".repeat(128)),
                "size": 7,
            })]
        });
        assert_eq!(out.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            envelope_code(&out.body),
            "UNSUPPORTED",
            "a `sha512:` child digest complies with the descriptor digest grammar, which \
             the image spec says SHOULD pass validation — the index is valid and hort \
             cannot store it, which is not the same answer as a malformed manifest"
        );
        assert!(!out.index_minted);
        assert_eq!(out.member_edges, 0);
    }

    #[test]
    fn put_index_with_an_ungrammatical_child_digest_is_manifest_invalid() {
        for bad in [
            "sha512:",
            "sha512:!",
            ":abc",
            &format!("SHA256:{}", "a".repeat(64)),
        ] {
            let out = put_index_with_descriptors(|_| {
                vec![serde_json::json!({ "digest": bad, "size": 7 })]
            });
            assert_eq!(out.status, StatusCode::BAD_REQUEST, "digest {bad}");
            assert_eq!(envelope_code(&out.body), "MANIFEST_INVALID", "digest {bad}");
            assert!(!out.index_minted, "digest {bad}");
            assert_eq!(out.member_edges, 0, "digest {bad}");
            assert!(
                !String::from_utf8_lossy(&out.body).contains(bad),
                "the invalid digest must not be echoed: {bad}"
            );
        }
    }

    #[test]
    fn the_unsupported_and_invalid_index_child_codes_are_not_the_same_value() {
        // Counter-assertion to the pair above: the whole point of the split is
        // that a client can tell "invalid index" from "valid index this
        // registry cannot store". A later refactor that routed both through
        // one envelope would leave both tests above green if they only
        // asserted 400, and green against each other if the two codes were
        // ever made equal.
        let unsupported = put_index_with_descriptors(|_| {
            vec![serde_json::json!({
                "digest": format!("sha512:{}", "a".repeat(128)),
                "size": 7,
            })]
        });
        let invalid = put_index_with_descriptors(|_| vec![serde_json::json!({ "size": 7 })]);
        let (a, b) = (
            envelope_code(&unsupported.body),
            envelope_code(&invalid.body),
        );
        assert_ne!(
            a, b,
            "the two refusals must stay distinguishable on the wire; both were {a}"
        );
        assert_eq!(
            (a.as_str(), b.as_str()),
            ("UNSUPPORTED", "MANIFEST_INVALID")
        );
    }

    #[test]
    fn an_index_child_refusal_never_echoes_the_declaration() {
        // Every refusal above is driven by declarant-controlled manifest JSON,
        // and the `detail` payload is the one place it could be reflected
        // back. The marker strings here are unique enough that a substring
        // search over the whole body is a real test of the contract.
        let algorithm = "sha512";
        let hex = "ab7dfa".repeat(10);
        for descriptor in [
            serde_json::json!({ "digest": format!("{algorithm}:{hex}"), "size": 7 }),
            serde_json::json!({ "digest": format!("sha256:{hex}"), "size": 7 }),
            serde_json::json!({ "digest": hex.clone(), "size": 7 }),
            serde_json::json!({ "mediaType": format!("application/{hex}"), "size": 7 }),
        ] {
            let out = put_index_with_descriptors(|_| vec![descriptor.clone()]);
            let body = String::from_utf8_lossy(&out.body);
            assert_eq!(out.status, StatusCode::BAD_REQUEST, "{descriptor}");
            assert!(
                !body.contains(&hex),
                "the refusal reflected the client-supplied digest body: {body}"
            );
            assert!(
                !body.contains(algorithm),
                "the refusal reflected the client-supplied algorithm: {body}"
            );
            // It still names WHICH child, by hort's own slot number, so a
            // publisher is not left searching a 50-platform index.
            assert!(
                body.contains("manifests[1]"),
                "the refusal must name the offending descriptor's slot: {body}"
            );
        }
    }

    // -------------------- PUT — existence is not identity -------------------
    //
    // A present child was confirmed and dropped, so the descriptor's own
    // statements about that content were never read. The descriptor spec:
    // "Before calculating the digest, the size of the content SHOULD be
    // verified to reduce hash collision space", and of `size`, "If the length
    // of the retrieved content does not match the specified length, the
    // content SHOULD NOT be trusted."

    #[test]
    fn put_index_whose_child_descriptor_lies_about_the_size_is_refused() {
        let out = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"the-child-manifest");
            // Present, same repo, non-terminal — everything the existence
            // check asks. The descriptor declares a size the row does not have.
            let mut descriptor = good_child_descriptor(&child);
            descriptor["size"] = serde_json::json!(child.size + 1);
            let body = build_index_json_from_descriptors(
                &[descriptor],
                "application/vnd.oci.image.index.v1+json",
            );
            let index_hex = hex::encode(Sha256::digest(&body));

            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let index_minted = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            (status, rbody, index_minted, child.size)
        });
        let (status, body, index_minted, stored_size) = out;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a present child is not a satisfied reference if the descriptor disagrees \
             with it: body = {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(envelope_code(&body), "MANIFEST_INVALID");
        assert!(
            !index_minted,
            "the descriptor check runs in the pre-mint resolution, so nothing is left behind"
        );
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains(&(stored_size + 1).to_string()),
            "the declared size is declarant-supplied and must not be reflected: {text}"
        );
    }

    #[test]
    fn the_descriptor_check_is_not_gated_on_every_other_child_resolving() {
        // ORDER, which is what this issue is about. An absent reference is NOT
        // an error on this path — it is the `Absent` outcome, answered with
        // `MANIFEST_BLOB_UNKNOWN` AFTER the mint, because the client's
        // retry-after-pushing-the-blob has to be idempotent. A descriptor that
        // disagrees with a child the repository DOES hold is a different thing:
        // it is an invalid document, and it must be refused before the mint
        // even when a sibling has not arrived yet. Putting the size check
        // behind "did everything resolve" would let one un-pushed child carry
        // a lying descriptor past the gate on the same request.
        let (status, body, index_minted) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let present = seed_index_child(&h.artifacts, &h.storage, repo_id, b"present-child");
            let absent_hex = hex::encode(Sha256::digest(b"never-pushed-child"));
            let mut liar = good_child_descriptor(&present);
            liar["size"] = serde_json::json!(present.size + 1);
            let body = build_index_json_from_descriptors(
                &[
                    serde_json::json!({
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": format!("sha256:{absent_hex}"),
                        "size": 7,
                    }),
                    liar,
                ],
                "application/vnd.oci.image.index.v1+json",
            );
            let index_hex = hex::encode(Sha256::digest(&body));
            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let minted = h
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/library/nginx/sha256:{index_hex}"),
                )
                .await
                .unwrap()
                .is_some();
            (status, rbody, minted)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            envelope_code(&body),
            "MANIFEST_INVALID",
            "the invalid descriptor answers, not the unknown blob: body = {}",
            String::from_utf8_lossy(&body)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed["errors"][0]["detail"]["descriptor"], "manifests[1]",
            "and it names the offending slot, not the absent sibling's"
        );
        assert!(
            !index_minted,
            "a MANIFEST_BLOB_UNKNOWN commits the manifest; this refusal must not — the \
             document is invalid, which is decided before the mint"
        );
    }

    #[test]
    fn put_index_whose_child_descriptor_agrees_on_the_size_is_admitted() {
        // The counterpart: the check refuses a disagreement and nothing else.
        // Without this, making the comparison always-fail would pass the test
        // above.
        let (status, child_size) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"the-child-manifest");
            let body = build_index_json_from_descriptors(
                &[good_child_descriptor(&child)],
                "application/vnd.oci.image.index.v1+json",
            );
            let router = router().with_state(h.ctx.clone());
            let resp = router
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            (resp.status(), child.size)
        });
        assert!(child_size > 0, "the fixture must declare a real byte count");
        assert_eq!(status, StatusCode::CREATED);
    }

    /// Every way a descriptor can fail to make a readable `size` statement:
    /// the key absent, and the three JSON shapes `lenient_i64` declines to
    /// read (a float, a string, a value past `i64::MAX`). All four reach
    /// `check_child_against_descriptor` as the same `declared_size: None`, so
    /// all four must take the same answer — a reader who learns that an
    /// absent `size` is refused should not have to guess what a
    /// `"size": "1024"` does.
    ///
    /// Each is built on `child`'s digest, so the descriptor resolves and the
    /// refusal is about the `size` alone rather than an unaddressable child.
    fn descriptors_without_a_readable_size(child: &SeededIndexChild) -> Vec<serde_json::Value> {
        let base = serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", child.hash.as_ref()),
        });
        let with_size = |v: serde_json::Value| {
            let mut d = base.clone();
            d["size"] = v;
            d
        };
        vec![
            base.clone(),
            with_size(serde_json::json!(child.size as f64 + 0.5)),
            with_size(serde_json::json!(child.size.to_string())),
            with_size(serde_json::json!(u64::MAX)),
        ]
    }

    #[test]
    fn put_index_whose_child_descriptor_declares_no_readable_size_is_refused() {
        // `size` is REQUIRED by the image spec in the same wording as
        // `digest` — "This REQUIRED property specifies the size, in bytes, of
        // the raw content" — and a child whose `digest` does not resolve is
        // already refused. One REQUIRED property cannot be a hard refusal
        // while its neighbour is a log line.
        //
        // Driven through `put_index_with_descriptors`, so each index also
        // carries one conformant sibling at `manifests[0]`: the refusal has
        // to be the refusal of the *index*, not of one descriptor, and the
        // sibling's own member edge must not be left behind.
        for shape in descriptors_without_a_readable_size(&SeededIndexChild {
            // Only the `size` shape varies here; the digest is rebuilt
            // against the actually-seeded child inside the closure.
            hash: hex::encode(Sha256::digest(b"placeholder")).parse().unwrap(),
            size: 4096,
        }) {
            // `Null` for the absent-key case, which is what `Value`'s index
            // operator yields for a key that is not there — the four shapes
            // stay distinguishable in the assertion messages.
            let declared = shape["size"].clone();
            let out = put_index_with_descriptors(|good| {
                let mut d = shape.clone();
                d["digest"] = serde_json::json!(format!("sha256:{}", good.hash.as_ref()));
                vec![d]
            });
            let text = String::from_utf8_lossy(&out.body);
            assert_eq!(
                out.status,
                StatusCode::BAD_REQUEST,
                "size shape {declared} must be refused: body = {text}"
            );
            assert_eq!(envelope_code(&out.body), "MANIFEST_INVALID", "{declared}");
            assert!(
                !out.index_minted,
                "the check runs in the pre-mint resolution, so {declared} leaves no index"
            );
            assert_eq!(
                out.member_edges, 0,
                "and no sibling keeps an edge from a refused index ({declared})"
            );
            // The constant reason plus hort's own slot number, and nothing
            // else: there is no declarant value to echo on this arm, and the
            // response must not grow one.
            let parsed: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
            assert_eq!(
                &parsed["errors"][0]["detail"],
                &serde_json::json!({
                    "reason": "image index child descriptor declares no readable `size`",
                    "descriptor": "manifests[1]",
                }),
                "{declared}"
            );
        }
    }

    // -- admission asks the question delivery answers ---------------------
    //
    // Two halves of one property: a successful push must not name a
    // document this registry will refuse. The first half is about the
    // DIRECT child — a digest whose only row is a blob row is not a child
    // manifest, whatever the bytes are. The second is about everything
    // BELOW it — a deliverable child over a terminal layer is a document
    // the read path refuses, so the push that mints the index over it is
    // a success response for an image that can never be pulled.

    /// Build a `PushOutcome`-shaped result for one index body: the
    /// status, the wire body, and whether the index was minted.
    struct IndexPush {
        status: StatusCode,
        body: Vec<u8>,
        retry_after: Option<String>,
    }

    impl IndexPush {
        fn envelope(&self) -> serde_json::Value {
            let parsed: serde_json::Value = serde_json::from_slice(&self.body).unwrap();
            parsed["errors"][0].clone()
        }

        /// The wire body as text, for an assertion message.
        ///
        /// Hoisted into a `let` at every call site rather than written
        /// inside the `assert!` it reports on: an argument to a panic
        /// message is only evaluated when the assertion fails, so in a
        /// green run both this body and the call read as uncovered.
        fn rendered(&self) -> String {
            String::from_utf8_lossy(&self.body).to_string()
        }
    }

    /// PUT `body` as an image index into a fresh `myrepo`, after `seed`
    /// has populated the harness. The closure hands back the body so each
    /// case can seed whatever shape it is about and build its index over
    /// the digests it seeded.
    fn push_index_with<S>(seed: S) -> IndexPush
    where
        S: for<'a> FnOnce(
            &'a Harness,
            Uuid,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<u8>> + 'a>>,
    {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let body = seed(&h, repo_id).await;
            // The hydrating context, so a `Rejected` constituent's axis is
            // recovered from its own stream rather than read off a field a
            // harness stamped.
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let resp = router()
                .with_state(ctx)
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("Retry-After")
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            IndexPush {
                status,
                body,
                retry_after,
            }
        })
    }

    /// **The push this closes.** Arbitrary bytes go up the OCI **blob**
    /// route, leaving a live `blobs/sha256:<hex>` row and no manifest row.
    /// An index then names that digest with its true size.
    ///
    /// Before, admission resolved the child by checksum, found the blob
    /// row, was satisfied, and the index committed with a `201`. The
    /// child `GET` then answered `MANIFEST_UNKNOWN` — hort advertised a
    /// child it will not serve (ADR 0062), and the push reported success
    /// for a broken image.
    ///
    /// The answer is `MANIFEST_BLOB_UNKNOWN` naming that digest, which is
    /// the one that was already true for it: this repository does not
    /// hold that child manifest, the response says which bytes to send,
    /// and pushing the child as a manifest makes the retry succeed — the
    /// converse below.
    #[test]
    fn an_index_child_whose_only_row_is_a_blob_is_refused() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let blob_only =
                    seed_blob_only_child(&h.artifacts, &h.storage, repo_id, b"arbitrary-bytes");
                assert!(
                    h.artifacts
                        .find_by_path(repo_id, &oci_manifest_path(PUSHED_NAME, &blob_only.hash))
                        .await
                        .unwrap()
                        .is_none(),
                    "the premise: those bytes have a blob row and no manifest row"
                );
                build_index_json(
                    std::slice::from_ref(&blob_only),
                    "application/vnd.oci.image.index.v1+json",
                )
            })
        });
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::BAD_REQUEST,
            "a blob row does not satisfy a child-manifest reference: {rendered}"
        );
        assert_eq!(envelope_code(&out.body), "MANIFEST_BLOB_UNKNOWN");
        let named = out.envelope()["detail"]["blobs"]
            .as_array()
            .expect("the unknown-blob envelope names what to send")
            .len();
        assert_eq!(named, 1, "the one unsatisfied child: {rendered}");
    }

    /// The converse, and the test that keeps the one above from passing
    /// for the wrong reason: the same digest, now carrying a **manifest**
    /// row, is admitted. Without this, refusing every index child would
    /// satisfy the refusal test.
    #[test]
    fn the_same_child_is_admitted_once_a_manifest_row_exists_for_it() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"real-child");
                // The same bytes ALSO have a blob row, which is legal —
                // `(repository_id, path)` is what is unique, not the
                // checksum. The admission verdict must not depend on
                // which of the two a checksum lookup happened to return.
                let mut blob_twin = sample_artifact(QuarantineStatus::None);
                blob_twin.repository_id = repo_id;
                blob_twin.path = oci_blob_path(PUSHED_NAME, &child.hash);
                blob_twin.sha256_checksum = child.hash.clone();
                blob_twin.size_bytes = child.size;
                h.artifacts.insert(blob_twin);
                build_index_json(
                    std::slice::from_ref(&child),
                    "application/vnd.oci.image.index.v1+json",
                )
            })
        });
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::CREATED,
            "a child with a manifest row is admitted, blob twin or not: {rendered}"
        );
    }

    /// Seed a child manifest whose own row is `Released` and whose single
    /// **layer** carries `status`, and return the index naming it plus
    /// that layer's digest.
    ///
    /// Exactly the shape Group B is about: publish and release a child
    /// manifest over a layer, a later rescan concludes against the layer
    /// while the child's own row stays `Released`, then an index names
    /// the child. Admission used to read the child's row, see
    /// `Released`, and accept.
    async fn seed_released_child_over_layer(
        h: &Harness,
        repo_id: Uuid,
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) -> (Vec<u8>, ContentHash) {
        let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"child-config");
        let layer =
            seed_blob_with_status(&h.artifacts, &h.storage, repo_id, b"child-layer", status);
        if status == QuarantineStatus::Rejected {
            seed_rejection_axis(h, repo_id, &layer, axis).await;
        }
        let child = seed_child_manifest(
            &h.artifacts,
            &h.storage,
            repo_id,
            &build_manifest_json(&config, std::slice::from_ref(&layer)),
            QuarantineStatus::Released,
        );
        (
            build_index_json(
                std::slice::from_ref(&child),
                "application/vnd.oci.image.index.v1+json",
            ),
            layer,
        )
    }

    /// **Group B, the rejected arm.** The child is `Released` and
    /// resolves; its own layer is `Rejected`. The push is refused with
    /// the refusal every read of this index would give it — `403 DENIED`
    /// naming the **layer**, with its axis.
    ///
    /// The subject is the constituent and not the index: that document is
    /// fine, and naming it would state the refusal is about the wrong
    /// thing. The axis comes from `manifests::terminal_constituent_axis`,
    /// the one definition the read route's refusal of this same index
    /// uses, so the disclosure is neither route- nor depth-dependent.
    #[test]
    fn an_index_child_released_over_a_rejected_layer_is_refused() {
        let layer_cell: Arc<std::sync::Mutex<Option<ContentHash>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sink = layer_cell.clone();
        let out = push_index_with(move |h, repo_id| {
            Box::pin(async move {
                let (body, layer) = seed_released_child_over_layer(
                    h,
                    repo_id,
                    QuarantineStatus::Rejected,
                    Some(RejectionReason::Scanner),
                )
                .await;
                *sink.lock().unwrap() = Some(layer);
                body
            })
        });
        let layer = layer_cell.lock().unwrap().clone().expect("layer seeded");
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::FORBIDDEN,
            "one hop is an arbitrary cut — the push is refused for the grandchild layer: \
             {rendered}"
        );
        let envelope = out.envelope();
        assert_eq!(envelope["code"], "DENIED");
        assert_eq!(
            envelope["detail"]["subject"],
            format!("sha256:{}", layer.as_ref()),
            "the refusal names the terminal constituent, not the pushed index"
        );
        assert_eq!(
            envelope["detail"]["axis"], "scanner",
            "the axis is recovered the same way the read route recovers it"
        );
    }

    /// **Group B, the indeterminate arm.** Same shape, `ScanIndeterminate`
    /// on the layer: `503 UNAVAILABLE` and **no** `Retry-After` — that
    /// hold has no self-resolving deadline, so any number would invite a
    /// client back forever on a schedule hort invented.
    #[test]
    fn an_index_child_released_over_an_indeterminate_layer_is_refused_without_a_deadline() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                seed_released_child_over_layer(
                    h,
                    repo_id,
                    QuarantineStatus::ScanIndeterminate,
                    None,
                )
                .await
                .0
            })
        });
        let rendered = out.rendered();
        assert_eq!(out.status, StatusCode::SERVICE_UNAVAILABLE, "{rendered}");
        assert_eq!(out.envelope()["code"], "UNAVAILABLE");
        assert_eq!(
            out.retry_after, None,
            "an indeterminate hold advertises no deadline"
        );
    }

    /// **A hold below the child is not a refusal.** A `Quarantined` layer
    /// means "not yet": the client's own blob fetch answers it with the
    /// deadline, and propagating it here would refuse essentially every
    /// push — hort quarantines at ingest and the index PUT follows
    /// seconds later. The arm that would break every multi-arch push if
    /// the walk treated a hold as terminal.
    #[test]
    fn an_index_child_over_a_quarantined_layer_still_commits() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                seed_released_child_over_layer(h, repo_id, QuarantineStatus::Quarantined, None)
                    .await
                    .0
            })
        });
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::CREATED,
            "a hold is `not yet`, not `never`: {rendered}"
        );
    }

    /// **Acceptance: the deliverable push is unchanged.** Two children,
    /// each a real manifest over a `Released` config and layer, every row
    /// present and non-terminal at every depth. The index commits `201`.
    #[test]
    fn an_index_over_genuinely_deliverable_children_still_commits() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let mut children = Vec::new();
                for label in [b"amd64".as_slice(), b"arm64".as_slice()] {
                    let config = seed_blob_with_status(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        label,
                        QuarantineStatus::Released,
                    );
                    let layer = seed_blob_with_status(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        &[label, b"-layer"].concat(),
                        QuarantineStatus::Released,
                    );
                    children.push(seed_child_manifest(
                        &h.artifacts,
                        &h.storage,
                        repo_id,
                        &build_manifest_json(&config, std::slice::from_ref(&layer)),
                        QuarantineStatus::Released,
                    ));
                }
                build_index_json(&children, "application/vnd.oci.image.index.v1+json")
            })
        });
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::CREATED,
            "a genuinely deliverable multi-arch push is untouched: {rendered}"
        );
    }

    /// **The walk is transitive past one level, not just one hop below
    /// the index.** A nested index: the pushed document names a child
    /// index, which names a manifest, whose layer is rejected. Two hops
    /// of expansion, which a one-level-deeper check would still miss.
    ///
    /// The bound on how deep this goes is not restated here: admission
    /// inherits `MAX_CHILD_INGEST_DEPTH` and the expansion budget by
    /// running the read path's own walk, and those bounds are pinned
    /// where they are implemented
    /// (`hort_app::use_cases::manifest_deliverability`).
    #[test]
    fn the_closure_walk_reaches_a_layer_two_levels_below_the_pushed_index() {
        let out = push_index_with(|h, repo_id| {
            Box::pin(async move {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"deep-config");
                let layer = seed_blob_with_status(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    b"deep-layer",
                    QuarantineStatus::Rejected,
                );
                seed_rejection_axis(h, repo_id, &layer, Some(RejectionReason::Scanner)).await;
                let grandchild = seed_child_manifest(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &build_manifest_json(&config, std::slice::from_ref(&layer)),
                    QuarantineStatus::Released,
                );
                let child = seed_child_manifest(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &build_index_json(
                        std::slice::from_ref(&grandchild),
                        "application/vnd.oci.image.index.v1+json",
                    ),
                    QuarantineStatus::Released,
                );
                build_index_json(
                    std::slice::from_ref(&child),
                    "application/vnd.oci.image.index.v1+json",
                )
            })
        });
        let rendered = out.rendered();
        assert_eq!(
            out.status,
            StatusCode::FORBIDDEN,
            "a terminal layer two levels down still refuses the push: {rendered}"
        );
        assert_eq!(out.envelope()["code"], "DENIED");
    }

    /// **The cost claim.** A single-image manifest push opens **no** CAS
    /// object for a closure walk: its constituents are blobs, a blob
    /// binds nothing, so the transitive question has no content beyond
    /// the direct one the reference resolution already answered. Running
    /// the walk for it would buy a second catalog round trip per push
    /// and no additional refusal.
    ///
    /// Asserted against the index push, which does read: a regression
    /// that ran the walk unconditionally fails the first assertion, and
    /// one that never ran it fails the second.
    #[test]
    fn only_an_index_push_pays_for_a_closure_walk() {
        let (single_image_reads, index_reads) = run(async {
            let single = {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config");
                let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer");
                let body = build_manifest_json(&config, std::slice::from_ref(&layer));
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::CREATED);
                h.storage.get_call_count()
            };
            let index = {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"child");
                let body = build_index_json(
                    std::slice::from_ref(&child),
                    "application/vnd.oci.image.index.v1+json",
                );
                let resp = router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body,
                        "application/vnd.oci.image.index.v1+json",
                    ))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::CREATED);
                h.storage.get_call_count()
            };
            (single, index)
        });
        assert_eq!(
            single_image_reads, 0,
            "a single-image push must not open a CAS object for a closure it cannot have"
        );
        assert!(
            index_reads > 0,
            "an index push does walk its closure, which is what it pays for"
        );
    }

    /// **The catalog read behind the closure question fails.** Not knowing
    /// what a document binds is not knowing it is safe (ADR 0007), so the
    /// push is refused rather than admitted — and the failure is an
    /// `error!`, because nothing about the index was decided.
    #[test]
    fn an_index_push_is_refused_when_the_closure_question_cannot_be_answered() {
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"child");
                h.constituent_status
                    .fail_next(DomainError::Invariant("catalog unreachable".into()));
                let body = build_index_json(
                    std::slice::from_ref(&child),
                    "application/vnd.oci.image.index.v1+json",
                );
                router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        body,
                        "application/vnd.oci.image.index.v1+json",
                    ))
                    .await
                    .unwrap()
                    .status()
            })
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a closure hort cannot enumerate fails the push closed"
        );
        assert!(
            events.iter().any(|e| e
                .fields
                .contains("constituent deliverability could not be resolved")),
            "and the operator is told what could not be resolved: {events:?}"
        );
    }

    /// **The verdict on a single image's declared constituents cannot be
    /// resolved.** The sibling of the index case above, and not covered
    /// by it: a single-image push asks the derivation about its own blob
    /// references, an index asks about its whole closure, and a failure
    /// that read as "nothing terminal" on either would admit a document
    /// the other refuses. Not knowing is not knowing it is safe (ADR
    /// 0007), so the push is refused.
    #[test]
    fn a_single_image_push_is_refused_when_the_constituent_verdict_cannot_be_resolved() {
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config");
                let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer");
                h.constituent_status
                    .fail_next(DomainError::Invariant("catalog unreachable".into()));
                router()
                    .with_state(h.ctx.clone())
                    .oneshot(put_index_request(
                        "/v2/myrepo/library/nginx/manifests/v1",
                        build_manifest_json(&config, std::slice::from_ref(&layer)),
                        "application/vnd.oci.image.manifest.v1+json",
                    ))
                    .await
                    .unwrap()
                    .status()
            })
        });
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a verdict hort cannot read fails the push closed"
        );
        assert!(
            events.iter().any(|e| e
                .fields
                .contains("the verdict on the declared blob constituents could not be resolved")),
            "and the operator is told what could not be resolved: {events:?}"
        );
    }

    /// **The port breaks its own contract.** `ConstituentStatusReader`
    /// may only name a status `QuarantineStatus::is_terminal` holds for;
    /// an answer outside that set is one admission cannot map onto a
    /// refusal, so it fails closed rather than admitting the push.
    ///
    /// Driven with a local double because the harness reader cannot
    /// produce the answer — it filters through `is_terminal` itself,
    /// which is the property that makes it a faithful stand-in. The
    /// double is the only way to reach the arm, and the arm is what keeps
    /// a disagreement between two definitions of "terminal" from serving
    /// a push.
    #[test]
    fn an_index_push_is_refused_when_the_status_reader_names_a_non_terminal_constituent() {
        struct NamesANonTerminalStatus;
        impl hort_domain::ports::constituent_status::ConstituentStatusReader for NamesANonTerminalStatus {
            fn strongest_terminal_constituent<'a>(
                &'a self,
                _repository_id: Uuid,
                constituents: &'a [ContentHash],
            ) -> hort_domain::ports::BoxFuture<
                'a,
                hort_domain::error::DomainResult<Option<TerminalConstituent>>,
            > {
                let first = constituents.first().cloned();
                Box::pin(async move { Ok(first.map(names_a_non_terminal_status)) })
            }

            fn terminal_constituents<'a>(
                &'a self,
                _repository_id: Uuid,
                constituents: &'a [ContentHash],
            ) -> hort_domain::ports::BoxFuture<
                'a,
                hort_domain::error::DomainResult<Vec<TerminalConstituent>>,
            > {
                // The same violation on the per-hash answer: the two
                // methods are one question, so a double that broke only
                // one of them would leave the other path untested.
                let all: Vec<_> = constituents
                    .iter()
                    .cloned()
                    .map(names_a_non_terminal_status)
                    .collect();
                Box::pin(async move { Ok(all) })
            }
        }

        /// The contract violation itself, in one place for both methods.
        fn names_a_non_terminal_status(content_hash: ContentHash) -> TerminalConstituent {
            TerminalConstituent {
                content_hash,
                // Not terminal — the contract violation.
                status: QuarantineStatus::Released,
            }
        }

        // Both document shapes, because each reaches the mapping by its
        // own route — an index through the closure walk, a single image
        // through the verdict on its declared blob references — and an
        // unmappable answer must not be an admission on either.
        for shape in [
            "application/vnd.oci.image.index.v1+json",
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        ] {
            let (status, events) = capture_tracing(|| {
                run(async {
                    let h = harness();
                    let repo = oci_repo("myrepo");
                    let repo_id = repo.id;
                    h.repositories.insert(repo);
                    let body = if shape == hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE {
                        let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config");
                        build_manifest_json(&config, &[])
                    } else {
                        let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"child");
                        build_index_json(std::slice::from_ref(&child), shape)
                    };
                    let ctx = hort_http_core::test_support::with_manifest_deliverability_use_case(
                        &h.ctx,
                        Arc::new(
                            hort_app::use_cases::manifest_deliverability::ManifestDeliverabilityUseCase::new(
                                h.storage.clone(),
                                Arc::new(NamesANonTerminalStatus),
                            ),
                        ),
                    );
                    router()
                        .with_state(ctx)
                        .oneshot(put_index_request(
                            "/v2/myrepo/library/nginx/manifests/v1",
                            body,
                            shape,
                        ))
                        .await
                        .unwrap()
                        .status()
                })
            });
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{shape}: an unmappable answer is not an admission"
            );
            assert!(
                events
                    .iter()
                    .any(|e| e.fields.contains("named a non-terminal status")),
                "{shape}: the disagreement is reported: {events:?}"
            );
        }
    }

    /// **The reference resolution's own lookup fails.** A failed catalog
    /// read must not read as "no such row", which would answer
    /// `MANIFEST_BLOB_UNKNOWN` and send the publisher to push bytes this
    /// repository may already hold. Asserted on **both** path roles: a child
    /// resolves by the manifest path, a config/layer by the blob path.
    #[test]
    fn a_failed_reference_lookup_refuses_the_push_rather_than_reading_as_absent() {
        for (label, is_index) in [("index child", true), ("manifest layer", false)] {
            let (status, events) = capture_tracing(|| {
                run(async {
                    let h = harness();
                    let repo = oci_repo("myrepo");
                    let repo_id = repo.id;
                    h.repositories.insert(repo);
                    let body = if is_index {
                        let child = seed_index_child(&h.artifacts, &h.storage, repo_id, b"child");
                        h.artifacts
                            .fail_next_find_by_path(DomainError::Invariant("catalog down".into()));
                        build_index_json(
                            std::slice::from_ref(&child),
                            "application/vnd.oci.image.index.v1+json",
                        )
                    } else {
                        let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"config");
                        let layer = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer");
                        h.artifacts.fail_find_by_path_at(
                            oci_blob_path("library/nginx", &layer),
                            DomainError::Invariant("catalog down".into()),
                        );
                        build_manifest_json(&config, std::slice::from_ref(&layer))
                    };
                    let media = if is_index {
                        "application/vnd.oci.image.index.v1+json"
                    } else {
                        "application/vnd.oci.image.manifest.v1+json"
                    };
                    router()
                        .with_state(h.ctx.clone())
                        .oneshot(put_index_request(
                            "/v2/myrepo/library/nginx/manifests/v1",
                            body,
                            media,
                        ))
                        .await
                        .unwrap()
                        .status()
                })
            });
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{label}: a failed lookup is not an absent reference"
            );
            assert!(
                events.iter().any(|e| e
                    .fields
                    .contains("referenced-constituent resolution failed")),
                "{label}: the failure is reported: {events:?}"
            );
        }
    }

    #[test]
    fn the_missing_size_refusal_is_the_descriptor_check_and_not_the_projection() {
        // Counter-assertion to the test above, and the one that matters most:
        // the refusal belongs to `check_child_against_descriptor` ALONE. A
        // `DescriptorProblem` variant for a missing `size` would read as the
        // tidier close, and it would be seen by both `IndexChildren`
        // constructors — including `into_resolvable`, whose caller derives
        // the `oci_index_member` GC-keepalive edges over already-stored
        // bytes. So this pins that the domain projection still resolves such
        // a child, which is what the reader path stands on. The matching
        // assertion on the reader path itself lives in
        // `hort-app`'s `oci_index_child_ingest` tests
        // (`a_child_descriptor_without_a_size_still_earns_its_member_edge`).
        let hex = hex::encode(Sha256::digest(b"a-child"));
        let body = build_index_json_from_descriptors(
            &[serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{hex}"),
            })],
            "application/vnd.oci.image.index.v1+json",
        );
        let children = hort_domain::oci::index_child_descriptors(&body).expect("valid index");
        assert_eq!(children.declared(), 1);
        let resolved = children
            .clone()
            .into_all_declared()
            .expect("an absent `size` is not a projection fault");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].hash.as_ref(), hex.as_str());
        assert_eq!(
            resolved[0].declared_size, None,
            "the projection reports the absence rather than faulting on it"
        );
        let mut faults = Vec::new();
        assert_eq!(
            children.into_resolvable(|f| faults.push(f)).len(),
            1,
            "the reader constructor must still hand this child back"
        );
        assert!(faults.is_empty(), "and must not report it as a fault");
    }

    #[test]
    fn pull_admission_claims_skips_an_unaddressable_child_and_keeps_the_rest() {
        // The pull-through derivation is the other side of the split: the
        // index's shape parses, so a single descriptor hort cannot address
        // costs that child its edge and nothing else. Refusing the whole
        // index over it would cost its readable siblings their edges — the
        // un-keepalived state the backfill handler exists to repair — and the
        // serve path draws the same line in the same place, so this manifest
        // stays resolvable.
        let good = SeededIndexChild {
            hash: hex::encode(Sha256::digest(b"upstream-child"))
                .parse()
                .unwrap(),
            size: b"upstream-child".len() as i64,
        };
        let media = "application/vnd.oci.image.index.v1+json";
        let body = build_index_json_from_descriptors(
            &[
                good_child_descriptor(&good),
                serde_json::json!({ "digest": format!("sha512:{}", "a".repeat(128)), "size": 7 }),
                serde_json::json!({ "size": 7 }),
            ],
            media,
        );

        let claims = pull_admission_claims(Uuid::new_v4(), &compute_sha256(&body), media, &body)
            .expect("one unaddressable descriptor does not refuse the index");

        assert_eq!(
            claim_kinds(&claims),
            vec![(
                "oci_index_member".to_string(),
                good.hash.as_ref().to_owned()
            )],
            "the addressable child keeps its edge; the two that name no CAS object get \
             none, and the pull is unaffected"
        );
    }

    /// §3.5 red test: an image index — even one carrying a `subject`
    /// (defensively) — is NOT routed to `ingest_signature_manifest`.
    /// The `is_pure_*` predicates key on layer media types, and an index
    /// has no layers, so `is_pure_signature` is `false`. Observable: the
    /// index routes via `ingest_verified`, which enqueues a scan (the
    /// seeded HTTP-test policy carries `scan_backends: ["trivy"]`); the
    /// narrow signature path enqueues none.
    #[test]
    fn put_image_index_with_subject_is_not_routed_to_signature_ingest() {
        let (status, scan_calls) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let child =
                seed_index_child(&h.artifacts, &h.storage, repo_id, b"index-child-manifest");
            let subject = seed_blob(&h.artifacts, &h.storage, repo_id, b"the-subject-image");
            // An index shape WITH a defensive `subject` and NO layers. The
            // child descriptor declares the stored child's real size: this
            // test is about ingest routing, and a descriptor disagreeing with
            // its child is refused before routing is reached.
            let index = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [ good_child_descriptor(&child) ],
                "subject": {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{}", subject.as_ref()),
                    "size": 0,
                },
            });
            let body = serde_json::to_vec(&index).unwrap();

            let router = router().with_state(h.ctx.clone());
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(put_index_request(
                    uri,
                    body,
                    "application/vnd.oci.image.index.v1+json",
                ))
                .await
                .unwrap();
            let status = resp.status();
            (status, h.lifecycle.scan_enqueues().len())
        });
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            scan_calls, 1,
            "an index (no layers) is NOT is_pure_signature — it stays on \
             ingest_verified and IS scanned, even with a defensive subject"
        );
    }

    // -------------------- DELETE --------------------

    #[test]
    fn delete_tag_emits_ref_retired_and_returns_202() {
        let (status, post_count) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Seed a tag ref pointing at some content hash.
            let hash: ContentHash =
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()
                    .unwrap();
            h.refs.insert(MutableRef {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                namespace: "library/nginx".into(),
                ref_name: "v1".into(),
                target: RefTarget::ContentHash(hash),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });

            let router = router().with_state(h.ctx.clone());
            let req = with_principal(
                HttpRequest::delete("/v2/myrepo/library/nginx/manifests/v1")
                    .body(Body::empty())
                    .unwrap(),
            );
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            // The ref should have been retired (removed from the
            // registry mock).
            let post_count = h.refs.list(repo_id, "library/nginx").await.unwrap().len();
            (status, post_count)
        });
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(post_count, 0, "ref must be retired after DELETE");
    }

    /// INJ-4: a DELETE to an out-of-grammar tag is rejected 400
    /// `MANIFEST_INVALID` before the `RefUseCase::retire`. No ref is seeded,
    /// so an unvalidated path would 404 (`ManifestUnknown`) on the retire
    /// miss; the 400 with an `oci.tag:` reason proves the validator fired
    /// first. The response never echoes the offending bytes.
    #[test]
    fn delete_manifest_out_of_grammar_tag_rejected_400() {
        let over_cap = "a".repeat(129);
        let cases: [(&str, &str); 4] = [
            ("..", "double-dot path traversal"),
            (".leadingdot", "leading dot"),
            ("-leadinghyphen", "leading hyphen"),
            (&over_cap, "129-byte over-cap tag"),
        ];
        for (uri_tag, label) in cases {
            let (status, body) = run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let router = router().with_state(h.ctx.clone());
                let uri = format!("/v2/myrepo/library/nginx/manifests/{uri_tag}");
                let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let rbody = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (status, rbody)
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "case: {label}");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["errors"][0]["code"], "MANIFEST_INVALID",
                "case: {label}"
            );
            let reason = parsed["errors"][0]["detail"]["reason"]
                .as_str()
                .unwrap_or("");
            assert!(
                reason.starts_with("oci.tag: "),
                "case {label}: reason must be tagged `oci.tag:` ({reason})"
            );
        }
    }

    #[test]
    fn delete_digest_removes_artifact_and_content_references() {
        let (status, post_artifact, post_refs) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Seed a manifest artifact at manifests/sha256:<hex>.
            let content = b"manifest-body-bytes";
            let hex = hex::encode(Sha256::digest(content));
            let hash: ContentHash = hex.parse().unwrap();
            let mut a = sample_artifact(QuarantineStatus::None);
            let artifact_id = a.id;
            a.repository_id = repo_id;
            a.path = format!("manifests/library/nginx/sha256:{hex}");
            a.sha256_checksum = hash.clone();
            a.size_bytes = content.len() as i64;
            h.artifacts.insert(a);
            h.storage.insert_content(hash.clone(), content.to_vec());

            // Seed two content_references rows with this artifact as source.
            h.content_references
                .insert(ContentReference {
                    source_artifact_id: artifact_id,
                    target_content_hash: "a".repeat(64).parse().unwrap(),
                    kind: "oci_subject".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let router = router().with_state(h.ctx.clone());
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();

            // After DELETE: artifact gone, content_references gone.
            let post_artifact = h
                .artifacts
                .find_by_path(repo_id, &format!("manifests/library/nginx/sha256:{hex}"))
                .await
                .unwrap();
            let post_refs = h.content_references.entry_count();
            (status, post_artifact, post_refs)
        });
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(
            post_artifact.is_none(),
            "artifact row must be deleted after digest DELETE"
        );
        assert_eq!(
            post_refs, 0,
            "content_references rows with this source must be swept"
        );
    }

    #[test]
    fn delete_digest_in_another_name_does_not_delete_scoped_manifest() {
        let (status, still_present) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let body = b"scoped-delete-manifest";
            let hex = hex::encode(Sha256::digest(body));
            let hash: ContentHash = hex.parse().unwrap();
            let path = oci_manifest_path("library/nginx", &hash);
            let mut artifact = sample_artifact(QuarantineStatus::None);
            artifact.repository_id = repo_id;
            artifact.path = path.clone();
            artifact.sha256_checksum = hash.clone();
            h.artifacts.insert(artifact);
            h.storage.insert_content(hash, body.to_vec());
            let uri = format!("/v2/myrepo/other/thing/manifests/sha256:{hex}");
            let response = router()
                .with_state(h.ctx.clone())
                .oneshot(with_principal(
                    HttpRequest::delete(&uri).body(Body::empty()).unwrap(),
                ))
                .await
                .unwrap();
            let still_present = h
                .artifacts
                .find_by_path(repo_id, &path)
                .await
                .unwrap()
                .is_some();
            (response.status(), still_present)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(still_present);
    }

    /// The ORDERING invariant of the digest-DELETE path, driven from the
    /// failure side: when `ArtifactUseCase::delete` fails, the manifest is
    /// still live and servable, so every keepalive edge it owns must still
    /// be standing. Those edges (`oci_config` / `oci_layer`) are what hold
    /// the config and layer blobs against storage GC, and the
    /// refcount-reconcile sweep re-creates only the single-target
    /// `primary_content` / `metadata_blob` kinds — so an edge dropped here
    /// is dropped for good, and the blobs of a manifest every read path
    /// considers healthy become collectable.
    ///
    /// A success-path test cannot distinguish this: both orderings end with
    /// the artifact gone and the edges gone. Only the forced failure does.
    #[test]
    fn failed_digest_delete_leaves_every_keepalive_edge_standing() {
        let (status, manifest_still_live, config_rows, layer_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));
            let manifest_hex = hex::encode(Sha256::digest(&body));
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");

            let router = router().with_state(h.ctx.clone());
            let put = router
                .clone()
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            assert_eq!(put.status(), StatusCode::CREATED, "PUT must seed the edges");

            // Force the lifecycle delete to fail. The mock leaves the row
            // in place, matching the adapter: the `deleted_at` write and
            // the `ArtifactDeleted` append commit together, so a failure
            // means the manifest never left service.
            h.artifacts.fail_next_delete(DomainError::Invariant(
                "injected artifact-delete failure".into(),
            ));

            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{manifest_hex}");
            let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();

            let manifest_still_live = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap()
                .len();
            let layer_rows = h
                .content_references
                .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                .await
                .unwrap()
                .len();
            (status, manifest_still_live, config_rows, layer_rows)
        });

        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a failed lifecycle delete must surface as 500, not a false 202"
        );
        assert!(
            manifest_still_live,
            "the failed delete must leave the manifest live — otherwise this test \
             is not exercising the state the ordering protects"
        );
        assert_eq!(
            config_rows, 1,
            "a live manifest must keep its oci_config keepalive edge; without it \
             the config blob is collectable while the manifest is still served"
        );
        assert_eq!(
            layer_rows, 1,
            "a live manifest must keep its oci_layer keepalive edge"
        );
    }

    /// The other half of the ordering: on the success path the edges ARE
    /// swept, per keepalive kind rather than by a bare row count. Pins that
    /// moving the sweep behind the lifecycle delete did not turn it into a
    /// no-op.
    #[test]
    fn successful_digest_delete_sweeps_the_keepalive_edges() {
        let (status, manifest_still_live, config_rows, layer_rows) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, std::slice::from_ref(&layer_hash));
            let manifest_hex = hex::encode(Sha256::digest(&body));
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");

            let router = router().with_state(h.ctx.clone());
            let put = router
                .clone()
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            assert_eq!(put.status(), StatusCode::CREATED, "PUT must seed the edges");

            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{manifest_hex}");
            let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();

            let manifest_still_live = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap()
                .len();
            let layer_rows = h
                .content_references
                .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                .await
                .unwrap()
                .len();
            (status, manifest_still_live, config_rows, layer_rows)
        });

        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(
            !manifest_still_live,
            "the manifest artifact must be deleted"
        );
        assert_eq!(config_rows, 0, "the oci_config edge must be swept");
        assert_eq!(layer_rows, 0, "the oci_layer edge must be swept");
    }

    /// The residual state the ordering deliberately accepts: the sweep runs
    /// on the committed-transition side, so a projection-write failure can
    /// no longer roll the delete back. The request still succeeds and the
    /// edges stand until the purge sweep clears them — answering 500 here
    /// would invite a retry of a delete that already happened.
    #[test]
    fn digest_delete_succeeds_when_the_edge_sweep_fails_after_the_commit() {
        let (status, manifest_still_live, config_rows, deletions) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let config_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"config-bytes");
            let layer_hash = seed_blob(&h.artifacts, &h.storage, repo_id, b"layer-bytes");
            let body = build_manifest_json(&config_hash, &[layer_hash]);
            let manifest_hex = hex::encode(Sha256::digest(&body));
            let manifest_path = format!("manifests/library/nginx/sha256:{manifest_hex}");

            let router = router().with_state(h.ctx.clone());
            let put = router
                .clone()
                .oneshot(put_request("/v2/myrepo/library/nginx/manifests/v1", body))
                .await
                .unwrap();
            assert_eq!(put.status(), StatusCode::CREATED, "PUT must seed the edges");

            h.content_references
                .fail_next_delete(DomainError::Invariant("injected sweep failure".into()));

            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{manifest_hex}");
            let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();

            let manifest_still_live = h
                .artifacts
                .find_by_path(repo_id, &manifest_path)
                .await
                .unwrap()
                .is_some();
            let config_rows = h
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap()
                .len();
            (
                status,
                manifest_still_live,
                config_rows,
                h.artifacts.deletions(),
            )
        });

        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "a failed projection write must not undo a committed delete"
        );
        assert!(
            !manifest_still_live,
            "the lifecycle delete ran first and committed"
        );
        assert_eq!(
            deletions.len(),
            1,
            "exactly one artifact delete reached the port"
        );
        assert_eq!(
            config_rows, 1,
            "the edge stands after a failed sweep — the purge transaction is \
             what clears it"
        );
    }

    /// The digest-DELETE path must attribute the deletion to the
    /// authenticated caller. The `ArtifactDeleted` event's actor comes
    /// straight from this argument, so a dropped actor here produces an
    /// unattributable terminal transition in the audit trail.
    #[test]
    fn delete_digest_attributes_the_deletion_to_the_authenticated_caller() {
        let caller_id = Uuid::new_v4();
        let deletions = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let content = b"attributed-manifest-body";
            let hex = hex::encode(Sha256::digest(content));
            let hash: ContentHash = hex.parse().unwrap();
            let mut a = sample_artifact(QuarantineStatus::None);
            a.repository_id = repo_id;
            a.path = format!("manifests/library/nginx/sha256:{hex}");
            a.sha256_checksum = hash.clone();
            a.size_bytes = content.len() as i64;
            h.artifacts.insert(a);
            h.storage.insert_content(hash, content.to_vec());

            let router = router().with_state(h.ctx.clone());
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let mut req = HttpRequest::delete(&uri).body(Body::empty()).unwrap();
            let mut principal = test_principal();
            principal.user_id = caller_id;
            hort_http_core::middleware::auth::test_support::inject_principal(&mut req, principal);
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::ACCEPTED);

            h.artifacts.deletions()
        });

        assert_eq!(deletions.len(), 1, "exactly one artifact deleted");
        assert!(
            matches!(&deletions[0].1, Actor::Api(a) if a.user_id == caller_id),
            "deletion must be attributed to the authenticated caller, got {:?}",
            deletions[0].1
        );
    }

    #[test]
    fn delete_unknown_tag_returns_404_manifest_unknown() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = router().with_state(h.ctx.clone());
            let req = with_principal(
                HttpRequest::delete("/v2/myrepo/library/nginx/manifests/never-existed")
                    .body(Body::empty())
                    .unwrap(),
            );
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    #[test]
    fn delete_unknown_digest_returns_404_manifest_unknown() {
        let valid_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = router().with_state(h.ctx.clone());
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{valid_hex}");
            let req = with_principal(HttpRequest::delete(&uri).body(Body::empty()).unwrap());
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    // ---------------- Header-injection guard: created_manifest_response ----
    //
    // `created_manifest_response` used to call
    // `HeaderValue::from_str(&location).expect("ASCII by construction")`
    // on a string interpolating `repo_key` / `name` / `reference` from
    // URL captures. CRLF in any of the three would panic, axum would
    // catch the panic and emit a 500 — a DoS primitive. The fix
    // funnels the call through the shared helper that emits 404
    // NAME_UNKNOWN on the failure path.

    fn manifest_sample_hash() -> ContentHash {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap()
    }

    #[test]
    fn created_manifest_response_with_crlf_in_repo_key_returns_400_not_500() {
        let repo_key_with_crlf = "myrepo\r\nX-Injected: pwn";
        let resp = created_manifest_response(
            repo_key_with_crlf,
            "library/nginx",
            "v1",
            &manifest_sample_hash(),
        );
        assert_ne!(
            resp.status(),
            StatusCode::CREATED,
            "must NOT return 201 with a smuggled header"
        );
        assert_ne!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "must NOT degrade to 500 on URL-capture-induced HeaderValue failure"
        );
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn created_manifest_response_with_clean_ascii_returns_201_with_location() {
        let resp =
            created_manifest_response("myrepo", "library/nginx", "v1", &manifest_sample_hash());
        assert_eq!(resp.status(), StatusCode::CREATED);
        let location = resp
            .headers()
            .get(LOCATION)
            .expect("Location header missing on happy path")
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(location, "/v2/myrepo/library/nginx/manifests/v1");
    }

    // ----------- the admission gate: what assessment can reach -----------
    //
    // hort must not accept an artifact it can never answer about. A
    // manifest the composite scan cannot assemble is accepted, scanned, and
    // then refused deterministically before its config is read — so its
    // composite verdict is permanently absent, the release authority never
    // arrives, and the resulting hold is deadline-less. So the accepted set
    // is derived from the assessable set: the one declaration is
    // `ImageBudget::default_for_composite_scan()`, and the write path reads
    // it through `max_manifest_blob_references()` rather than declaring a
    // number of its own (it used to declare `MAX_BLOB_REFERENCES = 1024`,
    // four times what the composition can compose).
    //
    // The gate is also spent before anything is collected, which is what
    // the retired cap's "at parse time" note protected: the per-reference
    // repository lookup loop in `resolve_referenced_blobs` is never
    // entered for a manifest hort is going to refuse.

    /// Build a manifest JSON with `n` distinct synthetic layer digests
    /// plus one config digest, each declaring `layer_size` bytes. Total
    /// referenced blobs = n + 1. Digests are unique-by-construction (the
    /// index is encoded into the hex), so the count bound counts distinct
    /// entries, not deduplicated hashes.
    fn build_manifest_with_n_sized_layers(n: usize, layer_size: u64) -> serde_json::Value {
        // Use a stable config hash and unique-per-index layer hashes.
        // 64 hex chars per digest; index encoded as 16-hex prefix.
        let config_digest = format!("sha256:{}", "c".repeat(64));
        let layers: Vec<serde_json::Value> = (0..n)
            .map(|i| {
                let hex = format!("{i:016x}{}", "0".repeat(48));
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{hex}"),
                    "size": layer_size,
                })
            })
            .collect();
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": 0,
            },
            "layers": layers,
        })
    }

    /// The same, declaring nothing for any layer's weight.
    fn build_manifest_with_n_layers(n: usize) -> serde_json::Value {
        build_manifest_with_n_sized_layers(n, 0)
    }

    /// Parse a manifest value the way the handler does — the serialised
    /// body beside the parse of it, because the manifest's own weight as a
    /// constituent is a property of the bytes.
    fn parse_value(manifest: &serde_json::Value) -> Result<Vec<ReferencedBlob>, serde_json::Value> {
        let body = serde_json::to_vec(manifest).expect("fixture serialises");
        parse_manifest_blobs(manifest, &body)
    }

    /// The reason sentence out of a refusal's `detail`.
    fn refusal_reason(detail: &serde_json::Value) -> String {
        detail
            .get("reason")
            .and_then(|v| v.as_str())
            .expect("error detail must carry `reason`")
            .to_string()
    }

    /// **The boundary itself, from the composition's side.** The budget
    /// counts *constituents* — manifest + config + layers — so the largest
    /// composable image declares `max_blobs - 2` layers, and the largest
    /// admissible manifest declares `max_blobs - 1` blob references. Both
    /// bounds are inclusive, and this is the case the slice must not get
    /// wrong in the other direction: refusing an image the composition
    /// would have assembled.
    #[test]
    fn a_manifest_exactly_at_the_assessment_bound_is_admitted() {
        let budget = ImageBudget::default_for_composite_scan();
        let references = budget.max_manifest_blob_references();
        let blobs = parse_value(&build_manifest_with_n_layers(references - 1))
            .expect("a composition that exactly fits the budget must be admitted");
        assert_eq!(
            blobs.len(),
            references,
            "config + {} layers is exactly the bound",
            references - 1
        );
        // And the same count is what the composition will spend: the
        // manifest is the constituent the manifest's own descriptors do not
        // name.
        assert_eq!(blobs.len() + 1, budget.max_blobs);
    }

    /// One layer past the bound — a **255-layer** image under the shipped
    /// budget — is refused, naming the actual and then the bound.
    ///
    /// 255 layers is a valid image that the registry used to accept and the
    /// composition then refused: 2 + 255 constituents against a ceiling of
    /// 256. It is the exact case the maintainer's 2026-11-09 decision
    /// (refuse at admission) was taken over.
    #[test]
    fn a_manifest_one_reference_past_the_bound_is_refused_naming_actual_then_bound() {
        let budget = ImageBudget::default_for_composite_scan();
        let references = budget.max_manifest_blob_references();
        let detail = parse_value(&build_manifest_with_n_layers(references))
            .expect_err("one reference past the bound must be refused");
        let reason = refusal_reason(&detail);
        assert_eq!(
            reason,
            format!(
                "manifest references {} blobs; max is {references}",
                references + 1
            ),
            "the refusal names the actual, then the bound"
        );
        // The shipped numbers, spelled out so a silent drift in either is a
        // failing test rather than a quietly looser registry.
        assert_eq!(references, 255);
        assert_eq!(reason, "manifest references 256 blobs; max is 255");
    }

    #[test]
    fn parse_manifest_blobs_rejects_2048_layers() {
        // Far over the bound — proves the check fires regardless of how
        // far over the manifest is, and that the actual is the real count
        // rather than a clamp.
        let manifest = build_manifest_with_n_layers(2048);
        let detail = parse_value(&manifest).expect_err("2049 referenced blobs must be rejected");
        let reason = refusal_reason(&detail);
        assert!(
            reason.contains("2049") && reason.contains("255"),
            "reason must report actual count 2049 and bound 255; got {reason:?}"
        );
    }

    #[test]
    fn parse_manifest_blobs_small_manifest_unchanged() {
        // Existing happy path — small single-layer manifest stays
        // green. Regression guard: the gate must not interfere with
        // legitimate manifests.
        let manifest = build_manifest_with_n_layers(1);
        let blobs = parse_value(&manifest).expect("a single-layer manifest must parse cleanly");
        assert_eq!(blobs.len(), 2, "config + 1 layer = 2 referenced blobs");
    }

    /// **The byte bound, which admission had none of.** Checked from the
    /// manifest's declared `layers[].size` sum plus the manifest's own
    /// body — so nothing is fetched to reach it, which is the whole point:
    /// an 8 GiB image used to be accepted, its blobs pulled, and the
    /// composition then refused on bytes.
    ///
    /// The refusal copies the count refusal's shape exactly: same code,
    /// actual then bound.
    #[test]
    fn a_manifest_declaring_more_bytes_than_the_budget_is_refused_naming_actual_then_bound() {
        let budget = ImageBudget::default_for_composite_scan();
        // Two layers, each half the whole-image byte budget: the pair alone
        // is exactly the budget, and the manifest body itself puts the sum
        // over it.
        let manifest = build_manifest_with_n_sized_layers(2, budget.max_bytes / 2);
        let body = serde_json::to_vec(&manifest).expect("fixture serialises");
        let detail = parse_manifest_blobs(&manifest, &body)
            .expect_err("a composition the budget cannot hold must be refused");
        let reason = refusal_reason(&detail);
        assert_eq!(
            reason,
            format!(
                "manifest declares {} bytes of content; max is {}",
                budget.max_bytes + body.len() as u64,
                budget.max_bytes
            ),
            "the byte refusal names the actual, then the bound: {reason}"
        );
        assert!(reason.contains("8589934592"), "the shipped 8 GiB: {reason}");
    }

    /// The byte bound is **inclusive**, matching the layout writer's (an
    /// image whose total is exactly the budget assembles). The manifest
    /// body is a constituent too — the writer copies it first and charges
    /// it — so the sum that must fit is `body + config + layers`.
    #[test]
    fn a_manifest_declaring_exactly_the_byte_budget_is_admitted() {
        let budget = ImageBudget::default_for_composite_scan();
        // The layer's declared size has to be `max_bytes` minus the body it
        // is written *into*, and writing it changes that body's length — so
        // solve the small self-reference by iterating to a fixed point. It
        // converges in two steps (the digit count of the size field is what
        // moves), and the bound is there so a non-converging change fails
        // loudly instead of hanging.
        let mut layer_size = budget.max_bytes;
        let (manifest, body) = (0..8)
            .find_map(|_| {
                let manifest = build_manifest_with_n_sized_layers(1, layer_size);
                let body = serde_json::to_vec(&manifest).expect("fixture serialises");
                let want = budget.max_bytes - body.len() as u64;
                if want == layer_size {
                    return Some((manifest, body));
                }
                layer_size = want;
                None
            })
            .expect("the declared-size fixed point must converge");

        parse_manifest_blobs(&manifest, &body)
            .expect("a composition that exactly fits the byte budget must be admitted");

        // And one byte more is refused — so the assertion above is pinning
        // the boundary rather than a bound nothing reaches. Same body
        // length, since the size field's digit count has not moved.
        let over = build_manifest_with_n_sized_layers(1, layer_size + 1);
        let over_body = serde_json::to_vec(&over).expect("fixture serialises");
        assert_eq!(over_body.len(), body.len(), "same body, one byte declared");
        parse_manifest_blobs(&over, &over_body)
            .expect_err("one byte past the budget must be refused");
    }

    /// **The wire, both bounds, through the real handler.** The unit tests
    /// above pin the gate; this pins what a pushing client is told and that
    /// nothing is left behind — no artifact row, so no permanently-absent
    /// verdict to hold and nothing for a curator to waive.
    ///
    /// `MANIFEST_INVALID` with the actual before the bound in
    /// `detail.reason`: the client sent the manifest, so the numbers are its
    /// own and naming them is how it learns what to change. The count arm's
    /// wording is unchanged from the cap this gate replaced — only the number
    /// it prints moved.
    #[test]
    fn put_past_either_assessment_bound_is_refused_and_mints_nothing() {
        let budget = ImageBudget::default_for_composite_scan();
        let references = budget.max_manifest_blob_references();
        let over_count = build_manifest_with_n_layers(references);
        let over_bytes = build_manifest_with_n_sized_layers(2, budget.max_bytes / 2);

        for (label, manifest, expected) in [
            (
                "one blob reference past the bound",
                over_count,
                format!(
                    "manifest references {} blobs; max is {references}",
                    references + 1
                ),
            ),
            (
                "more declared bytes than the whole-image budget",
                over_bytes.clone(),
                {
                    let body = serde_json::to_vec(&over_bytes).expect("serialises");
                    format!(
                        "manifest declares {} bytes of content; max is {}",
                        budget.max_bytes + body.len() as u64,
                        budget.max_bytes
                    )
                },
            ),
        ] {
            let body = serde_json::to_vec(&manifest).expect("fixture serialises");
            let manifest_hex = hex::encode(Sha256::digest(&body));
            let (status, envelope, minted) = run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);

                let router = router().with_state(h.ctx.clone());
                let uri = "/v2/myrepo/library/nginx/manifests/v1";
                let resp = router.oneshot(put_request(uri, body)).await.unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
                let envelope: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("an OCI error envelope is JSON");
                let minted = h
                    .artifacts
                    .find_by_path(
                        repo_id,
                        &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                    )
                    .await
                    .unwrap();
                (status, envelope, minted.is_some())
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
            assert_eq!(
                envelope["errors"][0]["code"], "MANIFEST_INVALID",
                "{label}: {envelope}"
            );
            assert_eq!(
                envelope["errors"][0]["detail"]["reason"],
                serde_json::Value::String(expected),
                "{label}: the refusal names the actual, then the bound: {envelope}"
            );
            assert!(
                !minted,
                "{label}: the gate is spent before the mint, so there is no row to hold"
            );
        }
    }

    /// **A size hort cannot read is refused at the push, by slot.** `size` is
    /// REQUIRED on every `config` / `layers[]` descriptor by the OCI image
    /// spec, so this is malformed input and not a composition that is too
    /// large — the posture `check_child_against_descriptor` already takes one
    /// descriptor type over, for an index child.
    ///
    /// Charging an absent `size` as zero let a manifest declaring one layer of
    /// unstated weight clear the byte bound whatever it really weighed, be
    /// minted, and then be refused by the assessment — accepted, then
    /// permanently unassessable, which is the state admission exists to
    /// prevent.
    ///
    /// Two things are asserted beyond the status code: the `detail.reason`
    /// names **hort's own slot** and the declarant's value does not reach the
    /// envelope anywhere — a *negative* size is a value, unlike an absent one,
    /// so the sentinel below is the case that can leak.
    #[test]
    fn put_with_an_unreadable_declared_size_is_refused_by_slot_and_mints_nothing() {
        // Distinctive enough that a substring search over the whole envelope
        // is a real test: no bound, count or body length can coincide with it.
        const SENTINEL: i64 = -4242424242;

        for (label, manifest, expected_slot) in [
            (
                "a layer declaring no `size` at all",
                serde_json::json!({
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": format!("sha256:{}", "c".repeat(64)),
                        "size": 0,
                    },
                    "layers": [
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": format!("sha256:{}", "1".repeat(64)),
                            "size": 64,
                        },
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": format!("sha256:{}", "2".repeat(64)),
                        },
                    ],
                }),
                "layers[1]",
            ),
            (
                "a config declaring a negative `size`",
                serde_json::json!({
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": {
                        "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": format!("sha256:{}", "c".repeat(64)),
                        "size": SENTINEL,
                    },
                    "layers": [{
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": format!("sha256:{}", "1".repeat(64)),
                        "size": 64,
                    }],
                }),
                "config",
            ),
        ] {
            let body = serde_json::to_vec(&manifest).expect("fixture serialises");
            let manifest_hex = hex::encode(Sha256::digest(&body));
            let (status, envelope, minted) = run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);

                let router = router().with_state(h.ctx.clone());
                let uri = "/v2/myrepo/library/nginx/manifests/v1";
                let resp = router.oneshot(put_request(uri, body)).await.unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
                let envelope: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("an OCI error envelope is JSON");
                let minted = h
                    .artifacts
                    .find_by_path(
                        repo_id,
                        &format!("manifests/library/nginx/sha256:{manifest_hex}"),
                    )
                    .await
                    .unwrap();
                (status, envelope, minted.is_some())
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
            assert_eq!(
                envelope["errors"][0]["code"], "MANIFEST_INVALID",
                "{label}: {envelope}"
            );
            assert_eq!(
                envelope["errors"][0]["detail"]["reason"],
                serde_json::Value::String(format!(
                    "manifest descriptor {expected_slot} declares no readable `size`, which \
                     the image spec requires"
                )),
                "{label}: the refusal names hort's own slot: {envelope}"
            );
            let serialized = envelope.to_string();
            assert!(
                !serialized.contains("4242424242"),
                "{label}: a declared size must not reach the envelope: {serialized}"
            );
            assert!(
                !minted,
                "{label}: the gate is spent before the mint, so there is no row to hold"
            );
        }
    }

    /// **The counter-assertion on the wire: a conformant manifest is still
    /// admitted, `size: 0` included.** Zero is readable, conformant and
    /// legitimate — the empty config blob weighs two bytes — so refusing it
    /// would be an off-by-one into the valid range, and the fixture every
    /// bound test in this module builds on declares exactly that for its
    /// config.
    #[test]
    fn put_admits_a_conformant_manifest_whose_descriptors_declare_zero() {
        let manifest = build_manifest_with_n_sized_layers(2, 0);
        let body = serde_json::to_vec(&manifest).expect("fixture serialises");
        parse_manifest_blobs(&manifest, &body)
            .expect("every descriptor declares a readable `size`, and zero is one");
    }

    /// **One declaration, both readers.** Not two numbers that agree: the
    /// budget is *moved* and admission follows it, on both bounds, through
    /// `refuse_manifest_past_assessment_budget` — the same function the
    /// shipped gate spends.
    ///
    /// A pair of constants that merely matched is how the accepted set and
    /// the assessable set came apart in the first place, so what is asserted
    /// here is the derivation and not a value.
    #[test]
    fn moving_the_assessment_budget_moves_admission() {
        use hort_domain::oci::{refuse_manifest_past_assessment_budget, AdmissionRefusal};

        // A budget that admits four blob references (five constituents).
        let tight = ImageBudget {
            max_blobs: 5,
            ..ImageBudget::default_for_composite_scan()
        };
        assert_eq!(tight.max_manifest_blob_references(), 4);
        let at_bound = serde_json::to_vec(&build_manifest_with_n_layers(3)).expect("serialises");
        refuse_manifest_past_assessment_budget(&at_bound, &tight)
            .expect("config + 3 layers is exactly four references");
        let over = serde_json::to_vec(&build_manifest_with_n_layers(4)).expect("serialises");
        assert_eq!(
            refuse_manifest_past_assessment_budget(&over, &tight),
            Err(AdmissionRefusal::TooManyBlobReferences {
                declared: 5,
                max: 4
            }),
            "the bound moved with the budget, and so did the number the refusal prints"
        );
        // The same manifest is admitted under the shipped budget, so what
        // moved is the budget and not the manifest.
        refuse_manifest_past_assessment_budget(&over, &ImageBudget::default_for_composite_scan())
            .expect("five references are far inside the shipped bound");

        // And the byte bound moves the same way.
        let small = serde_json::to_vec(&build_manifest_with_n_sized_layers(1, 64)).expect("ser");
        let bytes_budget = ImageBudget {
            max_bytes: small.len() as u64 + 64,
            ..ImageBudget::default_for_composite_scan()
        };
        refuse_manifest_past_assessment_budget(&small, &bytes_budget)
            .expect("the body plus its one declared layer is exactly the byte budget");
        assert_eq!(
            refuse_manifest_past_assessment_budget(
                &small,
                &ImageBudget {
                    max_bytes: small.len() as u64 + 63,
                    ..ImageBudget::default_for_composite_scan()
                }
            ),
            Err(AdmissionRefusal::DeclaredBytes {
                declared: small.len() as u64 + 64,
                max: small.len() as u64 + 63
            }),
            "one byte less of budget refuses the same manifest"
        );
    }

    /// `config.digest` is fully attacker-controlled manifest-JSON
    /// content. A malformed value must reject without the raw digest
    /// (or the inner parse-failure text) reaching the `detail` payload.
    #[test]
    fn parse_manifest_blobs_malformed_config_digest_does_not_echo_raw_value() {
        let manifest = serde_json::json!({
            // Conformant `size`, so the admission gate the parse spends first
            // passes this descriptor through to the digest grammar that is
            // what this test is about. Dropping it moves the refusal to the
            // missing-`size` arm and the never-echo property below goes
            // untested.
            "config": {"digest": "xsentinel-not-a-digest-at-all", "size": 0},
            "layers": [],
        });
        let detail = parse_value(&manifest).unwrap_err();
        assert_eq!(detail["reason"], "malformed digest in manifest");
        assert!(
            detail.get("digest").is_none(),
            "detail must not carry a `digest` field echoing the raw value: {detail:?}"
        );
        let serialized = detail.to_string();
        assert!(
            !serialized.contains("xsentinel"),
            "detail must not echo the rejected digest: {serialized}"
        );
    }

    /// A well-formed-but-unsupported `config.digest` algorithm (e.g.
    /// `sha512:`) must reject without the requested algorithm reaching
    /// the `detail` payload.
    #[test]
    fn parse_manifest_blobs_unsupported_config_digest_algo_does_not_echo_algorithm() {
        let manifest = serde_json::json!({
            // Conformant `size`, for the reason the malformed-digest test
            // above records: without it the admission gate refuses on the
            // descriptor's `size` and the algorithm never reaches the arm
            // under test.
            "config": {"digest": format!("xsentinelalgo:{}", "a".repeat(64)), "size": 0},
            "layers": [],
        });
        let detail = parse_value(&manifest).unwrap_err();
        assert_eq!(detail["reason"], "unsupported digest algorithm in manifest");
        assert!(
            detail.get("digest").is_none(),
            "detail must not carry a `digest` field echoing the raw value: {detail:?}"
        );
        let serialized = detail.to_string();
        assert!(
            !serialized.contains("xsentinelalgo"),
            "detail must not echo the rejected algorithm: {serialized}"
        );
    }

    // -------------------------------------------------------------
    // DeleteRepoAccess reclassification regression guard
    // -------------------------------------------------------------
    //
    // Each test drives a real handler under `AuthContext::Enabled`
    // with a tightly-scoped RBAC evaluator and asserts which
    // permission was consulted.
    //
    // Layout:
    //
    //   delete_manifest_dispatch + [read, write] (no delete) → 403
    //   delete_manifest_dispatch + [read, write, delete]     → 202
    //   delete_manifest_dispatch + [admin] (no grants)       → 202
    //   post_upload_dispatch     + [write]                   → 202
    //   put_upload_dispatch      + [write]                   → success
    //
    // The last two are the "stays Write" lock: they prove the upload
    // lifecycle endpoints did NOT get switched to DeleteRepoAccess
    // alongside the manifest-delete endpoint. (The OCI surface has no
    // dedicated cancel-upload handler today — DELETE on a
    // `/blobs/uploads/<uuid>` tail falls through `delete_manifest_dispatch`
    // and 404s at parse time. `post_upload_dispatch` substitutes for
    // cancel as the simplest upload-lifecycle WriteRepoAccess call site.)

    use hort_app::rbac::RbacEvaluator;
    use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
    use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
    use hort_app::use_cases::test_support::{MockIdentityProvider, MockUserRepository};
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::ports::identity_provider::IdentityProvider;
    use hort_domain::ports::user_repository::UserRepository;
    use hort_http_core::context::AuthContext;
    use hort_http_core::test_support::{with_auth, with_repository_access};

    /// Build an RBAC evaluator with explicit `(claim_name, permissions)`
    /// pairs scoped to `repo_id`. Uses the `GrantSubject::Claims` grant
    /// set (ADR 0012): a principal whose resolved `claims` contain
    /// `claim_name` matches. A claim with no permissions contributes no
    /// grants (the admin-shortcut test relies on this empty-evaluator
    /// shape).
    fn rbac_with_grants(
        repo_id: Uuid,
        claim_perms: &[(&str, &[Permission])],
    ) -> (RbacEvaluator, Arc<arc_swap::ArcSwap<RbacEvaluator>>) {
        let mut grants: Vec<PermissionGrant> = Vec::new();
        for (name, perms) in claim_perms {
            for p in *perms {
                grants.push(PermissionGrant {
                    id: Uuid::new_v4(),
                    subject: GrantSubject::Claims(vec![(*name).to_string()]),
                    repository_id: Some(repo_id),
                    permission: *p,
                    created_at: Utc::now(),
                    managed_by: ManagedBy::Local,
                    managed_by_digest: None,
                });
            }
        }
        let eval = RbacEvaluator::new(grants);
        let swap = Arc::new(arc_swap::ArcSwap::from_pointee(eval.clone()));
        (eval, swap)
    }

    /// Flip `h.ctx` to `AuthContext::Enabled` carrying the supplied
    /// RBAC evaluator and rebuild the matching `RepositoryAccessUseCase`
    /// so visibility checks downstream observe the same state.
    fn enable_auth_with_rbac(
        h: &Harness,
        rbac_swap: Arc<arc_swap::ArcSwap<RbacEvaluator>>,
    ) -> Arc<AppContext> {
        let idp = Arc::new(MockIdentityProvider::new());
        let users = Arc::new(MockUserRepository::new());
        let authenticate = Arc::new(AuthenticateUseCase::new(
            idp as Arc<dyn IdentityProvider>,
            users as Arc<dyn UserRepository>,
            Vec::new(),
        ));
        let ctx = with_auth(
            &h.ctx,
            AuthContext::Enabled {
                authenticate,
                rbac: rbac_swap.clone(),
                // Tests in this module do not exercise the WWW-Authenticate selector.
                issuer_url: None,
            },
        );
        let access = Arc::new(RepositoryAccessUseCase::new(
            h.repositories.clone(),
            RbacAccess::Enabled(rbac_swap),
            true,
        ));
        with_repository_access(&ctx, access)
    }

    /// Inject a principal carrying the resolved claim set `claims`
    /// into the request (ADR 0012). Mirrors what the
    /// `oci_bearer_auth` middleware does after JIT-resolving a token,
    /// minus the network bits.
    fn with_principal_claims(
        mut req: axum::http::Request<Body>,
        claims: &[&str],
    ) -> axum::http::Request<Body> {
        let mut p = test_principal();
        p.claims = claims.iter().map(|s| (*s).to_string()).collect();
        hort_http_core::middleware::auth::test_support::inject_principal(&mut req, p);
        req
    }

    /// Seed a manifest artifact at `manifests/sha256:<hex>`. Returns
    /// the digest string clients embed in the DELETE URL.
    fn seed_manifest_artifact(h: &Harness, repo_id: Uuid) -> String {
        let content = b"manifest-body-bytes";
        let hex = hex::encode(Sha256::digest(content));
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = format!("manifests/library/nginx/sha256:{hex}");
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        h.artifacts.insert(a);
        h.storage.insert_content(hash, content.to_vec());
        hex
    }

    // ---- delete_manifest_dispatch reclassification ----

    /// Reclassification row: `DELETE /v2/<name>/manifests/<ref>` with
    /// `[read, write]` (no `delete`) MUST 403. Previously the same
    /// principal would have authorised because the handler keyed off
    /// `Permission::Write`. The 403 is the lock that the switch to
    /// `DeleteRepoAccess` actually happened in production code.
    #[test]
    fn reclassify_delete_manifest_with_write_only_returns_403() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let hex = seed_manifest_artifact(&h, repo_id);

            let (_eval, swap) =
                rbac_with_grants(repo_id, &[("dev", &[Permission::Read, Permission::Write])]);
            let ctx = enable_auth_with_rbac(&h, swap);

            let router = router().with_state(ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let req = with_principal_claims(
                HttpRequest::delete(&uri).body(Body::empty()).unwrap(),
                &["dev"],
            );
            router.oneshot(req).await.unwrap().status()
        });
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "principal with [read, write] but no `delete` grant must be denied"
        );
    }

    /// Reclassification row: `DELETE /v2/<name>/manifests/<ref>` with
    /// `[read, write, delete]` MUST succeed. Pairs with the 403 test
    /// above to lock the boundary at exactly `Permission::Delete`
    /// rather than at any of the broader permissions.
    #[test]
    fn reclassify_delete_manifest_with_delete_grant_returns_202() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let hex = seed_manifest_artifact(&h, repo_id);

            let (_eval, swap) = rbac_with_grants(
                repo_id,
                &[(
                    "deleter",
                    &[Permission::Read, Permission::Write, Permission::Delete],
                )],
            );
            let ctx = enable_auth_with_rbac(&h, swap);

            let router = router().with_state(ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let req = with_principal_claims(
                HttpRequest::delete(&uri).body(Body::empty()).unwrap(),
                &["deleter"],
            );
            router.oneshot(req).await.unwrap().status()
        });
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "principal with explicit `delete` grant must succeed at manifest delete"
        );
    }

    /// Reclassification row + admin-shortcut lock: an `admin` role
    /// without any explicit `permission_grants` rows succeeds at the
    /// manifest-delete endpoint via the role-name short-circuit in
    /// `RbacEvaluator::authorize` (rbac.rs:104). This pins the
    /// admin role short-circuits without an explicit `delete` grant —
    /// operators do NOT need to add a parallel `delete` grant for
    /// admin roles.
    #[test]
    fn reclassify_delete_manifest_admin_role_short_circuits_without_explicit_grant() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let hex = seed_manifest_artifact(&h, repo_id);

            // EMPTY evaluator — no grants. The admin short-circuit
            // (`claims.contains("admin")`, ADR 0012) ignores it.
            let swap = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(
                Vec::new(),
            )));
            let ctx = enable_auth_with_rbac(&h, swap);

            let router = router().with_state(ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let req = with_principal_claims(
                HttpRequest::delete(&uri).body(Body::empty()).unwrap(),
                &["admin"],
            );
            router.oneshot(req).await.unwrap().status()
        });
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "admin role bypasses per-permission grants — no explicit delete grant needed"
        );
        // Also assert there's no implicit `_repo_id` warning; the
        // path consumes its own repo_id parameter.
    }

    // ---- "stays Write" reclassification rows ----
    //
    // Drive the upload-lifecycle handlers with a `[write]`-only
    // principal to prove they did NOT get switched to
    // `DeleteRepoAccess` alongside the manifest-delete endpoint.
    // Both paths route through the upload router defined in
    // `super::uploads::router`.

    /// Reclassification row: `POST /v2/<name>/blobs/uploads/`
    /// (initiate) MUST stay `WriteRepoAccess`. A write-only
    /// principal succeeds. Substitute for the cancel-upload row in
    /// the design-doc table — the OCI surface has no dedicated
    /// cancel handler today, so the simplest upload-lifecycle write
    /// op locks the same "stays Write" decision.
    #[test]
    fn reclassify_post_upload_initiate_with_write_only_stays_write_and_succeeds() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);

            let (_eval, swap) = rbac_with_grants(repo_id, &[("dev", &[Permission::Write])]);
            let ctx = enable_auth_with_rbac(&h, swap);

            let router = super::super::uploads::router().with_state(ctx);
            let req = with_principal_claims(
                HttpRequest::post("/v2/myrepo/library/nginx/blobs/uploads/")
                    .body(Body::empty())
                    .unwrap(),
                &["dev"],
            );
            router.oneshot(req).await.unwrap().status()
        });
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "write-only principal must initiate uploads — POST stays WriteRepoAccess"
        );
    }

    /// Reclassification row: `PUT /v2/<name>/blobs/uploads/<uuid>?digest=…`
    /// (finalize) MUST stay `WriteRepoAccess`. A write-only principal
    /// satisfies the extractor; the request fails downstream at the
    /// missing-session lookup with a 404 `BLOB_UPLOAD_UNKNOWN`, NOT a
    /// 403 — proving the authz step admitted the caller.
    ///
    /// We don't seed a real session because the goal is to assert
    /// the extractor decision, not the finalize semantics. A 403
    /// here would mean the wrong extractor wired in.
    #[test]
    fn reclassify_put_upload_finalize_with_write_only_stays_write_and_passes_authz() {
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);

            let (_eval, swap) = rbac_with_grants(repo_id, &[("dev", &[Permission::Write])]);
            let ctx = enable_auth_with_rbac(&h, swap);

            let router = super::super::uploads::router().with_state(ctx);
            // A random session UUID — no session exists, the finalize
            // path will reject downstream. The extractor decision
            // happens FIRST; if it returned 403 we'd see 403 here.
            let session_id = Uuid::new_v4();
            let valid_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            let uri = format!(
                "/v2/myrepo/library/nginx/blobs/uploads/{session_id}?digest=sha256:{valid_hex}"
            );
            let req = with_principal_claims(
                HttpRequest::put(&uri)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(Body::empty())
                    .unwrap(),
                &["dev"],
            );
            router.oneshot(req).await.unwrap().status()
        });
        // Anything OTHER than 403 means the WriteRepoAccess
        // extractor admitted the principal — that's the "stays
        // Write" lock. The downstream finalize logic is free to
        // reject for any other reason (404 BLOB_UPLOAD_UNKNOWN is
        // the most likely).
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "PUT-finalize must stay WriteRepoAccess — write-only principal must NOT be denied"
        );
    }
    // -------- the Referrers descriptor's media type is the document's --------

    /// The `artifactType` every referrer fixture below declares, so the
    /// descriptor assertions can name it. A Referrers consumer dispatches on
    /// `mediaType` **and** `artifactType`, so a change to one has to be shown
    /// not to disturb the other.
    const REFERRER_ARTIFACT_TYPE: &str = "application/vnd.example.signature";

    /// The `annotations` every referrer fixture below declares — the second
    /// descriptor key projected from the body beside `artifactType`.
    fn referrer_annotations() -> serde_json::Value {
        serde_json::json!({ "org.example.note": "kept" })
    }

    /// A single-image **referrer** body: [`manifest_json_declaring`]'s shape
    /// plus the three members a Referrers descriptor projects — the
    /// `subject` that makes it a referrer at all, an `artifactType` and
    /// `annotations`.
    fn referrer_manifest_declaring(
        config_hash: &ContentHash,
        declared: Option<&str>,
        subject_hash: &ContentHash,
    ) -> Vec<u8> {
        let mut body = serde_json::json!({
            "schemaVersion": 2,
            "artifactType": REFERRER_ARTIFACT_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", config_hash.as_ref()),
                "size": 0,
            },
            "layers": [],
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{}", subject_hash.as_ref()),
                "size": 0,
            },
            "annotations": referrer_annotations(),
        });
        if let Some(d) = declared {
            body["mediaType"] = serde_json::json!(d);
        }
        serde_json::to_vec(&body).unwrap()
    }

    /// An index-shaped **referrer** body — the counterpart to
    /// [`referrer_manifest_declaring`] for the case whose descriptor type the
    /// structure has to decide when the document declares none.
    fn referrer_index_declaring(
        children: &[SeededIndexChild],
        declared: Option<&str>,
        subject_hash: &ContentHash,
    ) -> Vec<u8> {
        let manifests: Vec<serde_json::Value> =
            children.iter().map(good_child_descriptor).collect();
        let mut body = serde_json::json!({
            "schemaVersion": 2,
            "artifactType": REFERRER_ARTIFACT_TYPE,
            "manifests": manifests,
            "subject": {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{}", subject_hash.as_ref()),
                "size": 0,
            },
            "annotations": referrer_annotations(),
        });
        if let Some(d) = declared {
            body["mediaType"] = serde_json::json!(d);
        }
        serde_json::to_vec(&body).unwrap()
    }

    /// The Referrers list for `subject`, as the descriptor array it carries.
    ///
    /// Driven through the real read path rather than by inspecting the
    /// `oci_subject` row, because the descriptor is what a consumer
    /// dispatches on: the row's `media_type` reaches the client through the
    /// read side's own fallback and `is_index` derivation, and an assertion
    /// on the row alone would not cover either.
    async fn referrer_descriptors(h: &Harness, subject: &ContentHash) -> Vec<serde_json::Value> {
        let resp = crate::referrers::serve(
            h.ctx.clone(),
            "myrepo",
            "library/nginx",
            &format!("sha256:{}", subject.as_ref()),
            None,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "the referrers list answers");
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        parsed["manifests"].as_array().cloned().unwrap_or_default()
    }

    /// Push one referrer under `header` and answer the single descriptor the
    /// Referrers list then carries for its subject.
    ///
    /// `build` is handed the harness, the repository id and the subject hash
    /// so it can seed whatever its body references before the push. The 201
    /// is asserted here: a refused push has no descriptor, and a test that
    /// read an empty list as "the media type is wrong" would report the
    /// wrong fault.
    fn push_referrer_and_list_one(
        header: &str,
        build: impl FnOnce(&Harness, Uuid, &ContentHash) -> Vec<u8>,
    ) -> serde_json::Value {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let subject = seed_blob(&h.artifacts, &h.storage, repo_id, b"referrers-subject");
            let body = build(&h, repo_id, &subject);
            let resp = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    header,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let envelope = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            assert_eq!(
                status,
                StatusCode::CREATED,
                "the referrer must be admitted for a descriptor to exist: {}",
                String::from_utf8_lossy(&envelope)
            );
            let mut descriptors = referrer_descriptors(&h, &subject).await;
            assert_eq!(
                descriptors.len(),
                1,
                "one referrer pushed, one descriptor listed"
            );
            descriptors.remove(0)
        })
    }

    /// **A referrer is listed under the media type its own document
    /// declares, not the one its `PUT` carried.** The descriptor is the one
    /// surface a consumer trusts before it reads the content — it decides
    /// from `mediaType` and `artifactType` whether a referrer is a
    /// signature, an SBOM or an attestation — so a header-derived value
    /// there tells verification tooling to parse bytes one way when the
    /// bytes say another.
    ///
    /// Asserted in **both directions over the same pair of types**, which is
    /// the positive control: an implementation that answered either constant
    /// unconditionally, or that kept answering the header, fails one half of
    /// the loop. Both pushes are admitted — the header agrees with the
    /// body's shape in each, so nothing is mislabelled about the shape and
    /// the only disagreement is the one this test is about.
    #[test]
    fn referrer_is_listed_under_its_documents_media_type_not_the_push_header() {
        for (header, declared) in [
            (
                hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            ),
            (
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
            ),
        ] {
            let descriptor = push_referrer_and_list_one(header, |h, repo_id, subject| {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"header-vs-body-cfg");
                referrer_manifest_declaring(&config, Some(declared), subject)
            });
            assert_eq!(
                descriptor["mediaType"], declared,
                "the descriptor must carry the document's own declaration"
            );
            assert_ne!(
                descriptor["mediaType"], header,
                "and not the `PUT`'s Content-Type"
            );
        }
    }

    /// **An unrecognised declaration is listed verbatim.** hort cannot judge
    /// a type it does not know, and substituting its own structural guess
    /// would be the same mislabelling one source further in — so the
    /// descriptor repeats what the document wrote.
    ///
    /// Both halves run under the **same** Docker `Content-Type`, which is
    /// the control: the recognised half proves the unrecognised string came
    /// out of the body rather than out of a "type hort does not know"
    /// passthrough, and neither half can be the header.
    #[test]
    fn referrer_with_an_unrecognised_declaration_is_listed_verbatim() {
        let future = "application/vnd.example.future.manifest+json";
        let header = hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE;

        let unrecognised = push_referrer_and_list_one(header, |h, repo_id, subject| {
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"future-referrer-cfg");
            referrer_manifest_declaring(&config, Some(future), subject)
        });
        assert_eq!(
            unrecognised["mediaType"], future,
            "a type hort cannot judge is listed as the document wrote it"
        );

        let recognised = push_referrer_and_list_one(header, |h, repo_id, subject| {
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"known-referrer-cfg");
            referrer_manifest_declaring(
                &config,
                Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
                subject,
            )
        });
        assert_eq!(
            recognised["mediaType"],
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            "while a recognised declaration under the same header is listed as itself"
        );
    }

    /// **A referrer that declares nothing is listed under the type its
    /// structure implies.** `mediaType` is SHOULD in both spec documents, so
    /// a body without one is conformant and gets the only honest answer the
    /// structure can give: the OCI index type for a body binding children,
    /// the OCI single-image type otherwise.
    ///
    /// The index half is asserted specifically because it is the case the
    /// read side cannot recover: `DEFAULT_DESCRIPTOR_MEDIA_TYPE` is the
    /// single-image type unconditionally, so a stored type that is wrong
    /// about the index shape — or missing — lists an index as an image
    /// manifest, and the `config_media_type` fallback for `artifactType`
    /// then applies to a document that has no config. Each half is the
    /// other's positive control: an implementation answering one constant
    /// for every body fails the other.
    #[test]
    fn referrer_declaring_nothing_is_listed_under_the_type_its_structure_implies() {
        let index = push_referrer_and_list_one(
            hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            |h, repo_id, subject| {
                let child =
                    seed_index_child(&h.artifacts, &h.storage, repo_id, b"silent-referrer-child");
                referrer_index_declaring(std::slice::from_ref(&child), None, subject)
            },
        );
        assert_eq!(
            index["mediaType"],
            hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            "an index-shaped referrer with no declaration is listed as an index — the OCI \
             one, because structure cannot tell OCI from Docker, and under a Docker \
             manifest-list header so the value cannot be the header copied"
        );

        let image = push_referrer_and_list_one(
            hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
            |h, repo_id, subject| {
                let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"silent-referrer-cfg");
                referrer_manifest_declaring(&config, None, subject)
            },
        );
        assert_eq!(
            image["mediaType"],
            hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            "and a config/layers referrer with no declaration is listed as a single-image \
             manifest"
        );
    }

    /// **A row written before this rule still lists, and its media type is
    /// the only thing about it that differs.** Rows already in the index
    /// keep the header-derived value they were written with — nothing
    /// rewrites them — so the read path has to serve both shapes, and the
    /// descriptor it builds from an aged row must differ in exactly one key.
    ///
    /// The aged row here is the real one this push wrote, with its
    /// `media_type` put back to the header the old write path recorded: same
    /// source artifact, same target, same projection marker, same cached
    /// keys. That is precisely the difference between a row written before
    /// this change and one written after it, and the test asserts the rest
    /// of the descriptor is byte-identical rather than naming fields one by
    /// one — a key added to the projection later cannot slip past a whole
    /// object comparison.
    ///
    /// It also carries the `artifactType` / `annotations` assertion: both
    /// are projected from the body and neither moves, which is what makes
    /// the object comparison meaningful rather than an equality between two
    /// descriptors that both carry nothing.
    #[test]
    fn a_header_derived_row_lists_unchanged_beside_a_body_derived_one() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let subject = seed_blob(&h.artifacts, &h.storage, repo_id, b"referrers-subject");
            let config = seed_blob(&h.artifacts, &h.storage, repo_id, b"aged-row-cfg");
            let body = referrer_manifest_declaring(
                &config,
                Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
                &subject,
            );
            let status = router()
                .with_state(h.ctx.clone())
                .oneshot(put_index_request(
                    "/v2/myrepo/library/nginx/manifests/v1",
                    body,
                    hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
                ))
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::CREATED);

            let fresh = {
                let mut listed = referrer_descriptors(&h, &subject).await;
                assert_eq!(listed.len(), 1);
                listed.remove(0)
            };
            assert_eq!(
                fresh["mediaType"],
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                "the body-derived row lists the document's declaration"
            );
            assert_eq!(
                fresh["artifactType"], REFERRER_ARTIFACT_TYPE,
                "the body's artifactType rides the descriptor untouched"
            );
            assert_eq!(
                fresh["annotations"],
                referrer_annotations(),
                "and so do its annotations"
            );

            // Age the row: the header-derived `media_type` the old write
            // path recorded, and nothing else about it changed.
            let rows = h
                .content_references
                .find_by_target(repo_id, &subject, Some("oci_subject"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "one oci_subject row per referrer");
            let mut aged_row = rows[0].clone();
            aged_row.metadata["media_type"] =
                serde_json::json!(hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE);
            h.content_references.insert(aged_row).await.unwrap();

            let aged = {
                let mut listed = referrer_descriptors(&h, &subject).await;
                assert_eq!(
                    listed.len(),
                    1,
                    "aging a row does not drop it from the list"
                );
                listed.remove(0)
            };
            assert_eq!(
                aged["mediaType"],
                hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
                "an aged row is still served the value it holds"
            );

            let strip = |descriptor: &serde_json::Value| {
                let mut object = descriptor.as_object().expect("descriptor object").clone();
                object.remove("mediaType");
                object
            };
            assert_eq!(
                strip(&aged),
                strip(&fresh),
                "and differs from a body-derived row in nothing but that value"
            );
        })
    }
}
