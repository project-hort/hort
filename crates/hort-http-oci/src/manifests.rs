//! OCI manifest pull.
//!
//! Wires `GET` + `HEAD /v2/<repo_key>/<name>/manifests/<reference>`.
//! Dispatch on `reference` shape: a `:` (digest form) resolves via
//! [`ArtifactRepository::find_by_path`] directly; anything else is a
//! tag that resolves through [`hort_app::use_cases::ref_use_case::RefUseCase::get`]
//! to a content hash, then the same path lookup.
//!
//!
//! ## `RefTarget::Version` invariant
//!
//! OCI tags are ALWAYS written as `RefTarget::ContentHash` by the
//! manifest PUT handler. A `RefTarget::Version(_)` on an OCI tag lookup is a
//! data-integrity bug (cross-format writer wrote into the shared
//! `mutable_refs` table with the wrong variant). The handler returns
//! `DomainError::Invariant` → 500 INTERNAL and logs the bug; hiding it
//! behind 404 would mask the problem and 400 would blame the client.
//!
//! The cross-format contamination guard is structural: `RefRegistryPort::find`
//! queries by `(repo, namespace, ref_name)`, so a non-OCI writer's
//! `Version` entry under a different `namespace` can't reach this code
//! path. The invariant check defends against the adapter returning the
//! wrong variant for THIS `(repo, name, tag)` only.
//!
//! ## Content negotiation
//!
//! `Accept` header must include the manifest's stored media-type (read
//! from `artifact_metadata.metadata.oci_media_type`, which every write
//! site derives from the manifest document's own `mediaType` — or, when
//! it declares none, from its structure — rather than from the
//! `Content-Type` it arrived under), `*/*`, or a `<type>/*` subtype-wildcard matching the media-
//! type's type half (e.g. `application/*`). A missing `Accept` header
//! is treated as `*/*` per RFC 9110 §12.5.1. Any other non-matching
//! type returns 406 `MANIFEST_UNKNOWN` with `detail.media_type`. The
//! backlog pins 406 over 404 so clients that hard-code a single
//! `Accept` back off gracefully instead of looping on 404.
//!
//! When the artifact has no metadata row (the artifact pre-dates
//! metadata population), the manifest is served with the default
//! `application/vnd.oci.image.manifest.v1+json` — the common case that
//! covers Docker-style single-image manifests.
//!
//! ## `IndexMode::ReleasedOnly` does NOT apply to OCI
//!
//! An OCI tag is an exact pointer, not a version range. The OCI
//! manifest serve path therefore MUST NOT consult
//! `Repository::index_mode` to filter or substitute the served
//! manifest — doing so re-introduces the `pending_target` /
//! deferred-move behaviour (silent substitution hides the quarantine
//! gate from operators). A quarantined manifest degrades to a visible
//! `503` via [`crate::quarantine::check_quarantine`]; that contract is
//! settled (see ADR 0016).
//!
//! Do NOT add a filter here without updating the architecture docs.
//! The
//! [`crate::prefetch::tests::oci_manifest_serve_path_must_not_consult_index_mode`]
//! test enforces this structurally — a regression that imports
//! `IndexMode` or reads `repo.index_mode` in this file is caught at
//! test time, not after a moved-tag pull has already returned a
//! stand-in manifest in production.

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use uuid::Uuid;

use hort_app::error::AppError;
use hort_app::metrics::{emit_upstream_checksum, UpstreamChecksumResult};
use hort_app::pull_dedup::DedupKey;
use hort_app::use_cases::index_filters::HeldVisibility;
use hort_app::use_cases::ingest_use_case::{RegisterExistingCasBlobRequest, VerifiedIngestRequest};
use hort_app::use_cases::manifest_deliverability::ManifestDeliverability;
use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::mutable_ref::RefTarget;
use hort_domain::entities::repository::Repository;
use hort_domain::error::DomainError;
use hort_domain::events::{ApiActor, RejectionReason};
use hort_domain::ports::constituent_status::TerminalConstituent;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::types::ContentHash;
use hort_formats::oci::OciFormatHandler;

use super::content_verdict;
use super::coords::{oci_manifest_coords, oci_manifest_path};
use super::digest::{parse_digest, DigestParse, UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE};
use super::download_refusal::{self, FailedDownload};
use super::error::OciError;
use super::quarantine;
use super::refusal::{log_refused_read, ReadRoute, RefusalReason, RefusedRead};
use hort_http_core::body::{stream_blob, DEFAULT_STREAM_CAPACITY};
use hort_http_core::context::AppContext;

/// Default OCI manifest media-type served when the artifact's metadata
/// row is absent or missing the `oci_media_type` field. Matches what
/// Docker clients expect for single-image manifests.
///
/// The domain's constant rather than a re-typed literal, because
/// `hort_domain::oci::stored_manifest_media_type` resolves a document that
/// declares no `mediaType` and is not index-shaped to the same type: an
/// absent declaration and an absent metadata row must land a client on one
/// answer, and two literals are two answers waiting to diverge.
const DEFAULT_MEDIA_TYPE: &str = hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE;

/// Ceiling on the CAS read that derives a coalesced follower's
/// membership claims (see [`follower_manifest_bytes`]).
///
/// Matches the default upstream manifest-body cap
/// (`HORT_UPSTREAM_MANIFEST_CACHE_MAX_SIZE`, 16 MiB), so every manifest
/// hort accepted through pull-through under the default configuration
/// can be read here. An operator who raises that cap above this
/// ceiling does not get an unbounded buffer: the read is refused and
/// the claims are logged as skipped, the same fail-safe posture the rest
/// of the derivation takes.
pub(super) const MANIFEST_PROJECTION_READ_CAP_BYTES: usize = 16 * 1024 * 1024;

/// Serve an OCI manifest by `(repo_key, name, reference)`.
///
/// `reference` is a tag (no `:`) or a digest (`sha256:<hex>`). The
/// dispatcher hands off to this function after
/// [`super::tail::parse_tail`] produces `TailKind::Manifest`. `head =
/// true` strips the body but keeps the header set bit-identical.
pub(super) async fn serve(
    ctx: Arc<AppContext>,
    repo_key: &str,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
    head: bool,
    actor: Option<&CallerPrincipal>,
) -> Response {
    // 1. Which repository, and may this caller read it?
    let repo = match resolve_readable_repository(&ctx, repo_key, name, reference, head, actor).await
    {
        Ok(repo) => repo,
        Err(response) => return *response,
    };

    // 2 + 3. Which stored artifact does `reference` name? One phase,
    //        because the upstream pull-through a tag miss falls back to
    //        and the one a digest miss falls back to are the same fetch.
    let (hash, artifact) =
        match resolve_manifest_artifact(&ctx, &repo, repo_key, name, reference, headers, actor)
            .await
        {
            Ok(resolved) => resolved,
            Err(response) => return *response,
        };

    // Which read the refusal sites below record when they refuse. Bound
    // once rather than per arm: it is four borrows and a discriminant,
    // every field is already resolved by here, and a copy per site would
    // be that many places for one of them to go stale.
    let refused = RefusedRead {
        route: ReadRoute::Manifest,
        repo_key,
        name,
        reference,
        digest: &hash,
    };

    // 4, 4b, 4c. May this manifest be served at all — on its own
    //            quarantine status, on the status of everything it binds,
    //            and on the verdict standing over its own bytes?
    let write_authorized_hold_read =
        match resolve_servability(&ctx, &repo, &artifact, &refused, head, actor).await {
            Ok(hold_read) => hold_read,
            Err(response) => return *response,
        };

    // 5. Media-type + content negotiation. The stored type comes from
    //    `ArtifactMetadata.metadata.oci_media_type`;
    //    fall back to the OCI v1 single-image default when absent.
    let media_type = resolve_media_type(&ctx, artifact.id).await;
    if !accept_matches(headers, &media_type) {
        return not_acceptable_response(repo_key, name, reference, headers, media_type);
    }

    // 6. Happy path. HEAD short-circuits the stream but keeps the
    //    header set bit-identical (spec: HEAD-before-GET parity).
    if head {
        return build_response(&artifact, &hash, &media_type, /* body = */ None);
    }
    stream_manifest_body(
        &ctx,
        &artifact,
        &hash,
        &media_type,
        write_authorized_hold_read,
        actor,
        &refused,
    )
    .await
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

/// Step 1 of [`serve`]: the repository this read is against, or the
/// response the caller is owed instead.
///
/// A missing repository and an invisible private one collapse to the same
/// answer (anti-enumeration, ADR 0008), and which answer that is depends
/// on the caller: an anonymous one is challenged (401 + a mode-aware
/// `WWW-Authenticate`), an authenticated one is anti-enumerated to
/// `NAME_UNKNOWN` 404 (D1/D2, ADR 0021).
///
/// The refusal is a boxed `Response` for the reason
/// [`resolve_digest_reference`] gives: `http::Response<Body>` is > 128
/// bytes and `clippy::result_large_err` flags it at workspace level.
async fn resolve_readable_repository(
    ctx: &AppContext,
    repo_key: &str,
    name: &str,
    reference: &str,
    head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<Repository, Box<Response>> {
    match ctx
        .repository_access_use_case
        .resolve(
            crate::served(ctx),
            repo_key,
            actor,
            hort_app::use_cases::repository_access::AccessLevel::Read,
        )
        .await
    {
        Ok(repo) => Ok(repo),
        Err(AppError::Domain(DomainError::NotFound { .. })) => {
            let method = if head {
                axum::http::Method::HEAD
            } else {
                axum::http::Method::GET
            };
            let path = format!("/v2/{repo_key}/{name}/manifests/{reference}");
            Err(Box::new(crate::middleware::oci_auth::read_denied_response(
                ctx, actor, &method, &path, repo_key,
            )))
        }
        Err(e) => {
            tracing::error!(
                repo_key = %repo_key,
                error = %e,
                "repo lookup failed during OCI manifest pull"
            );
            Err(Box::new(OciError::Internal.into_response()))
        }
    }
}

// ---------------------------------------------------------------------------
// Artifact identity — which bytes is this read about
// ---------------------------------------------------------------------------

/// Steps 2 + 3 of [`serve`]: the content hash `reference` names, and the
/// stored artifact holding it.
///
/// One phase rather than two, because the fallback both halves take is the
/// same one: a tag with no local mapping and a digest with no local row
/// are the same cache miss seen from two sides, and both reach
/// [`pull_through_manifest`].
///
/// The hash returned is always the one `reference` resolved to, never a
/// second one the upstream reported. On the tag branch the upstream's
/// discovered digest *is* what the tag resolved to; on the digest branch
/// the ingested hash matches the requested digest by construction
/// (`declared_sha256` is set in the ingest request), so the freshly
/// ingested artifact is used with the hash already in hand.
async fn resolve_manifest_artifact(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    repo_key: &str,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
    actor: Option<&CallerPrincipal>,
) -> Result<(ContentHash, Artifact), Box<Response>> {
    let (hash, prefetched_artifact) =
        resolve_manifest_reference(ctx, repo, name, reference, headers).await?;
    // The tag-pull-through branch already returned the freshly-ingested
    // `Artifact` — skip the round-trip and use it directly.
    // Digest-addressed pulls and locally-resolved tag pulls fall through
    // to the lookup as before.
    if let Some(artifact) = prefetched_artifact {
        return Ok((hash, *artifact));
    }
    // Look up the manifest artifact by its path inside THIS repo via the
    // visibility-aware artifact use case. Repo visibility has already
    // been confirmed by `resolve_readable_repository`; we re-use the same
    // enforcement here to keep the call shape uniform across the crate
    // (direct port access is a compile error per ADR 0008).
    let path = oci_manifest_path(name, &hash);
    let artifact = match ctx
        .artifact_use_case
        .find_visible_by_path(crate::served(ctx), repo_key, &path, actor)
        .await
    {
        Ok((_repo, artifact)) => artifact,
        // Digest reference resolved (parsed cleanly) but no local
        // artifact. Try the upstream by digest.
        Err(AppError::Domain(DomainError::NotFound { .. })) => {
            *pull_through_manifest(ctx, repo, name, reference, headers)
                .await?
                .0
        }
        Err(e) => {
            tracing::error!(
                repo_key = %repo_key,
                hash = %hash,
                error = %e,
                "manifest artifact lookup failed"
            );
            return Err(Box::new(OciError::Internal.into_response()));
        }
    };
    Ok((hash, artifact))
}

/// Step 2 of [`serve`]: `reference` → the manifest's content hash.
///
/// Branches on reference shape:
/// - digest (`sha256:<hex>`): parse, surface DIGEST_INVALID /
///   UNSUPPORTED on parse failure (no pull-through can fix a malformed
///   digest). The artifact lookup in step 3 may still try upstream
///   pull-through if the digest parsed but no local artifact exists.
/// - tag: look up via `RefUseCase`. Three outcomes:
///     - `Resolved(hash)` → continue with hash.
///     - `NotFound` → try upstream pull-through (mirror discovery flow).
///     - `Failed(resp)` → surface verbatim. This carries the
///       `RefTarget::Version` 500 (data integrity bug — must NOT be
///       masked behind a 404 from upstream pull).
///
/// The second element is the artifact an upstream pull-through has
/// already ingested, which only the tag branch can produce; `None` leaves
/// the catalog lookup to the caller.
async fn resolve_manifest_reference(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
) -> Result<(ContentHash, Option<Box<Artifact>>), Box<Response>> {
    if reference.contains(':') {
        return Ok((resolve_digest_reference(reference)?, None));
    }
    // Tag branch. Validate the tag against the OCI Distribution Spec
    // grammar `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}` BEFORE the
    // `RefUseCase::get` lookup or any upstream pull-through URL
    // construction. The digest branch above is already validated by
    // `parse_digest`; this is its tag-branch sibling. An out-of-grammar
    // tag is a malformed reference — 400 `MANIFEST_INVALID` via the
    // shared `tag_invalid_response` (the same mapping the PUT / DELETE
    // tag branches use); the reason never echoes the offending bytes
    // (log-injection defence; mirrors `validate_oci_name`).
    if let Err(e) = super::tag::validate_oci_tag(reference) {
        return Err(Box::new(super::tag_invalid_response(e)));
    }
    match resolve_tag_reference(ctx, &repo.id, name, reference).await {
        TagResolveOutcome::Resolved(hash) => Ok((hash, None)),
        TagResolveOutcome::Failed(response) => Err(response),
        // Tag missing locally → try the upstream.
        TagResolveOutcome::NotFound => {
            let (artifact, hash) =
                pull_through_manifest(ctx, repo, name, reference, headers).await?;
            Ok((hash, Some(artifact)))
        }
    }
}

/// The manifest an upstream holds, ingested locally — or the response
/// this cache miss owes the client.
///
/// Both misses that reach the upstream come through here, the tag with no
/// local mapping (step 2) and the digest with no local row (step 3), so
/// every non-`Ingested` outcome maps onto the wire in one place rather
/// than two.
async fn pull_through_manifest(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
) -> Result<(Box<Artifact>, ContentHash), Box<Response>> {
    match try_upstream_manifest_pull(ctx, repo, name, reference, accept_values(headers)).await {
        UpstreamManifestPullOutcome::Ingested { artifact, hash } => Ok((artifact, hash)),
        other => Err(Box::new(upstream_pull_failure_response(&other, reference))),
    }
}

// ---------------------------------------------------------------------------
// Servability — may this manifest be served at all
// ---------------------------------------------------------------------------

/// Steps 4, 4b and 4c of [`serve`]: three questions, asked in this order,
/// each able to end the read — the manifest's OWN quarantine status
/// ([`quarantine_status_refusal`]), the status of everything it binds
/// ([`constituent_deliverability_refusal`]), and the verdict standing over
/// its own bytes ([`content_verdict_refusal`]).
///
/// `Ok` admits the read and carries the one piece of the decision the
/// happy path still needs: `true` means the push-then-sign hold-read
/// exemption is what admitted it, so the body comes from
/// `download_hold_read` rather than the audited `download` (see
/// [`stream_manifest_body`]). `Err` carries the refusal, already
/// recorded.
///
/// # The two write-authorized exemptions
///
/// [`hold_read_authorized`] and [`existence_probe_authorized`] are
/// deliberately separate predicates rather than one widened `matches!`,
/// because what they release is not the same thing — a hold means "not
/// yet" and a reached verdict is final.
///
/// Both key on GRANTED write authority (`resolve_granted_write`: the
/// grants leg alone, cap ignored), not the presented token's cap:
/// standard OCI clients scope a subject read as `pull`, so under native
/// tokens the capability JWT carries a read-only cap while the
/// principal's grants carry Write. The read itself stays cap-gated — a
/// pull-scoped token satisfies step 1's `resolve(Read)` normally; only
/// the held-visibility decision consults identity-level authority
/// (bounded ADR 0036 exception, recorded in ADR 0039 §10).
///
/// A manifest is a routing document (config + layer digests), not
/// runnable content; the real bytes are the layer blobs, and `blobs.rs`
/// keeps its existence probe `HEAD`-only, so a held layer's bytes are
/// never served — the image cannot be pulled or run. The refusal stays in
/// force for every read caller whose identity lacks the Write grant
/// (non-writers / anonymous / proxy read scopes) and for every layer
/// blob. So no runnable content leaves quarantine (only the metadata
/// manifest, only to a write-granted principal), the transparent-proxy
/// contract (quarantine invariant #5) is untouched, and a `Rejected`
/// manifest's body is served to nobody. Fail closed on both: ONLY a
/// definitive granted-Write authorization lifts the refusal — a denied or
/// errored resolve keeps it. Both predicates short-circuit before the
/// authorization call on the status they key on, so `resolve_granted_write`
/// only ever fires on the narrow withheld-manifest path — the hot read
/// path is unaffected.
async fn resolve_servability(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    artifact: &Artifact,
    refused: &RefusedRead<'_>,
    head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<bool, Box<Response>> {
    let write_authorized_hold_read =
        hold_read_authorized(ctx, refused.repo_key, artifact, actor).await;
    let bytes_verdict = bytes_verdict_for_head(ctx, artifact, head).await?;
    let write_authorized_existence_probe = existence_probe_authorized(
        ctx,
        refused.repo_key,
        artifact,
        bytes_verdict.is_some(),
        head,
        actor,
    )
    .await;

    // 4. The manifest's own status.
    if let Some(response) = quarantine_status_refusal(
        ctx,
        artifact,
        refused,
        write_authorized_hold_read,
        write_authorized_existence_probe,
    ) {
        return Err(Box::new(response));
    }

    // 4b. Constituent deliverability (ADR 0062). Step 4 asked whether
    //     this manifest's OWN status permits serving it; this asks
    //     whether everything it binds does. A manifest is deliverable
    //     only while every artifact in its closure is, because a
    //     manifest that resolves and then fails at a layer spends the
    //     client's pull and the operator's diagnosis on an answer the
    //     registry already had — measured as five manifests serving
    //     `200` beside a rejected layer, surfaced to the puller as
    //     "failed to pull and unpack … not found".
    //
    //     Deliberately AHEAD of content negotiation, for the same reason
    //     step 4 is: deliverability is a property of the artifact, and a
    //     negotiated 406 about a document that will never be served
    //     answers the wrong question.
    //
    //     No write-authorized exemption, and the next reader will ask why
    //     — ADR 0039 §10 / ADR 0055 let a write-granted principal read a
    //     *held* manifest so a subject can be signed. That exception does
    //     not extend here: a hold resolves, a terminal verdict does not,
    //     so no workflow the pusher completes makes this manifest
    //     deliverable. The manifest write path already refuses to accept
    //     a terminal reference, so this shape is not one a current push
    //     can create.
    //     A refusal here records what the client was told, through the
    //     same `crate::refusal` line as the arms above — `refused` is
    //     still the read in hand. The deliverability *decision* is logged
    //     where it is made, and that line is handed a repository id and a
    //     manifest hash, so it cannot name the image the client asked
    //     for; see the `refusal` module doc for why the two records are
    //     not one incident twice.
    if let Some(refusal) =
        constituent_deliverability_refusal(ctx, repo, refused.digest, refused).await
    {
        return Err(Box::new(refusal));
    }

    // 4c. And the same question about this document's OWN bytes.
    if let Some(refusal) = content_verdict_refusal(
        ctx,
        artifact,
        bytes_verdict.as_ref(),
        write_authorized_hold_read || write_authorized_existence_probe,
        refused,
    )
    .await
    {
        return Err(Box::new(refusal));
    }

    Ok(write_authorized_hold_read)
}

/// Whether this caller may read a **held** manifest — the push-then-sign
/// exception (ADR 0039 §10, generalised by ADR 0055).
///
/// A caller whose identity holds *granted* Write authority may read a
/// held MANIFEST — the existence check (`HEAD`) AND the body (`GET`) — so
/// a held subject image can be signed. Under `provenance_mode: Required`
/// the subject is held `Quarantined` until a signature arrives, and keyed
/// `cosign sign` resolves the subject manifest by `GET` before attaching
/// the signature. Hence no `head` term: the body is the point.
///
/// It covers both holds *pending a verdict*. `ScanIndeterminate` is one:
/// `QuarantineEvent::SupersedeAbsentVerdict` admits it and reaches
/// `Quarantined`, so a verdict arriving later supersedes the absent one
/// and the artifact rejoins the ordinary timed hold. The two holds differ
/// in what is known about the artifact, not in whether the publisher may
/// finish publishing it — a publisher that could sign an artifact held by
/// the timed quarantine but not one held for want of a verdict would be
/// blocked by the same unreachable precondition this exemption exists to
/// remove.
///
/// Asks `HeldVisibility::exemption_covers` rather than spelling the pair
/// again here: that type carries the hold-read's status set for every
/// consumer, and a route that re-states it locally is a copy that can
/// answer a status differently from the rule it is enforcing.
async fn hold_read_authorized(
    ctx: &AppContext,
    repo_key: &str,
    artifact: &Artifact,
    actor: Option<&CallerPrincipal>,
) -> bool {
    HeldVisibility::exemption_covers(artifact.quarantine_status)
        && ctx
            .repository_access_use_case
            .resolve_granted_write(crate::served(ctx), repo_key, actor)
            .await
            .is_ok()
}

/// Whether this caller may be told that bytes under a **reached** verdict
/// are already held — the pre-upload existence probe (ADR 0055's
/// 2026-10-21 amendment D2, as amended 2026-11-11).
///
/// `head`-bound, and that bound is the whole difference from
/// [`hold_read_authorized`]: a hold means "not yet", so serving its
/// manifest lets the publisher complete a workflow that resolves it,
/// while a reached verdict is final and no workflow makes it deliverable.
/// Widening the hold-read to cover it would serve a rejected manifest's
/// BODY, which the amendment refuses outright. What the probe answers is
/// "must I still send these bytes?" — the caller already holds them, the
/// answer leads to no download, and the `GET` on this same route keeps
/// refusing with its axis for every caller.
///
/// A verdict is a statement about the document's BYTES, not about this
/// row, so the predicate keys on the row's own `Rejected` **or** on a
/// terminal verdict over those bytes (`bytes_verdict_reached`): the
/// probe's question does not distinguish them, because the bytes are here
/// either way, and keying on the row alone would refuse exactly the
/// clients that ask first.
async fn existence_probe_authorized(
    ctx: &AppContext,
    repo_key: &str,
    artifact: &Artifact,
    bytes_verdict_reached: bool,
    head: bool,
    actor: Option<&CallerPrincipal>,
) -> bool {
    head && (matches!(artifact.quarantine_status, QuarantineStatus::Rejected)
        || bytes_verdict_reached)
        && ctx
            .repository_access_use_case
            .resolve_granted_write(crate::served(ctx), repo_key, actor)
            .await
            .is_ok()
}

/// The terminal verdict standing over this document's OWN bytes,
/// resolved **only for a `HEAD`**.
///
/// A `GET` reaches `ArtifactUseCase::download`, whose own gate is the
/// authority for every format and whose refusal
/// `crate::download_refusal` answers in the right envelope, so asking
/// here as well would put a second catalog read on every served manifest
/// pull. A `HEAD` reaches neither — which is also what keeps it from
/// advertising `200` beside a `GET` that answers `403` (see
/// `crate::content_verdict`).
///
/// A question hort could not settle is not an answer in the document's
/// favour (ADR 0007): the resolution's own fail-closed response comes
/// back as the error, already logged.
async fn bytes_verdict_for_head(
    ctx: &Arc<AppContext>,
    artifact: &Artifact,
    head: bool,
) -> Result<Option<TerminalConstituent>, Box<Response>> {
    if !head {
        return Ok(None);
    }
    content_verdict::bytes_verdict(ctx, artifact).await
}

/// Step 4 of [`serve`]: the response this manifest's own quarantine
/// status owes the caller, or [`None`] when that status admits the read.
///
/// A quarantined manifest answers `503` + `Retry-After` via the shared
/// helper; a terminal verdict refuses with its own envelope — `403
/// DENIED` naming the client's reference and the rejection axis, or the
/// `503 UNAVAILABLE` an indeterminate scan answers with — built here
/// because the subject is route-specific.
///
/// Exhaustive match with no wildcard arm, so a future `QuarantineStatus`
/// variant is a compile error here, not a fall-through 500/200. `None` /
/// `Released` admit the read; every other arm decides.
///
/// Every arm that refuses records the refusal before returning it (see
/// `crate::refusal`): the served read is audited as an
/// `ArtifactDownloaded` event on the happy path, so without this the only
/// reads hort could account for were the ones it granted.
fn quarantine_status_refusal(
    ctx: &AppContext,
    artifact: &Artifact,
    refused: &RefusedRead<'_>,
    write_authorized_hold_read: bool,
    write_authorized_existence_probe: bool,
) -> Option<Response> {
    match artifact.quarantine_status {
        QuarantineStatus::None | QuarantineStatus::Released => None,
        QuarantineStatus::Quarantined => {
            if !write_authorized_hold_read {
                let response = quarantine::check_quarantine(
                    artifact,
                    refused.repo_key,
                    ctx.quarantine_retry_after_floor_secs,
                );
                log_refused_read(&response, refused, &RefusalReason::hold(artifact));
                return Some(response);
            }
            // else: ADR 0039 §10 write-authorized hold-read — admit the
            // read and serve the manifest (HEAD and GET alike). The
            // `ScanIndeterminate` arm below admits it through the same
            // predicate.
            None
        }
        QuarantineStatus::Rejected => {
            if !write_authorized_existence_probe {
                return Some(rejected_manifest_refusal(artifact, refused));
            }
            // else: the `head`-bound existence probe (ADR 0055's
            // 2026-10-21 amendment D2). It reports that the reference
            // resolves to bytes already held, so a pusher need not send
            // them again; it never yields the body, because `serve`'s
            // step 6 short-circuits every `head` request before the
            // download and the flag cannot be set without `head`. The
            // axis is deliberately not derived here — a writer learns
            // "present", never "rejected".
            //
            // The exemption keys on the STATUS and on nothing else. A
            // `Rejected` row with no `ArtifactRejected` behind it is the
            // illegal state ADR 0039 D6 names, and it is exactly the
            // population a pusher collides with, so a predicate that
            // required a recoverable axis would miss the rows this
            // exemption exists for.
            None
        }
        QuarantineStatus::ScanIndeterminate => {
            if !write_authorized_hold_read {
                // A hold pending a verdict, refused to every caller that
                // has not established granted Write on this repository —
                // the same gate and the same predicate the `Quarantined`
                // arm above applies, because an arriving verdict leads
                // out of this state too
                // (`QuarantineEvent::SupersedeAbsentVerdict` reaches
                // `Quarantined`), so the publisher workflow the exemption
                // exists for stays reachable here. No `Retry-After`,
                // which is where the two holds still differ: this one
                // advertises no deadline, because its exit is an arriving
                // verdict or an operator, never elapsed time.
                let response = quarantine::check_scan_indeterminate();
                log_refused_read(&response, refused, &RefusalReason::ScanIndeterminate);
                return Some(response);
            }
            // else: the same write-authorized hold-read as the
            // `Quarantined` arm — admit the read and serve, HEAD and GET
            // alike. Bytes are untouched: a layer blob of this artifact
            // stays `503` for every caller (`blobs.rs` keeps its
            // existence probe `HEAD`-only), so what leaves the hold is
            // the resolution document and nothing else.
            None
        }
    }
}

/// The refusal a `Rejected` manifest owes a caller the existence probe
/// does not cover.
///
/// Same decision as the blob arm: a caller the read gate admitted would
/// have received the manifest itself, so the reason it is withheld
/// reveals strictly less (ADR 0055's 2026-10-12 clarification). The
/// `MANIFEST_UNKNOWN` 404 this replaces was byte-identical to "no such
/// tag", which cost the reporter days of distinguishing a blocked image
/// from a broken registry. A caller the gate refuses never reaches here —
/// step 1's repository challenge / `NAME_UNKNOWN` (ADR 0021 / 0045) is
/// unchanged.
///
/// Resolvability is NOT what changes. The manifest still never resolves
/// to bytes, for anyone, publisher included: the hold-read exemption
/// serves a body held *pending a verdict* and stops short of a verdict
/// reached, and the probe exemption that admits this arm is `head`-bound.
/// So every `GET` lands here, whatever the caller's grants. What the
/// write-granted caller gains is the diagnosis, which they are owed for
/// the same reason every admitted reader is: they certainly pass the read
/// gate.
fn rejected_manifest_refusal(artifact: &Artifact, refused: &RefusedRead<'_>) -> Response {
    // The axis is a plain field — derived by `ArtifactUseCase` from the
    // artifact's own `ArtifactRejected` event during the load, because
    // the `artifacts` projection carries no such column and a format
    // crate must not read a stream (ADR 0008).
    let axis = artifact
        .rejection_reason
        .as_ref()
        .map(RejectionReason::wire_kind);
    if axis.is_none() {
        // Refuse naming the subject and no axis: never an `unknown`
        // token, which would make an inconsistency look like a verdict.
        // `Rejected` with no rejection on the record is the illegal state
        // ADR 0039 D6 names — the status is a projection, the stream is
        // the record — and the use-case layer distinguishes "read the
        // stream, no `ArtifactRejected` there" (`error!`) from "could not
        // read it" (`warn!`) in its own log.
        tracing::error!(
            artifact_id = %artifact.id,
            reference = %refused.reference,
            "refusing a Rejected manifest with no rejection axis to report"
        );
    }
    let response = OciError::ArtifactRejected {
        subject: refused.reference.to_string(),
        axis,
    }
    .into_response();
    log_refused_read(&response, refused, &RefusalReason::Rejected);
    response
}

/// Step 4c of [`serve`]: the refusal a terminal verdict over this
/// document's OWN bytes owes the caller.
///
/// [`constituent_deliverability_refusal`] asked about everything the
/// manifest *binds*; its own hash is not in its own closure, so a
/// manifest `Released` under one name and `Rejected` under another — two
/// name-scoped rows over one digest — was advertised by whichever name
/// had not been judged. The authoritative refusal is the download gate's,
/// one fold in the application layer for every format; this is the `HEAD`
/// answer, which reaches no download, so `bytes_verdict` is `None` for
/// every `GET` (see [`bytes_verdict_for_head`]) and this returns `None`.
///
/// Not asked when a write-authorized exemption is in force
/// (`write_authorized_exemption`): the hold-read caller's `GET` is served
/// by `ArtifactUseCase::download_hold_read`, which is not one of the two
/// gates the fold reaches, so refusing their `HEAD` would make the two
/// disagree in the opposite direction. The existence probe answers
/// "present" here exactly as it does on the row's own reached verdict.
async fn content_verdict_refusal(
    ctx: &AppContext,
    artifact: &Artifact,
    bytes_verdict: Option<&TerminalConstituent>,
    write_authorized_exemption: bool,
    refused: &RefusedRead<'_>,
) -> Option<Response> {
    let verdict = bytes_verdict?;
    if write_authorized_exemption {
        return None;
    }
    Some(content_verdict::refusal_for(ctx, artifact, verdict, refused).await)
}

// ---------------------------------------------------------------------------
// Constituent deliverability (ADR 0062)
// ---------------------------------------------------------------------------

/// The response this manifest owes its caller when something in its
/// closure carries a terminal status, or [`None`] when the whole closure
/// is still deliverable.
///
/// The question itself is resolved in one place for `GET` and `HEAD`
/// alike — `ManifestDeliverabilityUseCase`, which derives the closure
/// from the manifest's own CAS bytes and asks the catalog once. This
/// function is only the mapping from its answer onto the wire, and it
/// reuses the envelopes a manifest in that same state answers with: the
/// constituent's verdict picks the arm, so a client meets a shape it
/// already knows.
///
/// A resolution **failure** refuses too. Not knowing what a document
/// binds is not the same as knowing it is safe (ADR 0007), and the
/// alternative — serving on an unanswered question — is the exact
/// posture this rule replaced. It is **not** recorded as a refused read:
/// `refused` reaches only the mapping below, because a question hort
/// could not answer is a fail-closed `500` rather than a decided
/// artifact being withheld, and the `error!` here already carries the
/// error that caused it.
async fn constituent_deliverability_refusal(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    hash: &ContentHash,
    refused: &RefusedRead<'_>,
) -> Option<Response> {
    match ctx
        .manifest_deliverability_use_case
        .resolve(repo.id, hash)
        .await
    {
        Ok(ManifestDeliverability::Deliverable) => None,
        Ok(ManifestDeliverability::TerminalConstituent(constituent)) => Some(
            terminal_constituent_response(ctx, repo.id, &repo.key, &constituent, refused).await,
        ),
        Err(e) => {
            tracing::error!(
                repo_key = %repo.key,
                hash = %hash,
                error = %e,
                "OCI manifest: constituent deliverability could not be resolved; refusing to \
                 serve the manifest"
            );
            Some(OciError::Internal.into_response())
        }
    }
}

/// Map one terminal constituent onto the refusal the caller receives.
///
/// The arm is the constituent's own verdict, lifted rather than
/// flattened: a `Rejected` constituent answers `403 DENIED` naming it,
/// an indeterminate one answers `503` with no `Retry-After` (that hold
/// has no self-resolving deadline). Both are the envelopes a manifest in
/// that state already answers with — no new error variant, and nothing
/// for a client to learn.
///
/// **The refusal names the offending constituent**, and that is the one
/// deliberate disclosure here. The digest is what identified the cause in
/// the incident behind this rule: identical across repeated pulls of one
/// manifest and different across manifests, which is how the reporter
/// ruled out a shared base layer. A concealed answer would delete that
/// signal for everyone who cannot read hort's logs, and a shared base
/// layer would then make N unrelated images fail with nothing in common.
/// The caller has already passed the read gate, so they would have
/// received the manifest itself — the reason it is withheld reveals
/// strictly less (ADR 0055).
///
/// The axis comes from the artifact load and from nowhere else: it is not
/// a column, so `ArtifactUseCase` derives it from the constituent's own
/// `ArtifactRejected` event during the load, at the single read-path
/// hydration point every format shares. That costs one bounded stream
/// read, paid **only** on a path that is already refusing rather than
/// serving — the same trade the manifest's own `Rejected` arm makes.
///
/// A second read is not a second decision. The refusal was decided by the
/// resolution above; this load only recovers the axis, so a constituent
/// re-judged between the two reads does not flip the answer. Treating it
/// as a re-decision would make the response depend on which of two reads
/// won a race.
///
/// Both refusal arms record `refused` as a refused read before returning
/// it, in the same `let response = …; log; response` shape the six exits
/// in the `QuarantineStatus` gates use — per arm rather than once after
/// the match, so the third arm is untouched: it is not a refusal, and a
/// shared call it had to opt out of would be a line it could come to
/// emit by someone else's edit.
///
/// `repo_id` + `repo_key` rather than the `Repository` itself, because
/// the other caller — the content-level verdict over the bytes a read
/// *is* (`crate::content_verdict`) — reaches this mapping from a refusal
/// path that holds the row and the client's repository key and never
/// loaded the repository entity. The two fields are everything the
/// mapping used.
pub(crate) async fn terminal_constituent_response(
    ctx: &AppContext,
    repo_id: Uuid,
    repo_key: &str,
    constituent: &TerminalConstituent,
    refused: &RefusedRead<'_>,
) -> Response {
    let subject = format!("sha256:{}", constituent.content_hash);
    match constituent.status {
        QuarantineStatus::Rejected => {
            let axis =
                terminal_constituent_axis(ctx, repo_id, &constituent.content_hash, repo_key).await;
            let response = OciError::ArtifactRejected { subject, axis }.into_response();
            log_refused_read(&response, refused, &RefusalReason::TerminalConstituent);
            response
        }
        QuarantineStatus::ScanIndeterminate => {
            let response = quarantine::check_scan_indeterminate();
            log_refused_read(&response, refused, &RefusalReason::TerminalConstituent);
            response
        }
        // Exhaustive with no wildcard arm, so a sixth `QuarantineStatus`
        // variant is a compile error here rather than a fall-through.
        // These three are not terminal and the port cannot report them —
        // it matches rows against `is_terminal` — so reaching here means
        // the two definitions have diverged. Fail closed: serving the
        // manifest would be acting on a disagreement about what terminal
        // means.
        //
        // And deliberately no refusal line, unlike the two arms above:
        // nothing was withheld here because nothing was decided. This
        // `500` is hort reporting its own bug, and putting it in the
        // stream an operator reads to find out which artifacts are being
        // withheld would make a bug look like a verdict. The `error!` is
        // this arm's record.
        QuarantineStatus::None | QuarantineStatus::Quarantined | QuarantineStatus::Released => {
            tracing::error!(
                repo_key = %repo_key,
                constituent = %constituent.content_hash,
                constituent_status = %constituent.status,
                "OCI manifest: the deliverability resolution reported a non-terminal \
                 constituent; refusing to serve the manifest rather than act on a \
                 disagreement about what terminal means"
            );
            OciError::Internal.into_response()
        }
    }
}

/// The rejection axis a **terminal-constituent** refusal reports, for
/// whichever side is asking.
///
/// Both ends of a manifest's life answer about the same constituent and
/// must answer alike: the read route refuses a stored document whose
/// closure carries a terminal verdict, and the manifest `PUT` refuses a
/// document being admitted over the same closure
/// (`manifests_write::refuse_undeliverable_closure`). One definition, so
/// the disclosure cannot come out depth-dependent or route-dependent.
///
/// The axis is not a column: `ArtifactUseCase` derives it from the
/// constituent's own `ArtifactRejected` event during the load, at the
/// one read-path hydration point every format shares (a format crate
/// must not read a stream, ADR 0008). That costs one bounded stream
/// read, paid **only** on a path that is already refusing rather than
/// serving — the same trade a manifest's own `Rejected` arm makes.
///
/// An absent axis emits **no** field and never an `unknown` token — a
/// token would dress an inconsistency up as a verdict. The operator is
/// told by the hydration itself, which distinguishes "no
/// `ArtifactRejected` on the stream" (the illegal state ADR 0039 D6
/// names) from "could not read the stream" in its own log; repeating
/// that line here would double-count one incident.
///
/// **This load is not a second decision.** The refusal was already
/// decided by the deliverability resolution; this only recovers the
/// axis, so a constituent re-judged between the two reads does not flip
/// the answer. Treating it as a re-decision would make the response
/// depend on which of two reads won a race — hence the two `None` arms
/// below, which report and carry on rather than reconsidering.
///
/// `context` is the caller's own label for the log line (a repository
/// key on the read route, the pushed document's digest on the write
/// route), so one grep finds the constituent from either side.
pub(crate) async fn terminal_constituent_axis(
    ctx: &AppContext,
    repo_id: Uuid,
    constituent: &ContentHash,
    context: &str,
) -> Option<&'static str> {
    match ctx
        .artifact_use_case
        .find_in_repo_by_hash(repo_id, constituent)
        .await
    {
        Ok(Some(artifact)) => artifact
            .rejection_reason
            .as_ref()
            .map(RejectionReason::wire_kind),
        // The row the resolution just matched is gone or unreadable. The
        // refusal stands and the client is told the subject without an
        // axis.
        Ok(None) => {
            tracing::warn!(
                context = %context,
                constituent = %constituent,
                "OCI: the terminal constituent has no row to read its rejection axis \
                 from; refusing without an axis"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                context = %context,
                constituent = %constituent,
                error = %e,
                "OCI: could not load the terminal constituent to recover its rejection \
                 axis; refusing without an axis"
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Reference resolution
// ---------------------------------------------------------------------------

/// Resolve `reference` to a `ContentHash`. `reference` containing `:`
/// is treated as a digest; anything else is a tag looked up through
/// `RefUseCase::get`. Errors are returned as boxed `Response`s so the
/// `Result` stays small — `http::Response<Body>` is > 128 bytes and
/// `clippy::result_large_err` flags it at workspace level.
fn resolve_digest_reference(reference: &str) -> Result<ContentHash, Box<Response>> {
    match parse_digest(reference) {
        DigestParse::Ok(h) => Ok(h),
        DigestParse::Unsupported => Err(Box::new(
            OciError::Unsupported {
                message: UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE.to_string(),
            }
            .into_response(),
        )),
        DigestParse::Invalid { message } => Err(Box::new(
            OciError::DigestInvalid { message }.into_response(),
        )),
    }
}

/// Outcome of a tag-reference resolution.
///
/// Splits "tag missing locally" (try upstream pull-through) from
/// "data integrity bug or transport failure" (must surface
/// immediately, the upstream can't recover from these).
pub(super) enum TagResolveOutcome {
    /// Tag → digest mapping found locally with the right variant.
    Resolved(ContentHash),
    /// `RefUseCase::get` returned NotFound. Caller may try the
    /// upstream pull-through path.
    NotFound,
    /// `RefTarget::Version` on an OCI tag (cross-format
    /// contamination), or any other DomainError from the ref
    /// lookup. Pre-built `Response` ready to return verbatim
    /// (typically 500); caller does NOT try upstream.
    Failed(Box<Response>),
}

async fn resolve_tag_reference(
    ctx: &AppContext,
    repo_id: &Uuid,
    name: &str,
    tag: &str,
) -> TagResolveOutcome {
    match ctx.ref_use_case.get(*repo_id, name, tag).await {
        Ok(mref) => match mref.target {
            RefTarget::ContentHash(h) => TagResolveOutcome::Resolved(h),
            RefTarget::Version(v) => {
                // OCI tags are ALWAYS ContentHash — the manifest PUT
                // handler is the only writer for OCI namespaces and
                // it emits ContentHash exclusively. A Version here is
                // a cross-format contamination of the shared
                // `mutable_refs` table and surfaces as 500. This does
                // NOT route to upstream pull-through — masking a
                // data-integrity bug behind a 404 would hide the
                // problem.
                tracing::error!(
                    %repo_id,
                    namespace = %name,
                    tag = %tag,
                    version = %v,
                    "RefTarget::Version on OCI tag lookup — data integrity bug"
                );
                TagResolveOutcome::Failed(Box::new(OciError::Internal.into_response()))
            }
        },
        Err(AppError::Domain(DomainError::NotFound { .. })) => TagResolveOutcome::NotFound,
        Err(e) => {
            tracing::error!(
                %repo_id,
                namespace = %name,
                tag = %tag,
                error = %e,
                "ref lookup failed"
            );
            TagResolveOutcome::Failed(Box::new(OciError::Internal.into_response()))
        }
    }
}

// ---------------------------------------------------------------------------
// Media-type resolution + content negotiation
// ---------------------------------------------------------------------------

/// Fetch the manifest's stored media-type from the
/// `artifact_metadata` payload's `oci_media_type` field. Falls back to
/// [`DEFAULT_MEDIA_TYPE`] when the
/// metadata row is absent or the field is missing — legitimate for
/// artifacts that pre-date the metadata write (migration path) and for
/// the adapter returning an error (we degrade gracefully rather than
/// 500 the pull).
///
/// One field, read once, and that has not changed — what changed is what the
/// field holds. Every write site now stores
/// `hort_domain::oci::stored_manifest_media_type` over the manifest's own
/// bytes (the document's `mediaType`, else the type its structure implies)
/// instead of the transport `Content-Type` it arrived under. So this value is
/// a statement the manifest makes about itself, which is what a client
/// dispatching on the served type needs it to be. Rows written before that
/// derivation keep the header they were stored with; there is no migration.
async fn resolve_media_type(ctx: &AppContext, artifact_id: Uuid) -> String {
    match stored_media_type(ctx, artifact_id).await {
        Ok(Some(media_type)) => media_type,
        Ok(None) => DEFAULT_MEDIA_TYPE.to_string(),
        Err(e) => {
            tracing::warn!(
                %artifact_id,
                error = %e,
                "artifact_metadata lookup failed; falling back to default media type"
            );
            DEFAULT_MEDIA_TYPE.to_string()
        }
    }
}

/// The stored `oci_media_type`, or `None` when no row / no field.
///
/// Split out so [`resolve_media_type`] keeps exactly one
/// degrade-to-default arm: the row lookup and the payload read are both
/// fallible and both degrade the same way, and a nested match would
/// have given the second one its own silent arm.
///
/// Reads the payload through `load_full_metadata` rather than off the
/// row's `metadata` field. An OCI manifest's payload is compact by
/// construction — the push path writes `{"oci_media_type", …}` and the
/// pull-through paths a handful of short strings beside it, none of
/// which approaches what an event can carry — so this is not expected
/// to cost a CAS round-trip, and the accessor's no-blob arm is a clone
/// with no I/O, so it does not. But "compact by construction" is a
/// property of today's four call sites rather than of the field, and
/// the read that rests on it is the pull's `Content-Type`: a row that
/// did spill would serve every client the default media type for a
/// manifest pushed as something else, which an OCI client resolves by
/// refusing the manifest it just pushed. Asking the accessor costs that
/// read nothing and does not rest on the write sites staying small.
async fn stored_media_type(
    ctx: &AppContext,
    artifact_id: Uuid,
) -> Result<Option<String>, AppError> {
    // `batch_metadata` collapses the single-id lookup into the
    // trusted-ids contract: the caller has already authz'd the artifact
    // (the manifest serve handler resolved it via `find_visible_by_path` /
    // `find_visible_by_id` upstream, ADR 0008).
    let map = ctx.artifact_use_case.batch_metadata(&[artifact_id]).await?;
    let Some(row) = map.get(&artifact_id) else {
        return Ok(None);
    };
    Ok(ctx
        .artifact_use_case
        .load_full_metadata(row)
        .await?
        .get("oci_media_type")
        .and_then(|v| v.as_str())
        .map(str::to_string))
}

/// Returns `true` if `headers`'s `Accept` matches `media_type`.
///
/// - Missing / empty `Accept` → treated as `*/*` (RFC 9110 §12.5.1).
/// - Any `*/*` entry → accept.
/// - Any `<type>/*` entry whose type half matches `media_type`'s type
///   half → accept (e.g. `application/*` matches
///   `application/vnd.oci.image.manifest.v1+json`). RFC 9110 §12.5.1
///   lists subtype wildcards alongside `*/*` as legitimate media
///   ranges; rejecting them while accepting `*/*` is internally
///   inconsistent.
/// - Any entry exact-matching `media_type` → accept.
/// - Any entry that is the **manifest-pair sibling** of the stored
///   type → accept. See [`is_manifest_pair_sibling`] for the
///   relationship: OCI image manifest ↔ OCI image index, and Docker
///   v2 manifest ↔ Docker v2 manifest list. The leniency exists
///   because Docker Hub / GHCR / Quay / Harbor all serve indexes /
///   lists in response to single-image Accepts, and skopeo / docker
///   / podman / containerd all handle the response correctly. Strict
///   406 here breaks the multi-arch mirror flow for every multi-arch
///   image — see the OCI mirror smoke regression test below.
///
/// Quality-value `Accept` handling (`q=0` to negate) and
/// case-insensitive type/subtype comparison are explicit non-goals.
/// Real OCI clients do not send `q=0` on the manifest media-type, so
/// the omission does not block correctness.
fn accept_matches(headers: &HeaderMap, media_type: &str) -> bool {
    // Gather entries across ALL `Accept` header lines (see `accept_values` —
    // a client may split its `Accept` over multiple header lines). A non-UTF8
    // `Accept` value is a malformed request → no match. Absent `Accept`, or
    // present-but-empty, is treated as `*/*` per RFC 9110 §12.5.1.
    let mut saw_header = false;
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all(ACCEPT) {
        saw_header = true;
        let Ok(s) = value.to_str() else {
            return false;
        };
        for part in s.split(',') {
            let part = part.trim();
            if !part.is_empty() {
                entries.push(part);
            }
        }
    }
    if !saw_header || entries.is_empty() {
        return true;
    }
    // Extract the type half of the stored media-type once. Needed for
    // subtype-wildcard comparison; a malformed stored media-type (no
    // `/`) falls through with `None`, which only the exact-match and
    // `*/*` arms can satisfy — the subtype-wildcard arm can't.
    let media_type_main = media_type.split_once('/').map(|(t, _)| t);
    entries.into_iter().any(|entry| {
        let entry = entry.split(';').next().unwrap_or("").trim();
        if entry == "*/*" || entry == media_type {
            return true;
        }
        // Manifest-pair leniency: an Accept of the single-image type
        // matches a stored index of the same vendor (and vice
        // versa). See `is_manifest_pair_sibling`.
        if is_manifest_pair_sibling(entry, media_type) {
            return true;
        }
        // <type>/* subtype wildcard: accept if the left half matches
        // the stored media-type's left half.
        if let Some((t, s)) = entry.split_once('/') {
            if s == "*" {
                if let Some(mt_main) = media_type_main {
                    return t == mt_main;
                }
            }
        }
        false
    })
}

/// OCI image index media-type (multi-platform wrapper around
/// [`DEFAULT_MEDIA_TYPE`], the single-platform OCI manifest type).
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// Docker v2 single-platform manifest media-type.
const DOCKER_V2_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
/// Docker v2 multi-platform manifest list media-type.
const DOCKER_V2_MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// Returns `true` if `accept_entry` and `stored_media_type` form a
/// valid OCI / Docker manifest-pair (single-platform ↔ multi-
/// platform) within the same vendor. Used by [`accept_matches`] to
/// loosen content negotiation for the practical mirror case.
///
/// The relationships:
/// - OCI image manifest ([`DEFAULT_MEDIA_TYPE`]) ↔ OCI image index
/// - Docker v2 manifest ↔ Docker v2 manifest list
///
/// Cross-vendor pairs (OCI manifest ↔ Docker manifest list, etc.)
/// are NOT siblings — vendor mixing in the same response is a real
/// client compatibility hazard and not what registries do.
fn is_manifest_pair_sibling(accept_entry: &str, stored_media_type: &str) -> bool {
    matches!(
        (accept_entry, stored_media_type),
        (DEFAULT_MEDIA_TYPE, OCI_INDEX)
            | (OCI_INDEX, DEFAULT_MEDIA_TYPE)
            | (DOCKER_V2_MANIFEST, DOCKER_V2_MANIFEST_LIST)
            | (DOCKER_V2_MANIFEST_LIST, DOCKER_V2_MANIFEST)
    )
}

/// The `406` a stored media-type the request's `Accept` does not admit
/// earns, built once with both sides of the comparison logged.
///
/// Tracing on the 406 branch: logging both sides makes future operator
/// bug-reports self-describing.
fn not_acceptable_response(
    repo_key: &str,
    name: &str,
    reference: &str,
    headers: &HeaderMap,
    media_type: String,
) -> Response {
    let accept_header = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<absent>");
    tracing::warn!(
        repo_key = %repo_key,
        name = %name,
        reference = %reference,
        stored_media_type = %media_type,
        request_accept = %accept_header,
        "OCI manifest accept negotiation failed"
    );
    OciError::ManifestNotAcceptable { media_type }.into_response()
}
// ---------------------------------------------------------------------------
// Response builder
// ---------------------------------------------------------------------------

fn build_response(
    artifact: &Artifact,
    hash: &ContentHash,
    media_type: &str,
    body: Option<Body>,
) -> Response {
    let mut headers = HeaderMap::new();
    // Content-Type echoes the stored media-type, not a fixed value —
    // an index manifest with `application/vnd.oci.image.index.v1+json`
    // must reach the client with that exact type.
    let content_type = HeaderValue::from_str(media_type)
        // The stored value came from an artifact_metadata row whose
        // content we don't validate at write time. Malformed bytes
        // here would be a write-path bug; fall back to the default
        // rather than 500 the pull.
        .unwrap_or_else(|_| HeaderValue::from_static(DEFAULT_MEDIA_TYPE));
    headers.insert(CONTENT_TYPE, content_type);
    // Always emit Content-Length — matches the blob path, and a
    // zero-byte manifest (atypical but representable) would otherwise
    // be chunk-encoded by axum.
    headers.insert(CONTENT_LENGTH, artifact.size_bytes.into());
    headers.insert(
        "Docker-Content-Digest",
        HeaderValue::from_str(&format!("sha256:{}", hash.as_ref()))
            .expect("sha256:<hex> is valid ASCII"),
    );
    let body = body.unwrap_or_else(Body::empty);
    (StatusCode::OK, headers, body).into_response()
}

/// Step 6 of [`serve`]: the manifest's bytes, from whichever download the
/// servability gate's verdict names.
///
/// A held manifest served under the write-authorized hold-read exemption
/// (ADR 0039 §10) streams via `download_hold_read`: the audited
/// `download` path refuses a held artifact (`is_downloadable()` is
/// false), so it cannot serve the held subject keyed `cosign sign`
/// resolves by GET. `download_hold_read` gates on
/// `HeldVisibility::exemption_covers` too, so the two halves ask one
/// question rather than agreeing by hand: a status the gate admits is one
/// that read serves, and a future one is decided in that predicate alone.
/// An admitted status refused there would arrive here as the
/// `OciError::Internal` the refusal mapping ends on — a `500` on a read
/// this route already decided was allowed.
/// Otherwise (a released / `None` artifact) thread the resolved principal
/// through the audited `download` for opt-in download-audit attribution
/// (ADR 0020). No per-handler auth code.
///
/// A refusal from either call is answered in the refused status's own
/// envelope and recorded, rather than reported as a server fault: the row
/// can turn terminal between the servability gate and the download's own
/// re-read, and that is a withheld read, not a broken registry. Which
/// failures are refusals, and why the discrimination is on the error, is
/// `crate::download_refusal`.
async fn stream_manifest_body(
    ctx: &Arc<AppContext>,
    artifact: &Artifact,
    hash: &ContentHash,
    media_type: &str,
    write_authorized_hold_read: bool,
    actor: Option<&CallerPrincipal>,
    refused: &RefusedRead<'_>,
) -> Response {
    let download_result = if write_authorized_hold_read {
        ctx.artifact_use_case.download_hold_read(artifact.id).await
    } else {
        ctx.artifact_use_case.download(artifact.id, actor).await
    };
    let (_a, stream) = match download_result {
        Ok(r) => r,
        Err(e) => {
            return download_refusal::response_for(
                ctx,
                &FailedDownload {
                    error: &e,
                    artifact_id: artifact.id,
                    operation: if write_authorized_hold_read {
                        "manifest_download_hold_read"
                    } else {
                        "manifest_download"
                    },
                    refused,
                },
            )
            .await;
        }
    };

    build_response(
        artifact,
        hash,
        media_type,
        Some(stream_blob(stream, DEFAULT_STREAM_CAPACITY)),
    )
}

// ---------------------------------------------------------------------------
// Manifest pull-through
// ---------------------------------------------------------------------------

/// Outcome of [`try_upstream_manifest_pull`]. Each variant maps to a
/// distinct caller response in [`serve`]'s miss arms.
pub(super) enum UpstreamManifestPullOutcome {
    /// Upstream fetch + ingest succeeded. `hash` is the freshly-
    /// ingested manifest's content digest. The **document's own**
    /// media type — `hort_domain::oci::stored_manifest_media_type`
    /// over the mirrored bytes, not the upstream's `Content-Type`
    /// header — is persisted in the artifact's metadata row via
    /// `payload_metadata.oci_media_type`; `serve`'s step 5 reads it
    /// back through `resolve_media_type` — same path the local PUT
    /// writers use, which derive it the same way.
    Ingested {
        artifact: Box<Artifact>,
        hash: ContentHash,
    },
    /// Repo has no upstream mapping for this name → caller treats as
    /// `MANIFEST_UNKNOWN`.
    NotConfigured,
    /// Upstream returned 404. Caller surfaces as `MANIFEST_UNKNOWN`
    /// — both the local cache and upstream lack the manifest, so
    /// the wire shape is identical to "not found locally".
    UpstreamNotFound,
    /// Pull-through ingest hit a curation rule that blocked the artifact.
    /// Surfaced to the OCI client as `MANIFEST_UNKNOWN` (404) so
    /// `docker pull` / `skopeo copy` see the same envelope as a genuine
    /// upstream miss; without this override the default
    /// `DomainError::CurationBlocked` → 403 mapping would surface a
    /// cryptic 403 mid-pull. The matched rule already logged
    /// `tracing::info!` inside the ingest use case.
    CurationBlocked,
    /// Digest-addressed pull only: upstream returned bytes whose
    /// SHA-256 disagreed with the requested digest. The
    /// `ChecksumMismatch` event already fired inside the ingest use
    /// case; cache write was suppressed.
    ChecksumMismatch,
    /// Upstream returned 5xx / network error / timeout. Surfaces as
    /// `BAD_GATEWAY` so callers can distinguish "we don't have it"
    /// from "upstream is unreachable".
    UpstreamUnavailable,
    /// Tag-mode pull whose upstream response omitted
    /// `Docker-Content-Digest`. Surfaces as `BAD_GATEWAY`. The pre-fix
    /// code self-hashed the received bytes — making
    /// `IngestUseCase::ingest_verified`'s comparison a tautology and
    /// emitting a `ChecksumVerified` event that attested to nothing.
    /// Refusing the pull here keeps `ChecksumVerified` an honest
    /// attestation that an upstream-supplied digest was checked (ADR 0006).
    /// The `hort_upstream_checksum_total{format=oci,result=checksum_missing}`
    /// metric ticks once on this path; no event is appended.
    UpstreamDigestMissing,
    /// The upstream manifest body exceeded the configured storage backstop
    /// (`HORT_UPSTREAM_MANIFEST_CACHE_MAX_SIZE`). Surfaces as `BAD_GATEWAY`
    /// with an honest `bytes_read`/`cap` detail rather than folding into
    /// the generic [`Self::UpstreamUnavailable`] envelope — operators see
    /// the exact numbers they need to size the knob.
    ManifestTooLarge { bytes_read: u64, cap: u64 },
    /// The upstream manifest's composition is one hort will not assess, so
    /// the manifest is not mirrored at all. Surfaces as 400 `UNSUPPORTED`.
    ///
    /// Five cases, one outcome, because they share the property that decides
    /// it — hort will not mirror a document it would then have to stand
    /// behind and cannot: more constituents than the whole-image budget
    /// allows, more bytes than it allows, a descriptor declaring no readable
    /// `size` (REQUIRED by the image spec), a **body hort cannot parse at
    /// all** — not JSON, an index whose children do not enumerate, or an
    /// image manifest with no `config.digest` — and a document whose **own
    /// `mediaType` contradicts its own structure**, which hort reads
    /// perfectly well and which does not say what it claims to say.
    ///
    /// **An upstream manifest in any of those states cannot be mirrored, and
    /// that is the accepted cost rather than an oversight.** Accepting one
    /// past the bound would mint a row whose composite verdict is permanently
    /// absent, so the release authority never arrives and the hold carries no
    /// deadline — a state only a curator override leaves. Accepting one that
    /// does not parse would mint a row the serve path refuses for as long as
    /// it exists (a manifest's constituents live nowhere but its own bytes, so
    /// ADR 0062's deliverability resolution has nothing to answer from), with
    /// a tag resolving onto it on the tag leg and no GC claim on anything it
    /// references. The bound's consequence is documented where an operator
    /// configures an upstream
    /// (`docs/architecture/how-to/declare-gitops-config.md`).
    ///
    /// Carries nothing: every one of those specifics came out of an upstream
    /// response body, so they are logged where the refusal is decided and the
    /// wire gets a fixed message — the sanitisation discipline
    /// `DomainError::UpstreamMetadataInvalid` established.
    UnassessableComposition,
    /// Infrastructure failure (storage, event store, repo lookup
    /// after ingest). Surfaces as 500.
    Internal,
}

/// Leader-side sentinel for [`UpstreamManifestPullOutcome::UnassessableComposition`],
/// carried out of the coalesce closure the same way the
/// missing-`Docker-Content-Digest` case is.
///
/// A sentinel rather than a typed `DomainError` variant because this refusal is
/// made and classified inside one crate: nothing outside the OCI pull-through
/// legs can produce it, and nothing outside them has an answer for it. Both
/// mappers match it **before** their string-classifying tail, which would
/// otherwise fold an `upstream:`-prefixed message into a generic 502 and blame
/// an upstream that answered correctly.
const UNASSESSABLE_COMPOSITION_SENTINEL: &str = "upstream:unassessable_composition:oci-manifest";

/// On local manifest miss, attempt to fetch the manifest from a
/// configured upstream and ingest it locally. Mirror of
/// `try_upstream_blob_pull` in `blobs.rs`.
///
/// `reference` is either a tag (e.g. `3.19`) or a full digest
/// reference (e.g. `sha256:abc…`). For tag references the discovered
/// digest is taken from the upstream's `Docker-Content-Digest`
/// header — REQUIRED, not optional. A tag pull whose upstream omits
/// the header (or supplies an unparseable value) returns
/// [`UpstreamManifestPullOutcome::UpstreamDigestMissing`] (502 to
/// the client) without invoking the ingest pipeline; the pre-fix
/// self-hash fallback produced a tautological `ChecksumVerified` event
/// (ADR 0006). The helper also writes the local `tag → digest` mapping
/// via `RefUseCase::set` on the success path so subsequent pulls of the
/// same tag resolve without an upstream round-trip.
pub(super) async fn try_upstream_manifest_pull(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    reference: &str,
    accept: Vec<String>,
) -> UpstreamManifestPullOutcome {
    // 1. Resolve the upstream. No mapping → not-configured.
    let Some((mapping, upstream_name)) = ctx.upstream_resolver.resolve(repo.id, name) else {
        return UpstreamManifestPullOutcome::NotConfigured;
    };

    let is_digest_ref = reference.contains(':');
    let mode = if is_digest_ref { "digest" } else { "tag" };
    tracing::info!(
        repo_key = %repo.key,
        upstream_url = %mapping.upstream_url,
        upstream_name = %upstream_name,
        upstream_name_prefix = ?mapping.upstream_name_prefix,
        reference = %reference,
        mode,
        "OCI manifest cache miss — fetching from upstream"
    );

    // Branch the dedup-key shape on whether the reference is a tag
    // (mutable label, digest must be discovered) or a digest (the
    // digest is in the URL itself).
    //
    // - **Tag-ref** (no `:`): use `coalesce_to_hash` keyed on a
    //   metadata key `(format=oci, repo_id, /v2/{name}/manifests/{tag})`.
    //   The leg streams into CAS and broadcasts the resolved digest, not
    //   the manifest bytes (ADR 0026). The manifest path includes the
    //   tag string, so two tags pointing at the same digest do NOT
    //   coalesce — they are separate URLs even though the underlying
    //   content is identical. This is the correct behaviour: the
    //   tag→digest mapping is what we are protecting.
    // - **Digest-ref** (`sha256:...`): use `coalesce_blob` keyed on
    //   `blob_by_hash("sha256", &hex, …)`. The digest is canonical and
    //   the natural dedup boundary; cross-repo callers asking for the
    //   same bytes share a single window. A miss answers only its own
    //   request, `/v2/{name}/manifests/{digest}` in this repository —
    //   the tag leg's path shape.
    if is_digest_ref {
        try_upstream_manifest_pull_by_digest(
            ctx,
            repo,
            name,
            reference,
            accept,
            mapping,
            upstream_name,
        )
        .await
    } else {
        try_upstream_manifest_pull_by_tag(
            ctx,
            repo,
            name,
            reference,
            accept,
            mapping,
            upstream_name,
        )
        .await
    }
}

/// Digest-ref branch: the digest is part of the URL. Wrap the entire
/// fetch + ingest pair in `coalesce_blob` keyed on the digest hex.
/// Followers re-resolve the artifact row by requested path
/// after the leader's `ingest_verified` writes it.
async fn try_upstream_manifest_pull_by_digest(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    reference: &str,
    accept: Vec<String>,
    mapping: hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    upstream_name: String,
) -> UpstreamManifestPullOutcome {
    // Parse the digest reference into a `ContentHash`. A malformed
    // `sha256:` reference is an internal contract violation — `serve`
    // already validated the digest via `parse_digest` before this
    // helper is reached on the digest-ref path.
    let upstream_digest: ContentHash = match reference
        .strip_prefix("sha256:")
        .and_then(|h| h.parse::<ContentHash>().ok())
    {
        Some(h) => h,
        None => return UpstreamManifestPullOutcome::Internal,
    };

    let blob_dedup_key = DedupKey::blob_by_hash(
        "sha256",
        upstream_digest.as_ref(),
        "oci",
        repo.id,
        &format!("/v2/{name}/manifests/{reference}"),
    );
    let blob_proxy = ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .clone();
    let blob_ingest = ctx.ingest_use_case.clone();
    let blob_mapping = mapping.clone();
    let blob_upstream_name = upstream_name.clone();
    let blob_reference = reference.to_string();
    let blob_accept = accept;
    let blob_repo_id = repo.id;
    let blob_repo_format = repo.format.clone();
    let blob_upstream_url = mapping.upstream_url.clone();
    let blob_upstream_digest = upstream_digest.clone();
    // Capture the serving mapping's per-upstream opt-in
    // (`trust_upstream_publish_time`, ADR 0007) **before** the closure
    // consumes `mapping`. Threaded into `VerifiedIngestRequest` so
    // `ingest_inner` can gate the publish-anchored quarantine resolution.
    let blob_trust_publish_time = mapping.trust_upstream_publish_time;
    // Captured for the LEADER-side post-commit side effects below (the
    // eager child-ingest enqueue and the blob warm) — this is the only
    // path that (briefly) holds the manifest bytes after the
    // stream-to-CAS retirement of the bytes-broadcast. The membership
    // edges that used to be registered here no longer need a context:
    // they are derived from the bytes and committed by the ingest.
    let blob_ctx = ctx.clone();
    // Captured for the LEADER-side prefetch warming (#51) below —
    // mirrors `blob_ctx` above; the digest path needs its own
    // `Repository` clone since `warm_manifest_blobs` reads
    // `repo.prefetch_policy` and `repo.key` (for the per-blob spawn's
    // tracing fields).
    let blob_repo = repo.clone();
    let not_found_ttl = mapping.not_found_ttl();
    let coalesce_result = ctx
        .pull_dedup
        .coalesce_blob(blob_dedup_key, not_found_ttl, move || async move {
            let fetch = blob_proxy
                .fetch_manifest(
                    blob_mapping,
                    blob_upstream_name.clone(),
                    blob_reference,
                    blob_accept,
                )
                .await
                .map_err(AppError::from)?;
            // `media_type` is `Option<String>` on the outcome; preserve
            // the legacy fallback the adapter applied before.
            let media_type = fetch
                .media_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            // Thread the upstream manifest's `Last-Modified` (if any) onto
            // `Artifact.upstream_published_at`. Without this,
            // `trust_upstream_publish_time = true` (ADR 0007) would
            // release every layer/config blob on its own upstream age
            // while the manifest stayed anchored on `ingested_at` and
            // 503'd `docker pull` after every other artifact in the image
            // already passed quarantine.
            let upstream_published_at = fetch.last_modified;
            // Stream the fetch tempfile into CAS instead of buffering.
            // Open the cached body as a `tokio::fs::File` and
            // hand it to `ingest_verified`, which computes the SHA-256
            // incrementally and verifies it against `upstream_digest`. A
            // `None` cache_handle is the compile-through invariant
            // violation `manifest_body_bytes` used to surface.
            let cache_handle = fetch.cache_handle.as_ref().ok_or_else(|| {
                AppError::from(DomainError::Invariant(
                    "ManifestFetchOutcome.cache_handle is None — compile-through invariant violated"
                        .to_string(),
                ))
            })?;
            // Read the cached body ONCE, into memory, BEFORE the ingest, and
            // let every consumer of these bytes share that copy — the ingest
            // stream, the membership-claim derivation, the eager child-ingest
            // enqueue and the blob warm. Bounded work, not an unbounded
            // buffer: the upstream adapter already refused anything over its
            // `manifest_cache_max_bytes` cap when it wrote this tempfile, and
            // the body has to be parsed on this path regardless.
            //
            // The read moved AHEAD of the ingest because the membership edges
            // this manifest claims are derivable from nothing but these bytes
            // and the digest the ingest is keyed on, and a
            // `content_references` row is the claim that keeps the claimed
            // bytes alive under the storage GC. Derived afterwards they were
            // inserted beside the manifest's transition rather than inside
            // it — a window in which the manifest is live and its blobs carry
            // no claim, which no reconcile sweep repairs for a tree edge.
            // `oci_index_child_ingest` reads its body up front for the same
            // reason.
            let manifest_bytes = match tokio::fs::read(&cache_handle.path).await {
                Ok(b) => Bytes::from(b),
                Err(e) => {
                    hort_app::project::remove_cached_body(cache_handle).await;
                    return Err(AppError::from(DomainError::Validation(format!(
                        "failed to read cached manifest body at {}: {e}",
                        cache_handle.path.display()
                    ))));
                }
            };
            // The tempfile's lifecycle ends here: nothing downstream reaches
            // for the path again, so dropping it now also stops an ingest
            // failure from leaving it behind.
            hort_app::project::remove_cached_body(cache_handle).await;
            // The admission gate, before the mint, and the claim derivation
            // in the same call: hort must not accept an artifact it can never
            // answer about. A composition the composite scan can never
            // assemble is refused before its config is even read — otherwise
            // its composite verdict is permanently absent, the release
            // authority never arrives and the hold has no deadline — and so is
            // a body hort cannot parse, whose constituents are knowable from
            // nothing but these bytes and which the serve path therefore
            // refuses for as long as the row exists. Decided from the
            // manifest's own declarations, so no blob is fetched to reach it.
            //
            // The success value IS the claim set that rides the mint's own
            // transition. `blob_upstream_digest` is the digest the ingest
            // verifies against and mints under, so it is the right identity
            // for the derivation's diagnostics.
            let claims = match crate::manifests_write::pull_admission_claims(
                blob_repo_id,
                &blob_upstream_digest,
                &media_type,
                &manifest_bytes,
            ) {
                Ok(claims) => claims,
                Err(reason) => {
                    tracing::warn!(
                        repo_id = %blob_repo_id,
                        manifest_digest = %blob_upstream_digest,
                        refusal = %reason,
                        "OCI pull-through: upstream manifest refused at admission; \
                         nothing is mirrored"
                    );
                    return Err(AppError::External(
                        UNASSESSABLE_COMPOSITION_SENTINEL.to_string(),
                    ));
                }
            };
            let async_read: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
                Box::new(std::io::Cursor::new(manifest_bytes.clone()));
            let request = VerifiedIngestRequest::ProtocolNative {
                repository_id: blob_repo_id,
                coords: oci_manifest_coords(name, &blob_upstream_digest, &blob_repo_format),
                content_type: media_type.clone(),
                actor: ApiActor {
                    user_id: Uuid::nil(),
                },
                payload_metadata: serde_json::json!({
                    "oci_source": "upstream",
                    "oci_upstream_url": blob_upstream_url,
                    "oci_upstream_name": blob_upstream_name,
                    // The DOCUMENT's media type, derived from the bytes the
                    // ingest is about to verify — not the `media_type` header
                    // above, which is a statement about one HTTP response.
                    // This is the field `resolve_media_type` serves back and
                    // negotiates `Accept` against, so storing the header made
                    // hort re-declare an upstream's mislabelling under its own
                    // name. `content_type` beside it keeps the transport
                    // record.
                    "oci_media_type":
                        hort_domain::oci::stored_manifest_media_type(&manifest_bytes),
                }),
                upstream_digest: blob_upstream_digest,
                upstream_published_at,
                // Serving mapping's opt-in (ADR 0007).
                trust_upstream_publish_time: blob_trust_publish_time,
            };
            let outcome = blob_ingest
                .ingest_verified(request, &claims, async_read, &OciFormatHandler)
                .await?;

            // The membership edges committed with the manifest above. What
            // stays here are the two consumers of the same bytes that are
            // NOT claims on bytes, and so stay post-commit and best-effort:
            //
            // The children of an index ARE fetched, but by the worker,
            // off this request: one durable `oci-index-child-ingest` row
            // per declared child. Each child's
            // quarantine window therefore starts at index ingest rather
            // than at the first client GET for it, so the index's window
            // and its children's run concurrently. No window is
            // shortened — the child's anchor still comes from
            // `first_seen_for_checksum` (ADR 0054). These are `jobs` rows:
            // a lost one leaves its child on the lazy pull path, which is
            // where it was before the kind existed.
            //
            // Also warm this manifest's own config + layer blobs (#51):
            // a digest-ref pull IS the client naming a specific child
            // architecture, so this is the earliest point that signal
            // is known — no planner call, gated on
            // `prefetch_policy.enabled` only (design doc §4/§5). An
            // OCI index has no config/layers, so `warm_manifest_blobs`
            // is a safe no-op for the index-by-digest case.
            blob_ctx
                .oci_index_child_enqueue_use_case
                .enqueue_declared_children(blob_repo_id, name, &manifest_bytes)
                .await;
            if blob_repo.prefetch_policy.enabled {
                crate::prefetch::warm_manifest_blobs(
                    &blob_ctx,
                    &blob_repo,
                    name,
                    reference,
                    "child_digest",
                    &manifest_bytes,
                );
            }
            Ok(outcome.artifact.sha256_checksum)
        })
        .await;

    let content_hash = match map_manifest_pull_error(coalesce_result, repo, reference, &mapping) {
        Ok(h) => h,
        Err(outcome) => return outcome,
    };

    // The leader and follower resolve the requested name's row after
    // coalescing; a follower may need to register that row from CAS.
    finalise_manifest_pull(
        ctx,
        repo,
        name,
        reference,
        content_hash,
        /*write_tag=*/ false,
    )
    .await
}

/// Tag-ref branch: the digest is unknown until the upstream returns
/// `Docker-Content-Digest`. Wrap the fetch + ingest + tag-write inside
/// `coalesce_to_hash` (ADR 0026). The closure body runs on the leader,
/// streams the fetch tempfile into CAS, and returns the resolved
/// `ContentHash` (the digest it ingested) — NOT the manifest bytes.
/// Followers join the broadcast and observe the SAME hash; they do NOT
/// re-run the ingest/tag-write and they never receive the manifest bytes.
/// Manifest bytes therefore no longer transit Redis (anti-big-key).
/// Both leader and follower resolve the requested name's row after
/// coalescing via `finalise_manifest_pull`.
///
/// The prefetch-on-tag-move trigger fires LEADER-SIDE inside the closure
/// (it is the only path that holds the manifest bytes — read once from the
/// cached tempfile BEFORE the ingest, because the membership claims derived
/// from the same copy have to ride the ingest's transition — and it is
/// gated on the leader's successful ingest). Coalesced followers do not
/// re-plan the same prefetch.
async fn try_upstream_manifest_pull_by_tag(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    tag: &str,
    accept: Vec<String>,
    mapping: hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    upstream_name: String,
) -> UpstreamManifestPullOutcome {
    // Capture the prior held digest for this `(repo, name, tag)` BEFORE
    // the upstream fetch + ingest writes the new one. A subsequent
    // comparison with the upstream-resolved digest is the
    // divergence-detection input to `prefetch::fire_prefetch_trigger_oci`
    // below. A `NotFound` is a first-time tag pull — treated as a "moved
    // from no-digest to a-digest" event (the trigger fires regardless,
    // priming the new image's blobs). Other lookup errors degrade to
    // `None` — prefetch is best-effort.
    let prior_held_digest: Option<ContentHash> =
        match ctx.ref_use_case.get(repo.id, name, tag).await {
            Ok(mref) => match mref.target {
                RefTarget::ContentHash(h) => Some(h),
                // RefTarget::Version on an OCI tag is a data-integrity
                // bug (see `resolve_tag_reference` doc). Treat as "no
                // prior digest" for prefetch purposes; the existing
                // serve flow has already surfaced this as a 500 if
                // the tag was being served.
                RefTarget::Version(_) => None,
            },
            Err(AppError::Domain(DomainError::NotFound { .. })) => None,
            Err(err) => {
                tracing::warn!(
                    repo_key = %repo.key,
                    name = %name,
                    tag = %tag,
                    error = %err,
                    "OCI prefetch: prior-held tag digest lookup failed; \
                     proceeding without divergence detection (non-fatal)"
                );
                None
            }
        };

    // Manifest path includes the tag — distinct tags pointing at the
    // same digest do NOT coalesce; concurrent callers of the SAME tag
    // correctly single-flight. The HTTP path shape mirrors the OCI
    // Distribution Spec wire (`/v2/<name>/manifests/<tag>`).
    //
    // The client's `Accept` is intentionally NOT part of this dedup key,
    // and it no longer needs to be: the upstream manifest fetch
    // (`do_fetch_manifest`) now always advertises the full canonical
    // manifest media-type set regardless of the client's (possibly
    // narrower) `Accept`, so the cached representation is
    // Accept-independent — a multi-arch tag always resolves to its
    // index/list, never to a single-platform manifest a narrow leader
    // happened to request. Narrow clients are negotiated at serve time
    // (`accept_matches` → 406, with manifest-pair leniency), never by
    // changing what gets fetched and stored. This is the deterministic
    // fix that was previously deferred (the prior `Accept`-forwarding
    // behaviour 404'd against strict-content-negotiation registries —
    // Artifact Registry, which backs registry.k8s.io — when the client's
    // first `Accept` type omitted the manifest's real media type).
    let manifest_path = format!("/v2/{name}/manifests/{tag}");
    let meta_dedup_key = DedupKey::metadata("oci", repo.id, &manifest_path);
    let meta_proxy = ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .clone();
    let meta_ingest = ctx.ingest_use_case.clone();
    let meta_ref_use_case = ctx.ref_use_case.clone();
    let meta_mapping = mapping.clone();
    let meta_upstream_name = upstream_name.clone();
    let meta_reference = tag.to_string();
    let meta_accept = accept;
    let meta_repo_id = repo.id;
    let meta_repo_key = repo.key.clone();
    let meta_name = name.to_string();
    let meta_tag = tag.to_string();
    let meta_upstream_url = mapping.upstream_url.clone();
    // Capture the serving mapping's per-upstream opt-in
    // (`trust_upstream_publish_time`, ADR 0007) **before** the closure
    // consumes `mapping`. Threaded into `VerifiedIngestRequest` so
    // `ingest_inner` can gate the publish-anchored quarantine resolution.
    let meta_trust_publish_time = mapping.trust_upstream_publish_time;
    // Captured for the LEADER-side prefetch trigger, which fires inside
    // the closure (the only path holding the manifest bytes after the
    // stream-to-CAS retirement of the bytes-broadcast).
    let meta_ctx = ctx.clone();
    let meta_repo = repo.clone();
    let meta_prior_held_digest = prior_held_digest;

    // The closure returns the resolved `ContentHash` (ADR 0026).
    // Side-effects inside (ingest_verified, ref_use_case.set, the
    // leader-side prefetch trigger) run on the leader exactly once per
    // coalescing window. Followers join via the broadcast, observe the
    // hash, and recover the requested name's row by path —
    // they never see the manifest bytes.
    let coalesce_result = ctx
        .pull_dedup
        .coalesce_to_hash(meta_dedup_key, mapping.not_found_ttl(), move || async move {
            let fetch = meta_proxy
                .fetch_manifest(
                    meta_mapping,
                    meta_upstream_name.clone(),
                    meta_reference.clone(),
                    meta_accept,
                )
                .await
                .map_err(AppError::from)?;

            // Tag pull. Require the header; parse it strictly (ADR 0006).
            // A tag pull whose upstream omits the header is refused; the
            // pre-fix self-hash fallback made `ChecksumVerified` a
            // tautology. The leader emits the
            // `hort_upstream_checksum_total{result="checksum_missing"}`
            // metric and surfaces an `AppError::External` with a
            // discriminator string the caller maps back to
            // `UpstreamDigestMissing`.
            let upstream_digest: ContentHash = match fetch
                .declared_digest
                .as_deref()
                .and_then(|d| d.strip_prefix("sha256:"))
                .and_then(|h| h.parse::<ContentHash>().ok())
            {
                Some(h) => h,
                None => {
                    tracing::warn!(
                        repo_key = %meta_repo_key,
                        reference = %meta_reference,
                        declared_digest = ?fetch.declared_digest,
                        "OCI tag pull refused: upstream supplied no parseable Docker-Content-Digest"
                    );
                    emit_upstream_checksum(
                        OciFormatHandler.format_key(),
                        UpstreamChecksumResult::ChecksumMissing,
                    );
                    return Err(AppError::External(
                        "upstream:checksum_missing:oci-tag-pull".into(),
                    ));
                }
            };

            let media_type = fetch
                .media_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            // Tag-pull leg: manifest must anchor on its own publish-time
            // hint or `trust_upstream_publish_time = true` (ADR 0007)
            // would 503 pulls after every blob already released.
            let upstream_published_at = fetch.last_modified;
            // Stream the fetch tempfile into CAS instead of buffering.
            // `ingest_verified` computes the SHA-256 incrementally and
            // verifies it against `upstream_digest` (the upstream-declared
            // `Docker-Content-Digest`) — the verification semantics are
            // unchanged; only the byte source moves from a buffered
            // `Cursor` to the tempfile. A `None` cache_handle is the
            // compile-through invariant violation `manifest_body_bytes`
            // used to surface.
            let cache_handle = fetch.cache_handle.as_ref().ok_or_else(|| {
                AppError::from(DomainError::Invariant(
                    "ManifestFetchOutcome.cache_handle is None — compile-through invariant violated"
                        .to_string(),
                ))
            })?;
            // Read the cached body ONCE, into memory, BEFORE the ingest —
            // see the digest-ref leg for the reasoning in full. In short:
            // the membership edges this manifest claims are derivable from
            // these bytes plus the digest the ingest is keyed on, and a
            // `content_references` row is the claim that keeps the claimed
            // bytes alive under the storage GC, so the manifest's own
            // transaction is the only place to record one. The ingest, the
            // claim derivation, the eager child-ingest enqueue and the
            // prefetch trigger all share this one copy; the upstream
            // adapter's `manifest_cache_max_bytes` cap is what bounds it.
            let manifest_bytes = match tokio::fs::read(&cache_handle.path).await {
                Ok(b) => Bytes::from(b),
                Err(e) => {
                    hort_app::project::remove_cached_body(cache_handle).await;
                    return Err(AppError::from(DomainError::Validation(format!(
                        "failed to read cached manifest body at {}: {e}",
                        cache_handle.path.display()
                    ))));
                }
            };
            // The tempfile's lifecycle ends here: nothing downstream reaches
            // for the path again, so dropping it now also stops an ingest
            // failure from leaving it behind.
            hort_app::project::remove_cached_body(cache_handle).await;
            // The admission gate and the claim derivation in one call — see
            // the digest-ref leg for why a manifest the composite scan cannot
            // assess, or whose body does not parse, must not be minted at all.
            // On this leg the refusal also precedes the tag write below, so no
            // tag is published onto a row that would never serve.
            let claims = match crate::manifests_write::pull_admission_claims(
                meta_repo_id,
                &upstream_digest,
                &media_type,
                &manifest_bytes,
            ) {
                Ok(claims) => claims,
                Err(reason) => {
                    tracing::warn!(
                        repo_id = %meta_repo_id,
                        manifest_digest = %upstream_digest,
                        refusal = %reason,
                        "OCI pull-through: upstream manifest refused at admission; \
                         nothing is mirrored and no tag is written"
                    );
                    return Err(AppError::External(
                        UNASSESSABLE_COMPOSITION_SENTINEL.to_string(),
                    ));
                }
            };
            let async_read: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
                Box::new(std::io::Cursor::new(manifest_bytes.clone()));
            let request = VerifiedIngestRequest::ProtocolNative {
                repository_id: meta_repo_id,
                coords: oci_manifest_coords(&meta_name, &upstream_digest, &meta_repo.format),
                content_type: media_type.clone(),
                actor: ApiActor {
                    user_id: Uuid::nil(),
                },
                payload_metadata: serde_json::json!({
                    "oci_source": "upstream",
                    "oci_upstream_url": meta_upstream_url,
                    "oci_upstream_name": meta_upstream_name,
                    // The DOCUMENT's media type — see the digest-ref leg for
                    // why the transport header is not the statement to keep.
                    "oci_media_type":
                        hort_domain::oci::stored_manifest_media_type(&manifest_bytes),
                }),
                upstream_digest: upstream_digest.clone(),
                upstream_published_at,
                // Serving mapping's opt-in (ADR 0007).
                trust_upstream_publish_time: meta_trust_publish_time,
            };
            let ingest_outcome = meta_ingest
                .ingest_verified(request, &claims, async_read, &OciFormatHandler)
                .await?;
            let actual_hash = ingest_outcome.artifact.sha256_checksum.clone();

            // Tag → digest mapping write (leader only). A failure
            // here is non-fatal — manifest is in CAS; worst case is
            // a redundant upstream fetch next time. We log
            // `tracing::warn!` but still return success so the
            // coalescing window is recorded as `Success` (next-call
            // negative cache does NOT fire).
            if let Err(err) = meta_ref_use_case
                .set(
                    meta_repo_id,
                    &meta_name,
                    &meta_tag,
                    RefTarget::ContentHash(actual_hash.clone()),
                    ApiActor {
                        user_id: Uuid::nil(),
                    },
                    Some(&meta_repo_key),
                )
                .await
            {
                tracing::warn!(
                    repo_key = %meta_repo_key,
                    tag = %meta_tag,
                    hash = %actual_hash,
                    error = %err,
                    "OCI tag→digest mapping write failed; manifest is in CAS, next tag pull will re-fetch"
                );
            }

            tracing::info!(
                repo_key = %meta_repo_key,
                reference = %meta_tag,
                hash = %actual_hash,
                media_type = %media_type,
                bytes_len = ingest_outcome.artifact.size_bytes,
                "OCI upstream manifest pull-through succeeded"
            );

            // The membership edges committed with the manifest above. The
            // two remaining consumers of the body stay post-commit and
            // best-effort, because neither is a claim on bytes:
            // - The eager index-child ingest enqueue, unconditional: an
            //   index's children are the declared membership of the
            //   artifact a client just requested, not speculation, so it
            //   carries no policy gate (the prefetch trigger beside it
            //   keeps its own — the asymmetry is deliberate). A tag pull of
            //   a multi-arch image resolves to an index too, so the same
            //   enqueue rides here; see the digest arm for why.
            // - The prefetch-on-tag-move trigger (only when prefetch is
            //   enabled and the tag moved — `fire_prefetch_trigger_oci`
            //   gates internally).
            // Both read the one in-memory copy taken before the ingest.
            meta_ctx
                .oci_index_child_enqueue_use_case
                .enqueue_declared_children(meta_repo_id, &meta_name, &manifest_bytes)
                .await;
            if meta_repo.prefetch_policy.enabled {
                crate::prefetch::fire_prefetch_trigger_oci(
                    &meta_ctx,
                    &meta_repo,
                    &meta_name,
                    &meta_tag,
                    &actual_hash,
                    meta_prior_held_digest.as_ref(),
                    &manifest_bytes,
                );
            }
            Ok(actual_hash)
        })
        .await;

    let content_hash = match map_manifest_tag_pull_error(coalesce_result, repo, tag, &mapping) {
        Ok(h) => h,
        Err(outcome) => return outcome,
    };

    // Both leader and follower resolve the requested name's row by path
    // in `finalise_manifest_pull`. The follower
    // never received the manifest bytes — it has the hash + CAS, which
    // is all it needs. The prefetch trigger already fired leader-side
    // inside the closure above.
    finalise_manifest_pull(
        ctx,
        repo,
        name,
        tag,
        content_hash,
        /*write_tag=*/ false,
    )
    .await
}

/// Map the closure's `Result<_, AppError>` outcome back to the
/// caller-visible `UpstreamManifestPullOutcome` variants. Shared
/// between the digest-ref and tag-ref paths because the typed-error
/// vocabulary is identical: `Conflict` → ChecksumMismatch,
/// `CurationBlocked` → CurationBlocked, "upstream:" prefix → 404 vs
/// 5xx classifier per the original code, anything else → Internal.
fn map_manifest_pull_error(
    coalesce_result: Result<ContentHash, AppError>,
    repo: &Repository,
    reference: &str,
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
) -> Result<ContentHash, UpstreamManifestPullOutcome> {
    match coalesce_result {
        Ok(h) => Ok(h),
        Err(AppError::Domain(DomainError::Conflict(msg))) => {
            tracing::warn!(
                repo_key = %repo.key,
                reference = %reference,
                conflict = %msg,
                "OCI upstream manifest digest disagreed with request — refusing to cache"
            );
            Err(UpstreamManifestPullOutcome::ChecksumMismatch)
        }
        Err(AppError::Domain(DomainError::CurationBlocked { .. })) => {
            Err(UpstreamManifestPullOutcome::CurationBlocked)
        }
        // Matched ahead of the string-classifying tail, which would read the
        // `upstream:` prefix as "the upstream failed" and answer 502 for a
        // refusal that is hort's own. The leader has already logged the actual
        // and the bound.
        Err(AppError::External(ref msg)) if msg.contains(UNASSESSABLE_COMPOSITION_SENTINEL) => {
            Err(UpstreamManifestPullOutcome::UnassessableComposition)
        }
        Err(AppError::Domain(DomainError::UpstreamBodyTooLarge {
            bytes_read, cap, ..
        })) => {
            // Honest classification (502 + bytes_read/cap) instead of
            // the generic "upstream unavailable" fold the string-matching
            // `Err(err)` arm below would have applied.
            tracing::warn!(
                repo_key = %repo.key,
                reference = %reference,
                bytes_read,
                cap,
                "OCI upstream manifest body exceeded the configured cache cap"
            );
            Err(UpstreamManifestPullOutcome::ManifestTooLarge { bytes_read, cap })
        }
        Err(err) => {
            // Pre-coalesce code distinguished 404 (`UpstreamNotFound`)
            // from 5xx / network (`UpstreamUnavailable`) by
            // string-matching the rendered error. Followers see
            // `AppError::External("pull-dedup follower: ...")` and
            // route to `Internal` per the leader-only discrimination
            // contract.
            let msg = err.to_string();
            if msg.contains("404") || msg.contains("not_found") {
                tracing::info!(
                    repo_key = %repo.key,
                    upstream_url = %mapping.upstream_url,
                    reference = %reference,
                    "upstream returned not-found for manifest"
                );
                Err(UpstreamManifestPullOutcome::UpstreamNotFound)
            } else if msg.contains("upstream:") || msg.contains("upstream ") {
                tracing::warn!(
                    repo_key = %repo.key,
                    upstream_url = %mapping.upstream_url,
                    reference = %reference,
                    error = %err,
                    "OCI upstream manifest fetch failed"
                );
                Err(UpstreamManifestPullOutcome::UpstreamUnavailable)
            } else {
                tracing::error!(
                    repo_key = %repo.key,
                    reference = %reference,
                    error = %err,
                    "OCI upstream manifest ingest failed"
                );
                Err(UpstreamManifestPullOutcome::Internal)
            }
        }
    }
}

/// Tag-ref variant of [`map_manifest_pull_error`]. Identical to the
/// digest-ref shape — the closure returns a `ContentHash`
/// (hash-broadcast, ADR 0026) just like the digest leg — except the
/// leader signals a missing `Docker-Content-Digest` header via the
/// `"upstream:checksum_missing:oci-tag-pull"` sentinel, which maps to
/// `UpstreamDigestMissing` (ADR 0006).
fn map_manifest_tag_pull_error(
    coalesce_result: Result<ContentHash, AppError>,
    repo: &Repository,
    tag: &str,
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
) -> Result<ContentHash, UpstreamManifestPullOutcome> {
    match coalesce_result {
        Ok(h) => Ok(h),
        Err(AppError::External(msg)) if msg.contains("upstream:checksum_missing:oci-tag-pull") => {
            // Leader-side sentinel for the missing-Docker-Content-Digest
            // case. The leader already emitted the
            // `hort_upstream_checksum_total{result="checksum_missing"}`
            // metric inside the closure. Followers re-emit
            // would double-count, so the metric stays leader-only.
            Err(UpstreamManifestPullOutcome::UpstreamDigestMissing)
        }
        Err(other) => {
            // Reuse the digest-ref classifier — the typed-error
            // vocabulary is identical for every other error shape.
            // The `Err(_)` arm is the only one reachable because
            // `map_manifest_pull_error` returns `Err(_)` for every
            // `Err(_)` input.
            match map_manifest_pull_error(Err(other), repo, tag, mapping) {
                Err(outcome) => Err(outcome),
                Ok(_) => unreachable!(
                    "map_manifest_pull_error returns Err for every Err input by construction"
                ),
            }
        }
    }
}

/// Resolve the media-type a coalesced follower should stamp on its own
/// per-repo manifest row, given the already-CAS-present `content_hash`.
///
/// The manifest bytes are content-addressed, so the leader's row (in
/// whatever repo it ingested into) carries the authoritative
/// `oci_media_type` for exactly these bytes. `find_by_checksum` is
/// cross-repo (ADR 0026), so it locates that leader row even when the
/// follower serves a DIFFERENT repo; its stored `oci_media_type` is
/// read back verbatim. This preserves the real shape — an image index
/// keeps `application/vnd.oci.image.index.v1+json`, a Docker manifest
/// list keeps its list type, a single-image manifest keeps the
/// single-image type — instead of collapsing every follower re-register
/// to [`DEFAULT_MEDIA_TYPE`].
///
/// Falls back to [`DEFAULT_MEDIA_TYPE`] only when the type is genuinely
/// unknown: no cross-repo row yet, that row has no metadata /
/// `oci_media_type` field (e.g. a pre-metadata-migration artifact), or
/// the lookup errors. Degrading to the established OCI single-image
/// fallback here is safe — the byte-identical row it would have found is
/// what `resolve_media_type` also defaults, and it is strictly better
/// than the previous unconditional single-image label.
///
/// **This reads the leader's row and deliberately does not derive its own
/// answer from the bytes**, which the follower does hold (it reads them for
/// its own admission gate). Following the leader *is* the derivation for
/// every row this registry mints: the dedup key is the content digest, so
/// the leader's row carries
/// `hort_domain::oci::stored_manifest_media_type` over byte-identical
/// content. The two can differ only for a leader row minted before that
/// derivation existed, which still stores the header it was handed — and
/// there the leader's value is the better answer anyway, because two rows
/// for one content address must not serve two different `Content-Type`s.
/// Correcting such a row is a migration decision of its own.
async fn follower_media_type_for_hash(ctx: &Arc<AppContext>, content_hash: &ContentHash) -> String {
    let source = match ctx.artifact_use_case.find_by_checksum(content_hash).await {
        Ok(Some(a)) => a,
        Ok(None) => return DEFAULT_MEDIA_TYPE.to_string(),
        Err(e) => {
            tracing::warn!(
                hash = %content_hash,
                error = %e,
                "coalesced-follower media-type resolve: cross-repo artifact lookup failed; \
                 falling back to default media type"
            );
            return DEFAULT_MEDIA_TYPE.to_string();
        }
    };
    // Reuse the exact stored-type read the serve path uses.
    resolve_media_type(ctx, source.id).await
}

/// Final post-coalesce step: recover the requested name's artifact row
/// via `find_in_repo_by_path`, which hydrates its quarantine deadline.
/// Both leader and follower take this path; the leader's
/// `ingest_verified` (inside the closure) wrote the row.
///
/// A lookup can miss because `DedupKey::blob_by_hash` is cross-repo
/// (ADR 0026) and the leader ingested into a different repository, or
/// because this repository only has the bytes under another image name.
/// In both cases the manifest bytes are already CAS-present and
/// upstream-verified (ADR 0006). The follower registers its own row via
/// `register_existing_cas_blob`. Coords are reconstructed from `(name, content_hash)` —
/// `oci_manifest_coords` is exactly what the leader's closure used, and
/// the claims derived from the bytes [`follower_manifest_bytes`] reads ride
/// that row's own transition, so a row minted here carries the same
/// `content_references` membership edges the ingesting leg's does and is
/// never structurally weaker than it. That extends to the admission gate:
/// those bytes go through `pull_admission_claims` exactly as the ingesting
/// leg's do, and a body it refuses registers no row here either.
///
/// The follower's content_type is resolved via
/// [`follower_media_type_for_hash`] — the leader's cross-repo row carries
/// the authoritative `oci_media_type` for these content-addressed bytes,
/// so a re-registered image index keeps
/// `application/vnd.oci.image.index.v1+json` (and a Docker manifest list
/// keeps its list type) rather than being mislabeled single-image. The
/// resolved type is also written into `payload_metadata.oci_media_type`
/// so the follower row's own serve path echoes it. Only a genuinely
/// unknown type falls back to [`DEFAULT_MEDIA_TYPE`].
async fn finalise_manifest_pull(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    reference: &str,
    content_hash: ContentHash,
    _write_tag: bool,
) -> UpstreamManifestPullOutcome {
    let scoped_path = oci_manifest_path(name, &content_hash);
    let row = ctx
        .artifact_use_case
        .find_in_repo_by_path(repo.id, &scoped_path)
        .await;
    match row {
        Ok(Some(artifact)) => UpstreamManifestPullOutcome::Ingested {
            hash: artifact.sha256_checksum.clone(),
            artifact: Box::new(artifact),
        },
        Ok(None) => {
            let media_type = follower_media_type_for_hash(ctx, &content_hash).await;
            // Read the manifest out of CAS BEFORE the row that will claim
            // its constituents exists, and put those bytes through the SAME
            // admission gate the ingesting leg uses — see
            // [`follower_manifest_bytes`]. A follower must not register a row
            // the leader's own admission would have refused: the row it mints
            // is a per-repository row of its own, with its own tag resolution
            // and its own GC claims, so a body the serve path cannot resolve
            // is as unmirrorable here as it is there. The bytes being already
            // CAS-resident does not make them servable, and nothing about this
            // leg is a weaker gate than the one that fetched them.
            //
            // An absent or over-ceiling read is a different case and keeps its
            // posture: no claims, no enqueue, and the register below then
            // fails its own `storage.exists` gate if the bytes genuinely are
            // not there. Not having read the body is not the same as having
            // read one that does not parse.
            let manifest_bytes = follower_manifest_bytes(ctx, repo, reference, &content_hash).await;
            let claims = match manifest_bytes.as_deref() {
                Some(body) => match crate::manifests_write::pull_admission_claims(
                    repo.id,
                    &content_hash,
                    &media_type,
                    body,
                ) {
                    Ok(claims) => claims,
                    Err(reason) => {
                        tracing::warn!(
                            repo_key = %repo.key,
                            reference = %reference,
                            hash = %content_hash,
                            refusal = %reason,
                            "OCI pull-through: the coalesced follower's manifest bytes are \
                             refused at admission; no row is registered for this repository"
                        );
                        return UpstreamManifestPullOutcome::UnassessableComposition;
                    }
                },
                None => Vec::new(),
            };
            match ctx
                .ingest_use_case
                .register_existing_cas_blob(
                    RegisterExistingCasBlobRequest {
                        repository_id: repo.id,
                        coords: oci_manifest_coords(name, &content_hash, &repo.format),
                        content_type: media_type.clone(),
                        actor: ApiActor {
                            user_id: Uuid::nil(),
                        },
                        payload_metadata: serde_json::json!({
                            "oci_source": "upstream_coalesced_follower",
                            "oci_media_type": media_type,
                        }),
                        content_hash: content_hash.clone(),
                        // The shared registration tail resolves this row's
                        // quarantine gate; the leader's row may belong
                        // to another repository and cannot supply it.
                        seed_import_quarantine_anchor: None,
                        // The follower's manifest claims its config / layer
                        // / index-member bytes exactly as the ingesting
                        // leg's row does, and they ride this row's own
                        // transition.
                        claimed_edges: claims,
                    },
                    &OciFormatHandler,
                )
                .await
            {
                Ok(outcome) => {
                    // The eager child-ingest enqueue stays post-commit and
                    // best-effort: `jobs` rows, not claims on bytes. A
                    // follower's repository needs its index's children as
                    // much as the leader's does — more so, because the
                    // leader's enqueue targeted the LEADER's repository and
                    // the dedupe key is per-repository (the quarantine
                    // anchor is per row, ADR 0054). `name` is the
                    // follower's own client-facing requested name, so each
                    // child resolves through the mapping a client pull
                    // against THIS repository would use.
                    if let Some(body) = manifest_bytes.as_deref() {
                        ctx.oci_index_child_enqueue_use_case
                            .enqueue_declared_children(repo.id, name, body)
                            .await;
                    }
                    UpstreamManifestPullOutcome::Ingested {
                        hash: outcome.artifact.sha256_checksum.clone(),
                        artifact: Box::new(outcome.artifact),
                    }
                }
                Err(err) => {
                    tracing::error!(
                        repo_key = %repo.key,
                        reference = %reference,
                        hash = %content_hash,
                        error = %err,
                        "OCI upstream manifest: register_existing_cas_blob failed"
                    );
                    UpstreamManifestPullOutcome::Internal
                }
            }
        }
        Err(err) => {
            tracing::error!(
                repo_key = %repo.key,
                reference = %reference,
                hash = %content_hash,
                error = %err,
                "OCI upstream manifest: post-coalesce artifact lookup failed"
            );
            UpstreamManifestPullOutcome::Internal
        }
    }
}

/// The CAS bytes of the manifest a **coalesced follower** is about to mint
/// its own per-repo row for, read bounded and ahead of that mint.
///
/// # The invariant this closes
///
/// A served manifest's membership edges must exist for EVERY leg that
/// creates its per-repo row, not only for the leg that fetched it from
/// upstream. Those edges are what the referenced-tree-descendant
/// target-check reads, so a row without them silently loses the
/// descendant carve-out — where it would have applied at all, which
/// since ADR 0007's *conditional on inherited trust* amendment means
/// where a referencing parent is already `Released` — and loses the GC
/// keepalive on every blob it references, which it loses either way.
///
/// The pull-through's fetch closure runs at most once per coalescing
/// window, and that window is keyed by content hash alone — it is
/// cross-repository by design, so the closure (and with it the leader's
/// claim set) runs against the LEADER's repository. Every other caller in
/// the window is a follower, and a follower whose target repository
/// differs from the leader's has no row to inherit: it mints its own via
/// `register_existing_cas_blob`. Without these claims that row is
/// structurally incomplete — the artifact is served 200 and its membership
/// edges never exist. Re-deriving from CAS can only converge on what the
/// ingesting leg wrote for identical bytes, and the upsert PK makes the
/// convergence idempotent.
///
/// # Why the read is here and not after the mint
///
/// It used to run after `register_existing_cas_blob` returned, keyed on
/// the artifact id that call produced, and insert the edges beside the
/// committed row. That is a window in which the follower's manifest is
/// live and servable while the blobs it references carry one fewer claim
/// against the storage GC — and no sweep repairs a tree edge, because the
/// refcount reconcile derives `primary_content` / `metadata_blob` from the
/// artifact row and nothing relational records what a manifest
/// references. A claim has to travel INTO the minting transaction, so the
/// read has to precede it, so it is keyed on the content hash instead of
/// an id — which is all it ever needed: the bytes are CAS-resident and
/// upstream-verified (ADR 0006) by the leg that fetched them.
///
/// `None` on a read failure, and the caller then mints with no membership
/// claims and skips the child enqueue. That posture is about **not having
/// the bytes**, and it is deliberately not the posture for bytes that were
/// read and do not parse: a read failure says nothing about the document,
/// and the register's own `storage.exists` gate is what decides whether
/// there is anything to register at all. A body that parses no better here
/// than it would on the ingesting leg is refused outright by the caller's
/// admission gate instead. What is no longer warn-and-continue is the edge
/// *write* — that rides the transition now and a failure takes the whole
/// register with it.
async fn follower_manifest_bytes(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    reference: &str,
    content_hash: &ContentHash,
) -> Option<Vec<u8>> {
    match ctx
        .artifact_use_case
        .read_content_for_projection(content_hash, MANIFEST_PROJECTION_READ_CAP_BYTES)
        .await
    {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            tracing::warn!(
                repo_key = %repo.key,
                reference = %reference,
                hash = %content_hash,
                error = %e,
                "OCI pull-through: CAS read for the coalesced follower's membership-edge \
                 derivation failed; the row is minted without membership edges and no \
                 child-ingest rows are enqueued"
            );
            None
        }
    }
}

/// Extract the comma-separated values from the request's `Accept`
/// header, with whitespace trimmed and empty values dropped. Used to
/// forward the caller's media-type preferences to the upstream
/// proxy. Empty Vec → adapter falls back to its default Accept set.
fn accept_values(headers: &HeaderMap) -> Vec<String> {
    // Collect entries across ALL `Accept` header lines, not just the first.
    // A client may send its `Accept` as multiple header lines rather than one
    // comma-joined line — Go's `http.Header.Add(...)`-per-media-type does
    // exactly this, and containerd's resolver uses it — so `headers.get`
    // (first value only) would silently drop every type after the first. That
    // narrowing surfaces downstream as an upstream 404 from a strict-content-
    // negotiation registry (Artifact Registry, which backs registry.k8s.io)
    // when the surviving first type omits the manifest's real media type.
    headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// Map an [`UpstreamManifestPullOutcome::*`] non-`Ingested` variant
/// to the appropriate OCI error response. `Ingested` is the
/// caller's continue-with-the-data path and is not handled here.
fn upstream_pull_failure_response(
    outcome: &UpstreamManifestPullOutcome,
    reference: &str,
) -> Response {
    match outcome {
        // `CurationBlocked` keeps the 404 even though a locally-held
        // `Rejected` manifest answers `403 DENIED` + its axis. The
        // asymmetry is deliberate and the two callers differ: a rule
        // blocking a pull-through fetch refuses a manifest this registry
        // never admitted, so there is no verdict of its own to report,
        // and a cryptic 403 mid-`docker pull` is the worse answer for
        // that client.
        UpstreamManifestPullOutcome::NotConfigured
        | UpstreamManifestPullOutcome::UpstreamNotFound
        | UpstreamManifestPullOutcome::CurationBlocked => OciError::ManifestUnknown {
            reference: reference.to_string(),
        }
        .into_response(),
        UpstreamManifestPullOutcome::ChecksumMismatch => OciError::BadGateway {
            detail: Some(serde_json::json!({
                "reason": "upstream manifest digest did not match request digest",
            })),
        }
        .into_response(),
        UpstreamManifestPullOutcome::UpstreamUnavailable => OciError::BadGateway {
            detail: Some(serde_json::json!({
                "reason": "upstream manifest fetch failed",
            })),
        }
        .into_response(),
        // Tag pull whose upstream omitted `Docker-Content-Digest`. The
        // HTTP envelope surfaces the missing-digest reason in `detail`
        // so operators can distinguish this from generic upstream failure
        // or digest disagreement (ADR 0006).
        UpstreamManifestPullOutcome::UpstreamDigestMissing => OciError::BadGateway {
            detail: Some(serde_json::json!({
                "reason": "upstream did not supply Docker-Content-Digest for tag pull",
            })),
        }
        .into_response(),
        // 502 carrying the exact `bytes_read`/`cap` the operator needs
        // to size `HORT_UPSTREAM_MANIFEST_CACHE_MAX_SIZE`.
        UpstreamManifestPullOutcome::ManifestTooLarge { bytes_read, cap } => OciError::BadGateway {
            detail: Some(serde_json::json!({
                "reason": "upstream manifest too large",
                "bytes_read": bytes_read,
                "cap": cap,
            })),
        }
        .into_response(),
        // `UNSUPPORTED` and deliberately neither `MANIFEST_INVALID` nor
        // `502`: the client did not send this manifest and the upstream
        // answered correctly — hort is the one refusing. "The server does not
        // support the requested operation" is the honest statement, and it is
        // the code `parse_index_children_for_admission` already answers for a
        // valid index this registry cannot store. The specifics stay in the
        // leader's `warn!` (upstream-derived text).
        //
        // One message for all five admission refusals, and worded over what
        // they share rather than over the byte and count bounds alone: the
        // third is a descriptor declaring no readable `size`, the fourth a
        // body that does not parse and the fifth a document whose own
        // `mediaType` contradicts its structure, and telling any of those
        // operators the composition was "larger than this registry can
        // assess" would send them to size a bound that is not what refused
        // them. "Cannot assess" is true of all five — reading the composition
        // is the first part of assessing it, and a document that disagrees
        // with itself about what it is leaves nothing to read it as — and
        // which one it was is in the leader's `warn!`.
        UpstreamManifestPullOutcome::UnassessableComposition => OciError::Unsupported {
            message: "upstream manifest declares a composition this registry cannot \
                      assess, so it is not mirrored"
                .to_string(),
        }
        .into_response(),
        UpstreamManifestPullOutcome::Internal => OciError::Internal.into_response(),
        UpstreamManifestPullOutcome::Ingested { .. } => {
            unreachable!("Ingested handled by caller")
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::to_bytes;
    use axum::http::{Method, Request};
    use axum::Router;
    use chrono::Utc;
    use tower::ServiceExt;
    use uuid::Uuid;

    use hort_app::use_cases::test_support::{
        persisted_artifact_rejected, sample_artifact, sample_repository,
        MockArtifactMetadataRepository, MockArtifactRepository, MockEventStore,
        MockPolicyProjectionRepository, MockRefRegistryPort, MockRepositoryRepository,
        MockStoragePort,
    };
    use hort_domain::entities::artifact::{ArtifactMetadata, QuarantineStatus};
    use hort_domain::entities::mutable_ref::MutableRef;
    use hort_domain::entities::repository::{PrefetchPolicy, Repository, RepositoryFormat};
    use hort_domain::ports::artifact_repository::ArtifactRepository;
    use hort_domain::ports::content_reference_index::ContentReferenceIndex;
    use metrics_exporter_prometheus::PrometheusBuilder;

    use hort_http_core::context::AppContext;
    use hort_http_core::test_support::{build_mock_ctx, not_found_window_secs};

    use crate::coords::oci_blob_path;
    use crate::test_tracing::{capture_tracing, CapturedEvent};

    /// The OCI name these tests serve under. Named because a manifest's
    /// identity path carries it: a row seeded under another name is another
    /// name's row, which is the whole of what
    /// [`scoped_manifest_digest_get_does_not_cross_names`] asserts.
    const SERVED_NAME: &str = "library/nginx";

    async fn assert_digest_reference_error(raw: &str, expected_code: &str) {
        let response = resolve_digest_reference(raw).expect_err("digest must be refused");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4 * 1024).await.unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["errors"][0]["code"], expected_code);
        assert!(
            !String::from_utf8_lossy(&body).contains(raw),
            "the response must not echo the requested digest"
        );
    }

    #[tokio::test]
    async fn empty_sha512_digest_is_invalid_on_the_request_line() {
        assert_digest_reference_error("sha512:", "DIGEST_INVALID").await;
    }

    #[tokio::test]
    async fn forbidden_sha512_encoded_character_is_invalid_on_the_request_line() {
        assert_digest_reference_error("sha512:!", "DIGEST_INVALID").await;
    }

    #[tokio::test]
    async fn empty_algorithm_is_invalid_on_the_request_line() {
        assert_digest_reference_error(":abc", "DIGEST_INVALID").await;
    }

    #[tokio::test]
    async fn uppercase_algorithm_is_invalid_on_the_request_line() {
        assert_digest_reference_error(&format!("SHA256:{}", "a".repeat(64)), "DIGEST_INVALID")
            .await;
    }

    #[tokio::test]
    async fn grammatical_sha512_digest_is_unsupported_on_the_request_line() {
        assert_digest_reference_error(&format!("sha512:{}", "a".repeat(128)), "UNSUPPORTED").await;
    }

    // ---------------- Fixtures ----------------

    fn oci_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.format = RepositoryFormat::Oci;
        r
    }

    struct Harness {
        ctx: Arc<AppContext>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
        storage: Arc<MockStoragePort>,
        refs: Arc<MockRefRegistryPort>,
        metadata: Arc<MockArtifactMetadataRepository>,
        /// Policy projections, for a test whose subject is the
        /// *advertised* observation window: the harness's global seed
        /// carries `quarantine_duration_secs = 0`, so a repo-scoped seed
        /// through `test_authz::quarantining_policy_with_window` is what
        /// puts a real window on the wire.
        policy_projections: Arc<MockPolicyProjectionRepository>,
        /// The constituent-deliverability reader behind
        /// `AppContext::manifest_deliverability_use_case`. It serves from
        /// the same seeded `artifacts` rows, so the ordinary way to
        /// drive it is `seed_constituent`; the handle is here for the
        /// fail-closed arm, which arms the read to error.
        constituent_status: Arc<hort_app::use_cases::test_support::MockConstituentStatusReader>,
        /// The artifact's own event stream — where a `Rejected` row's
        /// rejection axis actually lives. `MockArtifactRepository` clears
        /// `Artifact::rejection_reason` on read exactly as Postgres's one
        /// `row -> Artifact` mapper does, so an axis test seeds an
        /// `ArtifactRejected` here and the use-case hydration recovers
        /// it; setting the field on a fixture entity proves nothing.
        events: Arc<MockEventStore>,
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
            metadata: mocks.artifact_metadata,
            policy_projections: mocks.policy_projections,
            constituent_status: mocks.constituent_status,
            events: mocks.events,
        }
    }

    fn manifest_router(ctx: Arc<AppContext>) -> Router {
        Router::new()
            .route(
                "/v2/{repo_key}/{*tail}",
                axum::routing::get(super::super::get_pull).head(super::super::head_pull),
            )
            .with_state(ctx)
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

    /// A single-image manifest body the pull-through **admission gate**
    /// admits. `config.digest` is REQUIRED by the OCI image spec and a body
    /// without it is refused before the mint, so a fixture that only needs
    /// "some manifest bytes" for an unrelated assertion still has to carry
    /// one — and the hosted `PUT` path has always refused the same body.
    ///
    /// `marker` rides in an annotation so each fixture's bytes, and so its
    /// content hash, stay distinct from its neighbours'.
    fn admissible_manifest_body(marker: &str) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"config\":{{\
             \"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":7}},\
             \"layers\":[],\
             \"annotations\":{{\"org.hort.fixture\":\"{marker}\"}}}}",
            "c".repeat(64)
        )
        .into_bytes()
    }

    /// An image-index body the admission gate admits: `manifests[]` with at
    /// least one addressable child.
    ///
    /// An **empty** `manifests[]` is admitted too — the image spec makes
    /// `manifests` REQUIRED and says its size MAY be zero, and
    /// `pull_admission_claims` reads it as an index binding nothing
    /// (`childless_index_body` below is the fixture for that, and
    /// `pull_through_mirrors_an_index_that_binds_no_children` pins it). It is
    /// still not what the callers of *this* helper want: each of them stands
    /// on a body a real multi-arch upstream would serve, where the children
    /// are the point of the document being an index at all.
    ///
    /// The hosted `PUT` reaches the same verdict over the same bytes — its
    /// header cross-check asks `hort_domain::oci::is_index_shaped`, the pair
    /// of "binds children" and "binds nothing", so an index `Content-Type`
    /// over an empty `manifests[]` agrees with it
    /// (`manifests_write::tests::put_admits_an_index_that_binds_no_children`).
    /// It once did not, which is what made a document's classification depend
    /// on which door it arrived through.
    fn admissible_index_body(media_type: &str, child_hex: &str) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{media_type}\",\
             \"manifests\":[{{\
             \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"digest\":\"sha256:{child_hex}\",\"size\":7,\
             \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}"
        )
        .into_bytes()
    }

    /// An image-index body that binds **no** children — the spec-valid
    /// `manifests: []` the pull-through admission gate admits with an empty
    /// claim set.
    ///
    /// `marker` rides in an annotation so each fixture's bytes, and so its
    /// content hash, stay distinct from its neighbours'.
    fn childless_index_body(media_type: &str, marker: &str) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{media_type}\",\
             \"manifests\":[],\
             \"annotations\":{{\"org.hort.fixture\":\"{marker}\"}}}}"
        )
        .into_bytes()
    }

    /// Seed a manifest artifact at `manifests/<name>/sha256:<hex>` under
    /// [`SERVED_NAME`] with content in CAS and an optional `oci_media_type`
    /// in the metadata row.
    ///
    /// Accepts eight arguments because the three mock ports plus the
    /// five per-seed knobs (repo, hex, content, media, status) are all
    /// required — bundling them into a struct for a test helper buys
    /// no clarity and forces each test to name the fields twice.
    #[allow(clippy::too_many_arguments)]
    fn seed_manifest(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        metadata: &MockArtifactMetadataRepository,
        repo_id: Uuid,
        hex: &str,
        content: &[u8],
        media_type: Option<&str>,
        status: QuarantineStatus,
    ) -> (Uuid, ContentHash) {
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = oci_manifest_path(SERVED_NAME, &hash);
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        a.quarantine_status = status;
        if matches!(status, QuarantineStatus::Quarantined) {
            // Only the anchor is meaningful here: `ArtifactUseCase::
            // hydrate_quarantine_deadline` (invoked by `find_visible_by_path`
            // on every read) recomputes `quarantine_deadline` from this
            // anchor + the resolved policy duration — no active policy in
            // this harness, so it resolves to `DefaultPolicy::
            // quarantine_duration_secs` (24h). A `quarantine_deadline` set
            // directly here would be discarded before `serve()` ever sees it.
            a.quarantine_window_start = Some(Utc::now());
        }
        let id = a.id;
        artifacts.insert(a);
        storage.insert_content(hash.clone(), content.to_vec());
        if let Some(mt) = media_type {
            let meta = ArtifactMetadata {
                artifact_id: id,
                format: RepositoryFormat::Oci,
                metadata: serde_json::json!({ "oci_media_type": mt }),
                metadata_blob: None,
                properties: serde_json::Value::Object(Default::default()),
            };
            metadata.insert(meta);
        }
        (id, hash)
    }

    #[test]
    fn scoped_manifest_digest_get_does_not_cross_names() {
        use sha2::Digest;
        let (same_name, other_name, tag_target, stored_path) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let body = b"{}";
            let hex = hex::encode(sha2::Sha256::digest(body));
            let (_, hash) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                body,
                None,
                QuarantineStatus::None,
            );
            seed_tag(&h.refs, repo_id, "other/thing", "v1", &hash);
            let router = manifest_router(h.ctx.clone());
            let same = router
                .clone()
                .oneshot(
                    Request::get(format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let other = router
                .clone()
                .oneshot(
                    Request::get(format!("/v2/myrepo/other/thing/manifests/sha256:{hex}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let tag = router
                .oneshot(
                    Request::get("/v2/myrepo/other/thing/manifests/v1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            (
                same.status(),
                other.status(),
                tag.status(),
                h.artifacts
                    .find_by_path(repo_id, &oci_manifest_path(SERVED_NAME, &hash))
                    .await
                    .unwrap()
                    .unwrap()
                    .path,
            )
        });
        assert_eq!(same_name, StatusCode::OK);
        assert_eq!(other_name, StatusCode::NOT_FOUND);
        assert_eq!(tag_target, StatusCode::NOT_FOUND);
        assert_eq!(
            stored_path,
            format!(
                "manifests/{SERVED_NAME}/sha256:{}",
                hex::encode(sha2::Sha256::digest(b"{}"))
            )
        );
    }

    fn seed_tag(
        refs: &MockRefRegistryPort,
        repo_id: Uuid,
        name: &str,
        tag: &str,
        hash: &ContentHash,
    ) {
        refs.insert(MutableRef {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            namespace: name.to_string(),
            ref_name: tag.to_string(),
            target: RefTarget::ContentHash(hash.clone()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        });
    }

    // ---------------- accept_matches ----------------

    #[test]
    fn accept_absent_matches_anything() {
        let headers = HeaderMap::new();
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_star_star_matches() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, "*/*".parse().unwrap());
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_exact_media_type_matches() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, DEFAULT_MEDIA_TYPE.parse().unwrap());
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_list_with_match_matches() {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            format!("application/json, {DEFAULT_MEDIA_TYPE}, */*")
                .parse()
                .unwrap(),
        );
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_disjoint_list_does_not_match() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, "application/json, text/plain".parse().unwrap());
        assert!(!accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_matches_checks_all_header_lines() {
        // A client may split its `Accept` across multiple header lines
        // (Go's `Header.Add` per media type — containerd does this). The
        // matching type is on the SECOND line; `accept_matches` must still
        // match it, not just look at the first line.
        let mut headers = HeaderMap::new();
        headers.append(ACCEPT, "application/json".parse().unwrap());
        headers.append(ACCEPT, DEFAULT_MEDIA_TYPE.parse().unwrap());
        assert!(
            accept_matches(&headers, DEFAULT_MEDIA_TYPE),
            "accept_matches must consider every Accept header line, not just the first"
        );
    }

    #[test]
    fn accept_values_collects_all_header_lines() {
        // Regression: `headers.get(ACCEPT)` returned only the first line,
        // silently narrowing a multi-line client `Accept` (the registry.k8s.io
        // / Artifact Registry 404 — the manifest's real type was on a later
        // line). `get_all` must collect every line.
        let index = "application/vnd.oci.image.index.v1+json";
        let list = "application/vnd.docker.distribution.manifest.list.v2+json";
        let mut headers = HeaderMap::new();
        headers.append(ACCEPT, index.parse().unwrap());
        headers.append(ACCEPT, list.parse().unwrap());
        let vals = accept_values(&headers);
        assert!(
            vals.iter().any(|v| v == index),
            "first line missing: {vals:?}"
        );
        assert!(
            vals.iter().any(|v| v == list),
            "later Accept lines must be collected, not dropped: {vals:?}"
        );
    }

    #[test]
    fn accept_ignores_q_parameter() {
        // We strip everything after `;` in each entry, so q=0.5 and
        // other parameters don't trip the match.
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            format!("{DEFAULT_MEDIA_TYPE};q=0.8").parse().unwrap(),
        );
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    // ---------------- Happy paths ----------------

    /// Where the payload metadata lives is not observable on a pull.
    ///
    /// Serves the same manifest bytes twice from rows that differ only
    /// in where the `oci_media_type` lives — inline on the row, and
    /// spilled to CAS with the row's `metadata` left `Null` — and
    /// asserts the pull's `Content-Type` is the pushed media type both
    /// times. Before this read path went through the accessor the
    /// spilled row resolved to [`DEFAULT_MEDIA_TYPE`] instead, and the
    /// consequence is not a mislabelled 200: the resolved type is also
    /// what `serve` runs the request's `Accept` against, so a client
    /// asking for the Docker schema it pushed got **406 Not
    /// Acceptable** — a manifest in the registry that the client that
    /// pushed it cannot pull. Reverting the accessor call is how that
    /// was measured.
    ///
    /// **The spilled row is arranged, not published, and that is the
    /// point.** The OCI write paths build a payload of a handful of
    /// short strings — `{"oci_media_type", "oci_subject_digest"}` on
    /// push, those plus the upstream name/URL on a pull-through — so
    /// none of them can produce a payload an `ArtifactIngested` event
    /// cannot carry, and there is no "same input twice, differing only
    /// in size" to publish. But compact-by-construction is a property
    /// of today's four write sites rather than of the field, and the
    /// read that rests on it is the pull's `Content-Type`; so the row
    /// shape is seeded directly and the read path is asserted to be
    /// indifferent to it.
    #[test]
    fn a_pull_sees_the_pushed_media_type_whether_the_payload_is_inline_or_in_cas() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        // A Docker-schema manifest, which is routinely pushed and is
        // deliberately **not** [`DEFAULT_MEDIA_TYPE`]: the fallback is
        // what a lost `oci_media_type` degrades to, so a test using the
        // default cannot tell the two read paths apart. Asserted below
        // rather than left to the reader.
        let media = "application/vnd.docker.distribution.manifest.v2+json";
        assert_ne!(
            media, DEFAULT_MEDIA_TYPE,
            "this test is vacuous unless the pushed media type differs from the fallback \
             a dropped `oci_media_type` produces"
        );
        // Exactly what `manifests_write::ingest_manifest` writes.
        let payload = serde_json::json!({
            "oci_media_type": media,
            "oci_subject_digest": serde_json::Value::Null,
        });

        for spilled in [false, true] {
            let (status, headers, blob_backed) = run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                // `None`: this test writes the metadata row itself.
                let (artifact_id, _) = seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &content,
                    None,
                    QuarantineStatus::None,
                );

                let row = if spilled {
                    let bytes = serde_json::to_vec(&payload).unwrap();
                    let blob_hash: ContentHash = {
                        use sha2::Digest;
                        hex::encode(sha2::Sha256::digest(&bytes)).parse().unwrap()
                    };
                    h.storage.insert_content(blob_hash.clone(), bytes);
                    ArtifactMetadata {
                        artifact_id,
                        format: RepositoryFormat::Oci,
                        // What a spill leaves behind for a format whose
                        // strategy is `Inline`: no summary extractor, so
                        // the row carries nothing at all.
                        metadata: serde_json::Value::Null,
                        metadata_blob: Some(blob_hash),
                        properties: serde_json::Value::Object(Default::default()),
                    }
                } else {
                    ArtifactMetadata {
                        artifact_id,
                        format: RepositoryFormat::Oci,
                        metadata: payload.clone(),
                        metadata_blob: None,
                        properties: serde_json::Value::Object(Default::default()),
                    }
                };
                h.metadata.insert(row);

                let router = manifest_router(h.ctx.clone());
                let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
                let resp = router
                    .oneshot(
                        Request::get(&uri)
                            .header(ACCEPT, media)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let headers = resp.headers().clone();
                // Counter-assertion input, read off the row the serve
                // actually read rather than off the loop variable.
                use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
                let blob_backed = h
                    .metadata
                    .find_by_artifact_id(artifact_id)
                    .await
                    .unwrap()
                    .expect("the seeded metadata row must be there")
                    .metadata_blob
                    .is_some();
                (status, headers, blob_backed)
            });

            assert_eq!(
                status,
                StatusCode::OK,
                "spilled={spilled}: pull must succeed"
            );
            assert_eq!(
                headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
                media,
                "spilled={spilled}: a client must see the pushed media type, not the default"
            );
            // Both sides: the row under test really was the shape this
            // iteration meant to exercise.
            assert_eq!(
                blob_backed, spilled,
                "spilled={spilled}: the committed row's shape must match the case — \
                 otherwise this loop compares one read path with itself"
            );
        }
    }

    #[test]
    fn get_manifest_by_digest_served_with_stored_media_type() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(), media,);
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        assert_eq!(body, content);
    }

    #[test]
    fn get_manifest_by_tag_served_via_ref_lookup() {
        let content = br#"{"schemaVersion":2,"tag":"v1"}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (_id, hash) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            seed_tag(&h.refs, repo_id, "library/nginx", "v1", &hash);
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        assert_eq!(body, content);
    }

    #[test]
    fn head_manifest_returns_empty_body_with_identical_headers() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"");
        assert_eq!(headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(), media,);
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        // Content-Length matches GET's bit-for-bit — HEAD-before-GET
        // clients rely on this to plan their download.
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            content.len(),
        );
    }

    // ---------------- Missing tag / manifest ----------------

    #[test]
    fn get_manifest_missing_tag_returns_404_manifest_unknown() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/nonexistent-tag";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
        assert_eq!(
            parsed["errors"][0]["detail"]["reference"],
            "nonexistent-tag"
        );
    }

    #[test]
    fn get_manifest_digest_ref_without_artifact_row_returns_404() {
        let valid_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            // No artifact seeded — find_by_path misses.
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{valid_hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    // ---------------- Tag-grammar rejection (INJ-4) ----------------

    /// Drive several out-of-grammar tags through the full pull dispatch.
    /// Each MUST reject with 400 `MANIFEST_INVALID` BEFORE any ref lookup
    /// or pull-through — no tag/artifact is seeded, so an unvalidated path
    /// would 404 (`get_manifest_missing_tag_returns_404_manifest_unknown`),
    /// not 400. The 400 therefore proves the validator fired pre-lookup.
    /// The response body must NOT echo the offending bytes.
    #[test]
    fn get_manifest_out_of_grammar_tag_rejected_400_before_lookup() {
        // (uri_tag, label) — `uri_tag` is already a single path segment
        // (no `/`, no raw control bytes that the router would reject) so it
        // reaches the manifest dispatcher intact.
        let cases = [
            ("..", "double-dot path traversal"),
            (".leadingdot", "leading dot"),
            ("-leadinghyphen", "leading hyphen"),
            (&"a".repeat(129), "129-byte over-cap tag"),
        ];
        for (uri_tag, label) in cases {
            let (status, body) = run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let router = manifest_router(h.ctx);
                let uri = format!("/v2/myrepo/library/nginx/manifests/{uri_tag}");
                let resp = router
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (status, body)
            });
            assert_eq!(status, StatusCode::BAD_REQUEST, "case: {label}");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["errors"][0]["code"], "MANIFEST_INVALID",
                "case: {label}"
            );
            // The reason is carried in `detail.reason` and must be a
            // deterministic `oci.tag:` string, never the offending bytes.
            let reason = parsed["errors"][0]["detail"]["reason"]
                .as_str()
                .unwrap_or("");
            assert!(
                reason.starts_with("oci.tag: "),
                "case {label}: reason must be tagged `oci.tag:` ({reason})"
            );
        }
    }

    /// A space inside the tag is out-of-grammar; percent-encode it so it
    /// survives URI parsing and reaches the handler as a literal space.
    #[test]
    fn get_manifest_tag_with_space_rejected_400() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = manifest_router(h.ctx);
            // `%20` decodes to a space in the captured path segment.
            let uri = "/v2/myrepo/library/nginx/manifests/foo%20bar";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
    }

    /// A valid tag that simply does not exist still returns 404
    /// `MANIFEST_UNKNOWN` — the validator must not reject legal tags.
    /// (Complements `get_manifest_missing_tag_returns_404_manifest_unknown`
    /// with a dotted/underscored/hyphenated tag that exercises the full
    /// trailing alphabet.)
    #[test]
    fn get_manifest_valid_complex_tag_passes_validation_then_404s() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/v1.2.3_rc1-build";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        // Passed grammar validation, then missed the local ref lookup →
        // 404, NOT 400. Proves a legal tag is not over-rejected.
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    // ---------------- 406 Not Acceptable ----------------

    #[test]
    fn mismatched_accept_returns_406_manifest_unknown() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, "application/json")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
        assert_eq!(
            parsed["errors"][0]["detail"]["media_type"], media,
            "server's stored media-type must echo back in detail"
        );
    }

    // ---------------- RefTarget::Version invariant ----------------

    #[test]
    fn ref_target_version_on_oci_tag_returns_500() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Inject a malformed ref — RefTarget::Version where
            // OCI requires ContentHash. Simulates cross-format
            // contamination or a writer-side bug.
            h.refs.insert(MutableRef {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                namespace: "library/nginx".into(),
                ref_name: "v1".into(),
                target: RefTarget::Version("1.2.3".into()),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/v1";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        // 5xx body must never leak internal details.
        hort_http_core::error::assert_no_internal_leakage(status, &body);
    }

    // ---------------- Quarantine / Rejected ----------------

    #[test]
    fn quarantined_manifest_returns_503_with_retry_after() {
        const WINDOW_SECS: i64 = 48 * 3600;
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (status, retry_after, content_type, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Quarantined,
            );
            // The window this test asserts has to be seeded. The harness's
            // permissive GLOBAL policy carries
            // `quarantine_duration_secs = 0`, which resolves the computed
            // deadline onto the row's anchor, so the advertised
            // `Retry-After` would be the floor and say nothing about any
            // window. A repo-scoped policy shadows the global for
            // this repository only (`resolve_active_policy_for_repo`'s
            // `repo_scoped.or(global)` precedence).
            h.policy_projections
                .insert(crate::test_authz::quarantining_policy_with_window(
                    repo_id,
                    WINDOW_SECS,
                ));
            // Anonymous read of a held manifest. Route through an
            // RBAC-ENABLED context (not the admit-everything mock default)
            // so the anonymous caller genuinely lacks `Write` — otherwise
            // the widened hold-read exemption (ADR 0039) would admit the
            // admit-everything mock's anonymous "Write" and serve the body.
            // In production an anonymous caller's Write resolve fails, so
            // the 503 hold stands; this exercises that path faithfully.
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                /* anonymous */ None,
            )
            .await;
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, retry_after, content_type, body)
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = retry_after.expect("Retry-After header missing");
        let secs: i64 = retry_after.parse().unwrap();
        // The header reports the window the matched policy configures:
        // `ArtifactUseCase::hydrate_quarantine_deadline` resolves
        // `anchor + resolved-policy-duration`. The bound is what makes the
        // assertion worth having — the two plausible wrong answers both
        // sit outside it: the bare-anchor floor (what a
        // `quarantine_duration_secs = 0` policy produces, and what this
        // path answered before a real window was resolved) and the
        // deadline-unknown 3600 fallback. Allow a little slack for clock
        // drift / test execution time between seeding and the response.
        assert!(
            (WINDOW_SECS - 5..=WINDOW_SECS).contains(&secs),
            "Retry-After out of expected range: {secs} (expected close to {WINDOW_SECS})"
        );
        // Assert body shape so a regression to TOOMANYREQUESTS /
        // mis-aligned status+code pair would be caught.
        assert_eq!(content_type.as_deref(), Some("application/json"));
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert!(
            parsed["errors"][0]["detail"]["retry_after_seconds"].is_i64(),
            "detail.retry_after_seconds must be a number"
        );
    }

    // -- ADR 0039 D5: no `Retry-After` on a hold with no deadline ------
    //
    // A `Required`-mode artifact that is still unsigned once its
    // observation window has elapsed is waiting on a signature reaching
    // Hort, not on the clock. The floor in `check_quarantine` would
    // otherwise answer that floor on every pull, forever. These
    // two tests drive the whole read path — policy resolution, the
    // clearance stream read, the hydrated flag, the response — through
    // the live handler for both verbs, because the plumbing between the
    // use case and the header is exactly what the unit tests in
    // `quarantine.rs` cannot see.

    /// Drive an anonymous read of an unsigned `Required` manifest whose
    /// anchor is `anchor_age_secs` old under a `window_secs` window, and
    /// return `(status, Retry-After)` for the requested verb.
    fn unsigned_required_hold_read(
        window_secs: i64,
        anchor_age_secs: i64,
        head: bool,
    ) -> (StatusCode, Option<String>) {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_required_provenance_policy(&mocks.policy_projections, repo_id, window_secs);
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Quarantined,
            );
            // Age the anchor. `seed_manifest` stamps `Utc::now()`; the
            // hold only has no deadline once the window has elapsed.
            let hash: ContentHash = hex.parse().unwrap();
            let mut artifact = mocks
                .artifacts
                .find_by_repo_and_checksum(repo_id, &hash)
                .await
                .unwrap()
                .expect("seeded manifest");
            artifact.quarantine_window_start =
                Some(Utc::now() - chrono::Duration::seconds(anchor_age_secs));
            mocks.artifacts.insert(artifact);
            // No `ProvenanceVerified` is ever seeded, so the clearance
            // resolves `Pending` — the never-signed population.
            //
            // RBAC-enabled so the anonymous caller genuinely lacks
            // Write (otherwise the ADR 0039 §10 hold-read exemption
            // would serve the manifest instead of the 503), then the
            // hydration wiring on top so the rebuilt use case keeps it.
            let ctx = write_grant_ctx(&ctx, mocks.repositories.clone(), "ci-pusher");
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&ctx);
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                /* anonymous */ None,
            )
            .await;
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            (status, retry_after)
        })
    }

    #[test]
    fn unsigned_required_manifest_past_window_is_503_without_retry_after() {
        for head in [false, true] {
            let (status, retry_after) = unsigned_required_hold_read(1, 60, head);
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "the hold still withholds the manifest (head={head})"
            );
            assert_eq!(
                retry_after, None,
                "an unsigned hold past its window must advertise no retry schedule (head={head})"
            );
        }
    }

    #[test]
    fn unsigned_required_manifest_inside_window_keeps_its_retry_after() {
        for head in [false, true] {
            let (status, retry_after) = unsigned_required_hold_read(3600, 0, head);
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            let secs: i64 = retry_after
                .unwrap_or_else(|| panic!("in-window hold must keep Retry-After (head={head})"))
                .parse()
                .unwrap();
            assert!(
                (1..=3600).contains(&secs),
                "Retry-After out of range: {secs} (head={head})"
            );
        }
    }

    // -- Write-authorized manifest hold-read exemption (ADR 0039) --
    //
    // Under `provenance_mode: Required` the subject image is held
    // `Quarantined` until a signature arrives; keyed `cosign sign` resolves
    // the subject manifest by both `HEAD` and `GET manifests/<digest>` before
    // attaching the signature, so a write-authorized HEAD *and* GET on a held
    // manifest must serve (200) rather than 503 — else the signature can never
    // attach. A manifest is metadata (config + layer digests), not runnable
    // content; the layer blobs stay HEAD-only in `blobs.rs`, so serving a held
    // manifest never serves a held layer. Non-writers / anonymous callers stay
    // 503 on every read.

    // RBAC-enabled ctx builders + the capability-token principal shape
    // are shared with the blob suite via `crate::test_authz`.
    use crate::test_authz::{
        pull_scoped_cap_principal, seed_required_provenance_policy, user_grant_ctx, write_grant_ctx,
    };

    /// A `CallerPrincipal` carrying exactly `claim`.
    fn principal_with_claim(claim: &str) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::from_u128(0xC1),
            external_id: "kc:ci".into(),
            username: "ci".into(),
            email: "ci@example.com".into(),
            claims: vec![claim.to_string()],
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    /// Drive `serve()` for a digest-referenced *quarantined* manifest in a
    /// public OCI repo, returning the response status. The repo is public
    /// (anonymous Read is free) so the `Write` grant is the sole
    /// discriminator the quarantine gate sees — matching the blob helper.
    fn quarantined_manifest_serve_status(head: bool, actor_claim: Option<&str>) -> StatusCode {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Quarantined,
            );
            // A `ci-pusher` Write grant always exists in the system; whether
            // the *caller* carries it is the variable under test.
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
            .status()
        })
    }

    /// Push-then-sign regression: a write-authorized caller's
    /// `HEAD /v2/<repo>/<name>/manifests/<digest>` is cosign's sign
    /// preflight. It MUST report the manifest EXISTS (200) so a held
    /// subject can be signed — even while the manifest is `Quarantined`
    /// under a provenance hold. Returning 503 here aborts `cosign sign`
    /// and the signature can never attach (issue #13).
    #[test]
    fn head_manifest_quarantined_by_write_authorized_caller_reports_exists_not_503() {
        let status = quarantined_manifest_serve_status(/* head = */ true, Some("ci-pusher"));
        assert_eq!(
            status,
            StatusCode::OK,
            "a write-authorized caller's manifest-existence HEAD on a quarantined \
             manifest must report 200 (exists) so cosign can sign the held subject — \
             not 503, which aborts the sign"
        );
    }

    /// Security scope guard: the existence-probe exemption is gated on WRITE
    /// authorization. An anonymous (read-only) caller's HEAD on a quarantined
    /// manifest still 503s, so the exemption never leaks a held manifest's
    /// existence to a non-writer or to the transparent-proxy pull path
    /// (quarantine invariant #5).
    #[test]
    fn head_manifest_quarantined_anonymous_caller_still_returns_503() {
        let status =
            quarantined_manifest_serve_status(/* head = */ true, /* anonymous */ None);
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "anonymous HEAD on a quarantined manifest must stay 503 — the existence-probe \
             exemption is write-authorized only, never open to pull/read/proxy callers"
        );
    }

    /// Security scope guard: fail-closed. A caller whose claim does NOT carry
    /// the `Write` grant (the resolve denies) gets 503 on a HEAD of a
    /// quarantined manifest — only a definitive `Write` authorization skips
    /// the hold.
    #[test]
    fn head_manifest_quarantined_non_writer_denied_resolve_returns_503() {
        let status = quarantined_manifest_serve_status(/* head = */ true, Some("some-reader"));
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a HEAD by a caller without the Write grant must stay 503 — fail-closed: \
             only a definitive Write authorization releases the existence probe"
        );
    }

    /// Push-then-sign (ADR 0039 §9): keyed `cosign sign` resolves the subject
    /// manifest by GET before attaching the signature, so the hold exemption
    /// covers a write-authorized manifest GET as well as HEAD. A held manifest
    /// is a routing document (config + layer digests), not runnable content —
    /// the real bytes are the layer blobs, and `blobs.rs` keeps its existence
    /// probe HEAD-only, so serving a held manifest never serves a held layer.
    /// A write-authorized caller's GET of a quarantined manifest therefore
    /// SERVES (200) — earlier this test asserted 503; the exemption widened.
    /// The non-writer / anonymous GET path stays 503 (asserted below).
    #[test]
    fn get_manifest_quarantined_write_authorized_caller_now_serves() {
        let status = quarantined_manifest_serve_status(/* head = */ false, Some("ci-pusher"));
        assert_eq!(
            status,
            StatusCode::OK,
            "write-authorized GET of a quarantined manifest now serves (200) so keyed cosign \
             can resolve the subject and sign it — the manifest is metadata, not runnable \
             content; the layer blobs stay HEAD-only, so no runnable bytes leave quarantine"
        );
    }

    /// Security scope guard: the widened hold exemption is WRITE-only. A
    /// non-writer's GET of a quarantined manifest still 503s — only a
    /// definitive `Write` authorization releases the hold read, so the held
    /// manifest never leaks to a read/proxy caller (quarantine invariant #5).
    #[test]
    fn get_manifest_quarantined_non_writer_still_returns_503() {
        let status =
            quarantined_manifest_serve_status(/* head = */ false, Some("some-reader"));
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a non-writer GET of a quarantined manifest must stay 503 — the widened hold \
             read exemption is write-authorized only, never open to read/proxy callers"
        );
    }

    /// Issue #41 regression: push-then-sign resolves the pushed subject's
    /// digest via a write-authorized **HEAD by TAG** (`/manifests/<tag>`),
    /// not by digest. The hold-read exemption is reference-agnostic — the
    /// tag is resolved to a `ContentHash` *before* the hold check — so a
    /// held manifest's tag HEAD must serve 200 + `Docker-Content-Digest`
    /// identically to the by-digest probe. Every other hold-read test is
    /// digest-addressed; this closes the tag-addressed coverage gap.
    #[test]
    fn head_manifest_quarantined_by_tag_write_authorized_reports_digest_not_503() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (status, digest_header) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (_id, hash) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Quarantined,
            );
            seed_tag(&h.refs, repo_id, "library/nginx", "v1", &hash);
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let principal = principal_with_claim("ci-pusher");
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                "v1",
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await;
            let status = resp.status();
            let digest = resp
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (status, digest)
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "write-authorized HEAD by TAG on a quarantined manifest must serve 200 (issue #41)"
        );
        assert_eq!(
            digest_header.as_deref(),
            Some(format!("sha256:{hex}").as_str()),
            "the HEAD-by-tag response must carry Docker-Content-Digest so push-then-sign can \
             resolve the pushed subject's digest from its tag (issue #41)"
        );
    }

    // -- Capability-token matrix: the hold exemption keys on GRANTED
    //    write authority (ADR 0039 §10). A `/v2/auth` capability
    //    principal presents a pull-scoped cap on its subject read —
    //    standard client behavior — while its identity's grants carry
    //    Write; held-visibility follows the grants leg, the cap keeps
    //    gating the read itself.

    /// Drive `serve()` for the quarantined manifest under a
    /// User-subject grant set attached to `principal.user_id`.
    fn quarantined_manifest_cap_status(
        head: bool,
        granted: &[hort_domain::entities::rbac::Permission],
        principal: &CallerPrincipal,
    ) -> StatusCode {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Quarantined,
            );
            let ctx = user_grant_ctx(&h.ctx, h.repositories.clone(), principal.user_id, granted);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                Some(principal),
            )
            .await
            .status()
        })
    }

    /// A pull-scoped capability principal whose identity holds Write
    /// (the canonical `cosign sign` subject read, ADR 0039 §10): held
    /// manifest HEAD reports exists AND GET serves — the read-only cap
    /// does not veto held-visibility; the grants leg decides it.
    #[test]
    fn quarantined_manifest_pull_scoped_cap_with_write_grant_serves() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCA9);
        let p = pull_scoped_cap_principal(uid);
        let granted = [Permission::Read, Permission::Write];
        assert_eq!(
            quarantined_manifest_cap_status(/* head = */ true, &granted, &p),
            StatusCode::OK,
            "held-manifest HEAD by a pull-scoped cap principal with a Write grant must \
             report exists — the exemption keys on granted authority, not the cap"
        );
        assert_eq!(
            quarantined_manifest_cap_status(/* head = */ false, &granted, &p),
            StatusCode::OK,
            "held-manifest GET by a pull-scoped cap principal with a Write grant must \
             serve so keyed cosign can resolve the subject it is signing"
        );
    }

    /// Scope guard: the exemption does NOT leak to mere readers. A
    /// pull-scoped cap principal whose identity holds only Read stays
    /// 503 on both HEAD and GET of the held manifest.
    #[test]
    fn quarantined_manifest_pull_scoped_cap_read_only_grantee_stays_503() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCA10);
        let p = pull_scoped_cap_principal(uid);
        let granted = [Permission::Read];
        for head in [true, false] {
            assert_eq!(
                quarantined_manifest_cap_status(head, &granted, &p),
                StatusCode::SERVICE_UNAVAILABLE,
                "a read-only grantee (head={head}) must stay 503 — granted WRITE \
                 authority, not mere read authority, keys the hold exemption"
            );
        }
    }

    /// B1 fail-closed parity (ADR 0036): an anomalous claims-admin
    /// Pat/ServiceAccount principal with `token_cap = None` gains no
    /// held-visibility through the grants-only basis either.
    #[test]
    fn quarantined_manifest_b1_admin_claim_no_cap_stays_503() {
        use hort_domain::entities::api_token::TokenKind;
        for kind in [TokenKind::Pat, TokenKind::ServiceAccount] {
            let mut p = principal_with_claim("admin");
            p.token_kind = Some(kind);
            assert_eq!(
                quarantined_manifest_cap_status(/* head = */ false, &[], &p),
                StatusCode::SERVICE_UNAVAILABLE,
                "claims-admin {kind:?} with None cap must fail closed on held reads"
            );
        }
    }

    /// Seed a `Rejected` manifest and `GET` it, returning
    /// `(status, body)`.
    ///
    /// `axis` seeds the artifact's **stream** with an `ArtifactRejected`
    /// carrying that reason; `None` seeds an empty stream, which is the
    /// ADR 0039 D6 illegal state. The fixture entity's
    /// `rejection_reason` is never set — `MockArtifactRepository` clears
    /// it on read exactly as `hort-adapters-postgres`'s one
    /// `row -> Artifact` mapper does, so only `ArtifactUseCase`'s
    /// hydration can put it back.
    ///
    /// `ctx_for` builds the context from the harness: the three callers
    /// below are the RBAC-disabled default, a write-granted claims
    /// principal, and a write-granted pull-scoped capability principal.
    /// Each wraps its result in `with_provenance_hold_hydration` so the
    /// axis is recovered for a production reason rather than left unset
    /// for a harness one.
    fn rejected_manifest_response(
        axis: Option<RejectionReason>,
        ctx_for: impl FnOnce(&Harness) -> Arc<AppContext>,
        principal: Option<CallerPrincipal>,
    ) -> (StatusCode, Vec<u8>) {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (artifact_id, _) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::Rejected,
            );
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(artifact_id),
                axis.map(|reason| vec![persisted_artifact_rejected(artifact_id, reason, 1)])
                    .unwrap_or_default(),
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&ctx_for(&h));
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                principal.as_ref(),
            )
            .await;
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        })
    }

    /// Rewritten from the concealment pin
    /// (`rejected_manifest_pull_scoped_cap_write_grant_still_hidden_as_404`).
    ///
    /// Both halves of that pin now have to be stated, because only one of
    /// them moved. **Resolvability is unchanged**: the ADR 0039 §10
    /// hold-read exemption covers a hold pending a verdict and stops
    /// short of a verdict reached, so a
    /// write-granted pull-scoped capability principal gets no manifest
    /// body out of a `Rejected` row — no grant and no cap shape
    /// resurrects a rejected manifest. **Diagnosability is what changes**:
    /// a caller holding granted `Write` certainly passes the read gate,
    /// so the reason is owed to them exactly as to any other admitted
    /// reader (ADR 0055's 2026-10-12 clarification). Hence `403 DENIED` +
    /// axis rather than the old `404 MANIFEST_UNKNOWN`, and still not
    /// `200`.
    #[test]
    fn rejected_manifest_pull_scoped_cap_write_grant_is_403_with_the_axis_never_the_body() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCA11);
        let (status, body) = rejected_manifest_response(
            Some(RejectionReason::Curator {
                curator_id: Uuid::from_u128(0xC0FFEE),
            }),
            |h| {
                user_grant_ctx(
                    &h.ctx,
                    h.repositories.clone(),
                    uid,
                    &[Permission::Read, Permission::Write],
                )
            },
            Some(pull_scoped_cap_principal(uid)),
        );
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a Rejected manifest is never served, whatever the grants or cap shape — \
             but the caller is told why rather than told it does not exist"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "curator");
        // The curator's identity is not published: the axis says a human
        // decided, not which human.
        let text = String::from_utf8(body).unwrap();
        assert!(
            !text.contains(&Uuid::from_u128(0xC0FFEE).to_string()),
            "the curator uuid must never reach the wire: {text}"
        );
    }

    /// Rewritten from the concealment pin
    /// (`rejected_manifest_is_hidden_as_404`, which asserted the `404
    /// MANIFEST_UNKNOWN` envelope byte-identical to "no such tag").
    ///
    /// What it pins now: an anonymous caller on a repository the read
    /// gate admits — the case ADR 0055's clarification turns on, since a
    /// public repository has no grant to hold — is told `403 DENIED` with
    /// the axis and the reference. The reason reveals strictly less than
    /// the manifest itself would have.
    #[test]
    fn rejected_manifest_is_403_denied_naming_the_axis_to_an_anonymous_reader() {
        let (status, body) = rejected_manifest_response(
            Some(RejectionReason::Provenance),
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["message"], "artifact is rejected");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "provenance");
        assert!(
            parsed["errors"][0]["detail"]["subject"]
                .as_str()
                .unwrap()
                .starts_with("sha256:"),
            "the subject echoes the client's own reference: {parsed}"
        );
    }

    /// **Every** `RejectionReason` variant reaches the manifest refusal
    /// as its own `wire_kind()` token, iterated off
    /// [`RejectionReason::ALL_KIND_SAMPLES`] rather than a hand-written
    /// list, and no body carries a uuid or a CVE identifier. The uuid
    /// half is only meaningful because the corpus includes the two
    /// payload-carrying variants (`Curator`, `CurationRetroactive`): a
    /// body built from the payload rather than the discriminator would
    /// leak there and nowhere else.
    #[test]
    fn every_rejection_reason_variant_reaches_the_manifest_refusal_as_its_wire_kind() {
        assert_eq!(
            RejectionReason::ALL_KIND_SAMPLES.len(),
            7,
            "the corpus is the vocabulary; a drop to zero would make this loop vacuous"
        );
        let uuid_shaped = regex::Regex::new(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        )
        .unwrap();
        for sample in RejectionReason::ALL_KIND_SAMPLES {
            let (status, body) = rejected_manifest_response(
                Some(sample.clone()),
                |h| h.ctx.clone(),
                /* anonymous */ None,
            );
            assert_eq!(status, StatusCode::FORBIDDEN, "{sample:?}");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["errors"][0]["detail"]["axis"],
                sample.wire_kind(),
                "axis for {sample:?} must be its wire_kind()"
            );
            let text = String::from_utf8(body).unwrap();
            assert!(
                !uuid_shaped.is_match(&text),
                "refusal body for {sample:?} carries a uuid: {text}"
            );
            assert!(
                !text.contains("CVE-"),
                "refusal body for {sample:?} carries a CVE identifier: {text}"
            );
        }
    }

    /// ADR 0039 D6's illegal state on the manifest route: the projection
    /// says `Rejected` and the stream carries no `ArtifactRejected`. The
    /// caller is refused and told which reference, with no axis field and
    /// no invented `unknown` token; the operator is told at `error`
    /// level, because the status has no record behind it.
    #[test]
    fn rejected_manifest_with_no_axis_on_the_stream_is_403_with_no_axis_field() {
        let (status, body) =
            rejected_manifest_response(None, |h| h.ctx.clone(), /* anonymous */ None);
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert!(
            parsed["errors"][0]["detail"]["subject"].is_string(),
            "the subject is owed regardless: {parsed}"
        );
        assert!(
            parsed["errors"][0]["detail"].get("axis").is_none(),
            "an unrecoverable axis emits no axis field: {parsed}"
        );
    }

    /// The counterpart that makes the posture change worth anything: a
    /// manifest that genuinely is not here still answers `404
    /// MANIFEST_UNKNOWN`. Only asserting both proves the two cases are
    /// now distinguishable, which is the defect — before this they were
    /// byte-identical.
    #[test]
    fn a_genuinely_absent_manifest_still_answers_404_and_is_distinguishable() {
        let (rejected_status, _) = rejected_manifest_response(
            Some(RejectionReason::Scanner),
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        let (absent_status, absent_body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{}", "11".repeat(32)),
                &HeaderMap::new(),
                /* head = */ false,
                /* anonymous */ None,
            )
            .await;
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(absent_status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&absent_body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
        assert_ne!(
            absent_status, rejected_status,
            "a withheld manifest and an absent manifest must no longer share one answer"
        );
    }

    /// Rewritten from the concealment pin
    /// (`rejected_manifest_write_authorized_get_still_hidden_as_404`),
    /// the RBAC-enabled claims-principal mirror of the capability case
    /// above. Same two halves, and the same split: the ADR 0039 §10
    /// hold-read exemption reaches a hold pending a verdict and stops
    /// there, so a `Write` grant still buys no manifest body out of a
    /// `Rejected` row — resolvability does not move. What the write-granted caller gains
    /// is the diagnosis, owed to them because they certainly pass the
    /// read gate, which is the only predicate the reason keys on.
    #[test]
    fn rejected_manifest_write_authorized_get_is_403_with_the_axis_never_the_body() {
        let (status, body) = rejected_manifest_response(
            Some(RejectionReason::ScanPolicyRetroactive),
            |h| write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            Some(principal_with_claim("ci-pusher")),
        );
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a write-authorized GET of a Rejected manifest must still never serve it — \
             the hold-read exemption covers a hold pending a verdict and never a \
             verdict reached"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["axis"], "scan_policy_retroactive",
            "a write-granted caller is told the axis too: {parsed}"
        );
    }

    // ------- The existence probe on a reached verdict (ADR 0055) -------
    //
    // `Rejected` is the whole of this predicate's reach, and the
    // `head` bound is why it is a separate predicate rather than a
    // widened `write_authorized_hold_read`: that one has no `head` term,
    // because for a hold pending a verdict the exemption deliberately
    // serves the `GET` too, and widening it to a reached verdict would
    // serve a rejected manifest's BODY. (`ScanIndeterminate` was in this
    // set until the 2026-11-11 amendment re-sorted it as a hold; it now
    // answers through the hold-read exemption itself, `GET` included,
    // and its arms live in the `ScanIndeterminate` section below.) So
    // the matrix below asserts both halves on every arm — the probe
    // answers `200`, and the `GET` beside it does not.

    /// The manifest every arm in this section seeds — the same
    /// constituent-free body the `Quarantined` helpers use, so the
    /// `200`s here are about step 4's gate and not about ADR 0062's
    /// closure walk.
    const TERMINAL_MANIFEST_BODY: &[u8] = br#"{"schemaVersion":2}"#;

    fn terminal_manifest_hex() -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(TERMINAL_MANIFEST_BODY))
    }

    /// Drive `serve()` for a digest-referenced manifest seeded in
    /// `status`, returning the whole response.
    ///
    /// `axis` seeds the artifact's **stream** with an `ArtifactRejected`
    /// carrying that reason; `None` seeds an empty stream — ADR 0039 D6's
    /// illegal state. The fixture entity's `rejection_reason` is never
    /// set, so only `ArtifactUseCase`'s hydration can recover it, which
    /// is what the wrapper below is for. The repo is public (anonymous
    /// Read is free) so the `Write` grant is the sole discriminator the
    /// state gate sees.
    fn terminal_manifest_response(
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
        head: bool,
        actor_claim: Option<&str>,
    ) -> Response {
        let hex = terminal_manifest_hex();
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (artifact_id, _) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                TERMINAL_MANIFEST_BODY,
                None,
                status,
            );
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(artifact_id),
                axis.map(|reason| vec![persisted_artifact_rejected(artifact_id, reason, 1)])
                    .unwrap_or_default(),
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(
                &write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            );
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
        })
    }

    /// Common assertions for a probe that reports existence: `200`, the
    /// normal manifest header set, and an empty body.
    ///
    /// The empty body is the load-bearing half. `HEAD`-before-`GET`
    /// parity means this answer is header-identical to the `200` a
    /// servable manifest returns, so only the body distinguishes
    /// "reports existence" from "served a rejected manifest".
    async fn assert_manifest_probe_reports_exists(resp: Response) {
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_LENGTH)
                .expect("the probe advertises the size")
                .to_str()
                .unwrap(),
            TERMINAL_MANIFEST_BODY.len().to_string(),
        );
        assert_eq!(
            resp.headers()
                .get("docker-content-digest")
                .expect("the probe echoes the canonical digest")
                .to_str()
                .unwrap(),
            format!("sha256:{}", terminal_manifest_hex()),
        );
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        assert!(
            body.is_empty(),
            "the probe reports existence and never the manifest"
        );
    }

    /// Split a refusal into `(status, parsed body)`.
    async fn manifest_refusal_parts(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// A pusher's pre-flight `HEAD /v2/<name>/manifests/<reference>`
    /// reports that the manifest exists, so the client can skip an upload
    /// it does not need instead of reading a `403` as a hard failure.
    #[test]
    fn head_manifest_rejected_by_write_authorized_caller_reports_exists() {
        let resp = terminal_manifest_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("ci-pusher"),
        );
        run(assert_manifest_probe_reports_exists(resp));
    }

    /// The bound that makes the separate predicate necessary: the `GET`
    /// on the same reference, by the same caller, still refuses with the
    /// axis and never the body. `rejected_manifest_write_authorized_get_is_403_with_the_axis_never_the_body`
    /// pins the same thing through the RBAC claims helper; this one pins
    /// it on the fixture the probe arms share, so a future widening of
    /// the `head` term is caught here as well.
    #[test]
    fn get_manifest_rejected_by_write_authorized_caller_stays_403_with_the_axis() {
        let resp = terminal_manifest_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ false,
            Some("ci-pusher"),
        );
        let (status, parsed) = run(manifest_refusal_parts(resp));
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "only the existence probe is released; the manifest body stays withheld"
        );
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// Fail closed. A caller whose claim carries no `Write` grant gets
    /// the unchanged refusal on the probe itself.
    #[test]
    fn head_manifest_rejected_without_the_write_grant_stays_403_with_the_axis() {
        let resp = terminal_manifest_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("some-reader"),
        );
        let (status, parsed) = run(manifest_refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// Same, anonymous — the probe leaks a rejected manifest's existence
    /// to no caller without the grant.
    #[test]
    fn head_manifest_rejected_anonymous_stays_403_with_the_axis() {
        let resp = terminal_manifest_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            /* anonymous */ None,
        );
        let (status, parsed) = run(manifest_refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// The gate that fires before any of this: a caller the repository
    /// read gate does not admit never reaches the arm. Now that the arm
    /// can answer `200`, that ordering is what keeps the probe from
    /// disclosing a private repository's contents — the answer stays the
    /// `NAME_UNKNOWN` 404 of ADR 0021 / 0045, neither the probe's `200`
    /// nor the axis-naming `403`.
    #[test]
    fn head_manifest_rejected_in_a_repo_the_read_gate_refuses_is_name_unknown() {
        let hex = terminal_manifest_hex();
        let (status, parsed) = run(async {
            let h = harness();
            let mut repo = oci_repo("private-repo");
            repo.is_public = false;
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                TERMINAL_MANIFEST_BODY,
                None,
                QuarantineStatus::Rejected,
            );
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let principal = crate::test_authz::grantless_principal();
            let resp = serve(
                ctx,
                "private-repo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await;
            manifest_refusal_parts(resp).await
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(parsed["errors"][0]["code"], "NAME_UNKNOWN");
    }

    /// **Counter-assertion.** The exemption keys on `QuarantineStatus`
    /// and not on the presence of a rejection axis — a `Rejected` row
    /// with no `ArtifactRejected` behind it is ADR 0039 D6's illegal
    /// state, exists in the field, and is the population this exemption
    /// has to reach. The axis assertion on the `GET` half is what keeps
    /// the loop non-vacuous: it proves the two iterations seed different
    /// streams.
    #[test]
    fn the_manifest_probe_keys_on_the_status_not_on_a_recoverable_axis() {
        for axis in [Some(RejectionReason::Scanner), None] {
            let probe = terminal_manifest_response(
                QuarantineStatus::Rejected,
                axis.clone(),
                /* head = */ true,
                Some("ci-pusher"),
            );
            run(assert_manifest_probe_reports_exists(probe));

            let refused = terminal_manifest_response(
                QuarantineStatus::Rejected,
                axis.clone(),
                /* head = */ false,
                Some("ci-pusher"),
            );
            let (status, parsed) = run(manifest_refusal_parts(refused));
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "the manifest body stays withheld whether or not the axis is recoverable"
            );
            assert_eq!(
                parsed["errors"][0]["detail"].get("axis").is_some(),
                axis.is_some(),
                "the refusal's axis must vary with the seeded stream, or this loop \
                 proves nothing: {parsed}"
            );
        }
    }

    // ---------------- Constituent deliverability (ADR 0062) ----------------
    //
    // A manifest is deliverable only while every artifact in its closure
    // is. The arms below are the per-constituent mirror of the
    // per-manifest matrix above: a terminal constituent answers in the
    // envelope that constituent's own state would answer in, a hold and
    // an absence change nothing, and `GET` and `HEAD` agree on every one
    // of them — which is asserted rather than assumed, because the two
    // resolve the closure through the same walk and a divergence there
    // would make `HEAD`-before-`GET` clients see a manifest `GET` then
    // refuses.

    /// Fixed constituent digests. Distinct leading nibbles so a failure
    /// message says which constituent the refusal named without
    /// decoding anything.
    const CONFIG_HEX: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
    const LAYER_HEX: &str = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a";

    /// The parts of a served response these arms assert on. Kept as raw
    /// bytes rather than parsed JSON because a `HEAD` body is empty by
    /// construction and a `200` body is the manifest itself.
    struct Served {
        status: StatusCode,
        retry_after: Option<String>,
        body: Vec<u8>,
    }

    impl Served {
        fn json(&self) -> serde_json::Value {
            serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
        }
    }

    fn image_manifest_body(config_hex: &str, layer_hexes: &[&str]) -> Vec<u8> {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": DEFAULT_MEDIA_TYPE,
            "config": { "digest": format!("sha256:{config_hex}"), "size": 2 },
            "layers": layer_hexes
                .iter()
                .map(|h| serde_json::json!({ "digest": format!("sha256:{h}"), "size": 2 }))
                .collect::<Vec<_>>(),
        })
        .to_string()
        .into_bytes()
    }

    fn image_index_body(child_hexes: &[&str]) -> Vec<u8> {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": child_hexes
                .iter()
                .map(|h| serde_json::json!({ "digest": format!("sha256:{h}"), "size": 2 }))
                .collect::<Vec<_>>(),
        })
        .to_string()
        .into_bytes()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    /// Seed a `Released` manifest carrying `manifest_body`, run `seed`
    /// for whatever constituents the arm needs, then serve the manifest
    /// once as `GET` and once as `HEAD` and return both.
    ///
    /// Both methods run against the SAME seeded harness, which is what
    /// makes their agreement an assertion about the handler rather than
    /// about two independently-built fixtures.
    fn serve_both_methods(
        manifest_body: Vec<u8>,
        seed: impl FnOnce(&Harness, Uuid),
        ctx_for: impl FnOnce(&Harness) -> Arc<AppContext>,
        principal: Option<CallerPrincipal>,
    ) -> (Served, Served) {
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let hex = sha256_hex(&manifest_body);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &manifest_body,
                None,
                QuarantineStatus::Released,
            );
            seed(&h, repo_id);
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&ctx_for(&h));
            let mut out = Vec::new();
            for head in [false, true] {
                let resp = serve(
                    ctx.clone(),
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    head,
                    principal.as_ref(),
                )
                .await;
                let status = resp.status();
                let retry_after = resp
                    .headers()
                    .get("Retry-After")
                    .map(|v| v.to_str().unwrap().to_string());
                let body = to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                out.push(Served {
                    status,
                    retry_after,
                    body,
                });
            }
            let head = out.pop().expect("the HEAD response");
            let get = out.pop().expect("the GET response");
            (get, head)
        })
    }

    /// Give `hex` a catalog row in `repo` carrying `status`, and
    /// optionally an `ArtifactRejected` on its stream so the axis is
    /// recoverable the way production recovers it.
    ///
    /// Deliberately seeds **no** CAS content: a blob's bytes are never
    /// read by the closure walk, so a fixture that stored them would
    /// hide a dependency on them.
    fn seed_constituent(
        h: &Harness,
        repo_id: Uuid,
        hex: &str,
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) {
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = oci_blob_path(SERVED_NAME, &hash);
        a.sha256_checksum = hash;
        a.quarantine_status = status;
        if matches!(status, QuarantineStatus::Quarantined) {
            a.quarantine_window_start = Some(Utc::now());
        }
        let id = a.id;
        h.artifacts.insert(a);
        if let Some(reason) = axis {
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(id),
                vec![persisted_artifact_rejected(id, reason, 1)],
            );
        }
    }

    /// Every arm asserts this: the two methods agree on the status, on
    /// the `Retry-After` header, and — when the manifest is refused — on
    /// the refusal body byte for byte.
    ///
    /// The `200` arm is the one asymmetry, and it is the handler's own:
    /// `HEAD` short-circuits the stream while keeping the header set
    /// identical. A refusal built by an `OciError` carries its body on
    /// both methods here because `serve` is called directly; the HTTP
    /// layer above strips a `HEAD` body, so asserting equality is the
    /// strictest statement this level can make.
    fn assert_get_and_head_agree(get: &Served, head: &Served, label: &str) {
        assert_eq!(
            get.status, head.status,
            "GET and HEAD must agree on the status for {label}"
        );
        assert_eq!(
            get.retry_after, head.retry_after,
            "GET and HEAD must agree on Retry-After for {label}"
        );
        if get.status == StatusCode::OK {
            assert!(
                head.body.is_empty(),
                "a served manifest's HEAD carries headers only, for {label}"
            );
        } else {
            assert_eq!(
                get.body, head.body,
                "a refusal must be the same answer on GET and HEAD for {label}"
            );
        }
    }

    /// A terminally rejected **layer** withholds the manifest, and the
    /// refusal names the layer and the axis it was condemned on.
    ///
    /// The digest is the point. It is what identified the cause in the
    /// incident behind this rule — identical across repeated pulls of
    /// one manifest, different across manifests — and a concealed answer
    /// would delete that signal for everyone who cannot read hort's
    /// logs. Note the subject is the **layer's** digest, not the
    /// requested reference: that is how a client tells "this manifest is
    /// rejected" apart from "something it needs is".
    #[test]
    fn a_rejected_layer_withholds_the_manifest_and_names_it_with_its_axis() {
        let (get, head) = serve_both_methods(
            image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(
                    h,
                    repo,
                    LAYER_HEX,
                    QuarantineStatus::Rejected,
                    Some(RejectionReason::Scanner),
                );
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a rejected layer");
        assert_eq!(get.status, StatusCode::FORBIDDEN);
        let parsed = get.json();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{LAYER_HEX}"),
            "the refusal names the offending constituent, not the reference: {parsed}"
        );
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    // -- The verdict over the document's OWN bytes -------------------------

    /// Step 4b asks about everything a manifest *binds*; its own hash is
    /// not in its own closure. OCI rows are name-scoped, so a manifest
    /// `Released` under one name and `Rejected` under another is two rows
    /// over one digest — and whichever name had not been judged went on
    /// advertising it.
    ///
    /// Asserted on `GET` **and** `HEAD`: the `GET` is refused by the
    /// download gate (one fold in the application layer, for every
    /// format) and shaped by `crate::download_refusal`; the `HEAD`
    /// reaches no download, so the handler asks the same question itself.
    /// A `HEAD` answering `200` beside that `GET` is exactly the
    /// advertise-what-you-will-not-serve contradiction ADR 0062 removes.
    #[test]
    fn a_manifest_rejected_under_another_name_is_withheld_on_both_methods() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let (get, head) = serve_both_methods(
            body,
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Released, None);
                seed_sibling_name_over_the_same_manifest(h, repo, &hex, QuarantineStatus::Rejected);
            },
            // RBAC-enabled with the Write grant on a claim this
            // (anonymous) caller does not carry, so neither
            // write-authorized exemption is in force.
            |h| write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a manifest rejected under another name");
        assert_eq!(get.status, StatusCode::FORBIDDEN);
        let parsed = get.json();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{hex}"),
            "the refusal names the content the verdict is about: {parsed}"
        );
    }

    /// An abstention under another name cannot displace a released
    /// document's own verdict.
    #[test]
    fn a_manifest_released_under_one_name_survives_an_indeterminate_sibling() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let (get, head) = serve_both_methods(
            body,
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Released, None);
                seed_sibling_name_over_the_same_manifest(
                    h,
                    repo,
                    &hex,
                    QuarantineStatus::ScanIndeterminate,
                );
            },
            |h| write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            None,
        );
        assert_get_and_head_agree(
            &get,
            &head,
            "a manifest left indeterminate under another name",
        );
        assert_eq!(get.status, StatusCode::OK);
        assert_eq!(get.retry_after, None);
    }

    /// The positive control: a servable second name leaves the manifest
    /// served on both methods, so a fold that refused everything would
    /// fail here.
    #[test]
    fn a_servable_second_name_leaves_the_manifest_served() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let (get, head) = serve_both_methods(
            body,
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Released, None);
                seed_sibling_name_over_the_same_manifest(h, repo, &hex, QuarantineStatus::Released);
            },
            |h| write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            None,
        );
        assert_eq!(get.status, StatusCode::OK);
        assert_eq!(head.status, StatusCode::OK);
    }

    /// Give the manifest's own bytes a second live row in `repo` under
    /// another name, carrying `status`. Nothing resolves it — the asked
    /// row is still the one the handler loads — so what the arms above
    /// assert is that row's verdict reaching this read.
    fn seed_sibling_name_over_the_same_manifest(
        h: &Harness,
        repo: Uuid,
        hex: &str,
        status: QuarantineStatus,
    ) {
        let mut sibling = sample_artifact(status);
        sibling.repository_id = repo;
        sibling.path = format!("other/manifests/sha256:{hex}");
        sibling.sha256_checksum = hex.parse().unwrap();
        h.artifacts.insert(sibling);
    }

    /// The **config** blob, which is the shape the production population
    /// has: one rejected `{}` config row shared by a whole repository's
    /// signature inventory, with the payload layers innocent.
    #[test]
    fn a_rejected_config_blob_withholds_the_manifest_and_names_the_config() {
        let (get, head) = serve_both_methods(
            image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            |h, repo| {
                seed_constituent(
                    h,
                    repo,
                    CONFIG_HEX,
                    QuarantineStatus::Rejected,
                    Some(RejectionReason::Curator {
                        curator_id: Uuid::from_u128(0xC0FFEE),
                    }),
                );
                seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Released, None);
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a rejected config blob");
        assert_eq!(get.status, StatusCode::FORBIDDEN);
        let parsed = get.json();
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{CONFIG_HEX}")
        );
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "curator");
        // The curator's identity stays off the wire, exactly as on the
        // manifest's own refusal: the axis says a human decided, not
        // which human.
        let text = String::from_utf8(get.body).unwrap();
        assert!(
            !text.contains(&Uuid::from_u128(0xC0FFEE).to_string()),
            "the curator uuid must never reach the wire: {text}"
        );
    }

    /// A `ScanIndeterminate` constituent is terminal too, and answers in
    /// that state's own envelope: `503` with **no** `Retry-After`,
    /// because the hold has no self-resolving deadline — its exit is an
    /// admin action or a successful rescan, not elapsed time.
    #[test]
    fn a_scan_indeterminate_layer_withholds_the_manifest_with_no_retry_after() {
        let (get, head) = serve_both_methods(
            image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(
                    h,
                    repo,
                    LAYER_HEX,
                    QuarantineStatus::ScanIndeterminate,
                    None,
                );
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a scan-indeterminate layer");
        assert_eq!(get.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            get.retry_after, None,
            "a terminal hold has no self-resolving deadline to advertise"
        );
        let parsed = get.json();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert_eq!(
            parsed["errors"][0]["message"],
            "artifact scan result is indeterminate"
        );
    }

    /// A **held** constituent changes nothing: "not yet" is not "never",
    /// the client's own blob fetch already answers it with the deadline,
    /// and propagating it here would change the answer for every fresh
    /// push — a manifest PUT lands seconds after its blobs are
    /// quarantined on ingest.
    #[test]
    fn a_quarantined_layer_leaves_the_manifest_served() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let expected = body.clone();
        let (get, head) = serve_both_methods(
            body,
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Quarantined, None);
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a quarantined layer");
        assert_eq!(get.status, StatusCode::OK);
        assert_eq!(get.body, expected, "the manifest body is served unchanged");
    }

    /// **The arm that must never break.** A pull-through manifest whose
    /// constituents are not ingested still answers `200`: those
    /// references are registered by digest with no existence check,
    /// deliberately, and the client's own blob `GET` is what pulls them
    /// through. Treating absence as a hold inverts every cold
    /// pull-through in the registry.
    #[test]
    fn constituents_that_are_not_ingested_leave_the_manifest_served() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let expected = body.clone();
        let (get, head) = serve_both_methods(
            body,
            // No catalog rows and no CAS objects for either constituent.
            |_h, _repo| {},
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "constituents that are not ingested");
        assert_eq!(
            get.status,
            StatusCode::OK,
            "a cold pull-through manifest must still resolve"
        );
        assert_eq!(get.body, expected);
    }

    /// Transitivity. An index whose child is itself fine but whose
    /// child's **layer** is terminal must not answer `200` and then fail
    /// one level down — that is the same contradiction the rule exists to
    /// close, one level up.
    #[test]
    fn an_index_is_withheld_for_a_terminal_layer_of_one_of_its_children() {
        let child_body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let child_hex = sha256_hex(&child_body);
        let index_body = image_index_body(&[&child_hex]);
        let (get, head) = serve_both_methods(
            index_body,
            move |h, repo| {
                // The child is a manifest in its own right: a catalog row
                // AND the CAS bytes the walk reads its constituents from.
                let child_hash: ContentHash = child_hex.parse().unwrap();
                seed_constituent(h, repo, &child_hex, QuarantineStatus::Released, None);
                h.storage.insert_content(child_hash, child_body.clone());
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(
                    h,
                    repo,
                    LAYER_HEX,
                    QuarantineStatus::Rejected,
                    Some(RejectionReason::Provenance),
                );
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "an index over a child with a rejected layer");
        assert_eq!(get.status, StatusCode::FORBIDDEN);
        let parsed = get.json();
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{LAYER_HEX}"),
            "the refusal names the layer two hops down: {parsed}"
        );
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "provenance");
    }

    /// An index whose children have not arrived yet — the cold
    /// multi-arch pull — still resolves. The walk asks for each child's
    /// bytes, gets absence, and absence is not a hold.
    #[test]
    fn an_index_whose_children_are_not_ingested_is_still_served() {
        let child_hex = sha256_hex(b"a child that was never pulled");
        let body = image_index_body(&[&child_hex]);
        let expected = body.clone();
        let (get, head) = serve_both_methods(
            body,
            |_h, _repo| {},
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "an index whose children are not ingested");
        assert_eq!(get.status, StatusCode::OK);
        assert_eq!(get.body, expected);
    }

    /// A write-granted principal gets the same answer as everyone else.
    /// ADR 0039 §10 / ADR 0055 let such a caller read a **held** manifest
    /// so a subject can be signed; this unit does not extend that, and
    /// the reason is not procedural: a terminal constituent will not
    /// become deliverable by the pusher completing their workflow, so
    /// there is no push-then-sign payoff to protect.
    #[test]
    fn a_write_granted_principal_gets_the_same_refusal() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCA11);
        let (get, head) = serve_both_methods(
            image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            |h, repo| {
                seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(
                    h,
                    repo,
                    LAYER_HEX,
                    QuarantineStatus::Rejected,
                    Some(RejectionReason::Scanner),
                );
            },
            |h| {
                user_grant_ctx(
                    &h.ctx,
                    h.repositories.clone(),
                    uid,
                    &[Permission::Read, Permission::Write],
                )
            },
            Some(pull_scoped_cap_principal(uid)),
        );
        assert_get_and_head_agree(&get, &head, "a write-granted principal");
        assert_eq!(
            get.status,
            StatusCode::FORBIDDEN,
            "no grant resurrects a manifest whose constituent is terminally held"
        );
        assert!(
            get.body != image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            "the manifest body must never be served"
        );
    }

    /// A resolution that cannot be answered refuses. Not knowing what a
    /// document binds is not the same as knowing it is safe (ADR 0007),
    /// and the alternative — serving on an unanswered question — is the
    /// posture this rule replaced.
    #[test]
    fn a_deliverability_resolution_failure_refuses_rather_than_serves() {
        let (get, head) = serve_both_methods(
            image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
            |h, _repo| {
                // Two failures armed: the GET and the HEAD each consume
                // one, so both methods meet the same broken catalog.
                for _ in 0..2 {
                    h.constituent_status
                        .fail_next(DomainError::Invariant("catalog unavailable".into()));
                }
            },
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_get_and_head_agree(&get, &head, "a failed resolution");
        assert_eq!(get.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(get.json()["errors"][0]["code"], "INTERNAL");
    }

    /// The mandatory server-side line, asserted here because ADR 0062
    /// accepts an opaque answer to the *client*: the operator's only way
    /// to tell a withheld manifest from a broken registry is this line,
    /// so it carries all three facts — which manifest, which
    /// constituent, which verdict.
    ///
    /// Captured by `target` from the resolution's own module, which is
    /// what makes this an assertion about the resolution rather than
    /// about a line the handler could re-type beside it.
    #[test]
    fn the_refusal_logs_the_manifest_the_constituent_and_the_verdict() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let manifest_hex = sha256_hex(&body);
        let (_, events) = capture_tracing(|| {
            serve_both_methods(
                body,
                |h, repo| {
                    seed_constituent(
                        h,
                        repo,
                        LAYER_HEX,
                        QuarantineStatus::Rejected,
                        Some(RejectionReason::Scanner),
                    );
                },
                |h| h.ctx.clone(),
                /* anonymous */ None,
            )
        });
        let lines = crate::test_tracing::events_at(
            &events,
            tracing::Level::WARN,
            "hort_app::use_cases::manifest_deliverability",
        );
        // One per method: the GET and the HEAD each refuse, and each
        // refusal is diagnosable on its own.
        assert_eq!(
            lines.len(),
            2,
            "expected one refusal line per served method, got: {lines:?}"
        );
        for line in lines {
            assert!(
                line.fields.contains(&manifest_hex)
                    && line.fields.contains(LAYER_HEX)
                    && line.fields.contains("rejected"),
                "the refusal line must name the manifest, the constituent and the verdict: \
                 {line:?}"
            );
        }
    }

    /// The converse, and the reason the line above means anything: a
    /// deliverable manifest is not an incident and logs no refusal, so
    /// the assertion cannot be satisfied by logging unconditionally.
    #[test]
    fn a_deliverable_manifest_logs_no_refusal() {
        let (_, events) = capture_tracing(|| {
            serve_both_methods(
                image_manifest_body(CONFIG_HEX, &[LAYER_HEX]),
                |h, repo| {
                    seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                    seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Quarantined, None);
                },
                |h| h.ctx.clone(),
                /* anonymous */ None,
            )
        });
        assert!(
            crate::test_tracing::events_at(
                &events,
                tracing::Level::WARN,
                "hort_app::use_cases::manifest_deliverability",
            )
            .is_empty(),
            "a deliverable manifest must log no refusal: {events:?}"
        );
    }

    /// The manifest's own gate still runs first and still owns its own
    /// arm: a `Rejected` manifest answers about **itself** (the subject
    /// is the requested reference), not about a constituent, so the two
    /// gates cannot be confused in a bug report.
    #[test]
    fn the_manifests_own_rejection_still_answers_about_itself() {
        let (status, body) = rejected_manifest_response(
            Some(RejectionReason::Scanner),
            |h| h.ctx.clone(),
            /* anonymous */ None,
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            parsed["errors"][0]["detail"]["subject"]
                .as_str()
                .unwrap()
                .starts_with("sha256:"),
            "the subject is the client's own reference: {parsed}"
        );
    }

    /// The write-authorized existence probe reaches step 4's own-status
    /// gate and stops there: it does not carry into this one. So a
    /// write-granted `HEAD` of a `Rejected` manifest that binds a
    /// terminal constituent is still refused, naming the constituent.
    ///
    /// That is the deliberate limit of the probe exemption rather than an
    /// oversight. ADR 0062 asks a different question — "will everything
    /// this document binds be served?" — which a pusher completing their
    /// workflow does not change, and the refusal keeps naming the
    /// constituent digest that identifies the cause. It is also why a
    /// signature manifest over an already-rejected descriptor stays
    /// unreadable after this change: the probe lets the push complete,
    /// and what the push stored is still withheld on the read path.
    #[test]
    fn the_existence_probe_does_not_reach_constituent_deliverability() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let (status, parsed) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &body,
                None,
                QuarantineStatus::Rejected,
            );
            seed_constituent(&h, repo_id, CONFIG_HEX, QuarantineStatus::Released, None);
            seed_constituent(
                &h,
                repo_id,
                LAYER_HEX,
                QuarantineStatus::Rejected,
                Some(RejectionReason::Scanner),
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(
                &write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher"),
            );
            let principal = principal_with_claim("ci-pusher");
            let resp = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await;
            manifest_refusal_parts(resp).await
        });
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the probe clears the manifest's own status, not its closure"
        );
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{LAYER_HEX}"),
            "the refusal names the terminal constituent, not the requested reference: \
             {parsed}"
        );
    }

    // ---------------- ScanIndeterminate ----------------
    //
    // ScanIndeterminate carries the hold-read exemption, on the same
    // terms as Quarantined (ADR 0055's 2026-11-11 amendment): it is a
    // hold *pending* a verdict, because
    // `QuarantineEvent::SupersedeAbsentVerdict` admits it and reaches
    // `Quarantined`. So a write-granted caller resolves the manifest by
    // HEAD and by GET, and every caller without that grant — anonymous,
    // pull-scoped — still gets a 503 carrying NO Retry-After (this hold
    // advertises no deadline: its exit is an arriving verdict or an
    // operator, never elapsed time). The state × {GET, HEAD} ×
    // {anonymous, pull-scoped, write-granted} matrix below pins that
    // shape, and the asymmetry test at the end of the section pins the
    // other half of the rule: the document resolves, the bytes do not.

    /// Common assertions for every `ScanIndeterminate` response in this
    /// section: 503, `UNAVAILABLE` code, the scan-indeterminate detail
    /// message, and — the property that most distinguishes this state
    /// from `Quarantined` — NO `Retry-After` header.
    async fn assert_scan_indeterminate_response(resp: Response) {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().get("retry-after").is_none(),
            "ScanIndeterminate must never carry Retry-After"
        );
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert_eq!(
            parsed["errors"][0]["message"],
            "artifact scan result is indeterminate"
        );
    }

    /// Drive `serve()` for a digest-referenced `ScanIndeterminate`
    /// manifest in a public OCI repo. Mirrors
    /// `quarantined_manifest_serve_status` exactly (same harness, same
    /// write-grant wiring) so the two states are directly comparable —
    /// the only variable across this section's tests is `head` +
    /// `actor`.
    fn scan_indeterminate_manifest_response(
        head: bool,
        actor: Option<&CallerPrincipal>,
    ) -> Response {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::ScanIndeterminate,
            );
            // `ci-pusher` Write grant wired the same as the Quarantined
            // suite: the write-granted caller's HEAD and GET are both
            // exempted here, exactly as they are there.
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                actor,
            )
            .await
        })
    }

    #[test]
    fn scan_indeterminate_manifest_get_anonymous_returns_503() {
        let resp = scan_indeterminate_manifest_response(/* head = */ false, None);
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_manifest_head_anonymous_returns_503() {
        // HEAD/GET parity — HEAD must not short-circuit to 200.
        let resp = scan_indeterminate_manifest_response(/* head = */ true, None);
        run(assert_scan_indeterminate_response(resp));
    }

    /// The hold-read exemption's payoff for this state: a publisher
    /// whose own upload is held for want of a verdict can resolve the
    /// manifest it just pushed, and therefore sign it — keyed signing
    /// resolves the subject by `GET` before it can attach anything.
    /// Before the 2026-11-11 amendment this answered `503`, so the same
    /// publisher could sign an artifact held by the timed quarantine and
    /// not one held for want of a verdict.
    ///
    /// The body is asserted, not just the status: `HEAD`-before-`GET`
    /// parity makes the header set identical to the probe's `200`, so
    /// only the bytes distinguish "served the manifest" from "reported
    /// that it exists".
    #[test]
    fn scan_indeterminate_manifest_get_write_granted_serves_the_body() {
        let principal = principal_with_claim("ci-pusher");
        let resp = scan_indeterminate_manifest_response(/* head = */ false, Some(&principal));
        assert_eq!(resp.status(), StatusCode::OK);
        let body = run(to_bytes(resp.into_body(), 4 * 1024)).unwrap().to_vec();
        assert_eq!(
            body, br#"{"schemaVersion":2}"#,
            "the hold-read serves the manifest itself, not an empty probe answer"
        );
    }

    #[test]
    fn scan_indeterminate_manifest_head_write_granted_reports_exists() {
        // The same exemption, through its `HEAD` half — which the
        // exemption has no `head` term to distinguish, so this and the
        // `GET` above differ only in step 6's short-circuit.
        // Status-only, because the header set and the empty body are
        // pinned by
        // `head_manifest_scan_indeterminate_by_write_authorized_caller_reports_exists`.
        let principal = principal_with_claim("ci-pusher");
        let resp = scan_indeterminate_manifest_response(/* head = */ true, Some(&principal));
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The `HEAD` answer's whole shape, on the fixture the `Rejected`
    /// arms share: `200`, the normal manifest header set, and an empty
    /// body. Reached through the hold-read exemption rather than the
    /// `head`-bound probe since the 2026-11-11 amendment, which is why
    /// the `GET` beside it serves the manifest instead of refusing —
    /// but the `HEAD` answer itself is unchanged, and asserting it on
    /// the shared fixture is what keeps this state's header set from
    /// drifting away from `Rejected`'s.
    #[test]
    fn head_manifest_scan_indeterminate_by_write_authorized_caller_reports_exists() {
        let resp = terminal_manifest_response(
            QuarantineStatus::ScanIndeterminate,
            /* no axis: this state has none */ None,
            /* head = */ true,
            Some("ci-pusher"),
        );
        run(assert_manifest_probe_reports_exists(resp));
    }

    #[test]
    fn scan_indeterminate_manifest_pull_scoped_cap_read_only_returns_503() {
        use hort_domain::entities::rbac::Permission;
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let uid = Uuid::from_u128(0xC5CA1);
        let resp = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::ScanIndeterminate,
            );
            let ctx = user_grant_ctx(&h.ctx, h.repositories.clone(), uid, &[Permission::Read]);
            let principal = pull_scoped_cap_principal(uid);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                Some(&principal),
            )
            .await
        });
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_manifest_pull_scoped_cap_with_write_grant_reports_exists() {
        // The cap-token shape that exempts a Quarantined manifest
        // (`quarantined_manifest_pull_scoped_cap_with_write_grant_serves`)
        // exempts this hold too: the exemption keys on the grants leg,
        // and a read-only cap does not veto it. This is the shape a real
        // OCI client presents — a subject read is scoped `pull` — so a
        // cap-intersected resolve would make the exemption unreachable
        // for exactly the caller it exists for.
        use hort_domain::entities::rbac::Permission;
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let uid = Uuid::from_u128(0xC5CA2);
        let resp = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::ScanIndeterminate,
            );
            let ctx = user_grant_ctx(
                &h.ctx,
                h.repositories.clone(),
                uid,
                &[Permission::Read, Permission::Write],
            );
            let principal = pull_scoped_cap_principal(uid);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await
        });
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// **The rule's second sentence, asserted where the first one just
    /// moved.** ADR 0055: "A principal that may write to a repository
    /// may resolve held *metadata* there. Held *bytes* never leave
    /// quarantine, for anyone." Admitting `ScanIndeterminate` to the
    /// hold-read widens the first sentence by one status and the second
    /// by none, and nothing in either route's own tests states that
    /// asymmetry — each side only ever asserts about itself.
    ///
    /// So: one harness, one repository, one write-granted caller, one
    /// status, and the two routes side by side. The manifest `GET`
    /// serves its body; the layer blob's `GET` is `503`, which is what
    /// keeps the image unpullable and unrunnable while the hold stands.
    /// A change that widened `blobs.rs` to match the manifest route
    /// would leave every test in both files green and fail here.
    #[test]
    fn scan_indeterminate_serves_the_manifest_to_a_writer_and_never_the_blob() {
        let manifest_body = br#"{"schemaVersion":2}"#.to_vec();
        let manifest_hex = sha256_hex(&manifest_body);
        let layer_body = b"held layer bytes".to_vec();
        let layer_hex = sha256_hex(&layer_body);

        let (manifest_status, manifest_bytes, blob_status) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &manifest_hex,
                &manifest_body,
                None,
                QuarantineStatus::ScanIndeterminate,
            );
            // The layer, seeded the way `blobs.rs` addresses one: a
            // separate artifact row at `blobs/<name>/sha256:<hex>`, held in
            // the same state as the manifest that names it.
            let layer_hash: ContentHash = layer_hex.parse().unwrap();
            let mut layer = sample_artifact(QuarantineStatus::None);
            layer.repository_id = repo_id;
            layer.path = oci_blob_path(SERVED_NAME, &layer_hash);
            layer.sha256_checksum = layer_hash.clone();
            layer.size_bytes = layer_body.len() as i64;
            layer.quarantine_status = QuarantineStatus::ScanIndeterminate;
            h.artifacts.insert(layer);
            h.storage.insert_content(layer_hash, layer_body.clone());

            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let principal = principal_with_claim("ci-pusher");

            let manifest_resp = serve(
                ctx.clone(),
                "myrepo",
                "library/nginx",
                &format!("sha256:{manifest_hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                Some(&principal),
            )
            .await;
            let manifest_status = manifest_resp.status();
            let manifest_bytes = to_bytes(manifest_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            let blob_status = crate::blobs::serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{layer_hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                Some(&principal),
            )
            .await
            .status();

            (manifest_status, manifest_bytes, blob_status)
        });

        assert_eq!(
            manifest_status,
            StatusCode::OK,
            "the resolution document resolves for a principal that may write here"
        );
        assert_eq!(manifest_bytes, manifest_body, "and it is the manifest");
        assert_eq!(
            blob_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "held bytes never leave quarantine, for anyone — the same caller, the same \
             repository and the same status, and the layer is still withheld"
        );
    }

    // ---------------- Default media type fallback ----------------

    #[test]
    fn missing_metadata_row_falls_back_to_default_media_type() {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (status, headers) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Note: media_type = None → no metadata row seeded.
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                None,
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            (status, headers)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            DEFAULT_MEDIA_TYPE,
        );
    }

    // -- Subtype wildcard ------------------------------------------------

    #[test]
    fn accept_application_wildcard_matches_manifest_media_type() {
        // `Accept: application/*` is a legitimate RFC 9110 §12.5.1
        // media-range. Rejecting it while accepting `*/*` would be
        // internally inconsistent.
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, "application/*".parse().unwrap());
        assert!(accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn accept_image_wildcard_does_not_match_application_type() {
        // `image/*` has the wrong type half for an
        // `application/...` manifest.
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, "image/*".parse().unwrap());
        assert!(!accept_matches(&headers, DEFAULT_MEDIA_TYPE));
    }

    #[test]
    fn get_manifest_with_application_wildcard_accept_serves_200() {
        // End-to-end parity with the accept_matches tests: a GET with
        // `Accept: application/*` against an
        // `application/vnd.oci.image.manifest.v1+json` manifest gets
        // the manifest served, not a 406.
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let (status, content_type) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, "application/*")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            (status, content_type)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some(media));
    }

    /// Repo-level read denial (D1/D2, ADR 0021): an anonymous manifest
    /// pull on a denied repo (missing OR invisible-private,
    /// indistinguishable) is challenged with 401 + the mode-aware
    /// `WWW-Authenticate` in BOTH signing-key states; an
    /// authenticated-but-unauthorized caller keeps the `NAME_UNKNOWN` 404
    /// anti-enumeration envelope. Supersedes the pre-challenge
    /// anonymous-private-repo → 404 guard: anonymous private now moves to
    /// 401 alongside anonymous nonexistent (see the uniformity test).
    #[test]
    fn manifest_read_denial_challenges_anonymous_and_404s_authenticated() {
        run(async {
            let h = harness();
            let hm = HeaderMap::new();
            // (1) anonymous, signing key UNWIRED → 401 Basic.
            crate::test_authz::assert_basic_challenge(
                &serve(
                    crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    "v1",
                    &hm,
                    false,
                    None,
                )
                .await,
            );
            // (2) anonymous, signing key WIRED → 401 Bearer /v2/auth.
            crate::test_authz::assert_bearer_challenge(
                &serve(
                    crate::test_authz::denied_ctx_bearer(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    "v1",
                    &hm,
                    false,
                    None,
                )
                .await,
                r#"scope="repository:ghost/library/nginx:pull""#,
            );
            // (3) authenticated but unauthorized → 404 NAME_UNKNOWN.
            let principal = crate::test_authz::grantless_principal();
            crate::test_authz::assert_name_unknown_404(
                serve(
                    crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    "v1",
                    &hm,
                    false,
                    Some(&principal),
                )
                .await,
            )
            .await;
        });
    }

    /// Anti-enumeration equivalence (ADR 0021): an anonymous denial for a
    /// NONEXISTENT repo is byte-identical to one for an EXISTING PRIVATE
    /// repo (Basic mode carries no `scope=`, so the entire response — status,
    /// challenge, body — matches). This is what an enumeration probe diffs.
    #[test]
    fn manifest_anonymous_denial_uniform_nonexistent_vs_private() {
        run(async {
            let h = harness();
            let mut priv_repo = oci_repo("private-repo");
            priv_repo.is_public = false;
            h.repositories.insert(priv_repo);
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let hm = HeaderMap::new();
            let nonexistent = serve(
                ctx.clone(),
                "ghost",
                "library/nginx",
                "v1",
                &hm,
                false,
                None,
            )
            .await;
            let private = serve(ctx, "private-repo", "library/nginx", "v1", &hm, false, None).await;
            assert_eq!(
                crate::test_authz::denial_snapshot(nonexistent).await,
                crate::test_authz::denial_snapshot(private).await,
                "anonymous nonexistent vs existing-private must be byte-identical"
            );
        });
    }

    // ---------------------------------------------------------------------
    // Manifest pull-through acceptance tests
    //
    // Cover the six outcomes of `try_upstream_manifest_pull` end-to-end
    // through the public router, mirroring the blob pull-through harness
    // in `blobs.rs::cache_miss_with_upstream_mapping_fetches_and_serves`.
    // ---------------------------------------------------------------------

    const UP_PREFIX: &str = "dockerhub/";
    const UP_URL: &str = "https://registry.example.com";
    const UP_NAME: &str = "library/nginx";

    fn seed_upstream_mapping(mocks: &hort_http_core::test_support::MockPorts, repo_id: Uuid) {
        seed_upstream_mapping_with_not_found_ttl(mocks, repo_id, None);
    }

    fn seed_upstream_mapping_with_not_found_ttl(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        not_found_cache_seconds: Option<u32>,
    ) {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };
        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: UP_PREFIX.into(),
            upstream_url: UP_URL.into(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds,
            created_at: now,
            updated_at: now,
        });
    }

    /// An OCI mapping's `notFoundCacheSeconds` reaches both manifest
    /// legs' negative-cache windows: the tag pull, which coalesces
    /// through `coalesce_to_hash` under a per-repository metadata key,
    /// and the digest pull, which coalesces through `coalesce_blob` under
    /// the digest and keeps its miss under the same request path the tag
    /// pull is keyed by. Nothing is seeded upstream, so each leg 404s; the
    /// window is read back out of the store, so a leg that dropped the
    /// override reports the 30 s deployment default here instead.
    #[test]
    fn per_upstream_not_found_ttl_reaches_both_manifest_legs() {
        let media = "application/vnd.oci.image.manifest.v1+json";
        let absent_digest = "a".repeat(64);
        run(async {
            for (declared, expected_secs, label) in [
                (Some(3600u32), 3600u64, "per-upstream hour"),
                (None, 30u64, "deployment default"),
            ] {
                let (ctx, mocks) =
                    build_mock_ctx(PrometheusBuilder::new().build_recorder().handle());
                let repo = oci_repo("oci-mirror");
                mocks.repositories.insert(repo.clone());
                seed_upstream_mapping_with_not_found_ttl(&mocks, repo.id, declared);
                let full_name = format!("{UP_PREFIX}{UP_NAME}");

                let tag = try_upstream_manifest_pull(
                    &ctx,
                    &repo,
                    &full_name,
                    "v1",
                    vec![media.to_string()],
                )
                .await;
                assert!(
                    matches!(tag, UpstreamManifestPullOutcome::UpstreamNotFound),
                    "{label}: an absent tag is a miss, got {}",
                    manifest_outcome_variant_name(&tag)
                );
                let tag_key =
                    DedupKey::metadata("oci", repo.id, &format!("/v2/{full_name}/manifests/v1"));
                let window = not_found_window_secs(&mocks, &tag_key).await;
                assert!(
                    window.abs_diff(expected_secs) <= 5,
                    "{label}: the tag pull's window must be ~{expected_secs}s, got {window}s"
                );

                let by_digest = try_upstream_manifest_pull(
                    &ctx,
                    &repo,
                    &full_name,
                    &format!("sha256:{absent_digest}"),
                    vec![media.to_string()],
                )
                .await;
                assert!(
                    matches!(by_digest, UpstreamManifestPullOutcome::UpstreamNotFound),
                    "{label}: an absent digest is a miss, got {}",
                    manifest_outcome_variant_name(&by_digest)
                );
                let digest_key = DedupKey::blob_by_hash(
                    "sha256",
                    &absent_digest,
                    "oci",
                    repo.id,
                    &format!("/v2/{full_name}/manifests/sha256:{absent_digest}"),
                );
                let window = not_found_window_secs(&mocks, &digest_key).await;
                assert!(
                    window.abs_diff(expected_secs) <= 5,
                    "{label}: the digest pull's window must be ~{expected_secs}s, got {window}s"
                );
            }
        });
    }

    #[test]
    fn pull_through_manifest_mints_requested_name_beside_same_hash_row_and_sticks() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(PrometheusBuilder::new().build_recorder().handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            seed_upstream_mapping(&mocks, repo.id);

            let media = "application/vnd.oci.image.manifest.v1+json";
            let content = admissible_manifest_body("upstream-shared");
            let hex = hex::encode(sha2::Sha256::digest(&content));
            let hash: ContentHash = hex.parse().unwrap();
            let digest = format!("sha256:{hex}");
            let other_path = format!("manifests/dockerhub/library/other/sha256:{hex}");
            let asked_path = format!("manifests/dockerhub/library/nginx/sha256:{hex}");
            let mut other = sample_artifact(QuarantineStatus::None);
            other.repository_id = repo.id;
            other.path = other_path.clone();
            other.sha256_checksum = hash.clone();
            other.size_bytes = content.len() as i64;
            other.content_type = media.into();
            let other_id = other.id;
            mocks.artifacts.insert(other.clone());
            mocks.storage.insert_content(hash.clone(), content.clone());
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                "library/other",
                &digest,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest.clone()),
                    last_modified: None,
                },
            );

            // The other name owns the just-completed coalesce window.
            let leader = try_upstream_manifest_pull(
                &ctx,
                &repo,
                "dockerhub/library/other",
                &digest,
                vec![media.into()],
            )
            .await;
            assert!(matches!(
                leader,
                UpstreamManifestPullOutcome::Ingested { .. }
            ));
            let follower = finalise_manifest_pull(
                &ctx,
                &repo,
                "dockerhub/library/nginx",
                &digest,
                hash,
                false,
            )
            .await;
            assert!(matches!(
                follower,
                UpstreamManifestPullOutcome::Ingested { artifact, .. }
                    if artifact.path == asked_path
            ));

            let other_after = mocks
                .artifacts
                .find_by_path(repo.id, &other_path)
                .await
                .unwrap()
                .expect("other image row remains at its literal path");
            let asked_after = mocks
                .artifacts
                .find_by_path(repo.id, &asked_path)
                .await
                .unwrap()
                .expect("asked image gets its own row at its literal path");
            assert_eq!(other_after.id, other_id);
            assert_eq!(other_after, other);
            assert_ne!(asked_after.id, other_id);
            assert_eq!(other_after.path, other_path);
            assert_eq!(asked_after.path, asked_path);

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest}");
            for _ in 0..2 {
                let response = router
                    .clone()
                    .oneshot(
                        Request::get(&uri)
                            .header(ACCEPT, media)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), content);
            }

            assert_eq!(mocks.upstream_proxy.manifest_fetches(), vec![digest]);
        });
    }

    /// A row from before the name moved into the identity key does not
    /// satisfy the post-coalesce read: the pull resolves the asked name's own
    /// path, so it mints that name's row rather than serving one whose
    /// namespace is unknown.
    ///
    /// The second half is the state
    /// `migrations/047_oci_artifact_paths_carry_the_name.sql` leaves — the
    /// same bytes at the name-carrying path, which the read does resolve — so
    /// the first half cannot be passing because nothing ever resolves.
    #[test]
    fn a_name_free_manifest_row_does_not_satisfy_the_post_coalesce_read() {
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(PrometheusBuilder::new().build_recorder().handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            let name = "dockerhub/library/nginx";
            let hex = hex::encode(sha2::Sha256::digest(b"name-free-manifest"));
            let hash: ContentHash = hex.parse().unwrap();
            let mut name_free = sample_artifact(QuarantineStatus::None);
            name_free.repository_id = repo.id;
            name_free.path = format!("manifests/sha256:{hex}");
            name_free.sha256_checksum = hash.clone();
            mocks.artifacts.insert(name_free);

            // No CAS bytes for those contents, so the register the miss falls
            // through to fails its own `storage.exists` gate — which is the
            // observable proof the read did NOT resolve the name-free row.
            let outcome = finalise_manifest_pull(
                &ctx,
                &repo,
                name,
                &format!("sha256:{hex}"),
                hash.clone(),
                false,
            )
            .await;
            assert!(
                matches!(outcome, UpstreamManifestPullOutcome::Internal),
                "a path with no name is not this name's row"
            );

            let mut rewritten = sample_artifact(QuarantineStatus::None);
            rewritten.repository_id = repo.id;
            rewritten.path = oci_manifest_path(name, &hash);
            rewritten.sha256_checksum = hash.clone();
            let rewritten_id = rewritten.id;
            mocks.artifacts.insert(rewritten);

            let outcome =
                finalise_manifest_pull(&ctx, &repo, name, &format!("sha256:{hex}"), hash, false)
                    .await;
            assert!(matches!(
                outcome,
                UpstreamManifestPullOutcome::Ingested { artifact, .. }
                    if artifact.id == rewritten_id
            ));
        });
    }

    #[test]
    fn post_coalesce_manifest_registration_refuses_missing_cas_bytes() {
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(PrometheusBuilder::new().build_recorder().handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            let hex = hex::encode(sha2::Sha256::digest(b"missing-cas-manifest"));
            let hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &repo,
                "dockerhub/library/nginx",
                &format!("sha256:{hex}"),
                hash,
                false,
            )
            .await;
            assert!(matches!(outcome, UpstreamManifestPullOutcome::Internal));
        });
    }

    /// Tag pull, no local cache, upstream serves the manifest →
    /// 200 + body, AND the tag→digest mapping is written so a
    /// subsequent local resolve hits the cache.
    #[test]
    fn pull_through_by_tag_ingests_and_writes_tag_mapping() {
        use hort_domain::ports::ref_registry::RefRegistryPort;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("upstream-yes");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, body, mref) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "v1",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/v1");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            // Verify the tag→digest mapping was written via RefUseCase::set.
            let ns = format!("{UP_PREFIX}{UP_NAME}");
            let mref = mocks.refs.find(repo_id, &ns, "v1").await.ok();
            (status, body, mref)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, content);
        let mref = mref.expect("tag→digest mapping must have been written");
        match mref.target {
            RefTarget::ContentHash(h) => assert_eq!(h.as_ref(), hex.as_str()),
            RefTarget::Version(v) => panic!("expected ContentHash, got Version({v})"),
        }
    }

    /// Digest pull, no local cache, upstream serves the manifest →
    /// 200 + body. No tag mapping written (digest pulls bypass
    /// the tag→digest cache write).
    #[test]
    fn pull_through_by_digest_ingests_and_serves() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("by-digest");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");

        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, content);
    }

    /// **The pull-through half of the admission gate.** An upstream image
    /// whose declared composition the composite scan could never assess is
    /// not mirrored — refused before the mint, so no row, no scan job and no
    /// deadline-less hold.
    ///
    /// `400 UNSUPPORTED` and deliberately not a `502`: the upstream answered
    /// correctly and the manifest is valid; hort is the one refusing. The
    /// actual and the bound stay in the server log, because they came out of
    /// an upstream response body.
    ///
    /// **An upstream image above the bound therefore cannot be mirrored**, and
    /// that is the accepted cost of not accepting what cannot be assessed —
    /// documented where an operator configures an upstream, not only here.
    ///
    /// Asserted on **both** legs, because they are two functions that read the
    /// same body: the digest-ref leg and the tag leg.
    #[test]
    fn pull_through_refuses_a_manifest_past_the_assessment_bound() {
        use hort_domain::oci::ImageBudget;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // One reference past the bound: the registry used to accept this and
        // the composition then refused it before reading its config.
        let references = ImageBudget::default_for_composite_scan().max_manifest_blob_references();
        let layers: Vec<serde_json::Value> = (0..references)
            .map(|i| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{i:016x}{}", "0".repeat(48)),
                    "size": 64,
                })
            })
            .collect();
        let content = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", "c".repeat(64)),
                "size": 7,
            },
            "layers": layers,
        }))
        .expect("fixture serialises");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");

        for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
            let (status, minted, scan_enqueues) = run(async {
                let handle = PrometheusBuilder::new().build_recorder().handle();
                let (ctx, mocks) = build_mock_ctx(handle);
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                mocks.repositories.insert(repo);

                seed_upstream_mapping(&mocks, repo_id);
                mocks.upstream_proxy.insert_manifest(
                    UP_PREFIX,
                    UP_NAME,
                    reference,
                    ManifestFetch {
                        bytes: content.clone(),
                        media_type: media.into(),
                        declared_digest: Some(digest_ref.clone()),
                        last_modified: None,
                    },
                );

                let router = manifest_router(ctx);
                let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{reference}");
                let resp = router
                    .oneshot(
                        Request::get(&uri)
                            .header(ACCEPT, media)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let minted = mocks
                    .artifacts
                    .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                    .await
                    .expect("the artifact lookup answers");
                let scan_enqueues = mocks.lifecycle.scan_enqueues().len();
                (status, minted.is_some(), scan_enqueues)
            });
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{leg}: an image this registry cannot assess is not mirrored"
            );
            assert!(
                !minted,
                "{leg}: the refusal is before the mint, so there is no row to hold"
            );
            assert_eq!(
                scan_enqueues, 0,
                "{leg}: and no scan job whose verdict could never arrive"
            );
        }
    }

    /// **The pull-through half of the conformance refusal.** An upstream
    /// manifest whose `config` or `layers[]` declares no readable `size` is
    /// not mirrored either: `size` is REQUIRED by the OCI image spec, and
    /// charging an absent one as zero let such a manifest clear the byte
    /// bound, be minted, and then be refused by the assessment — accepted,
    /// then permanently unassessable.
    ///
    /// Same code as the bound refusals (`400 UNSUPPORTED`) and deliberately
    /// not a third: hort is the one refusing, the upstream answered correctly,
    /// and the client did not send this manifest. Which descriptor was at
    /// fault is in the leader's `warn!` and **not** in the response — the
    /// whole document came out of an upstream response body, so there is
    /// nothing in it a client of hort is owed.
    #[test]
    fn pull_through_refuses_a_manifest_whose_descriptor_declares_no_readable_size() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // A one-layer image, far inside both bounds, whose single layer
        // declares nothing. Under the old "contributes zero" reading this was
        // the smallest manifest in the world and was mirrored whatever the
        // layer really weighed.
        let content = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", "c".repeat(64)),
                "size": 7,
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{}", "1".repeat(64)),
            }],
        }))
        .expect("fixture serialises");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");

        let (status, body, minted, scan_enqueues) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            let minted = mocks
                .artifacts
                .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                .await
                .expect("the artifact lookup answers");
            let scan_enqueues = mocks.lifecycle.scan_enqueues().len();
            (status, body, minted.is_some(), scan_enqueues)
        });
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a non-conformant upstream manifest is not mirrored"
        );
        let envelope: serde_json::Value =
            serde_json::from_slice(&body).expect("an OCI error envelope is JSON");
        assert_eq!(envelope["errors"][0]["code"], "UNSUPPORTED", "{envelope}");
        let serialized = envelope.to_string();
        for leak in ["layers[", "config", "size"] {
            assert!(
                !serialized.contains(leak),
                "the response must not say which descriptor an upstream document got \
                 wrong, found {leak:?} in {serialized}"
            );
        }
        assert!(
            !minted,
            "the refusal is before the mint, so there is no row to hold"
        );
        assert_eq!(
            scan_enqueues, 0,
            "and no scan job whose verdict could never arrive"
        );
    }

    /// **The fourth admission refusal: an upstream manifest hort cannot
    /// parse is not mirrored at all.**
    ///
    /// Asserted on **both** request-path legs and over each arm of the
    /// parse — a body that is not JSON, an image manifest declaring no
    /// `config.digest` (REQUIRED by the image spec), and an index whose
    /// children the domain refuses to enumerate.
    ///
    /// What the refusal buys, and why mirroring it was not a tolerance: a
    /// manifest's constituents exist nowhere but in its own bytes, so a body
    /// that does not parse has no resolvable closure and the serve path
    /// refuses it for as long as the row exists. Storing it published a row
    /// that answers nothing, a tag on the tag leg that resolves onto that
    /// row, and a constituent set with no claim against the storage GC.
    ///
    /// Same `400 UNSUPPORTED` and the same fixed message as the other three
    /// admission refusals: the client did not send this manifest and the
    /// upstream answered correctly — hort is the one refusing — and which arm
    /// refused it stays in the leader's `warn!`, because every specific in it
    /// came out of an upstream response body.
    ///
    /// Positive controls, so a gate firing on everything cannot pass this
    /// vacuously: `pull_through_by_digest_ingests_and_serves` (digest leg,
    /// `200` + the body served back) and
    /// `pull_through_by_tag_ingests_and_writes_tag_mapping` (tag leg, `200` +
    /// the `tag → digest` mapping written).
    #[test]
    fn pull_through_refuses_a_manifest_whose_body_does_not_parse() {
        use hort_domain::ports::ref_registry::RefRegistryPort;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // One past the domain's per-index child cap, which is private there.
        let over_cap_children: Vec<serde_json::Value> = (0..1_025u32)
            .map(|i| {
                serde_json::json!({
                    "digest": format!("sha256:{i:016x}{}", "0".repeat(48)),
                    "size": 7,
                })
            })
            .collect();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not json at all", b"<html>404 not found</html>".to_vec()),
            (
                "an image manifest with no config.digest",
                br#"{"schemaVersion":2,"layers":[]}"#.to_vec(),
            ),
            (
                "an index whose children do not enumerate",
                serde_json::to_vec(&serde_json::json!({
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": over_cap_children,
                }))
                .expect("fixture serialises"),
            ),
        ];

        let media = "application/vnd.oci.image.manifest.v1+json";
        for (case, content) in cases {
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
                let (status, body, minted, edges, tag_write) = run(async {
                    let handle = PrometheusBuilder::new().build_recorder().handle();
                    let (ctx, mocks) = build_mock_ctx(handle);
                    let repo = oci_repo("myrepo");
                    let repo_id = repo.id;
                    mocks.repositories.insert(repo);

                    seed_upstream_mapping(&mocks, repo_id);
                    mocks.upstream_proxy.insert_manifest(
                        UP_PREFIX,
                        UP_NAME,
                        reference,
                        ManifestFetch {
                            bytes: content.clone(),
                            media_type: media.into(),
                            declared_digest: Some(digest_ref.clone()),
                            last_modified: None,
                        },
                    );

                    let router = manifest_router(ctx);
                    let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{reference}");
                    let resp = router
                        .oneshot(
                            Request::get(&uri)
                                .header(ACCEPT, media)
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = resp.status();
                    let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                    let minted = mocks
                        .artifacts
                        .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                        .await
                        .expect("the artifact lookup answers");
                    let ns = format!("{UP_PREFIX}{UP_NAME}");
                    let tag_write = mocks.refs.find(repo_id, &ns, "v1").await.ok();
                    (
                        status,
                        body,
                        minted.is_some(),
                        mocks.content_references.entry_count(),
                        tag_write.is_some(),
                    )
                });
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{leg}/{case}: a manifest hort cannot parse is not mirrored"
                );
                let envelope: serde_json::Value =
                    serde_json::from_slice(&body).expect("an OCI error envelope is JSON");
                assert_eq!(
                    envelope["errors"][0]["code"], "UNSUPPORTED",
                    "{leg}/{case}: {envelope}"
                );
                assert!(
                    !minted,
                    "{leg}/{case}: the refusal is before the mint, so there is no row"
                );
                assert_eq!(
                    edges, 0,
                    "{leg}/{case}: and no content_references row — not even the \
                     manifest's own primary_content edge"
                );
                assert!(
                    !tag_write,
                    "{leg}/{case}: and no tag resolving onto a row that would never serve"
                );
            }
        }
    }

    /// **The boundary on the other side of the same gate: an index that binds
    /// no children is mirrored.** Both request legs, because the tag leg also
    /// writes a tag and a refusal there is the one a client feels.
    ///
    /// `manifests: []` is a valid index — the image spec makes `manifests`
    /// REQUIRED and says "the size of the array MAY be zero" (ADR 0011) — and
    /// hort reads it: its closure is empty, so the serve path answers
    /// `Deliverable` over it. Refusing it would make a proxy answer `400`
    /// where the upstream answers `200`, which is the failure an admission
    /// gate is least likely to be noticed introducing;
    /// `pull_through_refuses_a_manifest_whose_body_does_not_parse` is the
    /// negative control, and a gate that fired on everything declaring
    /// `manifests` would fail it.
    ///
    /// Zero membership edges is the point rather than an omission: the
    /// document binds nothing, so there is no edge for it to be missing.
    #[test]
    fn pull_through_mirrors_an_index_that_binds_no_children() {
        use hort_domain::ports::ref_registry::RefRegistryPort;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // Both index media types, since the body is the same under either and
        // the gate must not reach for the header to decide.
        for media in [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ] {
            let content = childless_index_body(media, "childless");
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
                let (status, served, minted, members, tag_write) = run(async {
                    let handle = PrometheusBuilder::new().build_recorder().handle();
                    let (ctx, mocks) = build_mock_ctx(handle);
                    let repo = oci_repo("myrepo");
                    let repo_id = repo.id;
                    mocks.repositories.insert(repo);

                    seed_upstream_mapping(&mocks, repo_id);
                    mocks.upstream_proxy.insert_manifest(
                        UP_PREFIX,
                        UP_NAME,
                        reference,
                        ManifestFetch {
                            bytes: content.clone(),
                            media_type: media.into(),
                            declared_digest: Some(digest_ref.clone()),
                            last_modified: None,
                        },
                    );

                    let router = manifest_router(ctx);
                    let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{reference}");
                    let resp = router
                        .oneshot(
                            Request::get(&uri)
                                .header(ACCEPT, media)
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = resp.status();
                    let served = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                    let minted = mocks
                        .artifacts
                        .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                        .await
                        .expect("the artifact lookup answers");
                    let members = minted
                        .as_ref()
                        .map(|a| {
                            mocks.content_references.closure_targets_of(
                                repo_id,
                                a.id,
                                &["oci_index_member", "oci_config", "oci_layer"],
                            )
                        })
                        .unwrap_or_default();
                    let ns = format!("{UP_PREFIX}{UP_NAME}");
                    let tag_write = mocks.refs.find(repo_id, &ns, "v1").await.ok();
                    (status, served, minted.is_some(), members, tag_write)
                });
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{leg}/{media}: an index declaring zero children is a valid document \
                     the upstream answers 200 for"
                );
                assert_eq!(
                    served, content,
                    "{leg}/{media}: and the mirrored bytes are served back"
                );
                assert!(
                    minted,
                    "{leg}/{media}: the gate admits it, so the row is minted"
                );
                assert!(
                    members.is_empty(),
                    "{leg}/{media}: a document binding nothing claims nothing, got \
                     {members:?}"
                );
                if leg == "tag" {
                    assert!(
                        tag_write.is_some(),
                        "{leg}/{media}: the tag resolves onto a row that serves, so it is \
                         written"
                    );
                } else {
                    assert!(
                        tag_write.is_none(),
                        "{leg}/{media}: a digest-ref pull writes no tag"
                    );
                }
            }
        }
    }

    /// **The third body between the two: `config` + `layers` + an empty
    /// `manifests[]`.** It is admitted — it parses, and the hybrid is not a
    /// document hort refuses — but it is admitted as the **image manifest the
    /// serve path reads it as**, carrying its config and layer claims. Not
    /// with the zero claims a "declares an empty `manifests[]`" reading would
    /// have minted it with.
    ///
    /// That reading was the defect: `hort_domain::oci::is_image_index` is
    /// `false` over these bytes, so `node_constituents` takes the single-image
    /// arm and `manifest_blob_refs` returns config + layers — the closure is
    /// **not** empty. Admitting it as a childless index would have had
    /// admission say "binds nothing" while the read says "binds config and
    /// layers", leaving both blobs with no membership claim from the manifest
    /// that references them, against a storage GC that re-derives no tree
    /// edge. Admission and the serve path must classify the same bytes the
    /// same way, which is why `is_childless_image_index` requires the absence
    /// of `config` and `layers` and this body falls to the single-image parse.
    ///
    /// Both request legs, because each mints through its own call site.
    #[test]
    fn pull_through_mirrors_an_empty_manifests_array_beside_config_as_an_image() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let config_hex = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let layer_hex = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
        let image_media = "application/vnd.oci.image.manifest.v1+json";
        // The hybrid: every member of the single-image shape, plus an empty
        // `manifests[]`. It is an image manifest — a body carrying `config`
        // and `layers` is one whatever else it declares — so admission must
        // derive the same closure the serve path reads out of these bytes.
        let content = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{image_media}\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_hex}\",\"size\":0}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{layer_hex}\",\"size\":0}}],\
             \"manifests\":[]}}"
        )
        .into_bytes();
        assert!(
            !hort_domain::oci::is_childless_image_index(&content),
            "the fixture's whole point: the predicate must not claim this body"
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "latest")] {
            let (status, served, manifest_id, config_rows, layer_rows, member_rows) = run(async {
                let handle = PrometheusBuilder::new().build_recorder().handle();
                let (ctx, mocks) = build_mock_ctx(handle);
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                mocks.repositories.insert(repo);

                seed_upstream_mapping(&mocks, repo_id);
                mocks.upstream_proxy.insert_manifest(
                    UP_PREFIX,
                    UP_NAME,
                    reference,
                    ManifestFetch {
                        bytes: content.clone(),
                        media_type: image_media.into(),
                        declared_digest: Some(digest_ref.clone()),
                        last_modified: None,
                    },
                );

                let router = manifest_router(ctx);
                let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{reference}");
                let resp = router
                    .oneshot(
                        Request::get(&uri)
                            .header(ACCEPT, image_media)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let served = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                let manifest_id = mocks
                    .artifacts
                    .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                    .await
                    .expect("the artifact lookup answers")
                    .map(|a| a.id);
                let config_hash: ContentHash = config_hex.parse().unwrap();
                let layer_hash: ContentHash = layer_hex.parse().unwrap();
                let config_rows = mocks
                    .content_references
                    .find_by_target(repo_id, &config_hash, Some("oci_config"))
                    .await
                    .unwrap();
                let layer_rows = mocks
                    .content_references
                    .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                    .await
                    .unwrap();
                let member_rows = manifest_id
                    .map(|id| {
                        mocks.content_references.closure_targets_of(
                            repo_id,
                            id,
                            &["oci_index_member"],
                        )
                    })
                    .unwrap_or_default();
                (
                    status,
                    served,
                    manifest_id,
                    config_rows,
                    layer_rows,
                    member_rows,
                )
            });
            assert_eq!(
                status,
                StatusCode::OK,
                "{leg}: the body parses, so the gate admits it"
            );
            assert_eq!(served, content, "{leg}: and the mirrored bytes come back");
            let manifest_id = manifest_id.expect("the gate admits it, so the row is minted");
            assert_eq!(
                config_rows.len(),
                1,
                "{leg}: minted WITH its config claim, not with zero claims"
            );
            assert_eq!(
                layer_rows.len(),
                1,
                "{leg}: and with its layer claim — the closure the serve path \
                 derives over these same bytes"
            );
            assert_eq!(config_rows[0].source_artifact_id, manifest_id, "{leg}");
            assert_eq!(layer_rows[0].source_artifact_id, manifest_id, "{leg}");
            assert!(
                member_rows.is_empty(),
                "{leg}: and no membership edge — the empty `manifests[]` binds \
                 nothing, which is the one thing the hybrid reading got right, \
                 got {member_rows:?}"
            );
        }
    }

    // -------- the served media type is the document's own --------

    /// A single-image body that declares `declared` as its own `mediaType`.
    /// `marker` rides in an annotation so each fixture's bytes, and so its
    /// content hash, stay distinct from its neighbours'.
    fn image_body_declaring(declared: Option<&str>, marker: &str) -> Vec<u8> {
        let media = declared
            .map(|d| format!("\"mediaType\":\"{d}\","))
            .unwrap_or_default();
        format!(
            "{{\"schemaVersion\":2,{media}\
             \"config\":{{\
             \"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":7}},\
             \"layers\":[],\
             \"annotations\":{{\"org.hort.fixture\":\"{marker}\"}}}}",
            "c".repeat(64)
        )
        .into_bytes()
    }

    /// An index body binding one child that declares `declared` as its own
    /// `mediaType` (or none at all).
    fn index_body_declaring(declared: Option<&str>, marker: &str) -> Vec<u8> {
        let media = declared
            .map(|d| format!("\"mediaType\":\"{d}\","))
            .unwrap_or_default();
        format!(
            "{{\"schemaVersion\":2,{media}\
             \"manifests\":[{{\
             \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"digest\":\"sha256:{}\",\"size\":7,\
             \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}],\
             \"annotations\":{{\"org.hort.fixture\":\"{marker}\"}}}}",
            "d".repeat(64)
        )
        .into_bytes()
    }

    /// What one pull-through GET of `content` produced: the client-visible
    /// status and `Content-Type`, and whether a row was minted.
    struct PullOutcome {
        status: StatusCode,
        content_type: Option<String>,
        body: Vec<u8>,
        minted: bool,
        edges: usize,
        tag_written: bool,
    }

    /// Drive one pull-through leg end to end: the upstream serves `content`
    /// under the `upstream_header` `Content-Type`, the client sends `accept`.
    ///
    /// `reference` selects the leg — a `sha256:` reference takes the
    /// digest-ref branch, anything else the tag branch, which also writes the
    /// `tag → digest` mapping and so is the leg a refusal is felt on twice.
    fn pull_through_once(
        content: &[u8],
        upstream_header: &str,
        reference: &str,
        accept: &str,
    ) -> PullOutcome {
        use hort_domain::ports::ref_registry::RefRegistryPort;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(content))
        };
        run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                reference,
                ManifestFetch {
                    bytes: content.to_vec(),
                    media_type: upstream_header.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{reference}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            let minted = mocks
                .artifacts
                .find_by_checksum(&hex.parse().expect("the fixture digest parses"))
                .await
                .expect("the artifact lookup answers")
                .is_some();
            let ns = format!("{UP_PREFIX}{UP_NAME}");
            let tag_written = mocks.refs.find(repo_id, &ns, reference).await.is_ok();
            PullOutcome {
                status,
                content_type,
                body,
                minted,
                edges: mocks.content_references.entry_count(),
                tag_written,
            }
        })
    }

    /// **The defect, closed: the served media type is the document's own, not
    /// the transport header's.**
    ///
    /// The upstream labels an image manifest as a Docker manifest list. The
    /// body's own `mediaType` is honest, so hort mirrors it and serves the
    /// document's statement — the bytes that were hashed and digest-verified
    /// are what say what they are. Before this, hort stored the header and
    /// re-declared the mislabelling under its own name, so a client that
    /// dispatched on the `Content-Type` it was handed parsed for
    /// `manifests[]` and found `config` + `layers`.
    ///
    /// The second half is the accepted cost, asserted rather than implied: a
    /// client whose `Accept` names **only** the header's wrong type now gets
    /// `406` instead of a mislabelled `200`. The pair chosen here is
    /// cross-vendor on purpose — `accept_matches`'s manifest-pair leniency
    /// relates an OCI manifest to an OCI index and a Docker manifest to a
    /// Docker list, so a same-vendor mislabel would have been negotiated
    /// through and proved nothing about the stored type.
    #[test]
    fn pull_through_serves_the_documents_media_type_over_a_lying_header() {
        let honest = hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE;
        let lying_header = hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE;
        let content = image_body_declaring(Some(honest), "header-lies");

        for (leg, reference) in [("digest-ref", None), ("tag", Some("v1"))] {
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            let reference = reference.unwrap_or(&digest_ref);

            // A client that accepts anything sees the document's own type.
            let wide = pull_through_once(&content, lying_header, reference, "*/*");
            assert_eq!(wide.status, StatusCode::OK, "{leg}");
            assert!(wide.minted, "{leg}: an honest document is mirrored");
            assert_eq!(
                wide.content_type.as_deref(),
                Some(honest),
                "{leg}: the served Content-Type is the document's own mediaType, not the \
                 upstream header"
            );
            assert_eq!(
                wide.body, content,
                "{leg}: and the mirrored bytes come back"
            );

            // A client that names only the header's type is refused, because
            // that is not what this manifest is.
            let narrow = pull_through_once(&content, lying_header, reference, lying_header);
            assert_eq!(
                narrow.status,
                StatusCode::NOT_ACCEPTABLE,
                "{leg}: an Accept naming only the header's wrong type must not be \
                 answered with a mislabelled 200"
            );
            let envelope: serde_json::Value =
                serde_json::from_slice(&narrow.body).expect("an OCI error envelope is JSON");
            assert_eq!(envelope["errors"][0]["code"], "MANIFEST_UNKNOWN");
            assert_eq!(
                envelope["errors"][0]["detail"]["media_type"], honest,
                "{leg}: and the 406 names the type hort does hold"
            );
            // A client naming the honest type gets it — the 406 above is
            // negotiation, not a broken row.
            let right = pull_through_once(&content, lying_header, reference, honest);
            assert_eq!(right.status, StatusCode::OK, "{leg}");
            assert_eq!(right.content_type.as_deref(), Some(honest), "{leg}");
        }
    }

    /// **A document whose own `mediaType` contradicts its own structure is
    /// refused, and nothing is minted** — both directions of the
    /// contradiction, on both request legs, because each leg mints through
    /// its own call site and the tag leg also publishes a tag.
    ///
    /// Such a document does not say what it claims to say: the type tells a
    /// client how to parse the bytes, and these bytes are not that shape.
    /// Mirroring it would make hort the author of the mislabelling for every
    /// later pull.
    ///
    /// The positive controls for this gate, on these same two legs, are
    /// `pull_through_serves_the_documents_media_type_over_a_lying_header`,
    /// `pull_through_stores_the_structures_type_when_the_document_declares_none`
    /// and `pull_through_stores_an_unrecognised_declaration_verbatim` — a gate
    /// that refused every document carrying a `mediaType` would pass this
    /// test and fail all three.
    #[test]
    fn pull_through_refuses_a_document_whose_media_type_contradicts_its_shape() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "an index type declared over a config/layers body",
                image_body_declaring(
                    Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
                    "index-type-image-body",
                ),
            ),
            (
                "a manifest-list type declared over a config/layers body",
                image_body_declaring(
                    Some(hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE),
                    "list-type-image-body",
                ),
            ),
            (
                "an image type declared over a body binding children",
                index_body_declaring(
                    Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
                    "image-type-index-body",
                ),
            ),
            (
                "a Docker v2 manifest type declared over a body binding children",
                index_body_declaring(
                    Some(hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE),
                    "docker-image-type-index-body",
                ),
            ),
        ];

        for (case, content) in cases {
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
                // `*/*` so the refusal cannot be mistaken for content
                // negotiation on either side of the comparison.
                let out = pull_through_once(&content, "*/*", reference, "*/*");
                assert_eq!(
                    out.status,
                    StatusCode::BAD_REQUEST,
                    "{leg}/{case}: a self-contradicting document is not mirrored"
                );
                let envelope: serde_json::Value =
                    serde_json::from_slice(&out.body).expect("an OCI error envelope is JSON");
                assert_eq!(
                    envelope["errors"][0]["code"], "UNSUPPORTED",
                    "{leg}/{case}: the refusal is the admission answer this leg already \
                     has, not a new code: {envelope}"
                );
                assert!(
                    !out.minted,
                    "{leg}/{case}: the refusal is before the mint, so there is no row"
                );
                assert_eq!(
                    out.edges, 0,
                    "{leg}/{case}: and no content_references row — not even the \
                     manifest's own primary_content edge"
                );
                assert!(
                    !out.tag_written,
                    "{leg}/{case}: and no tag resolving onto a row that would never serve"
                );
            }
        }
    }

    /// **A document declaring no `mediaType` is admitted and stored with the
    /// type its structure implies.** `mediaType` is SHOULD in both the
    /// image-manifest and image-index specs, so a body without one is
    /// conformant and refusing it would make a proxy answer `400` where the
    /// upstream answers `200` (ADR 0011 — the spec outranks the
    /// implementation).
    ///
    /// Structure cannot tell an OCI document from a Docker one, so the OCI
    /// type is the only honest answer on each side, and it is what the serve
    /// path already defaults to for a manifest with no stored type at all.
    /// The upstream header here declares the *other* shape in each case, so
    /// the assertion cannot pass by the header being copied.
    #[test]
    fn pull_through_stores_the_structures_type_when_the_document_declares_none() {
        let cases = [
            (
                "image-shaped",
                image_body_declaring(None, "no-declaration-image"),
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE,
            ),
            (
                "index-shaped",
                index_body_declaring(None, "no-declaration-index"),
                hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                hort_domain::oci::DOCKER_MANIFEST_V2_MEDIA_TYPE,
            ),
        ];
        for (case, content, expected, misleading_header) in cases {
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
                let out = pull_through_once(&content, misleading_header, reference, "*/*");
                assert_eq!(out.status, StatusCode::OK, "{leg}/{case}");
                assert!(
                    out.minted,
                    "{leg}/{case}: a conformant document is mirrored"
                );
                assert_eq!(
                    out.content_type.as_deref(),
                    Some(expected),
                    "{leg}/{case}: with the type its structure implies"
                );
            }
        }
    }

    /// **A `mediaType` hort does not recognise is admitted and stored as the
    /// document wrote it.** The spec says nothing about a declaration this
    /// registry has never heard of, so a future type is not a contradiction
    /// hort can assert — and substituting hort's own structural guess for a
    /// statement it cannot evaluate would be the same mislabelling one source
    /// further in.
    ///
    /// Both shapes, so neither arm of the derivation can be the one being
    /// exercised; and the upstream header is the honest structural type in
    /// each case, so a stored header would read as a pass.
    #[test]
    fn pull_through_stores_an_unrecognised_declaration_verbatim() {
        let future = "application/vnd.example.future.manifest+json";
        let cases = [
            (
                "image-shaped",
                image_body_declaring(Some(future), "future-image"),
                hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            ),
            (
                "index-shaped",
                index_body_declaring(Some(future), "future-index"),
                hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            ),
        ];
        for (case, content, structural_header) in cases {
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let digest_ref = format!("sha256:{hex}");
            for (leg, reference) in [("digest-ref", digest_ref.as_str()), ("tag", "v1")] {
                let out = pull_through_once(&content, structural_header, reference, future);
                assert_eq!(
                    out.status,
                    StatusCode::OK,
                    "{leg}/{case}: a type hort cannot judge is not a type it refuses"
                );
                assert!(out.minted, "{leg}/{case}");
                assert_eq!(
                    out.content_type.as_deref(),
                    Some(future),
                    "{leg}/{case}: stored verbatim, so a client that understands the \
                     type gets it back"
                );
                assert_ne!(
                    out.content_type.as_deref(),
                    Some(structural_header),
                    "{leg}/{case}: and hort's own structural guess does not displace the \
                     document's statement"
                );
            }
        }
    }

    /// The header disagreement is still **observed** — it stopped deciding,
    /// it did not stop being a fact about the upstream. An operator
    /// diagnosing why a mirrored manifest serves a different type than the
    /// upstream sent has exactly one line to find.
    #[test]
    fn pull_through_still_logs_a_header_that_disagrees_with_the_body() {
        let content = image_body_declaring(
            Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
            "header-warn",
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (_, events) = capture_tracing(|| {
            let out = pull_through_once(
                &content,
                hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
                &format!("sha256:{hex}"),
                "*/*",
            );
            assert_eq!(out.status, StatusCode::OK);
        });
        let disagreements: Vec<&CapturedEvent> = events
            .iter()
            .filter(|e| {
                e.level == tracing::Level::WARN
                    && e.fields
                        .contains("media type disagrees with the manifest body")
            })
            .collect();
        assert!(
            !disagreements.is_empty(),
            "the upstream-header disagreement must still be logged; got {:?}",
            events.iter().map(|e| &e.fields).collect::<Vec<_>>()
        );
    }

    /// The boundary, on the same path: an upstream image **exactly at** the
    /// bound is mirrored. Refusing a composable image is the failure the
    /// admission gate must not introduce, and a proxy is where it would be
    /// least visible.
    #[test]
    fn pull_through_mirrors_a_manifest_exactly_at_the_assessment_bound() {
        use hort_domain::oci::ImageBudget;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let references = ImageBudget::default_for_composite_scan().max_manifest_blob_references();
        let layers: Vec<serde_json::Value> = (0..references - 1)
            .map(|i| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{i:016x}{}", "0".repeat(48)),
                    "size": 64,
                })
            })
            .collect();
        let content = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", "c".repeat(64)),
                "size": 7,
            },
            "layers": layers,
        }))
        .expect("fixture serialises");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");

        let status = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "the largest composable image must still be mirrorable"
        );
    }

    // ================================================================
    // #46 Item 4 — the pull-through re-fix. Items 1/2 made proxy
    // multi-arch tree-release work only on the hosted-PUSH path: the
    // `oci_index_member` / `oci_config` / `oci_layer` content_references
    // edges were written ONLY in `manifests_write.rs`. A pull-through
    // ingest never parsed the manifest or wrote these edges, so
    // `IngestUseCase::is_referenced_descendant`'s target-check always
    // missed for a proxied tree's children — every proxy descendant got
    // the FULL quarantine window, not the zero window Item 2 intended.
    // This is the literal test gap that let that ship: the tests below
    // exercise the PULL-THROUGH ingest path specifically (not the PUT
    // path Item 1's tests already cover).
    // ================================================================

    /// A pull-through of an image INDEX by DIGEST writes one
    /// `oci_index_member` content-reference edge per declared child —
    /// the same edge the hosted PUT path writes (Item 1/D3) — WITHOUT
    /// fetching the child (register-only; the child is never requested
    /// from upstream in this test's mock, so a fetch attempt would panic
    /// on an unseeded `insert_manifest` lookup).
    #[test]
    fn pull_through_by_digest_index_registers_oci_index_member_edge() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, member_rows, index_artifact_id) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let index_artifact_id = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .expect("pulled-through index must be committed as an artifact")
                .id;
            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(repo_id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap();
            (status, member_rows, index_artifact_id)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            member_rows.len(),
            1,
            "one oci_index_member row for the declared child, registered from the \
             pull-through path — without fetching the child"
        );
        assert_eq!(
            member_rows[0].source_artifact_id, index_artifact_id,
            "the edge's source is the pulled-through index artifact"
        );
    }

    // ================================================================
    // Two things ride alongside the membership-claim derivation on the
    // digest-ref pull-through, and the tests below separate them:
    //
    // - The blob warm (`crate::prefetch::warm_manifest_blobs`). A
    //   digest-ref pull IS the client naming a specific architecture, so
    //   the warm is gated on `repo.prefetch_policy.enabled` only — no
    //   planner call. An index has no `config`/`layers`, so it warms
    //   nothing for the index itself.
    // - Eager child ingest. A pull-through that mints an image-index
    //   artifact enqueues one durable `oci-index-child-ingest` row per
    //   declared child in the same breath as the `oci_index_member`
    //   edges that enumerate them, so each child's quarantine window
    //   starts at index ingest instead of at the first client GET for it.
    //   The children are NOT fetched on the request path — the worker
    //   owns the fetch — which is why the child manifest stays
    //   deliberately unseeded in the mock upstream throughout this block.
    // ================================================================

    /// The `jobs.kind` the eager child-ingest rows carry. Spelled out
    /// rather than imported: the producer-side constant is `pub(crate)`
    /// to `hort-app`, and this assertion is precisely that the wire
    /// literal did not drift.
    const CHILD_INGEST_KIND: &str = "oci-index-child-ingest";

    /// Every eager child-ingest row the mock jobs port recorded, flattened
    /// across cohorts in call order.
    ///
    /// The rows arrive as batches: an index's declared children are enqueued
    /// in ONE statement, so a per-row entry-point call would mean the
    /// producer regressed to a loop. Reading only the batched entry point
    /// here is what makes that regression visible as an empty result rather
    /// than a silent pass.
    fn child_ingest_enqueues(
        mocks: &hort_http_core::test_support::MockPorts,
    ) -> Vec<hort_domain::ports::jobs_repository::IdempotentEnqueueRow> {
        mocks
            .jobs
            .idempotent_batch_calls()
            .into_iter()
            .flatten()
            .filter(|row| row.kind == CHILD_INGEST_KIND)
            .collect()
    }

    /// Prefetch enabled on a digest-ref INDEX pull. The index has no
    /// `config`/`layers`, so `warm_manifest_blobs` still warms nothing —
    /// but the index's declared child now gets a durable
    /// `oci-index-child-ingest` row, which is the whole point of eager
    /// child ingest. The child manifest is deliberately NOT seeded in the
    /// mock upstream: the enqueue must not fetch it on the request path.
    #[test]
    fn pull_through_by_digest_index_enqueues_one_child_ingest_row_per_declared_child() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, member_rows, enqueues, repo_id, child_artifact) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let mut repo = oci_repo("myrepo");
            repo.prefetch_policy = PrefetchPolicy {
                enabled: true,
                ..PrefetchPolicy::default()
            };
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            // Let any (wrongly) spawned background task get a chance to
            // run against the unseeded child-manifest mock before
            // asserting.
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }

            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(repo_id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap();
            let child_artifact = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{child_hex}"),
                )
                .await
                .unwrap();
            (
                status,
                member_rows,
                child_ingest_enqueues(&mocks),
                repo_id,
                child_artifact,
            )
        });

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            member_rows.len(),
            1,
            "the oci_index_member edge is unaffected by prefetch_policy.enabled"
        );
        assert_eq!(
            enqueues.len(),
            1,
            "one oci-index-child-ingest row per declared child of the pulled index"
        );
        let row = &enqueues[0];
        assert_eq!(row.params["repository_id"], serde_json::json!(repo_id));
        assert_eq!(
            row.params["requested_name"],
            format!("{UP_PREFIX}{UP_NAME}"),
            "the CLIENT-FACING name travels, so the worker re-resolves the same \
             prefix-scoped mapping this pull used"
        );
        assert_eq!(row.params["child_digest"], format!("sha256:{child_hex}"));
        assert_eq!(
            row.idempotency_key.as_str(),
            format!("{CHILD_INGEST_KIND}:{repo_id}:sha256:{child_hex}"),
            "the (repository, child digest) dedupe key is what makes concurrent \
             pulls and both coalescing legs collapse onto one row"
        );
        assert!(
            child_artifact.is_none(),
            "the child is queued, NOT fetched on the request path"
        );
    }

    /// A tag pull of a multi-arch image resolves to an index too, so the
    /// tag arm enqueues its children just like the digest arm.
    #[test]
    fn pull_through_by_tag_index_enqueues_one_child_ingest_row_per_declared_child() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, enqueues, repo_id) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "latest",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/latest");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            (status, child_ingest_enqueues(&mocks), repo_id)
        });

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            enqueues.len(),
            1,
            "the tag arm enqueues its index's children"
        );
        let row = &enqueues[0];
        assert_eq!(row.params["child_digest"], format!("sha256:{child_hex}"));
        assert_eq!(
            row.idempotency_key.as_str(),
            format!("{CHILD_INGEST_KIND}:{repo_id}:sha256:{child_hex}"),
            "the tag arm presents the SAME key the digest arm would, so whichever \
             leg runs second is absorbed by the jobs unique index"
        );
    }

    /// A single-image manifest declares no children, so it queues nothing.
    #[test]
    fn pull_through_by_digest_single_image_manifest_enqueues_no_child_ingest_row() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let single_media = "application/vnd.oci.image.manifest.v1+json";
        let content = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":0},"layers":[]}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, enqueues) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: single_media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, single_media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            (status, child_ingest_enqueues(&mocks))
        });

        assert_eq!(status, StatusCode::OK);
        assert!(
            enqueues.is_empty(),
            "a single-image manifest declares no children; nothing to queue"
        );
    }

    /// A second client pull of an index hort already holds never reaches
    /// the pull-through at all, so it adds no second row — the ordinary
    /// path by which repeat pulls stay idempotent. (The concurrent /
    /// cross-leg case is absorbed by `jobs_idempotency_key_uq` on the key
    /// the assertions above pin.)
    #[test]
    fn a_second_pull_of_a_cached_index_enqueues_no_further_child_rows() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (first_status, second_status, enqueues) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let get = || {
                Request::get(&uri)
                    .header(ACCEPT, INDEX_MEDIA)
                    .body(Body::empty())
                    .unwrap()
            };
            let first = manifest_router(ctx.clone()).oneshot(get()).await.unwrap();
            let first_status = first.status();
            let second = manifest_router(ctx).oneshot(get()).await.unwrap();
            let second_status = second.status();
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            (first_status, second_status, child_ingest_enqueues(&mocks))
        });

        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(second_status, StatusCode::OK);
        assert_eq!(
            enqueues.len(),
            1,
            "the second pull is served from the local row and enqueues nothing further"
        );
    }

    /// A jobs-table outage degrades eager child ingest to today's lazy
    /// behaviour and is invisible to the client: the index still serves
    /// 200 and its membership edges are still written.
    #[test]
    fn a_jobs_table_error_leaves_the_index_pull_response_unchanged() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, body_len, member_rows) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );
            mocks
                .jobs
                .fail_next_enqueue(DomainError::Invariant("simulated jobs outage".into()));

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(repo_id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap();
            (status, body.len(), member_rows)
        });

        assert_eq!(
            status,
            StatusCode::OK,
            "an enqueue failure never fails the pull — the child still reaches the \
             repository through the lazy path"
        );
        assert_eq!(
            body_len,
            content.len(),
            "the index body is served unchanged"
        );
        assert_eq!(member_rows.len(), 1, "the membership edge still lands");
    }

    /// Prefetch ENABLED on a digest-ref single-image manifest pull:
    /// `warm_manifest_blobs` is called and its spawned background
    /// pull-throughs actually ingest the config + layer blobs from the
    /// (seeded) mock upstream.
    #[test]
    fn pull_through_by_digest_enabled_prefetch_policy_warms_config_and_layer_blobs() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // Digests must be the REAL SHA-256 of the seeded blob bytes —
        // `ingest_verified` rehashes the streamed content and rejects
        // a mismatch (ADR 0006), so a synthetic/patterned hex string
        // here would make the warming pull-through fail closed with
        // `ChecksumMismatch` rather than commit an artifact.
        let config_bytes = b"config-bytes".to_vec();
        let layer_bytes = b"layer-bytes".to_vec();
        let config_hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&config_bytes))
        };
        let layer_hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&layer_bytes))
        };
        let single_image_media = "application/vnd.oci.image.manifest.v1+json";
        let content = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{single_image_media}\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_hex}\",\"size\":0}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{layer_hex}\",\"size\":0}}]}}"
        )
        .into_bytes();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, config_artifact, layer_artifact) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let mut repo = oci_repo("myrepo");
            repo.prefetch_policy = PrefetchPolicy {
                enabled: true,
                ..PrefetchPolicy::default()
            };
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: single_image_media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );
            // Seed the config + layer blobs so the spawned
            // warming pull-throughs succeed.
            mocks.upstream_proxy.insert_blob(
                UP_PREFIX,
                UP_NAME,
                &format!("sha256:{config_hex}"),
                config_bytes,
                Some(format!("sha256:{config_hex}")),
            );
            mocks.upstream_proxy.insert_blob(
                UP_PREFIX,
                UP_NAME,
                &format!("sha256:{layer_hex}"),
                layer_bytes,
                Some(format!("sha256:{layer_hex}")),
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, single_image_media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            // The warming pull-throughs are spawned background tasks
            // (best-effort, not on the response's critical path) —
            // yield repeatedly so they run to completion on this
            // single-threaded test runtime before asserting.
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }

            let config_artifact = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("blobs/dockerhub/library/nginx/sha256:{config_hex}"),
                )
                .await
                .unwrap();
            let layer_artifact = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("blobs/dockerhub/library/nginx/sha256:{layer_hex}"),
                )
                .await
                .unwrap();
            (status, config_artifact, layer_artifact)
        });
        assert_eq!(status, StatusCode::OK);
        assert!(
            config_artifact.is_some(),
            "prefetch_policy.enabled must warm the manifest's config blob on a digest pull"
        );
        assert!(
            layer_artifact.is_some(),
            "prefetch_policy.enabled must warm the manifest's layer blob on a digest pull"
        );
    }

    /// Prefetch DISABLED (the `oci_repo` fixture default) on the same
    /// digest-ref single-image manifest pull: `warm_manifest_blobs` is
    /// never called, so the config + layer blobs — despite being
    /// seeded in the mock upstream — are never fetched.
    #[test]
    fn pull_through_by_digest_disabled_prefetch_policy_warms_nothing() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let config_hex = "3030303030303030303030303030303030303030303030303030303030303030";
        let layer_hex = "4040404040404040404040404040404040404040404040404040404040404040";
        let single_image_media = "application/vnd.oci.image.manifest.v1+json";
        let content = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{single_image_media}\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_hex}\",\"size\":0}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{layer_hex}\",\"size\":0}}]}}"
        )
        .into_bytes();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, config_artifact, layer_artifact) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            // `oci_repo` fixture's `PrefetchPolicy::default()` has
            // `enabled: false` — deliberately NOT overridden here.
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: single_image_media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );
            mocks.upstream_proxy.insert_blob(
                UP_PREFIX,
                UP_NAME,
                &format!("sha256:{config_hex}"),
                b"config-bytes".to_vec(),
                Some(format!("sha256:{config_hex}")),
            );
            mocks.upstream_proxy.insert_blob(
                UP_PREFIX,
                UP_NAME,
                &format!("sha256:{layer_hex}"),
                b"layer-bytes".to_vec(),
                Some(format!("sha256:{layer_hex}")),
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, single_image_media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            for _ in 0..50 {
                tokio::task::yield_now().await;
            }

            let config_artifact = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("blobs/dockerhub/library/nginx/sha256:{config_hex}"),
                )
                .await
                .unwrap();
            let layer_artifact = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("blobs/dockerhub/library/nginx/sha256:{layer_hex}"),
                )
                .await
                .unwrap();
            (status, config_artifact, layer_artifact)
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "the manifest pull itself is unaffected"
        );
        assert!(
            config_artifact.is_none(),
            "prefetch_policy.enabled = false must warm nothing"
        );
        assert!(
            layer_artifact.is_none(),
            "prefetch_policy.enabled = false must warm nothing"
        );
    }

    /// A pull-through of a single-image MANIFEST by TAG writes one
    /// `oci_config` edge + one `oci_layer` edge per declared layer — the
    /// same edges the hosted PUT path writes (Item 1) — WITHOUT fetching
    /// the config/layer blobs. Exercises the tag-ref leg specifically
    /// (`try_upstream_manifest_pull_by_tag`), distinct from the
    /// digest-ref leg the index test above covers — the two legs read
    /// the manifest tempfile at different call sites in `manifests.rs`.
    #[test]
    fn pull_through_by_tag_single_image_registers_oci_config_and_layer_edges() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let config_hex = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let layer_hex = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
        let single_image_media = "application/vnd.oci.image.manifest.v1+json";
        let content = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{single_image_media}\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_hex}\",\"size\":0}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{layer_hex}\",\"size\":0}}]}}"
        )
        .into_bytes();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, config_rows, layer_rows, manifest_artifact_id) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "latest",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: single_image_media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/latest");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, single_image_media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let manifest_artifact_id = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .expect("pulled-through manifest must be committed as an artifact")
                .id;
            let config_hash: ContentHash = config_hex.parse().unwrap();
            let layer_hash: ContentHash = layer_hex.parse().unwrap();
            let config_rows = mocks
                .content_references
                .find_by_target(repo_id, &config_hash, Some("oci_config"))
                .await
                .unwrap();
            let layer_rows = mocks
                .content_references
                .find_by_target(repo_id, &layer_hash, Some("oci_layer"))
                .await
                .unwrap();
            (status, config_rows, layer_rows, manifest_artifact_id)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            config_rows.len(),
            1,
            "one oci_config row, registered pull-through"
        );
        assert_eq!(
            layer_rows.len(),
            1,
            "one oci_layer row, registered pull-through"
        );
        assert_eq!(config_rows[0].source_artifact_id, manifest_artifact_id);
        assert_eq!(layer_rows[0].source_artifact_id, manifest_artifact_id);
    }

    // =================================================================
    // Atomicity acceptance for the pull-through legs. All three legs that
    // mint a manifest row now carry their membership claims INTO that
    // row's transition rather than inserting them beside it: the two
    // leader legs (digest-ref and tag-ref) and the coalesced follower.
    //
    // Each injected-failure test is paired with a success pin. The pins
    // matter as much as the failures: a rollback assertion passes equally
    // well against a leg that claimed nothing at all, so the pin is what
    // proves the claim set is non-empty and rides ONE lifecycle call.
    // =================================================================

    /// **Acceptance, digest-ref leader leg.** A failed `oci_index_member`
    /// claim fails the pull: no index artifact, no event on its stream, no
    /// row.
    ///
    /// This leg used to read the manifest body back from its tempfile
    /// AFTER the ingest and insert the edges with a `warn!`-and-continue
    /// arm per edge, so a failure left a live, servable index whose child
    /// manifests carried one fewer claim against the storage GC — and no
    /// sweep repairs a tree edge (the refcount reconcile derives
    /// `primary_content` / `metadata_blob` from the artifact row, and
    /// nothing relational records what a manifest references). A failed GET
    /// is retriable; a committed index with no claim was not.
    #[test]
    fn pull_through_by_digest_with_failing_member_edge_fails_the_pull() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, member_rows, index_present, event_batches) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );
            let batches_before = mocks.events.appended_batches().len();
            mocks.content_references.fail_next_insert_for_kind(
                "oci_index_member",
                DomainError::Invariant("simulated oci_index_member insert failure".into()),
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(repo_id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap()
                .len();
            let index_present = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let event_batches = mocks.events.appended_batches().len() - batches_before;
            (status, member_rows, index_present, event_batches)
        });
        assert_ne!(
            status,
            StatusCode::OK,
            "a failed claim on a child manifest's bytes must fail the pull, not serve 200 \
             over an index that never recorded it"
        );
        assert_eq!(member_rows, 0, "no oci_index_member row landed");
        assert!(
            !index_present,
            "no index artifact may survive the rolled-back pull"
        );
        assert_eq!(
            event_batches, 0,
            "no event may survive the rolled-back pull — not even ArtifactIngested"
        );
    }

    /// The counter-assertion for the digest-ref leg: ONE lifecycle call
    /// carries the index artifact AND its `oci_index_member` claim.
    #[test]
    fn pull_through_by_digest_commits_member_claims_with_the_index_transition() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let (status, index_edges, carrying) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let index = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .expect("pulled-through index must be committed as an artifact");
            let index_edges: Vec<(String, String)> = mocks
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == index.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            let carrying = mocks
                .lifecycle
                .ingest_edges()
                .into_iter()
                .filter(|(id, _)| *id == index.id)
                .count();
            (status, index_edges, carrying)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            index_edges,
            vec![
                ("primary_content".to_string(), hex.clone()),
                ("oci_index_member".to_string(), child_hex.to_string()),
            ],
            "the index's claim on its own bytes and on its child's, in one call"
        );
        assert_eq!(
            carrying, 1,
            "one transition carries the index's whole edge set"
        );
    }

    /// **Acceptance, tag-ref leader leg.** The same rollback for the other
    /// leader leg. Separate test rather than a parameterisation because the
    /// two legs are separate closures with separately-captured state — the
    /// tag leg additionally resolves its digest from the upstream's
    /// `Docker-Content-Digest` and writes a tag→digest ref — and a
    /// conversion applied to one and missed on the other is exactly the
    /// drift this audit keeps finding.
    #[test]
    fn pull_through_by_tag_with_failing_member_edge_fails_the_pull() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, member_rows, index_present, event_batches) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "latest",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );
            let batches_before = mocks.events.appended_batches().len();
            mocks.content_references.fail_next_insert_for_kind(
                "oci_index_member",
                DomainError::Invariant("simulated oci_index_member insert failure".into()),
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/latest");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(repo_id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap()
                .len();
            let index_present = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let event_batches = mocks.events.appended_batches().len() - batches_before;
            (status, member_rows, index_present, event_batches)
        });
        assert_ne!(
            status,
            StatusCode::OK,
            "a failed claim on a child manifest's bytes must fail the tag pull too"
        );
        assert_eq!(member_rows, 0, "no oci_index_member row landed");
        assert!(
            !index_present,
            "no index artifact may survive the rolled-back tag pull"
        );
        assert_eq!(
            event_batches, 0,
            "no event may survive the rolled-back tag pull"
        );
    }

    /// The counter-assertion for the tag-ref leg.
    #[test]
    fn pull_through_by_tag_commits_member_claims_with_the_index_transition() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, index_edges, carrying) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "latest",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: INDEX_MEDIA.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/latest");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();

            let index = mocks
                .artifacts
                .find_by_path(
                    repo_id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .expect("pulled-through index must be committed as an artifact");
            let index_edges: Vec<(String, String)> = mocks
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == index.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            let carrying = mocks
                .lifecycle
                .ingest_edges()
                .into_iter()
                .filter(|(id, _)| *id == index.id)
                .count();
            (status, index_edges, carrying)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            index_edges,
            vec![
                ("primary_content".to_string(), hex.clone()),
                ("oci_index_member".to_string(), child_hex.to_string()),
            ],
            "the index's claim on its own bytes and on its child's, in one call"
        );
        assert_eq!(
            carrying, 1,
            "one transition carries the index's whole edge set"
        );
    }

    /// **Acceptance, coalesced follower.** A failed `oci_index_member`
    /// claim fails the follower's own registration: no row in the
    /// follower's repository, no event, no edge — and `Internal` rather
    /// than `Ingested`.
    ///
    /// The follower is the leg with no row to inherit: `DedupKey` is
    /// cross-repository by design, so a follower whose target repository
    /// differs from the leader's mints its own row from the
    /// already-CAS-resident bytes. It used to insert its membership edges
    /// after that row committed, keyed on the id the register returned, with
    /// a `warn!`-and-continue arm — a 200 over a row whose constituents
    /// nothing was keeping alive. The read now precedes the mint (keyed on
    /// the content hash, which is all it ever needed) and the claims ride
    /// the transition.
    #[test]
    fn coalesced_follower_with_failing_member_edge_registers_nothing() {
        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (variant, member_rows, follower_rows, event_batches) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());

            // Only the LEADER's row exists, so `finalise_manifest_pull`
            // takes its cross-repo follower branch for `follower_repo`.
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );
            let batches_before = mocks.events.appended_batches().len();
            mocks.content_references.fail_next_insert_for_kind(
                "oci_index_member",
                DomainError::Invariant("simulated oci_index_member insert failure".into()),
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "dockerhub/library/nginx",
                &format!("sha256:{hex}"),
                content_hash.clone(),
                /*write_tag=*/ false,
            )
            .await;

            let child_hash: ContentHash = child_hex.parse().unwrap();
            let member_rows = mocks
                .content_references
                .find_by_target(follower_repo.id, &child_hash, Some("oci_index_member"))
                .await
                .unwrap()
                .len();
            let follower_rows = mocks
                .artifacts
                .find_by_path(
                    follower_repo.id,
                    &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                )
                .await
                .unwrap()
                .is_some();
            let event_batches = mocks.events.appended_batches().len() - batches_before;
            (
                manifest_outcome_variant_name(&outcome),
                member_rows,
                follower_rows,
                event_batches,
            )
        });
        assert_eq!(
            variant, "Internal",
            "a failed claim on a child manifest's bytes must fail the follower's \
             registration, not serve 200 over a row that never recorded it"
        );
        assert_eq!(member_rows, 0, "no oci_index_member row landed");
        assert!(
            !follower_rows,
            "no follower artifact row may survive the rolled-back registration"
        );
        assert_eq!(
            event_batches, 0,
            "no event may survive the rolled-back registration"
        );
    }

    /// The counter-assertion for the follower: ONE lifecycle call carries
    /// the follower's own row AND its `oci_index_member` claim, with the
    /// claim scoped to the FOLLOWER's repository (the leader's row is a
    /// different unit of work with its own edges).
    #[test]
    fn coalesced_follower_commits_member_claims_with_its_own_transition() {
        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());

            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "dockerhub/library/nginx",
                &format!("sha256:{hex}"),
                content_hash,
                /*write_tag=*/ false,
            )
            .await;
            let follower_artifact = match outcome {
                UpstreamManifestPullOutcome::Ingested { artifact, .. } => {
                    assert_eq!(artifact.repository_id, follower_repo.id);
                    artifact
                }
                other => panic!(
                    "expected Ingested from cross-repo follower re-register; got {}",
                    manifest_outcome_variant_name(&other)
                ),
            };

            let follower_edges: Vec<(String, String)> = mocks
                .lifecycle
                .ingest_edge_kinds()
                .into_iter()
                .filter(|(id, _, _)| *id == follower_artifact.id)
                .map(|(_, kind, target)| (kind, target))
                .collect();
            assert_eq!(
                follower_edges,
                vec![
                    ("primary_content".to_string(), hex.clone()),
                    ("oci_index_member".to_string(), child_hex.to_string()),
                ],
                "the follower's own row claims its bytes and its child's, in one call"
            );
            // `register_by_hash_inner` commits once for this row — the mint,
            // the quarantine gate, the gate's enqueues and the whole edge set
            // in one transaction. Exactly one transition carries edges and it
            // carries all of them: the row and its claims are a single atomic
            // unit, not a mint followed by a top-up.
            let edge_carrying: Vec<usize> = mocks
                .lifecycle
                .ingest_edges()
                .into_iter()
                .filter(|(id, edges)| *id == follower_artifact.id && !edges.is_empty())
                .map(|(_, edges)| edges.len())
                .collect();
            assert_eq!(
                edge_carrying,
                vec![2],
                "exactly one transition carries the follower row's whole edge set"
            );
        });
    }

    /// The membership edges of a digest-ref manifest pull must exist for
    /// EVERY repository whose row the pull creates — not only for the
    /// one that happened to win the coalescing race.
    ///
    /// `try_upstream_manifest_pull_by_digest` keys its single-flight
    /// window on `DedupKey::blob_by_hash`, which is keyed purely by
    /// content hash and is therefore CROSS-REPOSITORY: exactly one of
    /// two concurrent callers asking for the same manifest digest in two
    /// different repositories runs the fetch closure — and that closure
    /// is where the edges are registered, against the LEADER's repo. The
    /// loser lands in `finalise_manifest_pull`'s `Ok(None)` arm (no row
    /// in its own repo) and mints one via `register_existing_cas_blob`.
    ///
    /// Before the follower-side registration existed, that minted row
    /// was served 200 with NO `oci_config` / `oci_layer` edges at all —
    /// so its config and layer blobs lost both the
    /// referenced-tree-descendant carve-out that anchors their
    /// quarantine window and the GC keepalive those edges provide. The
    /// assertion below is deliberately race-winner-agnostic (BOTH repos
    /// must carry both edges), which is what distinguishes the fixed
    /// behaviour from the broken one no matter which caller wins.
    #[test]
    fn cross_repo_coalesced_follower_registers_oci_config_and_layer_edges() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let config_hex = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
        let layer_hex = "6b51d431df5d7f141cbececcf79edf3dd861c3b4069f0b11661a3eefacbba918";
        let single_image_media = "application/vnd.oci.image.manifest.v1+json";
        let content = format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{single_image_media}\",\
             \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
             \"digest\":\"sha256:{config_hex}\",\"size\":0}},\
             \"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
             \"digest\":\"sha256:{layer_hex}\",\"size\":0}}]}}"
        )
        .into_bytes();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let digest_ref = format!("sha256:{hex}");

        let per_repo = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            mocks.repositories.insert(repo_a.clone());
            mocks.repositories.insert(repo_b.clone());
            seed_upstream_mapping(&mocks, repo_a.id);
            seed_upstream_mapping(&mocks, repo_b.id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: single_image_media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let name = format!("{UP_PREFIX}{UP_NAME}");
            let accept = vec![single_image_media.to_string()];

            let ctx_a = ctx.clone();
            let repo_a2 = repo_a.clone();
            let name_a = name.clone();
            let ref_a = digest_ref.clone();
            let accept_a = accept.clone();
            let h1 = tokio::spawn(async move {
                try_upstream_manifest_pull(&ctx_a, &repo_a2, &name_a, &ref_a, accept_a).await
            });
            let ctx_b = ctx.clone();
            let repo_b2 = repo_b.clone();
            let name_b = name.clone();
            let ref_b = digest_ref.clone();
            let h2 = tokio::spawn(async move {
                try_upstream_manifest_pull(&ctx_b, &repo_b2, &name_b, &ref_b, accept).await
            });
            let (o1, o2) = (h1.await.unwrap(), h2.await.unwrap());
            for (label, outcome) in [("repo-a", &o1), ("repo-b", &o2)] {
                assert!(
                    matches!(outcome, UpstreamManifestPullOutcome::Ingested { .. }),
                    "{label}'s digest-ref pull must succeed (leader or follower alike)"
                );
            }

            let config_hash: ContentHash = config_hex.parse().unwrap();
            let layer_hash: ContentHash = layer_hex.parse().unwrap();
            let mut out = Vec::new();
            for (label, repo) in [("repo-a", &repo_a), ("repo-b", &repo_b)] {
                let manifest_id = mocks
                    .artifacts
                    .find_by_path(
                        repo.id,
                        &format!("manifests/dockerhub/library/nginx/sha256:{hex}"),
                    )
                    .await
                    .unwrap()
                    .expect("each repo gets its own manifest row")
                    .id;
                let config_rows = mocks
                    .content_references
                    .find_by_target(repo.id, &config_hash, Some("oci_config"))
                    .await
                    .unwrap();
                let layer_rows = mocks
                    .content_references
                    .find_by_target(repo.id, &layer_hash, Some("oci_layer"))
                    .await
                    .unwrap();
                out.push((label, manifest_id, config_rows, layer_rows));
            }
            out
        });

        for (label, manifest_id, config_rows, layer_rows) in per_repo {
            assert_eq!(
                config_rows.len(),
                1,
                "{label} must carry exactly one oci_config edge whether it led the \
                 cross-repo coalesce or followed it"
            );
            assert_eq!(
                layer_rows.len(),
                1,
                "{label} must carry exactly one oci_layer edge whether it led the \
                 cross-repo coalesce or followed it"
            );
            assert_eq!(
                config_rows[0].source_artifact_id, manifest_id,
                "{label}'s oci_config edge must be sourced from ITS OWN manifest row, \
                 not the leader's"
            );
            assert_eq!(
                layer_rows[0].source_artifact_id, manifest_id,
                "{label}'s oci_layer edge must be sourced from ITS OWN manifest row, \
                 not the leader's"
            );
        }
    }

    /// Manifest pull-through threads `ManifestFetch.last_modified`
    /// onto the minted `Artifact.upstream_published_at`. Symmetric with
    /// the OCI blob path tested in `blobs.rs`; without this,
    /// `trust_upstream_publish_time = true` would release every
    /// layer/config blob in an image on its own upstream age while the
    /// manifest stayed anchored on `ingested_at` and 503'd `docker pull`
    /// after every other artifact already passed quarantine.
    #[test]
    fn manifest_upstream_published_at_threaded_from_last_modified() {
        use chrono::DateTime;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("by-digest-lm");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");
        let last_modified: DateTime<Utc> = DateTime::parse_from_rfc3339("2024-07-04T18:30:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let recorded_published_at = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: Some(last_modified),
                },
            );

            let lifecycle = mocks.lifecycle.clone();
            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "expected exactly one Artifact transition (the manifest ingest)"
            );
            transitions[0].0.upstream_published_at
        });

        assert_eq!(
            recorded_published_at,
            Some(last_modified),
            "OCI manifest Last-Modified must thread onto \
             Artifact.upstream_published_at via VerifiedIngestRequest"
        );
    }

    /// `None` `Last-Modified` on the manifest fetch yields a
    /// `None` artifact hint. Common case (Docker Hub's `Last-Modified`
    /// is often on the blob, not the manifest); must not error or
    /// silently substitute `ingested_at`.
    #[test]
    fn manifest_upstream_published_at_none_when_last_modified_absent() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("by-digest-no-lm");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex}");

        let recorded_published_at = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let lifecycle = mocks.lifecycle.clone();
            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            transitions[0].0.upstream_published_at
        });

        assert_eq!(
            recorded_published_at, None,
            "absent Last-Modified must yield None, not an ingest failure \
             or a fallback to ingested_at"
        );
    }

    /// No upstream mapping configured → 404 MANIFEST_UNKNOWN
    /// (behaviour for repos without an upstream).
    #[test]
    fn pull_through_not_configured_returns_404_manifest_unknown() {
        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo);
            // No upstream mapping seeded.
            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/missing-tag");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
        assert_eq!(parsed["errors"][0]["detail"]["reference"], "missing-tag");
    }

    /// Mapping configured, upstream returns "not found" → 404
    /// MANIFEST_UNKNOWN (the upstream confirms absence; same wire
    /// shape as a local-only miss).
    #[test]
    fn pull_through_upstream_not_found_returns_404_manifest_unknown() {
        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            // No insert_manifest — mock returns the `upstream:not_found`
            // sentinel that the helper's classifier maps to
            // UpstreamNotFound.
            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/no-such-tag");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    /// Digest pull, upstream returns bytes whose SHA-256 disagrees
    /// with the requested digest → 502 BAD_GATEWAY.
    /// `IngestUseCase::ingest` emits `Conflict` because
    /// `declared_sha256` (the requested digest) does not match the
    /// computed hash; the helper collapses that to ChecksumMismatch.
    #[test]
    fn pull_through_checksum_mismatch_returns_502() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // Ask for digest_a but ship body_b. The helper sets
        // declared_sha256 = digest_a; the ingest computes sha256(body_b)
        // and rejects on Conflict.
        let body_a = admissible_manifest_body("mismatch-a");
        let body_b = admissible_manifest_body("mismatch-b");
        let hex_a = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&body_a))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";
        let digest_ref = format!("sha256:{hex_a}");

        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                &digest_ref,
                ManifestFetch {
                    bytes: body_b.clone(),
                    media_type: media.into(),
                    declared_digest: Some(digest_ref.clone()),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/{digest_ref}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert_eq!(
            parsed["errors"][0]["detail"]["reason"],
            "upstream manifest digest did not match request digest"
        );
    }

    /// Regression guard: skopeo pulls a multi-arch tag like
    /// `alpine:3.19`, the upstream returns
    /// `application/vnd.oci.image.index.v1+json`, the pull-through
    /// ingests it cleanly, and skopeo's request carries the standard
    /// containers/image multi-Accept set (image manifest, image index,
    /// Docker manifest, Docker manifest list). Server MUST serve `200`
    /// with the index body and `Content-Type` echoing the index media
    /// type so docker / skopeo dispatch correctly.
    ///
    /// Previously the pull-through ingested the index but the immediate
    /// serve-back returned 406 `MANIFEST_UNKNOWN` (`manifest media type
    /// not acceptable`). Pin the multi-Accept skopeo flow so a
    /// regression that re-breaks index serving is caught here, not in
    /// the e2e.
    #[test]
    fn pull_through_by_tag_serves_oci_image_index_to_skopeo_multi_accept() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        // Synthetic image-index payload — skopeo only inspects the
        // bytes after we serve them back; we just need the SHA-256
        // for the digest header check.
        let content =
            admissible_index_body("application/vnd.oci.image.index.v1+json", &"a".repeat(64));
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let index_media = "application/vnd.oci.image.index.v1+json";
        // The Accept header containers/image (skopeo) sends by default —
        // covers OCI single-image + OCI index + Docker v2 manifest +
        // Docker v2 manifest list.
        let skopeo_accept = "application/vnd.oci.image.manifest.v1+json, \
                             application/vnd.oci.image.index.v1+json, \
                             application/vnd.docker.distribution.manifest.v2+json, \
                             application/vnd.docker.distribution.manifest.list.v2+json";

        let (status, content_type, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "3.19",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: index_media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/3.19");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, skopeo_accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, content_type, body)
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "skopeo's multi-Accept must serve a freshly-ingested image-index without 406"
        );
        assert_eq!(content_type.as_deref(), Some(index_media),
            "Content-Type echo must match the upstream-supplied media type so docker/skopeo dispatch on it correctly");
        assert_eq!(body, content);
    }

    /// Mirror smoke regression: skopeo's default `skopeo copy` (no
    /// `--all`) sends `Accept: application/vnd.oci.image.manifest.v1+json`
    /// only — index types are NOT in the Accept set. Docker Hub's
    /// `alpine:3.19` is multi-arch and the upstream returns an
    /// `application/vnd.oci.image.index.v1+json` regardless. The
    /// pull-through ingests the index correctly. The serve-back must
    /// then return 200 with the index body (Content-Type echoing
    /// the index media-type), not 406, because every real registry
    /// (Docker Hub, GHCR, Quay, Harbor) does the same and every real
    /// client (skopeo, docker, podman, containerd) handles it. A
    /// strict 406 here breaks the mirror use case for every
    /// multi-arch image, which is most of them.
    ///
    /// Cross-vendor symmetry: same expectation for Docker v2
    /// manifest list when the request Accept is just the Docker v2
    /// manifest type.
    #[test]
    fn pull_through_oci_index_served_to_single_manifest_accept() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content =
            admissible_index_body("application/vnd.oci.image.index.v1+json", &"a".repeat(64));
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let index_media = "application/vnd.oci.image.index.v1+json";
        // The skopeo single-platform copy default — only the
        // single-image manifest type, no index types.
        let single_image_accept = "application/vnd.oci.image.manifest.v1+json";

        let (status, content_type, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "3.19",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: index_media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/3.19");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, single_image_accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, content_type, body)
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "stored OCI image index must be served when client asks for OCI single-image \
             manifest — every real registry does this and the mirror flow is unusable without it"
        );
        assert_eq!(
            content_type.as_deref(),
            Some(index_media),
            "Content-Type must echo the actual stored media-type so docker/skopeo dispatches \
             on it correctly"
        );
        assert_eq!(body, content);
    }

    /// Docker v2 mirror counterpart: stored Docker v2 manifest list,
    /// client Accept is just the Docker v2 single manifest. Same
    /// reasoning as the OCI variant — every real registry serves
    /// the list, every real client handles it.
    #[test]
    fn pull_through_docker_manifest_list_served_to_v2_manifest_accept() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_index_body(
            "application/vnd.docker.distribution.manifest.list.v2+json",
            &"a".repeat(64),
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let list_media = "application/vnd.docker.distribution.manifest.list.v2+json";
        let v2_manifest_accept = "application/vnd.docker.distribution.manifest.v2+json";

        let (status, content_type, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "latest",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: list_media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/latest");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, v2_manifest_accept)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, content_type, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some(list_media));
        assert_eq!(body, content);
    }

    /// Negative regression guard: a request Accept that is genuinely
    /// disjoint from the stored type (e.g. `application/json`) must
    /// still 406. The index/manifest leniency is specific to OCI /
    /// Docker manifest type relationships, not a blanket bypass of
    /// content negotiation.
    #[test]
    fn pull_through_disjoint_accept_still_returns_406() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("disjoint-accept");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "v1",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/v1");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, "application/json")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        });
        assert_eq!(
            status,
            StatusCode::NOT_ACCEPTABLE,
            "genuinely disjoint Accept must still 406 — leniency is OCI/Docker manifest-pair \
             specific"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_UNKNOWN");
    }

    /// Mapping configured, upstream returns a non-404 error (5xx /
    /// network) → 502 BAD_GATEWAY with the
    /// `upstream manifest fetch failed` reason.
    #[test]
    fn pull_through_upstream_unavailable_returns_502() {
        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            seed_upstream_mapping(&mocks, repo_id);
            // Inject a non-`not_found` error so the helper classifies
            // it as UpstreamUnavailable rather than UpstreamNotFound.
            mocks
                .upstream_proxy
                .fail_next_manifest_with(DomainError::Invariant(
                    "upstream:5xx:gateway timeout".into(),
                ));
            let router = manifest_router(ctx);
            let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/some-tag");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert_eq!(
            parsed["errors"][0]["detail"]["reason"],
            "upstream manifest fetch failed"
        );
    }

    /// Tag-mode pull whose upstream response omits
    /// `Docker-Content-Digest` MUST be refused with `502 BAD_GATEWAY`
    /// (ADR 0006). The pre-fix code fell back to
    /// `upstream_digest := sha256(received_bytes)`, making the
    /// `IngestUseCase::ingest_verified` comparison a tautology and
    /// emitting `ChecksumVerified` for self-verified content. That
    /// broke the chain of custody — `ChecksumVerified` must only attest
    /// to upstream-supplied digests.
    ///
    /// Acceptance bars enforced here:
    /// 1. Status is 502 Bad Gateway.
    /// 2. NO `ChecksumVerified` event was appended to the event store.
    /// 3. `hort_upstream_checksum_total{format="oci",result="checksum_missing"}`
    ///    ticked exactly once.
    #[test]
    fn pull_through_tag_missing_docker_content_digest_returns_502() {
        use hort_domain::events::DomainEvent;
        use hort_domain::ports::upstream_proxy::ManifestFetch;
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};
        use metrics_util::{CompositeKey, MetricKind};

        let content = br#"{"schemaVersion":2,"naked":"yes"}"#.to_vec();
        let media = "application/vnd.oci.image.manifest.v1+json";

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        let (status, body, appended_batches) = metrics::with_local_recorder(&recorder, || {
            run(async {
                let handle = PrometheusBuilder::new().build_recorder().handle();
                let (ctx, mocks) = build_mock_ctx(handle);
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                mocks.repositories.insert(repo);

                seed_upstream_mapping(&mocks, repo_id);
                // Upstream returns the manifest body but omits
                // Docker-Content-Digest entirely (declared_digest = None).
                // In the pre-fix code this triggered the self-hash
                // fallback; post-fix it MUST be refused with 502 before
                // any ingest event fires.
                mocks.upstream_proxy.insert_manifest(
                    UP_PREFIX,
                    UP_NAME,
                    "v1",
                    ManifestFetch {
                        bytes: content.clone(),
                        media_type: media.into(),
                        declared_digest: None,
                        last_modified: None,
                    },
                );

                let router = manifest_router(ctx);
                let uri = format!("/v2/myrepo/{UP_PREFIX}{UP_NAME}/manifests/v1");
                let resp = router
                    .oneshot(
                        Request::get(&uri)
                            .header(ACCEPT, media)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                let appended = mocks.events.appended_batches();
                (status, body, appended)
            })
        });

        // Acceptance bar 1: 502 Bad Gateway with the manifest envelope
        // and a `checksum_missing` reason.
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "tag pull whose upstream omits Docker-Content-Digest MUST 502"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
        assert_eq!(
            parsed["errors"][0]["detail"]["reason"],
            "upstream did not supply Docker-Content-Digest for tag pull",
            "envelope must name the missing-digest reason so operators can diagnose"
        );

        // Acceptance bar 2: NO ChecksumVerified event landed in the
        // store. The pre-fix code self-hashed the bytes and emitted
        // ChecksumVerified; the audit invariant is that
        // ChecksumVerified only attests to upstream-supplied digests.
        let mut verified_events = 0usize;
        for batch in &appended_batches {
            for ev in &batch.events {
                if matches!(ev.event, DomainEvent::ChecksumVerified(_)) {
                    verified_events += 1;
                }
            }
        }
        assert_eq!(
            verified_events, 0,
            "ChecksumVerified MUST NOT fire when the upstream provided no digest to verify against"
        );

        // Acceptance bar 3: hort_upstream_checksum_total{result="checksum_missing"}
        // ticked exactly once for the OCI format.
        let snapshot = snapshotter.snapshot();
        let entries = snapshot.into_vec();
        let mut found_value: Option<u64> = None;
        for (ck, _, _, dv) in &entries {
            if ck.kind() != MetricKind::Counter || ck.key().name() != "hort_upstream_checksum_total"
            {
                continue;
            }
            let labels: std::collections::HashMap<&str, &str> =
                ck.key().labels().map(|l| (l.key(), l.value())).collect();
            if labels.get("format") == Some(&"oci")
                && labels.get("result") == Some(&"checksum_missing")
            {
                if let DebugValue::Counter(v) = dv {
                    found_value = Some(*v);
                }
            }
        }
        let names: Vec<&str> = entries
            .iter()
            .map(|(ck, _, _, _): &(CompositeKey, _, _, _)| ck.key().name())
            .collect();
        assert_eq!(
            found_value,
            Some(1),
            "hort_upstream_checksum_total{{format=oci,result=checksum_missing}} must tick exactly once; \
             seen metric names: {names:?}"
        );
    }

    // -- DB-error collapse guard ------------------------------------------

    #[test]
    fn get_manifest_returns_500_on_repo_lookup_infra_error() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories
                .fail_next_find_by_key(DomainError::Invariant("simulated pool exhaustion".into()));
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/some-tag";
            let resp = router
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        hort_http_core::error::assert_no_internal_leakage(status, &body);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "INTERNAL");
    }

    // ---- PullDedup wrap-coverage tests --------------------
    //
    // OCI manifest pull has two distinct dedup-key shapes:
    //
    //  - **Tag-ref** (no `:` in reference): `coalesce_to_hash` keyed on
    //    a metadata key `(format=oci, repo_id, /v2/{name}/manifests/{tag})`
    //    (broadcasts the resolved hash, not the bytes — ADR 0026).
    //  - **Digest-ref** (`sha256:<hex>` in reference): `coalesce_blob`
    //    keyed on `blob_by_hash("sha256", &hex, …)`.
    //
    // We test the tag-ref shape end-to-end here (concurrent +
    // negative-cache). The digest-ref shape shares the same
    // `coalesce_blob` mechanics as `try_upstream_blob_pull` (covered by
    // `blobs.rs` tests).

    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use metrics_util::CompositeKey;

    type SnapshotRow = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    );

    fn capture_metrics<F, Fut>(f: F) -> Vec<SnapshotRow>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter: Snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(f());
        });
        snapshotter.snapshot().into_vec()
    }

    fn sum_counter_for_outcome(rows: &[SnapshotRow], outcome: &str) -> u64 {
        let mut total = 0u64;
        for (ckey, _u, _d, value) in rows {
            let k = ckey.key();
            if k.name() != "hort_pull_dedup_total" {
                continue;
            }
            let mut hit = false;
            for label in k.labels() {
                if label.key() == "outcome" && label.value() == outcome {
                    hit = true;
                }
            }
            if hit {
                if let DebugValue::Counter(n) = value {
                    total = total.saturating_add(*n);
                }
            }
        }
        total
    }

    /// Render `UpstreamManifestPullOutcome`'s variant discriminator
    /// without depending on `Debug` (the `Ingested` variant carries
    /// an `Artifact` row that the production type intentionally does
    /// not derive `Debug` on).
    fn manifest_outcome_variant_name(o: &UpstreamManifestPullOutcome) -> &'static str {
        match o {
            UpstreamManifestPullOutcome::Ingested { .. } => "Ingested",
            UpstreamManifestPullOutcome::NotConfigured => "NotConfigured",
            UpstreamManifestPullOutcome::UpstreamNotFound => "UpstreamNotFound",
            UpstreamManifestPullOutcome::CurationBlocked => "CurationBlocked",
            UpstreamManifestPullOutcome::ChecksumMismatch => "ChecksumMismatch",
            UpstreamManifestPullOutcome::UpstreamUnavailable => "UpstreamUnavailable",
            UpstreamManifestPullOutcome::UpstreamDigestMissing => "UpstreamDigestMissing",
            UpstreamManifestPullOutcome::ManifestTooLarge { .. } => "ManifestTooLarge",
            UpstreamManifestPullOutcome::UnassessableComposition => "UnassessableComposition",
            UpstreamManifestPullOutcome::Internal => "Internal",
        }
    }

    // ---------------- finalise_manifest_pull: follower media-type ----------------

    /// Drive `finalise_manifest_pull` directly through its cross-repo
    /// follower branch (requested path absent in this repo) with the
    /// leader's row + `oci_media_type` metadata pre-seeded in a DIFFERENT
    /// repo, and return the media-type stamped on the follower's
    /// re-registered row.
    ///
    /// This is the exact shape a coalesced follower hits when the leader
    /// ingested into another repo (`DedupKey::blob_by_hash` is cross-repo,
    /// ADR 0026): the follower registers its own per-repo row from the
    /// already-CAS-present bytes.
    fn follower_reregister_media_type(leader_media: &str) -> String {
        run(async {
            let h = harness();
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            // Distinct repos are the whole point — the follower serves a
            // repo the leader never ingested into.
            assert_ne!(leader_repo.id, follower_repo.id);
            h.repositories.insert(leader_repo.clone());
            h.repositories.insert(follower_repo.clone());

            // Manifest bytes are content-addressed; the leader's stored
            // `oci_media_type` is authoritative for exactly these bytes.
            // The body is built to the shape the leader declared, so the
            // fixture states the truth about the bytes the follower's own
            // admission gate reads back — and the leader media rides in it,
            // so each case's bytes and hash stay distinct.
            let content = if crate::manifests_write::is_index_media_type(leader_media) {
                admissible_index_body(leader_media, &"b".repeat(64))
            } else {
                admissible_manifest_body(leader_media)
            };
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            // Seed ONLY the leader's row + metadata (in leader_repo). The
            // follower_repo has no row → the Ok(None) branch fires.
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(leader_media),
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &h.ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash,
                /*write_tag=*/ false,
            )
            .await;

            match outcome {
                UpstreamManifestPullOutcome::Ingested { artifact, .. } => {
                    // The follower re-registered a NEW per-repo row.
                    assert_eq!(
                        artifact.repository_id, follower_repo.id,
                        "follower must register its own per-repo row"
                    );
                    artifact.content_type
                }
                other => panic!(
                    "expected Ingested from cross-repo follower re-register; got {}",
                    manifest_outcome_variant_name(&other)
                ),
            }
        })
    }

    /// The coalesced-follower leg enqueues eager child ingest for ITS OWN
    /// repository. The dedupe key is per-repository (ADR 0054 anchors per
    /// row), so the leader's enqueue against the leader's repository
    /// covers nothing here — a follower that skipped the enqueue would
    /// leave every child of its index on the lazy path.
    #[test]
    fn coalesced_follower_enqueues_child_ingest_for_its_own_repository() {
        let child_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child_hex);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (follower_repo_id, enqueues) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());

            // Only the LEADER's row exists, so `finalise_manifest_pull`
            // takes its cross-repo follower branch for `follower_repo`.
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "dockerhub/library/nginx",
                &format!("sha256:{hex}"),
                content_hash,
                /*write_tag=*/ false,
            )
            .await;
            match outcome {
                UpstreamManifestPullOutcome::Ingested { artifact, .. } => assert_eq!(
                    artifact.repository_id, follower_repo.id,
                    "follower must register its own per-repo row"
                ),
                other => panic!(
                    "expected Ingested from cross-repo follower re-register; got {}",
                    manifest_outcome_variant_name(&other)
                ),
            }
            (follower_repo.id, child_ingest_enqueues(&mocks))
        });

        assert_eq!(
            enqueues.len(),
            1,
            "the follower leg queues its index's declared child for its OWN repository"
        );
        let row = &enqueues[0];
        assert_eq!(
            row.params["repository_id"],
            serde_json::json!(follower_repo_id)
        );
        assert_eq!(row.params["requested_name"], "dockerhub/library/nginx");
        assert_eq!(
            row.idempotency_key.as_str(),
            format!("{CHILD_INGEST_KIND}:{follower_repo_id}:sha256:{child_hex}"),
            "keyed on the FOLLOWER's repository — the leader's row is a different \
             unit of work with its own quarantine anchor"
        );
    }

    /// Regression (issue #15, Item 5): a cross-repo / coalesced follower
    /// re-registering an image INDEX must keep
    /// `application/vnd.oci.image.index.v1+json`, NOT collapse to the
    /// single-image `DEFAULT_MEDIA_TYPE`. This is the mislabel the fix
    /// closes: the follower reads the leader's authoritative stored type
    /// rather than hardcoding single-image.
    #[test]
    fn follower_reregister_preserves_oci_index_media_type() {
        let mt = follower_reregister_media_type(OCI_INDEX);
        assert_eq!(
            mt, OCI_INDEX,
            "cross-repo follower re-register must preserve the image-index \
             media-type, not the single-image default"
        );
        assert_ne!(
            mt, DEFAULT_MEDIA_TYPE,
            "an index must NOT be mislabeled single-image on follower re-register"
        );
    }

    /// Companion to the index case: a Docker manifest LIST keeps its list
    /// type through the same follower re-register path.
    #[test]
    fn follower_reregister_preserves_docker_manifest_list_media_type() {
        let mt = follower_reregister_media_type(DOCKER_V2_MANIFEST_LIST);
        assert_eq!(
            mt, DOCKER_V2_MANIFEST_LIST,
            "cross-repo follower re-register must preserve the Docker \
             manifest-list media-type"
        );
    }

    /// Companion guard: single-image re-register behaviour is UNCHANGED —
    /// a re-registered single-image manifest still carries the
    /// single-image type. This proves the fix is a no-op for the common
    /// case (it only stops mislabeling indexes; it does not relabel
    /// single-image manifests).
    #[test]
    fn follower_reregister_single_image_is_unchanged() {
        let mt = follower_reregister_media_type(DEFAULT_MEDIA_TYPE);
        assert_eq!(
            mt, DEFAULT_MEDIA_TYPE,
            "single-image follower re-register must stay single-image"
        );
    }

    /// When the leader's cross-repo row has no `oci_media_type` metadata
    /// (e.g. a pre-metadata-migration artifact) the follower degrades to
    /// the established single-image default — the same fallback
    /// `resolve_media_type` applies. Covers the None-metadata branch of
    /// `follower_media_type_for_hash`.
    #[test]
    fn follower_reregister_falls_back_to_default_when_type_unknown() {
        let mt = run(async {
            let h = harness();
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            h.repositories.insert(leader_repo.clone());
            h.repositories.insert(follower_repo.clone());

            let content = admissible_manifest_body("no-metadata");
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            // `None` media_type → no metadata row for the leader's artifact.
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                leader_repo.id,
                &hex,
                &content,
                None,
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            match finalise_manifest_pull(
                &h.ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash,
                false,
            )
            .await
            {
                UpstreamManifestPullOutcome::Ingested { artifact, .. } => artifact.content_type,
                other => panic!(
                    "expected Ingested; got {}",
                    manifest_outcome_variant_name(&other)
                ),
            }
        });
        assert_eq!(
            mt, DEFAULT_MEDIA_TYPE,
            "unknown stored type must fall back to the single-image default"
        );
    }

    /// **The coalesced-follower leg refuses what the ingesting leg would
    /// have refused.** The follower mints a per-repository row of its own —
    /// with its own tag resolution and its own GC claims — so a body whose
    /// closure the serve path cannot resolve is no more mirrorable here than
    /// it is on the leg that fetched it. The bytes already being CAS-resident
    /// does not make them servable.
    ///
    /// Reachable rather than theoretical: the leader's row may have been
    /// minted before this gate existed, or by a pod still running the
    /// previous release during a rolling upgrade. The follower is then the
    /// only thing standing between those bytes and a second unservable row.
    ///
    /// Positive control for this leg: `follower_reregister_single_image_is_unchanged`
    /// and `coalesced_follower_enqueues_child_ingest_for_its_own_repository`,
    /// both of which take this same branch over an admissible body and get
    /// their row.
    #[test]
    fn coalesced_follower_refuses_bytes_whose_body_does_not_parse() {
        let content = b"<html>this was never a manifest</html>".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (outcome, follower_row, edges) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());

            // Only the LEADER's row exists — the state a row minted before
            // this gate existed leaves — so `finalise_manifest_pull` takes
            // its cross-repo follower branch for `follower_repo`.
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(DEFAULT_MEDIA_TYPE),
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash.clone(),
                /*write_tag=*/ false,
            )
            .await;
            let follower_row = mocks
                .artifacts
                .find_by_repo_and_checksum(follower_repo.id, &content_hash)
                .await
                .expect("the artifact lookup answers");
            (
                manifest_outcome_variant_name(&outcome).to_string(),
                follower_row.is_some(),
                mocks.content_references.entry_count(),
            )
        });
        assert_eq!(
            outcome, "UnassessableComposition",
            "the follower answers the same admission refusal the leader would"
        );
        assert!(
            !follower_row,
            "and registers no row of its own for a body it cannot parse"
        );
        assert_eq!(edges, 0, "and claims nothing on its behalf");
    }

    /// **The follower takes the leader's stored type and does not derive its
    /// own.** Verified rather than assumed, because the follower holds the
    /// bytes — it reads them for its own admission gate — so deriving would
    /// have been available to it.
    ///
    /// Following the leader IS the derivation for every row this registry
    /// mints today: the dedup key is the content digest, so the leader's row
    /// holds `hort_domain::oci::stored_manifest_media_type` over byte-
    /// identical content. Where the two answers can differ is a leader row
    /// minted before that derivation existed, which is the case pinned here:
    /// its stored type is the upstream header it was given, while the
    /// document's own `mediaType` says something else. The follower stays
    /// with the leader's, so **two rows for the same digest agree about what
    /// those bytes are** — deriving here would have made one repository
    /// serve a different `Content-Type` than another for one content
    /// address, which is worse than the stale label it would have corrected.
    /// Rewriting the stale rows is a migration decision of its own.
    #[test]
    fn follower_reregister_takes_the_leaders_stored_type_without_deriving() {
        // Index-shaped bytes whose own `mediaType` is the OCI index type …
        let content = index_body_declaring(
            Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
            "follower-follows-leader",
        );
        // … and a leader row carrying the OTHER vendor's index type, the
        // shape a header-derived row has.
        let leader_stored = hort_domain::oci::DOCKER_MANIFEST_LIST_MEDIA_TYPE;
        assert_ne!(
            hort_domain::oci::stored_manifest_media_type(&content),
            leader_stored,
            "the fixture's whole point: the two answers must differ, or the \
             assertion below cannot tell them apart"
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let stored = run(async {
            let h = harness();
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            h.repositories.insert(leader_repo.clone());
            h.repositories.insert(follower_repo.clone());
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(leader_stored),
                QuarantineStatus::None,
            );
            let content_hash: ContentHash = hex.parse().unwrap();
            match finalise_manifest_pull(
                &h.ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash,
                /*write_tag=*/ false,
            )
            .await
            {
                UpstreamManifestPullOutcome::Ingested { artifact, .. } => {
                    assert_eq!(
                        artifact.repository_id, follower_repo.id,
                        "follower must register its own per-repo row"
                    );
                    artifact.content_type
                }
                other => panic!(
                    "expected Ingested from cross-repo follower re-register; got {}",
                    manifest_outcome_variant_name(&other)
                ),
            }
        });
        assert_eq!(
            stored, leader_stored,
            "the follower's row carries the leader's stored type for these bytes"
        );
    }

    /// **The follower refuses a self-contradicting document too**, through
    /// the same admission call the ingesting legs make. The row it mints is a
    /// per-repository row of its own, with its own tag resolution and its own
    /// GC claims, so a document the leader's gate would have refused is no
    /// more mirrorable here — and the leader's row may well predate the gate
    /// or have been minted by a pod still running the previous release.
    ///
    /// Positive control for this leg:
    /// `follower_reregister_takes_the_leaders_stored_type_without_deriving`
    /// and `follower_reregister_single_image_is_unchanged`, which take this
    /// same branch over a self-consistent document and get their row.
    #[test]
    fn coalesced_follower_refuses_a_self_contradicting_document() {
        // An image type declared over a body that binds children.
        let content = index_body_declaring(
            Some(hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
            "follower-contradiction",
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (outcome, follower_row, edges) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some(hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE),
                QuarantineStatus::None,
            );
            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash.clone(),
                /*write_tag=*/ false,
            )
            .await;
            let follower_row = mocks
                .artifacts
                .find_by_repo_and_checksum(follower_repo.id, &content_hash)
                .await
                .expect("the artifact lookup answers");
            (
                manifest_outcome_variant_name(&outcome).to_string(),
                follower_row.is_some(),
                mocks.content_references.entry_count(),
            )
        });
        assert_eq!(
            outcome, "UnassessableComposition",
            "the follower answers the same admission refusal the leader would"
        );
        assert!(
            !follower_row,
            "and registers no row of its own for a document that contradicts itself"
        );
        assert_eq!(edges, 0, "and claims nothing on its behalf");
    }

    /// The follower's own boundary: an index that binds no children gets its
    /// per-repository row here too, with no membership edge to claim.
    ///
    /// The follower decides admission over the same bytes through the same
    /// call, so a document the ingesting leg mirrors must not be refused on
    /// the leg that merely registers it — otherwise a second repository
    /// proxying the same upstream answers `400` for a reference the first one
    /// serves, which is a difference no client can see a cause for.
    #[test]
    fn coalesced_follower_registers_an_index_that_binds_no_children() {
        let content = childless_index_body(
            "application/vnd.oci.image.index.v1+json",
            "follower-childless",
        );
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (outcome, follower_row, members) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let leader_repo = oci_repo("leader-mirror");
            let follower_repo = oci_repo("follower-mirror");
            assert_ne!(leader_repo.id, follower_repo.id);
            mocks.repositories.insert(leader_repo.clone());
            mocks.repositories.insert(follower_repo.clone());

            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                leader_repo.id,
                &hex,
                &content,
                Some("application/vnd.oci.image.index.v1+json"),
                QuarantineStatus::None,
            );

            let content_hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_manifest_pull(
                &ctx,
                &follower_repo,
                "library/app",
                &format!("sha256:{hex}"),
                content_hash.clone(),
                /*write_tag=*/ false,
            )
            .await;
            let follower_row = mocks
                .artifacts
                .find_by_repo_and_checksum(follower_repo.id, &content_hash)
                .await
                .expect("the artifact lookup answers");
            let members = follower_row
                .as_ref()
                .map(|a| {
                    mocks.content_references.closure_targets_of(
                        follower_repo.id,
                        a.id,
                        &["oci_index_member", "oci_config", "oci_layer"],
                    )
                })
                .unwrap_or_default();
            (
                manifest_outcome_variant_name(&outcome).to_string(),
                follower_row.is_some(),
                members,
            )
        });
        assert_eq!(
            outcome, "Ingested",
            "the follower admits what the leader would have admitted"
        );
        assert!(follower_row, "and registers its own row for it");
        assert!(
            members.is_empty(),
            "with nothing to claim, because the document binds nothing: {members:?}"
        );
    }

    /// Concurrent-coalesce test (tag-ref path): spawn two
    /// `tokio::spawn` requests against the same OCI manifest tag.
    /// The wrapped `coalesce_to_hash` call site at the manifest
    /// fetch leg must route both into a single coalescing window —
    /// exactly one `leader_started` increment, ≥ 1
    /// `follower_waited_hit` increment.
    #[test]
    fn concurrent_manifest_tag_callers_coalesce_into_one_leader_started() {
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let snap = capture_metrics(|| async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("oci-mirror");
            let repo_id = repo.id;
            mocks.repositories.insert(repo.clone());
            seed_upstream_mapping(&mocks, repo_id);

            let content = admissible_manifest_body("coalesce-test");
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let media = "application/vnd.oci.image.manifest.v1+json";
            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "v1",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let ctx_a = ctx.clone();
            let repo_a = repo.clone();
            // The resolver matches by `path_prefix` against the
            // requested name; the dispatcher passes the full
            // `<prefix><upstream_name>` (`dockerhub/library/nginx`),
            // not the bare upstream name.
            let full_name = format!("{UP_PREFIX}{UP_NAME}");
            let full_name_a = full_name.clone();
            let h1 = tokio::spawn(async move {
                try_upstream_manifest_pull(
                    &ctx_a,
                    &repo_a,
                    &full_name_a,
                    "v1",
                    vec![media.to_string()],
                )
                .await
            });
            let ctx_b = ctx.clone();
            let repo_b = repo.clone();
            let full_name_b = full_name.clone();
            let h2 = tokio::spawn(async move {
                try_upstream_manifest_pull(
                    &ctx_b,
                    &repo_b,
                    &full_name_b,
                    "v1",
                    vec![media.to_string()],
                )
                .await
            });

            let r1 = h1.await.unwrap();
            let r2 = h2.await.unwrap();
            // Both callers must see Ingested regardless of leader/
            // follower election — the post-coalesce
            // path lookup resolves the row the leader's
            // ingest wrote.
            assert!(
                matches!(r1, UpstreamManifestPullOutcome::Ingested { .. }),
                "task 1 must succeed (leader OR follower) with Ingested; got variant {}",
                manifest_outcome_variant_name(&r1)
            );
            assert!(
                matches!(r2, UpstreamManifestPullOutcome::Ingested { .. }),
                "task 2 must succeed (leader OR follower) with Ingested; got variant {}",
                manifest_outcome_variant_name(&r2)
            );
        });

        let leader_started = sum_counter_for_outcome(&snap, "leader_started");
        let follower_waited_hit = sum_counter_for_outcome(&snap, "follower_waited_hit");
        assert!(
            leader_started >= 1,
            "expected ≥1 leader_started across the wrapped manifest call site; \
             got {leader_started}, snap: {snap:?}"
        );
        assert!(
            follower_waited_hit >= 1,
            "expected ≥1 follower_waited_hit (concurrent coalesce); \
             got {follower_waited_hit}, snap: {snap:?}"
        );
    }

    /// The tag-pull leg broadcasts the resolved content HASH
    /// (`coalesce_to_hash` → `SucceededBlob`), NOT the manifest bytes
    /// (ADR 0026). The terminal dedup record persisted under the manifest
    /// tag's metadata key must be a `succeeded_blob` (hash), never a
    /// `succeeded_metadata` (base64 bytes) — manifest bytes no longer
    /// transit the ephemeral store / Redis. A follower joining that
    /// broadcast resolves the artifact by path with
    /// only the hash + CAS, no bytes.
    #[test]
    fn tag_pull_broadcasts_hash_not_manifest_bytes() {
        use hort_domain::ports::ephemeral_store::EphemeralStore;
        use hort_domain::ports::upstream_proxy::ManifestFetch;

        let content = admissible_manifest_body("hash-broadcast");
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (outcome_variant, stored_kind) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("oci-mirror");
            let repo_id = repo.id;
            mocks.repositories.insert(repo.clone());
            seed_upstream_mapping(&mocks, repo_id);

            mocks.upstream_proxy.insert_manifest(
                UP_PREFIX,
                UP_NAME,
                "v1",
                ManifestFetch {
                    bytes: content.clone(),
                    media_type: media.into(),
                    declared_digest: Some(format!("sha256:{hex}")),
                    last_modified: None,
                },
            );

            let full_name = format!("{UP_PREFIX}{UP_NAME}");
            let r1 =
                try_upstream_manifest_pull(&ctx, &repo, &full_name, "v1", vec![media.to_string()])
                    .await;

            // Inspect the persisted terminal dedup record under the
            // manifest tag's metadata key. The key shape is the one
            // `DedupKey::metadata("oci", repo_id, "/v2/<name>/manifests/<tag>")`
            // serialises to (`pulldedup:meta:oci:<repo_id>:<path>`).
            let manifest_path = format!("/v2/{full_name}/manifests/v1");
            let dedup_key = format!("pulldedup:meta:oci:{repo_id}:{manifest_path}");
            let stored = mocks
                .ephemeral_evictable
                .get(&dedup_key)
                .await
                .expect("ephemeral get ok")
                .expect("terminal dedup record persisted under the tag's metadata key");
            let parsed: serde_json::Value =
                serde_json::from_slice(&stored).expect("dedup record is JSON");
            let kind = parsed["kind"].as_str().unwrap_or("<none>").to_string();
            (manifest_outcome_variant_name(&r1).to_string(), kind)
        });

        assert_eq!(
            outcome_variant, "Ingested",
            "tag pull must succeed and ingest the manifest"
        );
        assert_eq!(
            stored_kind, "succeeded_blob",
            "tag-pull leg must broadcast the resolved HASH (succeeded_blob), \
             NOT the manifest bytes (succeeded_metadata) — ADR 0026"
        );
    }

    /// Negative-cache test (tag-ref path): the wrapped
    /// `fetch_manifest` fails (transport-level error via
    /// `fail_next_manifest_with`). The leader records the failure
    /// under the manifest's `metadata` dedup key with the
    /// configured negative-cache TTL (default 30 s for `NotFound`).
    /// A second call within the TTL window must short-circuit on
    /// `negative_cache_hit` without firing a second `leader_started`.
    #[test]
    fn negative_cache_short_circuits_repeated_failures_within_ttl() {
        let media = "application/vnd.oci.image.manifest.v1+json";

        let snap = capture_metrics(|| async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("oci-mirror");
            let repo_id = repo.id;
            mocks.repositories.insert(repo.clone());
            seed_upstream_mapping(&mocks, repo_id);

            // First call: stage a one-shot transport failure on the
            // next `fetch_manifest`. The leader records `Failed`
            // under the manifest tag's dedup key.
            mocks
                .upstream_proxy
                .fail_next_manifest_with(DomainError::Invariant(
                    "upstream:not_found:manifest".into(),
                ));
            let full_name = format!("{UP_PREFIX}{UP_NAME}");
            let r1 =
                try_upstream_manifest_pull(&ctx, &repo, &full_name, "v1", vec![media.to_string()])
                    .await;
            assert!(
                matches!(r1, UpstreamManifestPullOutcome::UpstreamNotFound),
                "first call must surface the upstream not_found as UpstreamNotFound; \
                 got variant {}",
                manifest_outcome_variant_name(&r1)
            );

            // Second call within the negative-cache TTL window: the
            // `fail_next_manifest_with` queue is drained — if the
            // orchestrator re-issued the upstream fetch, it would
            // hit the absent-fixture path (which the mock returns
            // as a fresh `upstream:not_found` Err), counting as
            // `leader_started` again. The negative-cache short-
            // circuit prevents that.
            let r2 =
                try_upstream_manifest_pull(&ctx, &repo, &full_name, "v1", vec![media.to_string()])
                    .await;
            assert!(
                !matches!(r2, UpstreamManifestPullOutcome::Ingested { .. }),
                "second call must surface the cached failure (NOT a fresh ingest); \
                 got variant {}",
                manifest_outcome_variant_name(&r2)
            );
        });

        let negative_cache_hit = sum_counter_for_outcome(&snap, "negative_cache_hit");
        let leader_started = sum_counter_for_outcome(&snap, "leader_started");
        assert!(
            negative_cache_hit >= 1,
            "expected ≥1 negative_cache_hit (second call hits cached \
             failure); got {negative_cache_hit}, snap: {snap:?}"
        );
        assert_eq!(
            leader_started, 1,
            "expected exactly 1 leader_started (only the first call \
             elected; the second short-circuited via negative cache); \
             got {leader_started}, snap: {snap:?}"
        );
    }

    /// When the served repo opts in (ADR 0020), an anonymous OCI manifest
    /// pull-by-digest emits exactly one `ArtifactDownloaded` on the
    /// per-(repo, UTC-date) DownloadAudit stream with
    /// `DownloadActor::Anonymous`, never on the artifact aggregate stream.
    /// The manifest handler's `actor` fn param is compile-required by
    /// `ArtifactUseCase::download`.
    #[test]
    fn download_audit_emits_anonymous_when_repo_opted_in() {
        use hort_domain::events::{DomainEvent, DownloadActor, StreamCategory};

        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let media = "application/vnd.oci.image.manifest.v1+json";

        let (status, batches, repo_id) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let mut repo = oci_repo("oci-audit");
            repo.download_audit_enabled = true;
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_manifest(
                &mocks.artifacts,
                &mocks.storage,
                &mocks.artifact_metadata,
                repo_id,
                &hex,
                &content,
                Some(media),
                QuarantineStatus::None,
            );
            let events = mocks.events.clone();
            let router = manifest_router(ctx);
            let uri = format!("/v2/oci-audit/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, media)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            (status, events.appended_batches(), repo_id)
        });
        assert_eq!(status, StatusCode::OK);

        let dl: Vec<_> = batches
            .iter()
            .flat_map(|b| b.events.iter().map(move |e| (b, &e.event)))
            .filter(|(_, e)| matches!(e, DomainEvent::ArtifactDownloaded(_)))
            .collect();
        assert_eq!(dl.len(), 1, "exactly one ArtifactDownloaded emitted");
        let (batch, ev) = dl[0];
        assert_eq!(batch.stream_id.category, StreamCategory::DownloadAudit);
        assert_ne!(
            batch.stream_id,
            hort_domain::events::StreamId::artifact(repo_id),
            "never the artifact aggregate stream"
        );
        match ev {
            DomainEvent::ArtifactDownloaded(e) => {
                assert_eq!(e.repository_id, repo_id);
                assert!(
                    matches!(e.actor, DownloadActor::Anonymous),
                    "anonymous oci manifest pull → DownloadActor::Anonymous"
                );
            }
            _ => unreachable!(),
        }
    }

    // ================================================================
    // Item 4 (issue #15) — a STORED image-index rides the generic
    // manifest lifecycle on the HOSTED write path.
    //
    // The existing `pull_through_*` tests above cover a proxied index
    // (upstream fetch → ingest → serve). These tests cover the
    // complementary case the initiative is really about: an index that
    // was PUT / stored locally (not proxied) serves generically by
    // digest and by tag, and the layer-level safety invariant holds
    // (a released index does NOT unhold a held child manifest).
    //
    // No index-specific serve code exists or is needed: the serve path
    // is bytes-by-hash/tag, reads `oci_media_type` from the metadata
    // row, and echoes it verbatim in `build_response` — an index is a
    // manifest artifact like any other (design §2 D4/D5).
    // ================================================================

    /// OCI image-index media-type (design §2 D2 / `hort_domain::oci`).
    const INDEX_MEDIA: &str = "application/vnd.oci.image.index.v1+json";

    /// A realistic OCI image-index body carrying one child platform
    /// descriptor. The child hash is arbitrary — the serve path never
    /// parses `manifests[]`, so any well-formed JSON exercises the same
    /// generic bytes-by-hash path. `is_image_index` (Item 1) is `true`
    /// for this body, which is asserted below so a future serve-path
    /// change that started keying on shape would be caught.
    fn sample_index_body(child_hex: &str) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":2,\
             \"mediaType\":\"{INDEX_MEDIA}\",\
             \"manifests\":[{{\
             \"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
             \"digest\":\"sha256:{child_hex}\",\
             \"size\":528,\
             \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}"
        )
        .into_bytes()
    }

    /// The index fixture is genuinely an image-index (guards against a
    /// fixture that silently degenerated into a single-image manifest,
    /// which would make the "rides the generic path" claim vacuous).
    #[test]
    fn item4_index_fixture_is_an_image_index() {
        let child = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(
            hort_domain::oci::is_image_index(&sample_index_body(child)),
            "the Item-4 index fixture must be recognised as an image index"
        );
    }

    /// (a) A stored index serves by DIGEST with the verbatim index
    /// Content-Type, the `Docker-Content-Digest` header, and the
    /// streamed index body. Proves the read path needs no index-specific
    /// code — it is generic bytes-by-hash.
    #[test]
    fn item4_stored_index_served_by_digest_verbatim_media_type() {
        let child = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let content = sample_index_body(child);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );
            let router = manifest_router(h.ctx);
            let uri = format!("/v2/myrepo/library/nginx/manifests/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            INDEX_MEDIA,
            "the stored index media-type must be echoed verbatim, not the single-image default"
        );
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        assert_eq!(body, content, "the full index body must stream back");
    }

    /// (a) The same stored index serves by TAG. The tag resolves to the
    /// index digest via the generic `RefUseCase` lookup — no index-aware
    /// branch. A `HEAD` of the same tag returns the identical headers
    /// with an empty body (HEAD-before-GET parity), which is the shape a
    /// multi-arch client uses to discover the index before pulling it.
    #[test]
    fn item4_stored_index_served_by_tag_and_head() {
        let child = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00";
        let content = sample_index_body(child);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (get, head) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (_id, hash) = seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );
            seed_tag(&h.refs, repo_id, "library/nginx", "multi", &hash);
            let router = manifest_router(h.ctx);
            let uri = "/v2/myrepo/library/nginx/manifests/multi";

            let get_resp = router
                .clone()
                .oneshot(
                    Request::get(uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let get_status = get_resp.status();
            let get_ct = get_resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let get_digest = get_resp
                .headers()
                .get("docker-content-digest")
                .map(|v| v.to_str().unwrap().to_string());
            let get_body = to_bytes(get_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            let head_resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .header(ACCEPT, INDEX_MEDIA)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let head_status = head_resp.status();
            let head_ct = head_resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let head_digest = head_resp
                .headers()
                .get("docker-content-digest")
                .map(|v| v.to_str().unwrap().to_string());
            let head_body = to_bytes(head_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            (
                (get_status, get_ct, get_digest, get_body),
                (head_status, head_ct, head_digest, head_body),
            )
        });

        let expected_digest = Some(format!("sha256:{hex}"));
        assert_eq!(get.0, StatusCode::OK);
        assert_eq!(get.1.as_deref(), Some(INDEX_MEDIA));
        assert_eq!(get.2, expected_digest);
        assert_eq!(get.3, content, "tag GET streams the full index body");

        assert_eq!(head.0, StatusCode::OK);
        assert_eq!(
            head.1.as_deref(),
            Some(INDEX_MEDIA),
            "HEAD echoes the same verbatim index media-type as GET"
        );
        assert_eq!(head.2, expected_digest, "HEAD-before-GET digest parity");
        assert!(head.3.is_empty(), "HEAD must carry an empty body");
    }

    /// (c) Provenance hold-read exemption for an INDEX subject. Under a
    /// provenance hold the index is `Quarantined`; keyed cosign resolves the
    /// subject index by both `HEAD` and `GET manifests/<index-digest>`. A
    /// write-authorized HEAD *and* GET must serve 200 (the ADR 0039
    /// `write_authorized_hold_read` exemption — NOT index-specific), so the
    /// held index is signable. A non-writer HEAD and an anonymous HEAD stay
    /// 503.
    ///
    /// Byte-for-byte reuse of the `quarantined_manifest_serve_status`
    /// RBAC harness above, with the seeded manifest's bytes + media-type
    /// swapped to an index. The exemption keys on `Write` authorization,
    /// never on manifest shape — proving the payoff (a held INDEX can be
    /// signed) rides the same generic gate. An index carries only child
    /// digests, not runnable bytes; the child layer blobs stay HEAD-only.
    fn quarantined_index_serve_status(head: bool, actor_claim: Option<&str>) -> StatusCode {
        let child = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";
        let content = sample_index_body(child);
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &hex,
                &content,
                Some(INDEX_MEDIA),
                QuarantineStatus::Quarantined,
            );
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
            .status()
        })
    }

    #[test]
    fn item4_head_quarantined_index_write_authorized_reports_200() {
        assert_eq!(
            quarantined_index_serve_status(/* head = */ true, Some("ci-pusher")),
            StatusCode::OK,
            "a write-authorized HEAD on a held INDEX must report 200 so cosign can sign the \
             index digest — this is the issue-#13 existence probe applied to an index, no \
             index-specific code path"
        );
    }

    #[test]
    fn item4_get_quarantined_index_write_authorized_now_serves() {
        assert_eq!(
            quarantined_index_serve_status(/* head = */ false, Some("ci-pusher")),
            StatusCode::OK,
            "a write-authorized GET of a held index now serves (200) so keyed cosign can \
             resolve the index digest and sign it — the index is metadata (child digests), \
             not runnable content; the child layer blobs stay HEAD-only, so serving the \
             held index leaks no runnable bytes"
        );
    }

    #[test]
    fn item4_get_quarantined_index_non_writer_still_503() {
        assert_eq!(
            quarantined_index_serve_status(/* head = */ false, Some("some-reader")),
            StatusCode::SERVICE_UNAVAILABLE,
            "a non-writer GET of a held index stays 503 — the widened hold read exemption \
             is write-authorized only"
        );
    }

    #[test]
    fn item4_head_quarantined_index_non_writer_and_anonymous_still_503() {
        assert_eq!(
            quarantined_index_serve_status(/* head = */ true, Some("some-reader")),
            StatusCode::SERVICE_UNAVAILABLE,
            "a non-writer HEAD on a held index stays 503 (fail-closed)"
        );
        assert_eq!(
            quarantined_index_serve_status(/* head = */ true, /* anonymous */ None),
            StatusCode::SERVICE_UNAVAILABLE,
            "an anonymous HEAD on a held index stays 503 — the exemption never leaks a \
             held index to a read/proxy caller (quarantine invariant #5)"
        );
    }

    /// (d) The load-bearing D4 safety invariant: releasing an index does
    /// NOT release its children. A RELEASED index (`QuarantineStatus::None`)
    /// references a still-HELD child manifest; a non-writer `GET` of the held
    /// child stays 503. Each artifact is independently gated by its own
    /// quarantine status — an index carries no runnable bytes, so serving it
    /// never serves the held child. This is why v1 needs no child-status
    /// rollup into the index release gate (design §2 D4).
    ///
    /// Routed through an RBAC-ENABLED context with an anonymous caller: the
    /// widened hold-read exemption (ADR 0039) serves a held manifest to a
    /// write-authorized caller, so the held-child 503 must be exercised via a
    /// caller that genuinely lacks `Write` (the admit-everything mock default
    /// would admit anonymous "Write" and serve the child).
    #[test]
    fn item4_released_index_does_not_release_held_child() {
        // The child manifest bytes (single-image) and the index that
        // references it. The child is Quarantined (held); the index is
        // None (released).
        let child_body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}"#.to_vec();
        let child_hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&child_body))
        };
        let index_body = sample_index_body(&child_hex);
        let index_hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&index_body))
        };
        let single_media = "application/vnd.oci.image.manifest.v1+json";

        let (index_status, child_get) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Released index.
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &index_hex,
                &index_body,
                Some(INDEX_MEDIA),
                QuarantineStatus::None,
            );
            // Held child manifest.
            seed_manifest(
                &h.artifacts,
                &h.storage,
                &h.metadata,
                repo_id,
                &child_hex,
                &child_body,
                Some(single_media),
                QuarantineStatus::Quarantined,
            );
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let index_accept = {
                let mut m = HeaderMap::new();
                m.insert(ACCEPT, HeaderValue::from_static(INDEX_MEDIA));
                m
            };
            let single_accept = {
                let mut m = HeaderMap::new();
                m.insert(ACCEPT, HeaderValue::from_static(single_media));
                m
            };

            // The released index itself serves (routing document) — to an
            // anonymous caller, since it is no longer held.
            let index_status = serve(
                ctx.clone(),
                "myrepo",
                "library/nginx",
                &format!("sha256:{index_hex}"),
                &index_accept,
                /* head = */ false,
                /* anonymous */ None,
            )
            .await
            .status();

            // The held child manifest 503s on a non-writer GET: the child is
            // independently gated by its own quarantine status, and the
            // hold-read exemption is write-authorized only. The
            // caller-and-shape-independent content gate is the layer blobs
            // (HEAD-only, `blobs.rs`); here the non-writer GET is the proof
            // the held child is not served to a reader.
            let child_get = serve(
                ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{child_hex}"),
                &single_accept,
                /* head = */ false,
                /* anonymous */ None,
            )
            .await
            .status();

            (index_status, child_get)
        });

        assert_eq!(
            index_status,
            StatusCode::OK,
            "the released index serves — it is a routing document with no runnable bytes"
        );
        assert_eq!(
            child_get,
            StatusCode::SERVICE_UNAVAILABLE,
            "releasing the index must NOT release its held child manifest — the child stays \
             503 on a non-writer GET, independently gated by its own quarantine status \
             (design §2 D4)"
        );
    }

    // -- The record a refused read leaves ----------------------------------
    //
    // A served manifest read is audited as an `ArtifactDownloaded` event;
    // these pin the other half, where the withholding gate returns before
    // the download and the log line is the only record there is. One test
    // per refusal class, each asserting the line's whole field set.

    /// The bytes every refusal test below withholds.
    ///
    /// Deliberately NOT a parseable OCI manifest: the manifest's own-status
    /// gate returns before the constituent resolution ever reads them, so a
    /// body that resolution would itself refuse proves the asserted line
    /// came from that gate. ADR 0062's deliverability refusal emits the
    /// same line (see the test below), so a parseable body here would make
    /// the four arms below unable to say which gate they measured.
    fn withheld_manifest() -> (Vec<u8>, String) {
        let content = br#"{"schemaVersion":2}"#.to_vec();
        let hex = sha256_hex(&content);
        (content, hex)
    }

    /// The tag and the OCI name every refusal test below reads through.
    const WITHHELD_TAG: &str = "1.21";
    const WITHHELD_NAME: &str = "library/nginx";

    /// Drive one anonymous manifest `GET` **by tag** of a withheld manifest
    /// and return the response status beside every `tracing` event the
    /// request emitted.
    ///
    /// By tag, because that is the only shape in which the line's
    /// `reference` and `digest` differ: a client's report names the tag it
    /// pulled and hort's other records name the content hash, and this line
    /// is the join between them.
    ///
    /// The context is RBAC-enabled with the Write grant on **another**
    /// identity, so the anonymous caller genuinely lacks it. Without that
    /// the ADR 0039 §10 hold-read exemption would serve the held manifest
    /// instead of refusing it and the `Quarantined` arm would be asserting
    /// about a request that was never refused.
    ///
    /// `indefinite` seeds a zero-length window under `provenance_mode:
    /// Required` and never seeds a `ProvenanceVerified`, which is the shape
    /// the read-path hydration derives `Artifact::provenance_hold_indefinite`
    /// from — deriving it is the point, since the field is cleared on read
    /// exactly as the Postgres `row -> Artifact` mapper clears it.
    fn refused_manifest_read(
        status: QuarantineStatus,
        indefinite: bool,
    ) -> (StatusCode, Vec<CapturedEvent>) {
        let (content, hex) = withheld_manifest();
        capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                if indefinite {
                    seed_required_provenance_policy(&h.policy_projections, repo_id, 0);
                }
                let (artifact_id, hash) = seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &content,
                    None,
                    status,
                );
                // Age the anchor `seed_manifest` stamped with `Utc::now()`:
                // a hold only loses its deadline once its window has
                // elapsed, and a zero-length window measured against the
                // current instant is a coin flip.
                if matches!(status, QuarantineStatus::Quarantined) {
                    let mut artifact = h
                        .artifacts
                        .find_by_repo_and_checksum(repo_id, &hash)
                        .await
                        .unwrap()
                        .expect("seeded manifest");
                    artifact.quarantine_window_start =
                        Some(Utc::now() - chrono::Duration::seconds(60));
                    h.artifacts.insert(artifact);
                }
                seed_tag(&h.refs, repo_id, WITHHELD_NAME, WITHHELD_TAG, &hash);
                if matches!(status, QuarantineStatus::Rejected) {
                    h.events.set_stream(
                        &hort_domain::events::StreamId::artifact(artifact_id),
                        vec![persisted_artifact_rejected(
                            artifact_id,
                            RejectionReason::Scanner,
                            1,
                        )],
                    );
                }
                let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&ctx);
                serve(
                    ctx,
                    "myrepo",
                    WITHHELD_NAME,
                    WITHHELD_TAG,
                    &HeaderMap::new(),
                    /* head = */ false,
                    /* actor = */ None,
                )
                .await
                .status()
            })
        })
    }

    /// Assert the one refusal line for a refused tag read of
    /// [`withheld_manifest`]: the `reference` is the tag the client sent
    /// and the `digest` is what it resolved to, so a line that reported one
    /// in place of the other fails here.
    fn assert_manifest_refusal(
        events: &[CapturedEvent],
        level: tracing::Level,
        status: u16,
        reason: &str,
    ) {
        let (_, hex) = withheld_manifest();
        crate::refusal::assert_refusal_line(
            events,
            &crate::refusal::ExpectedRefusal {
                level,
                route: "manifest",
                repository: "myrepo",
                name: WITHHELD_NAME,
                reference: WITHHELD_TAG,
                digest: &hex,
                status,
                reason,
            },
        );
    }

    /// A hold with a deadline is the registry working as designed — the
    /// client is told to come back and coming back succeeds — so it is
    /// `info!` and does not fill the warn stream with every cold pull.
    #[test]
    fn a_refused_quarantined_manifest_read_records_the_hold_at_info() {
        let (status, events) =
            refused_manifest_read(QuarantineStatus::Quarantined, /* indefinite = */ false);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_manifest_refusal(&events, tracing::Level::INFO, 503, "quarantined");
    }

    /// Same status and the same opaque body as the arm above, different
    /// answer: a hold waiting on a signature advertises no deadline, no
    /// retry ends it, and the line is where the two become
    /// distinguishable.
    #[test]
    fn a_refused_provenance_held_manifest_read_records_the_indefinite_hold_at_warn() {
        let (status, events) =
            refused_manifest_read(QuarantineStatus::Quarantined, /* indefinite = */ true);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_manifest_refusal(&events, tracing::Level::WARN, 503, "provenance_hold");
    }

    #[test]
    fn a_refused_rejected_manifest_read_records_the_verdict_at_warn() {
        let (status, events) =
            refused_manifest_read(QuarantineStatus::Rejected, /* indefinite = */ false);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_manifest_refusal(&events, tracing::Level::WARN, 403, "rejected");
    }

    #[test]
    fn a_refused_scan_indeterminate_manifest_read_records_the_verdict_at_warn() {
        let (status, events) = refused_manifest_read(
            QuarantineStatus::ScanIndeterminate,
            /* indefinite = */ false,
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_manifest_refusal(&events, tracing::Level::WARN, 503, "scan_indeterminate");
    }

    /// Drive one anonymous manifest `GET` **by tag** of a `Released`
    /// manifest whose layer carries `constituent_status`, and return the
    /// status, the events and the manifest's own digest.
    ///
    /// `Released` is load-bearing: the manifest's own gate has to pass, or
    /// the line would come from there and this would be a second copy of
    /// the `Rejected` arm above. By tag for the same reason as
    /// [`refused_manifest_read`] — it is the shape in which the line's
    /// `reference` and `digest` differ.
    fn refused_constituent_read(
        constituent_status: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) -> (StatusCode, Vec<CapturedEvent>, String) {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let (_, hash) = seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &body,
                    None,
                    QuarantineStatus::Released,
                );
                seed_constituent(&h, repo_id, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(&h, repo_id, LAYER_HEX, constituent_status, axis);
                seed_tag(&h.refs, repo_id, WITHHELD_NAME, WITHHELD_TAG, &hash);
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
                serve(
                    ctx,
                    "myrepo",
                    WITHHELD_NAME,
                    WITHHELD_TAG,
                    &HeaderMap::new(),
                    /* head = */ false,
                    /* actor = */ None,
                )
                .await
                .status()
            })
        });
        (status, events, hex)
    }

    /// The manifest the client asked for is fine; an artifact in its
    /// closure is not (ADR 0062). The refusal is recorded like any other,
    /// and this is the exit where the line earns the most: the
    /// deliverability decision logged beside it names the constituent and
    /// the verdict but is handed a repository id and a manifest hash, so
    /// the image the client actually asked for is named here and nowhere
    /// else.
    ///
    /// Both envelopes that refusal answers in, under the one reason: the
    /// constituent's own verdict picks `403` or `503`, and what is being
    /// recorded — this image is withheld for something it binds — is the
    /// same either way. `warn!` on both, by the same criterion as the
    /// arms above and not beside it, because a terminal constituent
    /// advertises no `Retry-After` and no retry ends the refusal.
    ///
    /// A **held** constituent is absent here because it is not a refusal
    /// at all: it leaves the manifest served
    /// (`a_quarantined_layer_leaves_the_manifest_served`), so the only
    /// constituent states that reach the line are the two below.
    #[test]
    fn a_manifest_withheld_for_a_terminal_constituent_records_the_refusal_at_warn() {
        for (constituent_status, axis, expected) in [
            (
                QuarantineStatus::Rejected,
                Some(RejectionReason::Scanner),
                StatusCode::FORBIDDEN,
            ),
            (
                QuarantineStatus::ScanIndeterminate,
                None,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let (status, events, hex) = refused_constituent_read(constituent_status, axis);
            assert_eq!(
                status, expected,
                "the premise is the constituent refusal, not the manifest's own gate, for \
                 {constituent_status}"
            );
            // The literal rather than `assert_manifest_refusal`: that
            // helper asserts the `withheld_manifest` digest, and this arm
            // needs a parseable manifest to reach the closure walk at all.
            crate::refusal::assert_refusal_line(
                &events,
                &crate::refusal::ExpectedRefusal {
                    level: tracing::Level::WARN,
                    route: "manifest",
                    repository: "myrepo",
                    name: WITHHELD_NAME,
                    reference: WITHHELD_TAG,
                    digest: &hex,
                    status: expected.as_u16(),
                    reason: "terminal_constituent",
                },
            );
        }
    }

    /// The converse, and the reason the five above mean anything: a served
    /// read is not a refusal and records none. Without it a line emitted
    /// unconditionally would satisfy every assertion above.
    #[test]
    fn a_served_manifest_read_records_no_refusal() {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let (served, events) = capture_tracing(|| {
            serve_both_methods(
                body,
                |h, repo| {
                    seed_constituent(h, repo, CONFIG_HEX, QuarantineStatus::Released, None);
                    seed_constituent(h, repo, LAYER_HEX, QuarantineStatus::Released, None);
                },
                |h| h.ctx.clone(),
                /* anonymous */ None,
            )
        });
        assert_eq!(
            served.0.status,
            StatusCode::OK,
            "the premise of this test is a served read, not a refusal"
        );
        crate::refusal::assert_no_refusal_line(&events);
    }

    /// The ADR 0039 §10 hold-read exemption LIFTS the refusal, so it must
    /// record none. A line here would read as the negation of the
    /// exemption's own `held manifest served under write-authorized
    /// hold-read` line, and would tell an operator a signer was refused on
    /// the very request that served them.
    #[test]
    fn a_write_authorized_hold_read_records_no_refusal() {
        let (content, hex) = withheld_manifest();
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &content,
                    None,
                    QuarantineStatus::Quarantined,
                );
                let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
                let principal = principal_with_claim("ci-pusher");
                serve(
                    ctx,
                    "myrepo",
                    WITHHELD_NAME,
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    /* head = */ false,
                    Some(&principal),
                )
                .await
                .status()
            })
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "the premise of this test is an exempted hold-read, not a refusal"
        );
        crate::refusal::assert_no_refusal_line(&events);
    }

    // -- the status flip inside the read ----------------------------------

    /// Drive one anonymous manifest `GET` **by tag** of a `Released`
    /// manifest whose row flips to `flip_to` **between** step 4's status
    /// gate and `ArtifactUseCase::download`'s re-read of the same row —
    /// the window a concurrent rescan lands in during normal operation.
    ///
    /// Every constituent is seeded `Released`, so the ADR 0062 closure
    /// check passes and the request genuinely reaches the download: a
    /// refusal from there would otherwise be indistinguishable from the
    /// constituent arm.
    ///
    /// Returns the status, the `Retry-After`, the body and every
    /// `tracing` event — before this, every error from the download
    /// mapped to `500` and recorded nothing at all, so a status
    /// assertion alone cannot settle it.
    #[allow(clippy::type_complexity)]
    fn manifest_read_with_status_flip(
        flip_to: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) -> (
        (StatusCode, Option<String>, Vec<u8>),
        Vec<CapturedEvent>,
        String,
    ) {
        let body = image_manifest_body(CONFIG_HEX, &[LAYER_HEX]);
        let hex = sha256_hex(&body);
        let reported = hex.clone();
        let (parts, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let (artifact_id, hash) = seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &body,
                    None,
                    QuarantineStatus::Released,
                );
                seed_constituent(&h, repo_id, CONFIG_HEX, QuarantineStatus::Released, None);
                seed_constituent(&h, repo_id, LAYER_HEX, QuarantineStatus::Released, None);
                seed_tag(&h.refs, repo_id, WITHHELD_NAME, WITHHELD_TAG, &hash);
                if flip_to == QuarantineStatus::Rejected {
                    h.events.set_stream(
                        &hort_domain::events::StreamId::artifact(artifact_id),
                        axis.map(|reason| {
                            vec![persisted_artifact_rejected(artifact_id, reason, 1)]
                        })
                        .unwrap_or_default(),
                    );
                }
                // The flip lands on the handler's own read: step 3 is
                // served the `Released` row and step 4 admits it, and
                // every later read of that row — the download's gate, and
                // the refusal mapping's re-read — sees the new status.
                h.artifacts
                    .set_status_after_next_find_by_path(artifact_id, flip_to);
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
                let response = serve(
                    ctx,
                    "myrepo",
                    WITHHELD_NAME,
                    WITHHELD_TAG,
                    &HeaderMap::new(),
                    /* head = */ false,
                    /* actor = */ None,
                )
                .await;
                let status = response.status();
                let retry_after = response
                    .headers()
                    .get("Retry-After")
                    .map(|v| v.to_str().unwrap().to_string());
                let bytes = to_bytes(response.into_body(), 4 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                (status, retry_after, bytes)
            })
        });
        (parts, events, reported)
    }

    /// **Acceptance, manifest route.** The flip to `Rejected` answers
    /// that status's own `403 DENIED` — naming the client's reference and
    /// the axis, the same envelope step 4 sends for a row that was
    /// already `Rejected` when it was read — instead of the `500` that
    /// told the caller the server broke. And it leaves a `rejected`
    /// refusal line, which this path used to leave nothing of.
    #[test]
    fn a_manifest_read_whose_row_turns_rejected_mid_read_answers_403_and_records_it() {
        let ((status, _, body), events, hex) = manifest_read_with_status_flip(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
        );
        let rendered = String::from_utf8_lossy(&body);
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a withheld read is not a server fault: {rendered}"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"], WITHHELD_TAG,
            "the manifest route names the client's own reference, as its gate arm does"
        );
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
        crate::refusal::assert_refusal_line(
            &events,
            &crate::refusal::ExpectedRefusal {
                level: tracing::Level::WARN,
                route: "manifest",
                repository: "myrepo",
                name: WITHHELD_NAME,
                reference: WITHHELD_TAG,
                digest: &hex,
                status: 403,
                reason: "rejected",
            },
        );
    }

    /// The other terminal state on the same window: `503` with no
    /// `Retry-After`, recorded as `scan_indeterminate`.
    #[test]
    fn a_manifest_read_whose_row_turns_indeterminate_mid_read_answers_503_without_a_deadline() {
        let ((status, retry_after, body), events, hex) =
            manifest_read_with_status_flip(QuarantineStatus::ScanIndeterminate, None);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(retry_after, None, "no self-resolving deadline");
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        crate::refusal::assert_refusal_line(
            &events,
            &crate::refusal::ExpectedRefusal {
                level: tracing::Level::WARN,
                route: "manifest",
                repository: "myrepo",
                name: WITHHELD_NAME,
                reference: WITHHELD_TAG,
                digest: &hex,
                status: 503,
                reason: "scan_indeterminate",
            },
        );
    }

    /// A flip back into a **hold** is a refusal too, and the one whose
    /// level differs: `503` with its `Retry-After`, recorded at `info!`
    /// because waiting does resolve it. The level criterion is
    /// `crate::refusal`'s and is not re-decided at this exit.
    #[test]
    fn a_manifest_read_whose_row_turns_quarantined_mid_read_answers_503_at_info() {
        let ((status, retry_after, _), events, hex) =
            manifest_read_with_status_flip(QuarantineStatus::Quarantined, None);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            retry_after.is_some(),
            "a timed hold advertises its deadline"
        );
        crate::refusal::assert_refusal_line(
            &events,
            &crate::refusal::ExpectedRefusal {
                level: tracing::Level::INFO,
                route: "manifest",
                repository: "myrepo",
                name: WITHHELD_NAME,
                reference: WITHHELD_TAG,
                digest: &hex,
                status: 503,
                reason: "quarantined",
            },
        );
    }

    /// **The hold-read's own download refusal.** A write-granted caller
    /// is admitted to a `Quarantined` manifest by the ADR 0039 §10
    /// exemption, and the row turns `Rejected` before
    /// `download_hold_read` re-reads it — `HeldVisibility::exemption_covers`
    /// does not cover a verdict already reached, so that call refuses.
    ///
    /// The answer is the one this route gives for a `Rejected` manifest
    /// `GET` for every caller, write grant or not: `403 DENIED` with the
    /// axis. Before, it was the `500` this route's own comment predicted
    /// ("an admitted status refused there would arrive here as the
    /// `OciError::Internal` below — a `500` on a read this route already
    /// decided was allowed").
    #[test]
    fn a_hold_read_whose_row_turns_rejected_mid_read_answers_403_and_records_it() {
        let (content, hex) = withheld_manifest();
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let (artifact_id, _) = seed_manifest(
                    &h.artifacts,
                    &h.storage,
                    &h.metadata,
                    repo_id,
                    &hex,
                    &content,
                    None,
                    QuarantineStatus::Quarantined,
                );
                h.events.set_stream(
                    &hort_domain::events::StreamId::artifact(artifact_id),
                    vec![persisted_artifact_rejected(
                        artifact_id,
                        RejectionReason::Scanner,
                        1,
                    )],
                );
                // The hold-read gate is served the `Quarantined` row and
                // admits it; the download's own gate sees `Rejected`.
                h.artifacts
                    .set_status_after_next_find_by_path(artifact_id, QuarantineStatus::Rejected);
                let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&ctx);
                let principal = principal_with_claim("ci-pusher");
                serve(
                    ctx,
                    "myrepo",
                    WITHHELD_NAME,
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    /* head = */ false,
                    Some(&principal),
                )
                .await
                .status()
            })
        });
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a verdict reached inside the hold-read is a refusal, not a server fault"
        );
        crate::refusal::assert_refusal_line(
            &events,
            &crate::refusal::ExpectedRefusal {
                level: tracing::Level::WARN,
                route: "manifest",
                repository: "myrepo",
                name: WITHHELD_NAME,
                reference: &format!("sha256:{hex}"),
                digest: &hex,
                status: 403,
                reason: "rejected",
            },
        );
    }

    // -- the shared axis recovery's two fail-safe arms --------------------
    //
    // `terminal_constituent_axis` is asked by both ends of a manifest's
    // life — the read route's refusal of a stored document and the PUT's
    // refusal of one being admitted. Its two `None` arms report and carry
    // on rather than reconsidering, because the refusal was decided
    // before the load and a constituent re-judged between the two reads
    // must not flip the answer. Driven here directly: the harness's
    // `ConstituentStatusReader` answers from the same artifact store, so
    // a constituent it names terminal always has a row to load — which is
    // the property that makes it faithful, and the reason neither arm is
    // reachable through a handler.

    /// The row the resolution just matched is **gone**. The refusal
    /// stands without an axis, and the operator is told.
    #[test]
    fn the_axis_recovery_reports_a_constituent_with_no_row_and_returns_none() {
        let hash: ContentHash = CONFIG_HEX.parse().unwrap();
        let (axis, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
                terminal_constituent_axis(&ctx, Uuid::new_v4(), &hash, "myrepo").await
            })
        });
        assert_eq!(axis, None, "an absent row yields no axis, never a token");
        assert!(
            events
                .iter()
                .any(|e| e.fields.contains("has no row to read its rejection axis")),
            "and the operator is told which arm it was: {events:?}"
        );
    }

    /// The load itself **fails**. Same answer, different line: nothing is
    /// known to be wrong with the constituent, only that the axis could
    /// not be looked up — collapsing the two would make the first line
    /// meaningless.
    #[test]
    fn the_axis_recovery_reports_a_failed_load_and_returns_none() {
        let hash: ContentHash = CONFIG_HEX.parse().unwrap();
        let (axis, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                h.artifacts
                    .fail_next_find_by_repo_and_checksum(DomainError::Invariant(
                        "catalog down".into(),
                    ));
                let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
                terminal_constituent_axis(&ctx, Uuid::new_v4(), &hash, "myrepo").await
            })
        });
        assert_eq!(axis, None);
        assert!(
            events
                .iter()
                .any(|e| e.fields.contains("could not load the terminal constituent")),
            "the failed-load arm is distinguishable from the absent-row one: {events:?}"
        );
    }

    /// And the positive arm, so the two above are not satisfied by an
    /// implementation that always answers `None`: a constituent with a
    /// row and an `ArtifactRejected` on its stream yields its axis.
    #[test]
    fn the_axis_recovery_returns_the_axis_from_the_constituents_own_stream() {
        let axis = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_constituent(
                &h,
                repo_id,
                CONFIG_HEX,
                QuarantineStatus::Rejected,
                Some(RejectionReason::Curator {
                    curator_id: Uuid::new_v4(),
                }),
            );
            let hash: ContentHash = CONFIG_HEX.parse().unwrap();
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);
            terminal_constituent_axis(&ctx, repo_id, &hash, "myrepo").await
        });
        assert_eq!(axis, Some("curator"));
    }
}
