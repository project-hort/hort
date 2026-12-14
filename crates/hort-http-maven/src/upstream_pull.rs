//! Maven upstream pull-through orchestrator (ADR 0006, ADR 0033).
//!
//! Verified pull-through for a Maven-layout upstream — existence first,
//! then the two content legs:
//!
//! 1. Resolve the upstream mapping via [`UpstreamResolver`]. The requested
//!    Maven path maps **1:1** to the upstream Maven layout
//!    (`{group-path}/{artifact}/{version}/{filename}`), so the path is
//!    composed onto `mapping.upstream_url` verbatim.
//! 2. **Ask whether the upstream has the coordinate at all**
//!    ([`UpstreamProxy::probe_artifact`]), because existence is logically
//!    prior to "how do I verify it?" and a virtual repository's members
//!    lack a coordinate as a matter of course. An
//!    [`UpstreamExistence::Absent`] — only a clean `404` / `410` earns it —
//!    is a miss in ONE upstream round trip. `Present` and `Unknown` both
//!    fall through to the unchanged sequence below; `Unknown` (a `405`
//!    from an upstream that refuses HEAD, a `401`, a `5xx`, a timeout) is
//!    emphatically NOT a miss, and reading it as one would deny content
//!    hort holds a working path to.
//! 3. **Fetch the checksum sidecar, preferring strength:** `<path>.sha512` →
//!    `<path>.sha256` → `<path>.sha1` (the universal floor — ADR 0033). The
//!    first sidecar that fetches AND parses to a VALID digest of the matching
//!    shape wins; a 404, a transport failure, OR a malformed/empty/wrong-shape
//!    body on a stronger digest falls through to the next (weaker) digest.
//!    Parse the body to a bare lowercase hex digest (tolerating a trailing
//!    ` filename` suffix). The `.sha1` floor is the guarantee (design §8) — a
//!    corrupt `.sha512` must NOT block proxying an artifact that has a valid
//!    `.sha1`. All three absent / unfetchable / unparseable is **not yet a
//!    verdict**: `classify_sidecar_exhaustion` then asks whether the upstream
//!    has the artifact at all. It does → **502**, unproxiable per ADR 0006
//!    (NO soft-fail, NO unverified ingest). It 404s the artifact too → **404**,
//!    because a coordinate this upstream does not carry is a miss rather than
//!    a gateway failure, and only a miss lets a virtual repository move on to
//!    its next member.
//! 4. Build `VerifiedIngestRequest::UpstreamPublished{ upstream_checksum }`
//!    with the [`HashAlgorithm`] matching whichever sidecar won, fetch the
//!    artifact bytes, and ingest via [`IngestUseCase::ingest_verified`] —
//!    which rehashes the streamed bytes with the matching algorithm and
//!    compares (Conflict on mismatch). The CAS key is always the
//!    independently-computed SHA-256 regardless of which sidecar verified
//!    transfer.
//!
//! Both **content** legs are coalesced through [`PullDedup`]
//! (per-format-per-repo [`DedupKey`]) so N parallel misses for the same
//! artifact produce ≤ 1 upstream fetch + ≤ 1 CAS write. The existence probe
//! is not: a dedup window carries bytes (or a verified `ContentHash`) for
//! followers to adopt, and a probe has neither.
//!
//! **Asymmetry with the trait-method floor (design §8/§15).** The
//! [`MavenFormatHandler`]'s `upstream_checksum_metadata_path` /
//! `parse_upstream_checksum` expose a SINGLE-path `.sha1` floor for the
//! DEFERRED generic prefetch-leaf consumer. The serve-path here does its own
//! `.sha512`→`.sha256`→`.sha1` upgrade and does NOT call those methods; the
//! asymmetry is intentional and both satisfy ADR 0006.
//!
//! `try_upstream_maven_pull` lives in this inbound-HTTP crate (NOT a use
//! case) — keeps the orchestration close to the route. Wire-mapping
//! ([`UpstreamPullError`] → HTTP status / body) is performed by
//! [`map_upstream_pull_error`], mirroring the Cargo / PyPI precedent.

use std::sync::Arc;

use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use bytes::Bytes;
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use uuid::Uuid;

use hort_app::error::AppError;
use hort_app::metrics::UpstreamErrorKind;
use hort_app::pull_dedup::DedupKey;
use hort_app::use_cases::ingest_use_case::{RegisterExistingCasBlobRequest, VerifiedIngestRequest};
use hort_domain::entities::artifact::Artifact;
use hort_domain::entities::repository::Repository;
use hort_domain::error::DomainError;
use hort_domain::events::ApiActor;
use hort_domain::ports::upstream_proxy::UpstreamExistence;
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::ArtifactCoords;
use hort_formats::maven::{parse_sidecar_hex, MavenFormatHandler};
use hort_http_core::context::AppContext;

/// The sidecar algorithms tried in **strength-preferring** order (ADR 0033):
/// `.sha512` (strongest) → `.sha256` → `.sha1` (the floor). The first
/// successful fetch wins; a 404 on a stronger digest falls through to the
/// next. The pair carries the `(HashAlgorithm, extension)` so the matching
/// algorithm threads into the `VerifiedIngestRequest` and the
/// `UpstreamPublishedChecksum::new` shape check.
const SIDECAR_PREFERENCE: [(HashAlgorithm, &str); 3] = [
    (HashAlgorithm::Sha512, "sha512"),
    (HashAlgorithm::Sha256, "sha256"),
    (HashAlgorithm::Sha1, "sha1"),
];

/// Discriminated failure modes for [`try_upstream_maven_pull`]. Wire mapping
/// (HTTP status + envelope body) is performed by the route handler; the
/// orchestrator itself only surfaces *what* went wrong, not *how to render
/// it*. Mirrors the Cargo / PyPI prior art adapted to the two-leg Maven
/// pipeline.
///
/// `ParseError(String)` / `IngestFailed(String)` / `Internal(String)` carry
/// the inner detail for tracing only — the wire-map renders a stable
/// client-facing envelope regardless of the specific message.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpstreamPullError {
    /// No upstream mapping configured for this repo. Wire to 404 — the
    /// artifact is genuinely unknown locally and the repo is not a usable
    /// proxy.
    #[error("no upstream mapping configured")]
    NoUpstreamMapping,

    /// Upstream returned 404 for the artifact body itself — either after a
    /// sidecar resolved and the file turned out to be gone, or on
    /// `classify_sidecar_exhaustion`'s probe, which asks the same question
    /// for a coordinate that published no usable sidecar. Wire to 404 — the
    /// upstream simply doesn't have this file, which is also what tells a
    /// virtual repository to try its next member.
    #[error("upstream does not have this artifact")]
    NotFoundUpstream,

    /// None of `.sha512` / `.sha256` / `.sha1` yielded a USABLE checksum: each
    /// was either absent / unfetchable (404, transport) OR fetched-but-malformed
    /// (empty body, non-hex, wrong length). The serve-path falls through the
    /// preference list and only surfaces this once ALL THREE are exhausted with
    /// no valid digest — a corrupt stronger sidecar never blocks a valid floor
    /// (design §8) — AND the artifact itself is there (or the upstream could
    /// not say; see `classify_sidecar_exhaustion`). The bytes exist and
    /// nothing can verify them, so the artifact is **unproxiable** per ADR
    /// 0006 — there is no soft-fail / store-without-verify path. Wire to 502.
    /// An upstream that has no sidecar *and* no artifact is a miss, not this.
    #[error("no usable upstream checksum sidecar (sha512/sha256/sha1 all absent or malformed)")]
    NoChecksumSidecar,

    /// Upstream artifact-body fetch failed (5xx / network / timeout — NOT a
    /// 404, which is `NotFoundUpstream`). Wire to 502.
    #[error("upstream artifact fetch failed: {0}")]
    ArtifactFetchFailed(String),

    /// `IngestUseCase::ingest_verified` returned `Conflict` — the fetched
    /// bytes hashed differently from the sidecar digest (ADR 0006). The use
    /// case already emitted `ChecksumMismatch` and rolled back the CAS blob.
    /// Wire to 502 (`upstream-checksum-mismatch`).
    #[error("upstream checksum mismatch")]
    ChecksumMismatch,

    /// `IngestUseCase::ingest_verified` returned `CurationBlocked` — a
    /// curation rule matched the upstream artifact. The ingest use case
    /// already emitted the audit `tracing::info!`. Wire-map collapses this to
    /// 404 (byte-identical to a genuine miss) so a prober cannot distinguish
    /// a curation-blocked artifact from a non-existent one — the
    /// anti-enumeration contract and the Cargo / PyPI / OCI prior art.
    #[error("upstream artifact blocked by curation rule")]
    CurationBlocked,

    /// Any other ingest-time error — storage failure, event-store failure,
    /// repo lookup failure after ingest. Wire to 500.
    #[error("ingest failed: {0}")]
    IngestFailed(String),
}

/// On a local cache miss for a Maven artifact FILE, fetch it from the
/// configured upstream, verify it against the strongest available checksum
/// sidecar, and ingest into the local CAS.
///
/// `artifact_path` is the repo-relative Maven path (the `:repo_key` prefix
/// already stripped, the file-shape grammar already validated by
/// `parse_download_path` in the route handler). It maps 1:1 to the upstream
/// Maven layout. `coords` carries the GA:V identity + path the verified
/// ingest stores.
///
/// The `download` handler routes Proxy-repo file cache misses here.
/// Metadata / sidecar GETs are NOT proxied (they stay server-generated).
#[tracing::instrument(
    skip(ctx, coords),
    fields(repo_key = %repo.key, artifact_path),
)]
pub(crate) async fn try_upstream_maven_pull(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    coords: &ArtifactCoords,
    artifact_path: &str,
) -> Result<Artifact, UpstreamPullError> {
    // 1. Resolve upstream mapping. Maven is single-upstream per repo today
    //    (no path-prefix routing); the framework call passes `""`.
    let Some((mapping, _stripped)) = ctx.upstream_resolver.resolve(repo.id, "") else {
        tracing::warn!("Maven repository has no upstream mapping configured");
        return Err(UpstreamPullError::NoUpstreamMapping);
    };

    // 2. Ask the cheap question first: does the upstream have this at all?
    //    A checksum for a coordinate that is not there answers a question
    //    nobody asked, and for a virtual repository a member that lacks a
    //    coordinate is the normal case — so a miss must not cost the four
    //    round trips the sidecar negotiation plus the exhaustion probe
    //    spend proving it.
    //
    //    Matched exhaustively, with no wildcard: the only verdict that may
    //    short-circuit is the upstream *stating* it does not have this, and
    //    a fourth state would have to come here and say what it does.
    //    `Unknown` — a 405, a 401, a 5xx, a timeout — is NOT a miss and
    //    must fall through to the unchanged sequence below, which is what
    //    keeps the answer right for every upstream that will not answer a
    //    HEAD.
    match ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .probe_artifact(mapping.clone(), artifact_path.to_string())
        .await
    {
        UpstreamExistence::Absent => {
            tracing::debug!(
                artifact_path,
                "Maven upstream does not carry this coordinate — a miss, in one round trip"
            );
            return Err(UpstreamPullError::NotFoundUpstream);
        }
        // The upstream has it: proceed to verification, which is a separate
        // question this answer says nothing about (ADR 0006 is untouched —
        // nothing is stored before a digest verifies the streamed bytes).
        UpstreamExistence::Present => {}
        // The upstream did not answer. Proceed exactly as if nothing had
        // been asked; `classify_sidecar_exhaustion` below is the backstop
        // that keeps a genuine miss a 404 on this path.
        UpstreamExistence::Unknown => {
            tracing::debug!(
                artifact_path,
                "Maven upstream did not answer the existence probe; \
                 falling through to the full verified pull"
            );
        }
    }

    // 3. Fetch the checksum sidecar, preferring strength. The first sidecar
    //    that fetches AND parses to a VALID digest wins; a not-found, transport
    //    failure, OR a malformed body on a stronger digest falls through to the
    //    next (weaker) digest. Shape validation happens inside the loop so a
    //    corrupt `.sha512` never blocks a valid `.sha1` floor (design §8). All
    //    three exhausted with no valid digest is not yet a verdict — the
    //    classifier asks whether the upstream has the artifact at all before
    //    choosing between "there but unverifiable" (502) and "absent" (404).
    //    That classifier stays exactly as it is: the existence probe above
    //    can only have returned `Present` or `Unknown` here, and under
    //    `Unknown` the classifier is the only thing standing between a miss
    //    and a 502.
    let (algorithm, upstream_checksum) =
        match fetch_strongest_sidecar(ctx, repo, &mapping, artifact_path).await {
            Ok(sidecar) => sidecar,
            Err(exhausted) => {
                return Err(
                    classify_sidecar_exhaustion(ctx, &mapping, artifact_path, exhausted).await,
                )
            }
        };

    // 4. Stream the artifact body and ingest_verified. The use case rehashes
    //    while streaming with the matching algorithm and returns Conflict on
    //    a mismatch — the security primitive against upstream tampering
    //    (ADR 0006). Coalesce the fetch + ingest so N parallel callers for
    //    the same artifact produce ≤ 1 upstream fetch + ≤ 1 CAS write. The
    //    key is the verified upstream digest when that digest can name
    //    content across origins, and a per-repo one otherwise — see
    //    `blob_dedup_key`.
    let blob_dedup_key = blob_dedup_key(algorithm, &upstream_checksum, repo.id, artifact_path);
    let blob_proxy = ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .clone();
    let blob_mapping = mapping.clone();
    let blob_path = artifact_path.to_string();
    let blob_ingest = ctx.ingest_use_case.clone();
    let blob_repo_id = repo.id;
    let blob_trust_publish_time = mapping.trust_upstream_publish_time;
    let blob_upstream_url = mapping.upstream_url.clone();
    let follower_upstream_url = blob_upstream_url.clone();
    // Extract the filename from the Maven layout path, then delegate to the
    // shared extension→content-type map (the hosted PUT path's
    // `content_type_for`) so a proxied artifact stores the same content-type a
    // directly-deployed one would.
    let content_type =
        crate::content_type_for(artifact_path.rsplit('/').next().unwrap_or(artifact_path));
    let follower_content_type = content_type.clone();
    // `coords` come from `MavenFormatHandler::parse_download_path`, which
    // stamps the Maven key because a path names no repository. Ingest
    // requires the proxy's own format — `gradle` is served by this same
    // path — so restamp from the resolved repository.
    let ingest_coords = ArtifactCoords {
        format: repo.format.clone(),
        ..coords.clone()
    };
    let follower_coords = ingest_coords.clone();
    let blob_coords = ingest_coords;
    let blob_upstream_checksum = upstream_checksum;
    let coalesce_blob_result = ctx
        .pull_dedup
        .coalesce_blob(
            blob_dedup_key,
            mapping.not_found_ttl(),
            move || async move {
                let fetch = blob_proxy
                    .fetch_artifact(blob_mapping, blob_path)
                    .await
                    .map_err(AppError::from)?;
                // The artifact response's `Last-Modified` ≈ upstream publish time
                // for an immutable Maven release; best-effort, absent → None.
                let upstream_published_at = fetch.last_modified;
                let reader: Box<dyn AsyncRead + Send + Unpin> =
                    Box::new(StreamReader::new(fetch.stream));
                let request = VerifiedIngestRequest::UpstreamPublished {
                    repository_id: blob_repo_id,
                    coords: blob_coords,
                    content_type,
                    actor: ApiActor {
                        user_id: Uuid::nil(),
                    },
                    payload_metadata: serde_json::json!({
                        "source": "maven_upstream_pull",
                        "upstream_url": blob_upstream_url,
                    }),
                    upstream_checksum: blob_upstream_checksum,
                    upstream_published_at,
                    trust_upstream_publish_time: blob_trust_publish_time,
                };
                let outcome = blob_ingest
                    .ingest_verified(
                        request,
                        // A Maven artifact claims only its own content; the
                        // primary-content edge is derived inside the ingest.
                        &[],
                        reader,
                        &MavenFormatHandler,
                    )
                    .await?;
                Ok(outcome.artifact.sha256_checksum)
            },
        )
        .await;

    let content_hash = match coalesce_blob_result {
        Ok(h) => h,
        // Leader-side typed discriminators preserve the wire-mapping;
        // follower-side errors arrive wrapped as `AppError::External` and
        // route to `IngestFailed` (leader-only discrimination contract).
        Err(AppError::Domain(DomainError::Conflict(msg))) => {
            tracing::warn!(conflict = %msg, "Maven upstream checksum mismatch");
            return Err(UpstreamPullError::ChecksumMismatch);
        }
        Err(AppError::Domain(DomainError::CurationBlocked { .. })) => {
            tracing::warn!("Maven upstream artifact blocked by curation rule");
            return Err(UpstreamPullError::CurationBlocked);
        }
        Err(e) => {
            // `fetch_artifact` 404 → NotFoundUpstream; other transport
            // failures → ArtifactFetchFailed (502); anything else →
            // IngestFailed (500). The upstream adapter prefixes transport
            // errors with "upstream:" (see `MockUpstreamProxy::fetch_artifact`
            // and the production `UpstreamHttpAdapter`); the not-found
            // sentinel is `upstream:not_found:`.
            let msg = e.to_string();
            if is_upstream_not_found(&msg) {
                tracing::warn!(error = %e, "Maven upstream artifact not found");
                return Err(UpstreamPullError::NotFoundUpstream);
            }
            if is_upstream_transport(&msg) {
                tracing::warn!(error = %e, "Maven upstream artifact fetch failed");
                return Err(UpstreamPullError::ArtifactFetchFailed(msg));
            }
            tracing::warn!(error = %e, "Maven upstream ingest failed");
            return Err(UpstreamPullError::IngestFailed(msg));
        }
    };

    // Post-coalesce read: both leader and follower re-resolve the artifact
    // row by content hash. `blob_by_hash` is cross-repo, so a follower whose
    // leader ingested into a DIFFERENT repo has no row in `repo.id` → it
    // idempotently registers its OWN per-repo row (content already
    // CAS-present + verified; no re-fetch, no re-`storage.put`).
    let artifact = match ctx
        .artifact_use_case
        .find_in_repo_by_hash(repo.id, &content_hash)
        .await
        .map_err(|e| UpstreamPullError::IngestFailed(e.to_string()))?
    {
        Some(a) => a,
        None => {
            ctx.ingest_use_case
                .register_existing_cas_blob(
                    RegisterExistingCasBlobRequest {
                        repository_id: repo.id,
                        coords: follower_coords,
                        content_type: follower_content_type,
                        actor: ApiActor {
                            user_id: Uuid::nil(),
                        },
                        payload_metadata: serde_json::json!({
                            "source": "maven_upstream_pull",
                            "upstream_url": follower_upstream_url,
                        }),
                        content_hash: content_hash.clone(),
                        // Upstream pull is not a seed-import cutover;
                        // this follower's OWN target-repo row resolves
                        // its OWN quarantine gate inside the shared
                        // `register_by_hash_inner` tail (issue #107 Item
                        // 1) — it is NOT inherited from the leader's
                        // `ingest_verified`, which only ever gated the
                        // leader's own (possibly different) repo's row.
                        seed_import_quarantine_anchor: None,
                        // A pulled-through FILE / blob claims only its own
                        // content; the mint derives that edge itself. Only a
                        // manifest-shaped follower has foreign bytes to claim.
                        claimed_edges: Vec::new(),
                    },
                    &MavenFormatHandler,
                )
                .await
                .map_err(|e| UpstreamPullError::IngestFailed(e.to_string()))?
                .artifact
        }
    };

    tracing::info!(
        artifact_id = %artifact.id,
        algorithm = algorithm_token(algorithm),
        "Maven upstream pull-through completed; ChecksumVerified emitted"
    );
    Ok(artifact)
}

/// Fetch the strongest available checksum sidecar for `artifact_path`,
/// trying `.sha512` → `.sha256` → `.sha1` in order. The first sidecar that
/// fetches AND parses to a VALID digest of the matching shape wins.
///
/// The `.sha1` floor is the guarantee (design §8 / ADR 0033): the
/// opportunistic-upgrade model uses the strongest sidecar that yields a valid
/// checksum, but the floor must always be usable. Therefore a sidecar that is
/// absent / unfetchable (404, transport) OR fetched-but-malformed (empty body,
/// non-hex, wrong length) falls through to the next (weaker) digest — a corrupt
/// `.sha512` must NOT block proxying an artifact that has a valid `.sha1`.
/// There is no distinct threat from this fall-through: an attacker who can
/// corrupt the upstream's `.sha512` over the TLS channel can equally serve a
/// matching-malicious `.sha512`, so forcing a downgrade is not a new attack.
///
/// Returns `(HashAlgorithm, UpstreamPublishedChecksum)` (already shape-checked)
/// on the first hit, and [`SidecarsExhausted`] when ALL THREE are exhausted
/// with no valid digest. Exhaustion is **not** itself a verdict: this function
/// is about sidecars, and whether the exhaustion means "there but
/// unverifiable" or "absent" turns on a fact it never fetches, so
/// [`classify_sidecar_exhaustion`] owns that decision. A genuine checksum
/// *mismatch* (artifact bytes ≠ a valid sidecar digest) is detected later, by
/// `ingest_verified`, and stays its own
/// [`UpstreamPullError::ChecksumMismatch`] (502) path.
async fn fetch_strongest_sidecar(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    artifact_path: &str,
) -> Result<(HashAlgorithm, UpstreamPublishedChecksum), SidecarsExhausted> {
    for (algorithm, ext) in SIDECAR_PREFERENCE {
        let sidecar_path = format!("{artifact_path}.{ext}");
        match fetch_sidecar_body(ctx, repo, mapping, &sidecar_path).await {
            // Body fetched — parse the bare hex token and validate its shape
            // for this algorithm. A malformed body (empty / non-hex / wrong
            // length) is treated like an absent sidecar: fall through to the
            // next (weaker) digest rather than short-circuit. The floor must
            // always be reachable (design §8).
            Ok(body) => match parse_and_validate(algorithm, &body) {
                Ok(checksum) => {
                    tracing::debug!(algorithm = ext, "Maven upstream sidecar resolved");
                    return Ok((algorithm, checksum));
                }
                Err(reason) => {
                    // No bytes echoed — only the algorithm + a classified
                    // reason. A present-but-broken stronger sidecar must not
                    // deny a valid weaker one.
                    tracing::warn!(
                        algorithm = ext,
                        reason = %reason,
                        "Maven upstream sidecar malformed; trying weaker digest"
                    );
                }
            },
            // Not-found (or any fetch failure) on this digest → fall through
            // to the next (weaker) digest. The floor `.sha1` exhausting the
            // loop is what `classify_sidecar_exhaustion` then has to tell
            // apart from the artifact not being there at all.
            Err(SidecarFetchError::Unavailable(msg)) => {
                tracing::debug!(
                    algorithm = ext,
                    cause = %msg,
                    "Maven upstream sidecar unavailable; trying weaker digest"
                );
            }
        }
    }
    tracing::debug!(
        artifact_path,
        "Maven upstream publishes no usable sha512/sha256/sha1 sidecar; classifying the exhaustion"
    );
    Err(SidecarsExhausted)
}

/// [`fetch_strongest_sidecar`] fell off the end of the preference list with no
/// usable digest.
///
/// Deliberately **not** an [`UpstreamPullError`]: on its own the exhaustion
/// names no failure, and the one thing that can turn it into one is
/// [`classify_sidecar_exhaustion`]. There is no `From` impl, so a later `?` at
/// the call site cannot quietly route it back to a 502.
struct SidecarsExhausted;

/// Classify a sidecar exhaustion by asking the one question the sidecar leg
/// never asks: does the upstream have this artifact at all?
///
/// - **the artifact fetch 404s → [`UpstreamPullError::NotFoundUpstream`]
///   (404).** The upstream does not carry this coordinate, and "no usable
///   sidecar" was a symptom of that rather than a refusal. This is the half
///   that matters beyond one repository: a virtual repository reads a 404 from
///   a member as "absent here" and continues its walk, and aborts on anything
///   else — so answering 502 for a plain miss stops the walk at the first
///   member whose upstream lacks the coordinate. For a virtual that mixes a
///   release upstream with a snapshot upstream — the ordinary Maven topology —
///   that is every snapshot request, under any member ordering.
/// - **the artifact fetch succeeds → [`UpstreamPullError::NoChecksumSidecar`]
///   (502).** ADR 0006's genuine unproxiable case: the bytes are there and
///   nothing published can verify them, so hort refuses rather than storing
///   unverified content.
/// - **anything else → [`UpstreamPullError::NoChecksumSidecar`] (502)**, the
///   answer this path has always given. Only a *proven* miss reclassifies; an
///   upstream that could not say (5xx, network, timeout, an error carrying no
///   classification at all) keeps the refusal, which is the stricter of the
///   two answers.
///
/// The not-found question is put to the upstream port's own error vocabulary
/// (`UpstreamErrorKind::from_domain_error`, the single decoder for the
/// sentinel the adapter encodes) rather than to the rendered message — the
/// typed `DomainError` is still in hand here, unlike at the post-coalesce
/// artifact-leg arm, which only ever sees a stringified `AppError`.
///
/// The probe costs one upstream request and stores nothing: `fetch_artifact`
/// returns at the response headers with the body unread, so the
/// `ArtifactFetch` dropped here transfers no payload. It deliberately does
/// **not** go through `PullDedup` — the artifact-body leg's window carries a
/// verified `ContentHash` that followers adopt without fetching, and a probe
/// has no verified bytes to contribute to one.
async fn classify_sidecar_exhaustion(
    ctx: &Arc<AppContext>,
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    artifact_path: &str,
    _exhausted: SidecarsExhausted,
) -> UpstreamPullError {
    match ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .fetch_artifact(mapping.clone(), artifact_path.to_string())
        .await
    {
        // Dropped unread — the headers answered the question, and the body is
        // never pulled over the wire.
        Ok(_unread) => {
            tracing::warn!(
                artifact_path,
                "Maven upstream has the artifact but publishes no usable \
                 sha512/sha256/sha1 sidecar — unproxiable (ADR 0006)"
            );
            UpstreamPullError::NoChecksumSidecar
        }
        Err(e)
            if matches!(
                UpstreamErrorKind::from_domain_error(&e),
                Some(UpstreamErrorKind::NotFound)
            ) =>
        {
            tracing::debug!(
                artifact_path,
                "Maven upstream has neither a usable sidecar nor the artifact — a miss"
            );
            UpstreamPullError::NotFoundUpstream
        }
        Err(e) => {
            tracing::warn!(
                artifact_path,
                error = %e,
                "Maven upstream publishes no usable sidecar and could not say whether the \
                 artifact exists — treated as unproxiable (ADR 0006)"
            );
            UpstreamPullError::NoChecksumSidecar
        }
    }
}

/// Parse a fetched sidecar body into a shape-validated
/// [`UpstreamPublishedChecksum`] for `algorithm`, or return a short
/// `UpstreamErrorKind`-classified reason string (NO raw bytes) describing why
/// it is unusable. Both the empty/whitespace case (via [`parse_sidecar_hex`])
/// and the wrong-shape case (via [`UpstreamPublishedChecksum::new`]) classify
/// as `upstream-metadata-malformed` so the caller can uniformly fall through.
fn parse_and_validate(
    algorithm: HashAlgorithm,
    body: &str,
) -> Result<UpstreamPublishedChecksum, String> {
    let hex = parse_sidecar_hex(body)
        .map_err(|_| "upstream-metadata-malformed: empty/no digest token".to_string())?;
    UpstreamPublishedChecksum::new(algorithm, hex)
        .map_err(|_| "upstream-metadata-malformed: digest failed shape validation".to_string())
}

/// A single sidecar fetch failed — every failure mode (404, 5xx, network)
/// collapses to one variant because the negotiation treats them all as "this
/// digest is unavailable, try the next". The floor exhausting the loop is the
/// only place a fetch failure leaves the loop at all, as
/// [`SidecarsExhausted`].
enum SidecarFetchError {
    Unavailable(String),
}

/// Fetch and materialise one sidecar body (a tiny one-line digest) through
/// `PullDedup::coalesce_metadata`, returning the raw bytes as a `String`.
///
/// The sidecar is fetched via [`UpstreamProxy::fetch_metadata`] (the
/// metadata leg) with a per-format-per-repo [`DedupKey`] so N parallel misses
/// for the same sidecar produce ≤ 1 upstream round-trip. The body is
/// recovered via the [`IdentityProjector`] (a sidecar has no per-format
/// projection — it is a bare digest line) and the tempfile cleaned up.
async fn fetch_sidecar_body(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    sidecar_path: &str,
) -> Result<String, SidecarFetchError> {
    let dedup_key = DedupKey::metadata("maven", repo.id, sidecar_path);
    let proxy = ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .clone();
    // Read the override off the resolved mapping BEFORE the clone the
    // closure consumes.
    let sidecar_not_found_ttl = mapping.not_found_ttl();
    let mapping = mapping.clone();
    let path = sidecar_path.to_string();
    let bytes = ctx
        .pull_dedup
        .coalesce_metadata(dedup_key, sidecar_not_found_ttl, move || async move {
            let outcome = proxy
                .fetch_metadata(mapping, path, Vec::new())
                .await
                .map_err(AppError::from)?;
            let handle = outcome.cache_handle.as_ref().ok_or_else(|| {
                AppError::from(DomainError::Invariant(
                    "maven sidecar fetch_metadata returned no cache_handle".to_string(),
                ))
            })?;
            // A sidecar is a bare digest line — no per-format projection.
            let body = hort_app::project::project_cached(
                handle,
                hort_domain::ports::upstream_proxy::IdentityProjector,
            )
            .await
            .map_err(AppError::from)?;
            if let Err(e) = tokio::fs::remove_file(&handle.path).await {
                tracing::debug!(
                    path = %handle.path.display(),
                    error = %e,
                    "maven sidecar tempfile cleanup failed (non-fatal)"
                );
            }
            Ok(Bytes::from(body))
        })
        .await
        .map_err(|e| SidecarFetchError::Unavailable(e.to_string()))?;

    // The sidecar body is tiny (one digest line); a lossy-utf8 view is fine —
    // a non-UTF-8 sidecar parses to no valid hex token and fails downstream
    // as a ParseError, never a silent skip.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Choose the coalescing key for the artifact-body leg, from the algorithm
/// whichever sidecar won.
///
/// [`DedupKey::blob_by_hash`] is cross-repository AND cross-format: every
/// caller declaring the same `(algorithm, hex)` joins ONE window, and the
/// followers adopt the leader's bytes without fetching or verifying them. That
/// reach is sound only for a digest that can *name* content —
/// [`HashAlgorithm::may_name_content_across_origins`]. Maven is the one
/// pull-through whose algorithm is not a compile-time constant: the sidecar
/// negotiation legitimately resolves to the `.sha1` floor (ADR 0033), which
/// verifies a transfer and is never an identity. Keyed by hash, a SHA-1
/// collision pair would be enough to have one upstream's bytes coalesced under
/// another's identity and registered into the follower's repository as
/// verified content.
///
/// So the floor coalesces under the narrower [`DedupKey::blob_by_url`] —
/// per-format and per-repository, so it can never carry another origin's
/// bytes. Coalescing is kept wherever it is sound: a `.sha512`- or
/// `.sha256`-verified pull keeps its full cross-origin reach and the `"_any"`
/// metric sentinel with it. That reach covers the fetch and its bytes, not a
/// miss: a failed attempt answers only the request that produced it, so both
/// keys are handed the same request — the floor coalesces on it, and the
/// digest key records its misses under it.
///
/// The request is the repo-relative Maven path rather than a composed
/// absolute URL, mirroring the sidecar leg's [`DedupKey::metadata`] key in
/// `fetch_sidecar_body`: the path is what the artifact fetch hands the
/// resolved mapping, it maps 1:1 onto that mapping's upstream layout, and
/// Maven resolves exactly one mapping per repository, so `(repo_id, path)`
/// already identifies one upstream file. Composing the URL here would mean a
/// second, divergent copy of the upstream adapter's `compose_url` inside a
/// format crate.
fn blob_dedup_key(
    algorithm: HashAlgorithm,
    upstream_checksum: &UpstreamPublishedChecksum,
    repo_id: Uuid,
    artifact_path: &str,
) -> DedupKey {
    if algorithm.may_name_content_across_origins() {
        DedupKey::blob_by_hash(
            algorithm_token(algorithm),
            upstream_checksum.hex(),
            "maven",
            repo_id,
            artifact_path,
        )
    } else {
        DedupKey::blob_by_url("maven", repo_id, artifact_path)
    }
}

/// The lowercase metric/dedup token for a [`HashAlgorithm`].
fn algorithm_token(algorithm: HashAlgorithm) -> &'static str {
    match algorithm {
        HashAlgorithm::Sha1 => "sha1",
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha512 => "sha512",
    }
}

/// Whether a rendered upstream error string is the not-found sentinel.
/// The production adapter and `MockUpstreamProxy` both emit
/// `upstream:not_found:...` for a 404.
fn is_upstream_not_found(msg: &str) -> bool {
    msg.contains("upstream:not_found")
}

/// Whether a rendered upstream error string is a (non-404) transport failure
/// (5xx / network / timeout). The adapter prefixes such errors with
/// `upstream:` / `upstream `.
fn is_upstream_transport(msg: &str) -> bool {
    msg.contains("upstream:") || msg.contains("upstream ")
}

/// Wire-mapping for [`UpstreamPullError`] used by the `download` handler's
/// Proxy-cache-miss branch.
///
/// | Variant | Status | `X-Hort-Reason` |
/// |---|---|---|
/// | `NoUpstreamMapping` / `NotFoundUpstream` / `CurationBlocked` | 404 | — |
/// | `NoChecksumSidecar` | 502 | `upstream-no-checksum-sidecar` |
/// | `ChecksumMismatch` | 502 | `upstream-checksum-mismatch` |
/// | `ArtifactFetchFailed` | 502 | `upstream-artifact-fetch-failed` |
/// | `IngestFailed` | 500 | — |
///
/// Notes:
/// - `NoChecksumSidecar` is the ADR 0006 "unproxiable" 502 (all of
///   `.sha512`/`.sha256`/`.sha1` absent OR malformed after fall-through — no
///   soft-fail, never a store-without-verify).
/// - `CurationBlocked` collapses to the SAME 404 envelope as a genuine miss
///   (anti-enumeration — the Cargo / PyPI / OCI prior art). The curation
///   event is already emitted by `IngestUseCase`.
/// - `IngestFailed` returns a short stable string — never the inner message —
///   to match the `hort_http_core::error` sanitisation contract.
pub(crate) fn map_upstream_pull_error(e: &UpstreamPullError) -> Response {
    match e {
        UpstreamPullError::NoUpstreamMapping
        | UpstreamPullError::NotFoundUpstream
        | UpstreamPullError::CurationBlocked => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::json!({"error": "artifact not found"}).to_string(),
            ))
            .unwrap(),
        UpstreamPullError::NoChecksumSidecar => Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header("Content-Type", "application/json")
            .header("X-Hort-Reason", "upstream-no-checksum-sidecar")
            .body(Body::from(
                serde_json::json!({"error": "upstream publishes no usable checksum"}).to_string(),
            ))
            .unwrap(),
        UpstreamPullError::ChecksumMismatch => Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header("Content-Type", "application/json")
            .header("X-Hort-Reason", "upstream-checksum-mismatch")
            .body(Body::from(
                serde_json::json!({"error": "upstream tampering detected"}).to_string(),
            ))
            .unwrap(),
        UpstreamPullError::ArtifactFetchFailed(_) => Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header("Content-Type", "application/json")
            .header("X-Hort-Reason", "upstream-artifact-fetch-failed")
            .body(Body::from(
                serde_json::json!({"error": "upstream unavailable"}).to_string(),
            ))
            .unwrap(),
        UpstreamPullError::IngestFailed(_) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::json!({"error": "ingest failed"}).to_string(),
            ))
            .unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use uuid::Uuid;

    use hort_app::use_cases::test_support::sample_repository;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::repository::{Repository, RepositoryFormat, RepositoryType};
    use hort_domain::ports::format_handler::FormatHandler;
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use hort_http_core::test_support::{build_mock_ctx, not_found_window_secs, MockPorts};

    use super::*;

    fn handle() -> metrics_exporter_prometheus::PrometheusHandle {
        PrometheusBuilder::new().build_recorder().handle()
    }

    fn sha1_hex(content: &[u8]) -> String {
        use sha1::{Digest, Sha1};
        hex::encode(Sha1::digest(content))
    }

    fn sha256_hex(content: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(content))
    }

    fn sha512_hex(content: &[u8]) -> String {
        use sha2::{Digest, Sha512};
        hex::encode(Sha512::digest(content))
    }

    fn proxy_maven_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.format = RepositoryFormat::Maven;
        r.repo_type = RepositoryType::Proxy;
        r.upstream_url = Some("https://repo1.maven.org/maven2".into());
        r
    }

    fn seed_mapping(mocks: &MockPorts, repo_id: Uuid) -> Uuid {
        seed_mapping_at(mocks, repo_id, "https://repo1.maven.org/maven2")
    }

    /// `seed_mapping` with the upstream named explicitly, for the tests that
    /// need two repositories pointing at two DIFFERENT origins.
    fn seed_mapping_at(mocks: &MockPorts, repo_id: Uuid, upstream_url: &str) -> Uuid {
        seed_mapping_with_ttl(mocks, repo_id, upstream_url, None)
    }

    /// `seed_mapping_at` with the per-upstream not-found TTL declared,
    /// for the tests that measure it.
    fn seed_mapping_with_ttl(
        mocks: &MockPorts,
        repo_id: Uuid,
        upstream_url: &str,
        not_found_cache_seconds: Option<u32>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id,
            repository_id: repo_id,
            path_prefix: "".into(),
            upstream_url: upstream_url.into(),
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
        id
    }

    const ARTIFACT_PATH: &str = "com/example/foo/1.0/foo-1.0.jar";

    fn coords_for(path: &str) -> ArtifactCoords {
        MavenFormatHandler.parse_download_path(path).unwrap()
    }

    // ---- Branch: no mapping -------------------------------------------------

    #[tokio::test]
    async fn no_upstream_mapping_returns_no_upstream_mapping() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NoUpstreamMapping),
            "expected NoUpstreamMapping, got {err:?}"
        );
    }

    // ---- Branch: sha1 floor verifies (proves the floor) ---------------------

    #[tokio::test]
    async fn only_sha1_present_verifies_via_floor() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        // Only the .sha1 sidecar present — .sha512 and .sha256 are absent.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha1"),
            sha1_hex(&body).into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("sha1 floor must verify + ingest");

        assert_eq!(artifact.name, "com.example:foo");
        assert_eq!(artifact.version.as_deref(), Some("1.0"));
        assert_eq!(artifact.size_bytes as usize, body.len());
        // The CAS key is always SHA-256 regardless of the verifying sidecar.
        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));
    }

    // ---- Branch: sha256 present verifies ------------------------------------

    #[tokio::test]
    async fn sha256_present_verifies() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        // .sha512 absent → falls through to .sha256.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("sha256 sidecar must verify + ingest");

        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));
    }

    // ---- Branch: sha512 preferred over sha1 (proves upgrade preference) -----

    #[tokio::test]
    async fn sha512_preferred_over_weaker_digests() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        // All three present. The .sha1 and .sha256 carry a LYING digest; only
        // .sha512 is correct. A successful verify proves .sha512 was the one
        // chosen (the weaker digests would have produced a mismatch).
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            sha512_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            sha256_hex(b"a totally different payload").into_bytes(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha1"),
            sha1_hex(b"yet another payload").into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("sha512 must be preferred and verify");

        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));
    }

    // ---- Branch: checksum mismatch → 502 ------------------------------------

    #[tokio::test]
    async fn checksum_mismatch_returns_checksum_mismatch() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let actual = b"actual bytes".to_vec();
        // The sidecar advertises the digest of DIFFERENT bytes → the use
        // case rehashes the streamed bytes and returns Conflict.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            sha256_hex(b"different bytes").into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, actual);

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::ChecksumMismatch),
            "expected ChecksumMismatch, got {err:?}"
        );
    }

    // ---- Branch: all three sidecars absent → 502 (unproxiable) --------------

    #[tokio::test]
    async fn all_sidecars_absent_returns_no_checksum_sidecar() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // The artifact body is present but NO sidecar is — unproxiable per
        // ADR 0006 (no soft-fail, no unverified ingest).
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, b"unverifiable".to_vec());

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NoChecksumSidecar),
            "expected NoChecksumSidecar, got {err:?}"
        );
    }

    // ---- Branch: sidecars exhausted AND the artifact absent → 404 ----------
    //
    // The exhaustion is classified rather than assumed: with nothing at all
    // seeded upstream, the probe's 404 says the upstream does not carry this
    // coordinate, so the pull is a miss. The 502 it used to answer made a
    // miss indistinguishable from "the bytes are here and cannot be verified"
    // — and a virtual repository, which continues its walk on a 404 and
    // aborts on anything else, stopped at the first member whose upstream
    // lacks the coordinate.

    #[tokio::test]
    async fn all_sidecars_absent_and_artifact_absent_returns_not_found_upstream() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // Nothing seeded: no sidecar AND no artifact body.
        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "an upstream with neither a sidecar nor the artifact is a miss, got {err:?}"
        );
        assert_eq!(
            map_upstream_pull_error(&err).status(),
            StatusCode::NOT_FOUND,
            "and it must reach the client as the same 404 the metadata path answers"
        );
    }

    // ---- …and a malformed body is not a miss either, unless the file is gone -
    //
    // The malformed-sidecar fall-through reaches the same exhaustion, so it
    // takes the same classification: present sidecars that parse to nothing
    // plus an absent artifact is still an absent artifact.

    #[tokio::test]
    async fn all_present_sidecars_malformed_and_artifact_absent_returns_not_found_upstream() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // Every sidecar fetches and none parses; the artifact body is NOT
        // seeded.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            b"   \n".to_vec(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            b"not-a-valid-digest".to_vec(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha1"),
            b"deadbeef".to_vec(),
        );

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "expected NotFoundUpstream, got {err:?}"
        );
    }

    // ---- Branch: a 410 on the body leg is a miss, not a bad gateway -------
    //
    // These two cases are one test written twice, and the pair is the point:
    // the Maven chain classifies the *sentinel*, never the status, so what
    // decides the verdict here is which `UpstreamErrorKind` the adapter
    // attached. Before the fix a `410` arrived as `Upstream4xx` (the second
    // case) and the client got a 502; it now arrives as `NotFound` (the
    // first) and the client gets a 404. The adapter half of the chain — that
    // a real `410` off a real server is classified `NotFound` — is pinned in
    // `hort-adapters-upstream-http` by `fetch_artifact_410_maps_to_not_found`
    // and `the_status_classifier_reads_404_and_410_as_not_found_and_nothing_else`;
    // this crate cannot see that classifier (an inbound HTTP adapter must
    // not depend on an outbound one, ADR 0008), so it stands on the codec
    // both sides share.

    /// Drive a pull that reaches the **body leg** — a sidecar that resolves,
    /// then the artifact fetch failing with `err` — and hand back the error
    /// the chain produced. The two cases below differ in exactly one thing,
    /// the `UpstreamErrorKind` the adapter attached, which is the subject.
    async fn pull_with_a_failing_artifact_body(err: DomainError) -> UpstreamPullError {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // The sidecar resolves, so the pull reaches the body leg — this is
        // the artifact fetch, not the exhaustion classifier's probe.
        let body = b"the jar that used to be here".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            sha512_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.fail_next_artifact_with(err);

        try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err()
    }

    /// A `410 Gone` on the artifact body is the upstream stating it does not
    /// have this coordinate (RFC 9110 §15.5.11 — "likely to be permanent"),
    /// so it reaches the client as a 404 a virtual repository can walk past.
    #[tokio::test]
    async fn a_gone_artifact_body_is_a_miss_not_an_artifact_fetch_failure() {
        let err = pull_with_a_failing_artifact_body(
            UpstreamErrorKind::NotFound.into_domain_error("artifact fetch returned 410 Gone"),
        )
        .await;

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "a permanently-gone coordinate is a miss, got {err:?}"
        );
        assert_eq!(
            map_upstream_pull_error(&err).status(),
            StatusCode::NOT_FOUND,
            "and it reaches the client as a 404, not the 502 the generic 4xx bucket gave it"
        );
    }

    /// The counter-case, and the before-state of the arm above: an error
    /// classified `Upstream4xx` — which is where a `410` used to land — still
    /// reaches `ArtifactFetchFailed` and a 502. Without this, the test above
    /// would also pass against an `is_upstream_not_found` widened to match
    /// every `upstream:` error, which would turn every transport failure
    /// into a silent miss.
    #[tokio::test]
    async fn a_generic_4xx_artifact_body_is_still_an_artifact_fetch_failure() {
        let err = pull_with_a_failing_artifact_body(
            UpstreamErrorKind::Upstream4xx
                .into_domain_error("artifact fetch returned 418 I'm a teapot"),
        )
        .await;

        assert!(
            matches!(err, UpstreamPullError::ArtifactFetchFailed(_)),
            "a 4xx that states no inventory fact is not a miss, got {err:?}"
        );
        assert_eq!(
            map_upstream_pull_error(&err).status(),
            StatusCode::BAD_GATEWAY
        );
    }

    // ---- Branch: the probe cannot answer → the refusal stands --------------
    //
    // Only a PROVEN miss reclassifies. An upstream that answered the probe
    // with a 5xx has not said the coordinate is absent, and treating it as
    // absent would let a virtual repository walk past a member that may well
    // hold the artifact — so the exhaustion keeps its 502.

    #[tokio::test]
    async fn sidecars_absent_and_probe_cannot_answer_returns_no_checksum_sidecar() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // No sidecar and no artifact fixture, but the probe — the only
        // `fetch_artifact` call this path makes — fails with a classified
        // 5xx instead of the mock's default not-found.
        mocks.upstream_proxy.fail_next_artifact_with(
            UpstreamErrorKind::Upstream5xx.into_domain_error("origin 503"),
        );

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NoChecksumSidecar),
            "an upstream that could not say must keep the refusal, got {err:?}"
        );
    }

    // ---- Existence first: the cost of each of the three answers ----------
    //
    // The verdicts are asserted here as REQUEST COUNTS, not only as
    // statuses. A status-only test passes against the four-round-trip
    // behaviour this unit exists to remove, so it would hide the regression
    // it was written to catch. The mock counts each leg separately
    // (`probe_calls` / `metadata_calls` / `artifact_calls`) so a test can
    // say which requests were spent, not merely how many.

    /// **`Absent` short-circuits, and a miss costs ONE upstream request.**
    ///
    /// Before this unit, the same miss cost four: `.sha512` 404 →
    /// `.sha256` 404 → `.sha1` 404 → the exhaustion classifier's probe.
    /// For a virtual repository over N members where only the last holds
    /// the artifact, that was 4·(N−1) requests to walk the misses instead
    /// of (N−1) — and for a virtual, a member that lacks a coordinate is
    /// the normal case rather than the exception.
    #[tokio::test]
    async fn absent_upstream_is_a_miss_in_exactly_one_request() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // The upstream states, cleanly, that it does not carry this.
        mocks
            .upstream_proxy
            .insert_existence("", ARTIFACT_PATH, UpstreamExistence::Absent);

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "a coordinate the upstream states it lacks is a miss, got {err:?}"
        );
        assert_eq!(
            map_upstream_pull_error(&err).status(),
            StatusCode::NOT_FOUND,
            "and it reaches the client as a 404, which is what lets a virtual walk on"
        );

        // The cost, leg by leg. The sidecar negotiation and the exhaustion
        // classifier must not have run at all: asking for a checksum of
        // something the upstream just said it does not have answers a
        // question nobody asked.
        assert_eq!(mocks.upstream_proxy.probe_calls(), 1, "one existence probe");
        assert_eq!(
            mocks.upstream_proxy.metadata_calls(),
            0,
            "no sidecar may be fetched for a coordinate the upstream lacks"
        );
        assert_eq!(
            mocks.upstream_proxy.artifact_calls(),
            0,
            "and the exhaustion classifier's artifact probe must not run either"
        );
    }

    /// **`Present` costs exactly one more request than before, and the
    /// happy path is otherwise unchanged.**
    ///
    /// Stated as two separate assertions rather than one total, because
    /// "one more" is a claim about *which* legs ran: the two content legs
    /// that existed before this unit run exactly once each, and the single
    /// added leg is the probe. A total of three would also be satisfied by
    /// a flow that dropped a sidecar fetch and gained two probes.
    #[tokio::test]
    async fn present_adds_exactly_one_request_to_the_sidecar_path() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        mocks
            .upstream_proxy
            .insert_existence("", ARTIFACT_PATH, UpstreamExistence::Present);
        // The strongest sidecar resolves first, so the negotiation makes
        // exactly one metadata request — the shape that isolates the
        // probe's cost from the fall-through's.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            sha512_hex(&body).into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("a present artifact with a valid sha512 must verify + ingest");
        // Byte-for-byte the same outcome: SHA-256 CAS key over the streamed
        // bytes, from the sidecar-verified transfer. Existence is not
        // verification and nothing here is verified by the probe.
        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));

        assert_eq!(
            mocks.upstream_proxy.metadata_calls(),
            1,
            "the sidecar leg is unchanged: one fetch, the strongest digest"
        );
        assert_eq!(
            mocks.upstream_proxy.artifact_calls(),
            1,
            "the body leg is unchanged: one streamed fetch"
        );
        assert_eq!(
            mocks.upstream_proxy.probe_calls(),
            1,
            "and the probe is the one request this unit adds"
        );
    }

    /// **A `405` is not a miss.** The regression this unit could introduce,
    /// at the pull level: an upstream that refuses HEAD answers `Unknown`,
    /// and `Unknown` must reproduce the previous behaviour exactly rather
    /// than short-circuit to a 404. Here the artifact IS there and no
    /// sidecar can verify it, so the honest answer is the ADR 0006 refusal
    /// — the same `502` this path has always given.
    ///
    /// Had `405` been folded into `Absent`, this would answer 404 and hort
    /// would deny content it holds a working path to — the inverse of the
    /// defect that made a plain miss a 502, and worse than it, because a
    /// refusal at least stops a virtual repository from serving the wrong
    /// answer.
    #[tokio::test]
    async fn probe_405_is_unknown_and_keeps_the_unverifiable_refusal() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // What a `405 Method Not Allowed` (or a 401, a 5xx, a timeout)
        // reaches this layer as — the upstream did not answer the question.
        mocks
            .upstream_proxy
            .insert_existence("", ARTIFACT_PATH, UpstreamExistence::Unknown);
        // The bytes are there; nothing published can verify them.
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, b"unverifiable".to_vec());

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NoChecksumSidecar),
            "an upstream that would not answer HEAD must keep the refusal, got {err:?}"
        );
        assert_ne!(
            map_upstream_pull_error(&err).status(),
            StatusCode::NOT_FOUND,
            "an unanswered question must never be rendered as a miss"
        );

        // The full previous sequence ran: all three sidecars, then the
        // exhaustion classifier's artifact probe.
        assert_eq!(mocks.upstream_proxy.probe_calls(), 1);
        assert_eq!(
            mocks.upstream_proxy.metadata_calls(),
            3,
            "all three sidecars are still tried under Unknown"
        );
        assert_eq!(
            mocks.upstream_proxy.artifact_calls(),
            1,
            "and the exhaustion classifier still asks its own question"
        );
    }

    /// …and under `Unknown` the `classify_sidecar_exhaustion` backstop is
    /// still what keeps a genuine miss a 404.
    ///
    /// This is the half that would break if the classifier were deleted as
    /// redundant now that existence is asked first: for every upstream that
    /// will not answer a HEAD — which is the population the classifier was
    /// written for — the probe says nothing, and the classifier is the only
    /// thing standing between a plain miss and a `502` that aborts a
    /// virtual repository's walk.
    #[tokio::test]
    async fn probe_unknown_still_reaches_the_exhaustion_classifier_for_a_real_miss() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // The upstream refuses to answer the cheap question, and in fact
        // carries neither a sidecar nor the artifact.
        mocks
            .upstream_proxy
            .insert_existence("", ARTIFACT_PATH, UpstreamExistence::Unknown);

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "the exhaustion classifier must still turn a proven miss into a 404, got {err:?}"
        );
        assert_eq!(
            map_upstream_pull_error(&err).status(),
            StatusCode::NOT_FOUND
        );
        // The expensive path, in full — which is the price of an upstream
        // that will not answer HEAD, and exactly what it cost before.
        assert_eq!(mocks.upstream_proxy.probe_calls(), 1);
        assert_eq!(mocks.upstream_proxy.metadata_calls(), 3);
        assert_eq!(mocks.upstream_proxy.artifact_calls(), 1);
    }

    // ---- Branch: malformed stronger sidecar falls through to a valid floor --
    //
    // The opportunistic-upgrade model (design §8 / ADR 0033): a corrupt
    // `.sha512` must NOT block proxying an artifact that has a valid `.sha1`
    // floor. The strongest sidecar that yields a VALID checksum wins; the floor
    // is the guarantee. (Replaces the prior "present-but-malformed → 502"
    // short-circuit.)

    #[tokio::test]
    async fn malformed_sha512_falls_through_to_valid_sha1_floor() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        // .sha512 present but its body is empty (whitespace only) — malformed.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            b"   \n".to_vec(),
        );
        // .sha256 also present but NON-HEX (wrong shape) — malformed.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            b"not-a-valid-digest".to_vec(),
        );
        // .sha1 is valid → the floor wins and the artifact verifies + ingests.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha1"),
            sha1_hex(&body).into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("malformed stronger sidecars must fall through to the valid sha1 floor");

        // The CAS key is always SHA-256 regardless of the verifying sidecar.
        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));
    }

    // ---- Branch: ALL present sidecars malformed → 502 (no usable checksum) ---

    #[tokio::test]
    async fn all_present_sidecars_malformed_returns_no_checksum_sidecar() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        // Every sidecar fetches but none parses to a valid digest of its shape:
        // .sha512 empty, .sha256 non-hex, .sha1 wrong length. The loop exhausts
        // with no valid checksum → NoChecksumSidecar (502), unproxiable.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha512"),
            b"   \n".to_vec(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            b"not-a-valid-digest".to_vec(),
        );
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha1"),
            b"deadbeef".to_vec(), // 8 hex chars — sha1 requires 40.
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, b"body".to_vec());

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NoChecksumSidecar),
            "expected NoChecksumSidecar, got {err:?}"
        );
    }

    // ---- Branch: upstream artifact 404 → NotFoundUpstream -------------------

    #[tokio::test]
    async fn upstream_artifact_404_returns_not_found_upstream() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the jar body".to_vec();
        // Sidecar resolves but the artifact body is NOT seeded → fetch_artifact
        // returns the not-found sentinel.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            sha256_hex(&body).into_bytes(),
        );

        let err = try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
            .await
            .unwrap_err();

        assert!(
            matches!(err, UpstreamPullError::NotFoundUpstream),
            "expected NotFoundUpstream, got {err:?}"
        );
    }

    // ---- Branch: tolerates a trailing-filename sidecar shape ----------------

    #[tokio::test]
    async fn sidecar_with_trailing_filename_verifies() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_maven_repo("maven-mirror");
        mocks.repositories.insert(repo.clone());
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        // GNU coreutils shape: `<hex>  <filename>`.
        let sidecar = format!("{}  foo-1.0.jar", sha256_hex(&body));
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{ARTIFACT_PATH}.sha256"),
            sidecar.into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", ARTIFACT_PATH, body.clone());

        let artifact =
            try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                .await
                .expect("trailing-filename sidecar must verify");
        assert_eq!(artifact.sha256_checksum.as_ref(), sha256_hex(&body));
    }

    // ---- Cross-origin identity: the SHA-1 floor must not coalesce ----------
    //
    // `DedupKey::blob_by_hash` is cross-repository AND cross-format: the
    // follower adopts the leader's `ContentHash` without fetching or
    // verifying anything itself. Keyed on the `.sha1` floor (ADR 0033) that
    // turns a SHA-1 collision into "another upstream's bytes under my own
    // identity", so a floor-verified pull keys per-repository instead
    // (`HashAlgorithm::may_name_content_across_origins`).
    //
    // The fixture is the attack, not a hypothetical: two repositories point
    // at two different origins, hold two different byte streams, and their
    // `.sha1` sidecars declare the SAME hex. The second pull must do its own
    // verified fetch (and so detect that ITS bytes do not match the declared
    // digest) rather than inherit the first's bytes.

    #[tokio::test]
    async fn sha1_floor_does_not_coalesce_across_upstream_origins() {
        let (ctx, mocks) = build_mock_ctx(handle());

        let repo_a = proxy_maven_repo("maven-origin-a");
        let repo_b = proxy_maven_repo("maven-origin-b");
        mocks.repositories.insert(repo_a.clone());
        mocks.repositories.insert(repo_b.clone());
        seed_mapping_at(&mocks, repo_a.id, "https://origin-a.example/maven2");
        seed_mapping_at(&mocks, repo_b.id, "https://origin-b.example/maven2");

        let path_a = ARTIFACT_PATH;
        let path_b = "org/other/bar/2.0/bar-2.0.jar";
        let body_a = b"origin A's jar body".to_vec();
        let body_b = b"origin B's DIFFERENT jar body".to_vec();
        let claimed_sha1 = sha1_hex(&body_a);

        // Only `.sha1` is published on either side — the floor is the
        // verifying digest for both pulls.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_a}.sha1"),
            claimed_sha1.clone().into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", path_a, body_a.clone());
        // Origin B declares origin A's SHA-1 over its own, different bytes —
        // what a collision pair buys an attacker.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_b}.sha1"),
            claimed_sha1.into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", path_b, body_b.clone());

        // Pull A first: it is the leader and leaves a terminal dedup record.
        let artifact_a = try_upstream_maven_pull(&ctx, &repo_a, &coords_for(path_a), path_a)
            .await
            .expect("the sha1 floor must still verify and ingest");
        assert_eq!(artifact_a.sha256_checksum.as_ref(), sha256_hex(&body_a));

        // Pull B must NOT join A's window. It fetches its own bytes, rehashes
        // them against the declared SHA-1, and finds the mismatch.
        let err = try_upstream_maven_pull(&ctx, &repo_b, &coords_for(path_b), path_b)
            .await
            .unwrap_err();
        assert!(
            matches!(err, UpstreamPullError::ChecksumMismatch),
            "a floor-verified pull must verify its OWN bytes, not inherit another origin's; got {err:?}"
        );

        // And origin A's content never reached repository B under B's coords.
        let leaked = ctx
            .artifact_use_case
            .find_in_repo_by_hash(repo_b.id, &artifact_a.sha256_checksum)
            .await
            .expect("artifact lookup must succeed");
        assert!(
            leaked.is_none(),
            "origin A's bytes must not be registered in repository B"
        );
    }

    // ---- …and the strong path keeps its cross-origin reach -----------------
    //
    // The counterpart assertion: narrowing the floor must not have deleted
    // dedup. Two repositories at two different origins declaring the SAME
    // `.sha256` still share one window — and the proof is that repository B's
    // artifact body is NEVER seeded, so B can only succeed by adopting the
    // leader's already-verified content hash. Without coalescing, B's own
    // `fetch_artifact` would 404 into `NotFoundUpstream`.

    #[tokio::test]
    async fn sha256_still_coalesces_across_upstream_origins() {
        let (ctx, mocks) = build_mock_ctx(handle());

        let repo_a = proxy_maven_repo("maven-origin-a");
        let repo_b = proxy_maven_repo("maven-origin-b");
        mocks.repositories.insert(repo_a.clone());
        mocks.repositories.insert(repo_b.clone());
        seed_mapping_at(&mocks, repo_a.id, "https://origin-a.example/maven2");
        seed_mapping_at(&mocks, repo_b.id, "https://origin-b.example/maven2");

        let path_a = ARTIFACT_PATH;
        let path_b = "org/other/bar/2.0/bar-2.0.jar";
        let body = b"the very same jar body, published to both origins".to_vec();
        let shared_sha256 = sha256_hex(&body);

        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_a}.sha256"),
            shared_sha256.clone().into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", path_a, body.clone());
        // B publishes the same strong digest and NO artifact body: the only
        // way this pull can succeed is by coalescing onto A's window.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_b}.sha256"),
            shared_sha256.clone().into_bytes(),
        );

        let artifact_a = try_upstream_maven_pull(&ctx, &repo_a, &coords_for(path_a), path_a)
            .await
            .expect("sha256 sidecar must verify + ingest");
        assert_eq!(artifact_a.sha256_checksum.as_ref(), shared_sha256);

        let artifact_b = try_upstream_maven_pull(&ctx, &repo_b, &coords_for(path_b), path_b)
            .await
            .expect("a strong digest must still coalesce across origins");
        // B's own per-repo row, carrying B's coords and the shared content.
        assert_eq!(artifact_b.repository_id, repo_b.id);
        assert_eq!(artifact_b.name, "org.other:bar");
        assert_eq!(artifact_b.version.as_deref(), Some("2.0"));
        assert_eq!(artifact_b.sha256_checksum.as_ref(), shared_sha256);
    }

    /// A `gradle` proxy that coalesces behind a `maven` leader for the same
    /// jar registers its own row under its own format. The follower leg is
    /// handed its own copy of the restamped coordinates, not the leader's:
    /// the leader's closure owns those, and `parse_download_path` stamps
    /// `maven` on the originals because a path names no repository. A
    /// follower submitting the originals is refused by ingest as
    /// coordinates that do not describe the `gradle` repository.
    ///
    /// The follower's origin publishes the digest and no body, so the pull
    /// can only succeed by coalescing onto the leader's bytes.
    #[tokio::test]
    async fn a_gradle_follower_behind_a_maven_leader_is_stored_under_gradle() {
        let (ctx, mocks) = build_mock_ctx(handle());

        let repo_a = proxy_maven_repo("maven-origin-a");
        let mut repo_b = proxy_maven_repo("gradle-origin-b");
        repo_b.format = RepositoryFormat::Gradle;
        mocks.repositories.insert(repo_a.clone());
        mocks.repositories.insert(repo_b.clone());
        seed_mapping_at(&mocks, repo_a.id, "https://origin-a.example/maven2");
        seed_mapping_at(&mocks, repo_b.id, "https://origin-b.example/maven2");

        let path_a = ARTIFACT_PATH;
        let path_b = "org/other/bar/2.0/bar-2.0.jar";
        let body = b"the very same jar body, published to both origins".to_vec();
        let shared_sha256 = sha256_hex(&body);
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_a}.sha256"),
            shared_sha256.clone().into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", path_a, body.clone());
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{path_b}.sha256"),
            shared_sha256.clone().into_bytes(),
        );

        try_upstream_maven_pull(&ctx, &repo_a, &coords_for(path_a), path_a)
            .await
            .expect("leader pull into the maven repository");
        let follower = try_upstream_maven_pull(&ctx, &repo_b, &coords_for(path_b), path_b).await;

        let stored: Vec<_> = mocks
            .lifecycle
            .committed_transitions()
            .into_iter()
            .map(|(artifact, _, metadata)| {
                (
                    artifact.repository_id == repo_b.id,
                    metadata.map(|m| m.format),
                )
            })
            .collect();
        assert_eq!(
            (
                follower
                    .map(|artifact| artifact.repository_id)
                    .map_err(|e| format!("{e:?}")),
                stored
            ),
            (
                Ok(repo_b.id),
                vec![
                    (false, Some(RepositoryFormat::Maven)),
                    (true, Some(RepositoryFormat::Gradle)),
                ]
            )
        );
    }

    // ---- The key shapes the two paths produce ------------------------------

    // ---- The per-upstream not-found TTL reaches BOTH coalesce legs ---------
    //
    // `not_found_ttl` is passed at the sidecar metadata leg and at the
    // artifact-body leg. The two are separate `PullDedup` entry points,
    // and the window each writes is read back out of the store rather
    // than inferred from the mapping, so a leg that dropped the
    // override reports the 30 s deployment default here.

    /// The artifact-body leg: the sidecar resolves, the body 404s, and
    /// the blob window must carry the declared hour. Contrasted against
    /// the same pull on a mapping that declares nothing, which must
    /// carry the deployment default.
    #[tokio::test]
    async fn per_upstream_not_found_ttl_reaches_the_artifact_body_leg() {
        for (declared, expected_secs, label) in [
            (Some(3600u32), 3600u64, "per-upstream hour"),
            (None, 30u64, "deployment default"),
        ] {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_maven_repo("maven-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping_with_ttl(&mocks, repo.id, "https://repo1.maven.org/maven2", declared);

            // Sidecar present, body absent — the artifact leg is the one
            // that 404s, so the window measured below is the blob leg's.
            let declared_hex = sha256_hex(b"bytes the upstream no longer serves");
            mocks.upstream_proxy.insert_metadata(
                "",
                &format!("{ARTIFACT_PATH}.sha256"),
                declared_hex.clone().into_bytes(),
            );

            let err =
                try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                    .await
                    .unwrap_err();
            assert!(
                matches!(err, UpstreamPullError::NotFoundUpstream),
                "{label}: expected NotFoundUpstream, got {err:?}"
            );

            let checksum =
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, declared_hex).unwrap();
            let key = blob_dedup_key(HashAlgorithm::Sha256, &checksum, repo.id, ARTIFACT_PATH);
            let window = not_found_window_secs(&mocks, &key).await;
            assert!(
                window.abs_diff(expected_secs) <= 5,
                "{label}: the artifact leg's window must be ~{expected_secs}s, got {window}s"
            );
        }
    }

    /// The sidecar metadata leg: nothing upstream at all, so `.sha512`
    /// is the first fetch and the first miss.
    #[tokio::test]
    async fn per_upstream_not_found_ttl_reaches_the_sidecar_metadata_leg() {
        for (declared, expected_secs, label) in [
            (Some(3600u32), 3600u64, "per-upstream hour"),
            (None, 30u64, "deployment default"),
        ] {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_maven_repo("maven-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping_with_ttl(&mocks, repo.id, "https://repo1.maven.org/maven2", declared);

            let err =
                try_upstream_maven_pull(&ctx, &repo, &coords_for(ARTIFACT_PATH), ARTIFACT_PATH)
                    .await
                    .unwrap_err();
            assert!(
                matches!(err, UpstreamPullError::NotFoundUpstream),
                "{label}: a coordinate with neither sidecar nor body is a miss, got {err:?}"
            );

            let key = DedupKey::metadata("maven", repo.id, &format!("{ARTIFACT_PATH}.sha512"));
            let window = not_found_window_secs(&mocks, &key).await;
            assert!(
                window.abs_diff(expected_secs) <= 5,
                "{label}: the sidecar leg's window must be ~{expected_secs}s, got {window}s"
            );
        }
    }

    #[test]
    fn blob_dedup_key_uses_the_cross_format_sentinel_only_for_strong_digests() {
        let repo_id = Uuid::new_v4();
        let sha1 = UpstreamPublishedChecksum::new(HashAlgorithm::Sha1, "a".repeat(40)).unwrap();
        let sha256 = UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, "b".repeat(64)).unwrap();
        let sha512 =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, "c".repeat(128)).unwrap();

        // Strong digests keep the cross-repository, cross-format reach and
        // the `"_any"` metric sentinel that advertises it.
        for strong in [&sha256, &sha512] {
            assert_eq!(
                blob_dedup_key(strong.algorithm(), strong, repo_id, ARTIFACT_PATH).format_label(),
                "_any",
                "a strong digest must keep the cross-format window"
            );
        }

        // The floor is per-format and per-repository instead.
        let floor_key = blob_dedup_key(HashAlgorithm::Sha1, &sha1, repo_id, ARTIFACT_PATH);
        assert_eq!(floor_key.format_label(), "maven");
        assert_ne!(
            floor_key,
            blob_dedup_key(HashAlgorithm::Sha1, &sha1, Uuid::new_v4(), ARTIFACT_PATH),
            "the floor key must differ per repository"
        );
        assert_ne!(
            floor_key,
            blob_dedup_key(
                HashAlgorithm::Sha1,
                &sha1,
                repo_id,
                "org/other/bar/2.0/bar-2.0.jar"
            ),
            "the floor key must differ per upstream file"
        );
        // Two repositories declaring the same SHA-1 hex share NOTHING, where
        // two declaring the same SHA-256 hex share the coalescing window and
        // the bytes it fetches. A miss is not shared: it answers only the
        // request that produced it.
        let here = blob_dedup_key(HashAlgorithm::Sha256, &sha256, repo_id, ARTIFACT_PATH);
        let elsewhere = blob_dedup_key(
            HashAlgorithm::Sha256,
            &sha256,
            Uuid::new_v4(),
            "org/other/bar/2.0/bar-2.0.jar",
        );
        assert_eq!(here.serialised_for_test(), elsewhere.serialised_for_test());
        assert_ne!(here.miss_key_for_test(), elsewhere.miss_key_for_test());
        // The request a strong digest scopes its miss to is the one the
        // floor coalesces on for the same fetch, byte for byte.
        let request = floor_key
            .serialised_for_test()
            .strip_prefix("pulldedup:blob_by_url:")
            .expect("the floor is the URL-keyed keyspace");
        assert_eq!(request, format!("maven:{repo_id}:{ARTIFACT_PATH}"));
        assert_eq!(
            here.miss_key_for_test(),
            format!(
                "pulldedup:blob_by_hash_miss:sha256:{}:{request}",
                "b".repeat(64)
            )
        );
    }

    // ---- Wire mapping -------------------------------------------------------

    #[test]
    fn wire_map_status_codes() {
        let cases = [
            (UpstreamPullError::NoUpstreamMapping, StatusCode::NOT_FOUND),
            (UpstreamPullError::NotFoundUpstream, StatusCode::NOT_FOUND),
            (UpstreamPullError::CurationBlocked, StatusCode::NOT_FOUND),
            (
                UpstreamPullError::NoChecksumSidecar,
                StatusCode::BAD_GATEWAY,
            ),
            (UpstreamPullError::ChecksumMismatch, StatusCode::BAD_GATEWAY),
            (
                UpstreamPullError::ArtifactFetchFailed("x".into()),
                StatusCode::BAD_GATEWAY,
            ),
            (
                UpstreamPullError::IngestFailed("x".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];
        for (err, expected) in cases {
            let resp = map_upstream_pull_error(&err);
            assert_eq!(resp.status(), expected, "wrong status for {err:?}");
        }
    }

    #[test]
    fn wire_map_no_checksum_sidecar_reason_header() {
        let resp = map_upstream_pull_error(&UpstreamPullError::NoChecksumSidecar);
        assert_eq!(
            resp.headers().get("X-Hort-Reason").unwrap(),
            "upstream-no-checksum-sidecar"
        );
    }
}
