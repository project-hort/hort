//! Cargo sparse registry (RFC 2789) handlers.
//!
//! Routes (mounted under `/cargo`):
//! - `GET  /{repo_key}/config.json`                             — registry config
//! - `GET  /{repo_key}/1/{crate}`                               — 1-char index
//! - `GET  /{repo_key}/2/{crate}`                               — 2-char index
//! - `GET  /{repo_key}/3/{first_char}/{crate}`                  — 3-char index
//! - `GET  /{repo_key}/{aa}/{bb}/{crate}`                       — 4+ char index
//! - `GET  /{repo_key}/api/v1/crates/{name}/{version}/download` — crate download
//! - `PUT  /{repo_key}/api/v1/crates/new`                       — publish

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Router};

use hort_app::use_cases::repository_access::AccessLevel;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::{RepositoryFormat, RepositoryType};
use hort_domain::events::ApiActor;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::upstream_proxy::UpstreamProxyByFormat;
use hort_domain::serving::ServedFormatsByProtocol;
use hort_domain::types::ArtifactCoords;
use hort_formats::cargo::CargoFormatHandler;
use hort_http_core::serving::ServingProtocol;

use hort_http_core::artifact_gate::non_servable_response;
use hort_http_core::authz::write::{reject_write_to_virtual, resolve_actor_user_id};
use hort_http_core::body::{stream_blob, DEFAULT_STREAM_CAPACITY};
use hort_http_core::context::AppContext;
use hort_http_core::error::ApiError;
use hort_http_core::limits::{
    publish_disabled_response, refuse_publishes_when_disabled, BoundedPath,
    CARGO_PUBLISH_BODY_LIMIT, CARGO_PUBLISH_METADATA_LIMIT,
};
use hort_http_core::middleware::auth::AuthenticatedPrincipal;
use hort_http_core::middleware::trust::RequestTrust;

use crate::publish_metadata::PublishMetadata;

/// The one format this crate's read path serves — the key into
/// `AppContext.upstream_proxy` ([`hort_domain::ports::upstream_proxy::UpstreamProxyByFormat`]).
///
/// Every on-miss upstream fetch from this crate goes through the proxy
/// instance registered under this key, which is what puts the correct
/// `format` label on `hort_upstream_fetch_total`,
/// `hort_upstream_fetch_duration_seconds` and — security-relevant —
/// `hort_upstream_insecure_total`.
///
/// [`cargo_routes_with_publish_limit`] asserts this key is wired while the
/// routes are built: this crate is the party that looks it up, so it is
/// the party that states it must be present.
pub(crate) const UPSTREAM_PROXY_FORMAT: RepositoryFormat = RepositoryFormat::Cargo;

/// This crate's serving protocol: every repository its routes resolve is
/// scoped by the formats it serves ([`AppContext::served_by`]), so a key
/// naming a repository of another protocol answers as a missing key.
///
/// Public for the composition root, which reads the protocol and
/// [`ServingProtocol::SERVES_VIRTUAL`] from it to derive the formats gitops
/// apply admits a `type: virtual` repository for — the same constant
/// expressions the routes read, so the two cannot be stated apart.
pub struct CargoProtocol;

impl ServingProtocol for CargoProtocol {
    const FORMAT: RepositoryFormat = UPSTREAM_PROXY_FORMAT;
    /// Its crate download and sparse-index handlers branch on
    /// `RepositoryType::Virtual` into member resolution
    /// (`serve_virtual_cargo_crate`, and `VirtualCargoSource` for the index;
    /// ADR 0031).
    const SERVES_VIRTUAL: bool = true;
}

/// The served-format set this crate's routes resolve repositories through.
pub(crate) fn served(ctx: &AppContext) -> &hort_domain::serving::ServedFormats {
    ctx.served_by::<CargoProtocol>()
}

/// The protocol whose pull-through reads a proxy repository's
/// `index_upstream_url` — the fact gitops apply checks a repository
/// declaring `proxy.indexUpstreamUrl` against, through the formats the
/// composition root resolves to this protocol's handler.
///
/// The protocol this crate serves (`UPSTREAM_PROXY_FORMAT`): a cargo
/// registry may host its index apart from its downloads, so this crate's
/// proxy read path fetches `config.json` and the sparse-index entry from
/// the override and leaves the `.crate` itself to wherever `config.json`'s
/// `dl` points (`upstream_pull::try_upstream_crate_pull`). The one other
/// reader is the prefetch download leg, which applies the field to the
/// documents this protocol's handler addresses to the index host — and it
/// reaches that handler through the same registry lookup the composition
/// root's expansion makes. Gitops apply refuses the field on every format
/// that does not resolve this protocol's handler (ADR 0015), because no
/// fetch of theirs would ever read it.
pub const INDEX_UPSTREAM_URL_PROTOCOL: RepositoryFormat = UPSTREAM_PROXY_FORMAT;

// Upstream pull-through orchestrator. Wired to the route layer in the
// download handler; declared here so the module + its tests are
// reachable under `cargo test -p hort-http-cargo`.
pub(crate) mod upstream_pull;

// Sparse-index pull-through cache for `RepositoryType::Proxy`.
// `serve_index` dispatches on `repo.repo_type` and routes Proxy reads
// through `index_cache::fetch_with_cache`.
//
// Module is `pub` so the `hort-formats-upstream` composition crate can
// call `index_cache::fetch_raw_with_cache`. Every other path through
// this module stays internal (the per-helper rustdoc declares the
// supported callers); the visibility-promotion exists only for that one
// composition seam. See `index_cache::fetch_raw_with_cache` for the
// full warning.
pub mod index_cache;

// Cargo side of the unified Source → Filter → Builder pipeline.
// `index_source` defines the per-format-internal `IndexSource` trait +
// `HostedCargoSource` / `ProxyCargoSource` impls; `serve` is the
// unified handler dispatch hop.
pub(crate) mod index_source;
// Publish-body ⇄ sparse-index-entry translation. Owns both halves of
// the stored-metadata contract: what `publish` persists and what the
// hosted `IndexSource` reads back.
pub(crate) mod publish_metadata;
pub(crate) mod serve;
// A route of this protocol answers for another protocol's repository as
// it answers for a missing one.
#[cfg(test)]
#[path = "protocol_gate_tests.rs"]
mod protocol_gate_tests;

/// Build the Cargo route tree with the default publish body limit.
///
/// The default ([`CARGO_PUBLISH_BODY_LIMIT`] — 200 MiB) is large enough
/// for nearly every real crate; blocks runaway uploads. Without an
/// explicit override, axum's default 2 MiB limit rejects any non-
/// trivial crate, so the limit must be set at the route layer. A *size*
/// set through `HORT_PUBLISH_BODY_MAX_SIZE` does not move this ceiling,
/// but a zero one does close this route — see
/// `hort_http_core::limits::cargo_publish_body_limit`, which the
/// composition root applies before calling
/// [`cargo_routes_with_publish_limit`].
///
/// Delegates to [`cargo_routes_with_publish_limit`], so the router it
/// returns has passed the same upstream-proxy assertion.
pub fn cargo_routes(
    upstream_proxy: &UpstreamProxyByFormat,
    served_formats: &ServedFormatsByProtocol,
) -> Router<Arc<AppContext>> {
    cargo_routes_with_publish_limit(upstream_proxy, served_formats, CARGO_PUBLISH_BODY_LIMIT)
}

/// Build the Cargo route tree with a custom publish body limit (in bytes).
///
/// `http.rs::build_router` calls this with
/// `hort_http_core::limits::cargo_publish_body_limit(effective_shared_limit)`
/// — this crate does not re-derive the size-versus-kill-switch split,
/// it takes the resolved number. Tests use it to exercise the
/// body-limit reject path without actually sending hundreds of
/// megabytes.
///
/// A **size** is carried by `DefaultBodyLimit` alone: [`publish`]
/// consumes the body through the buffering `Bytes` extractor, which
/// consults the `DefaultBodyLimit` marker, so there is no streaming
/// consumer that would need the value handed to it a second time as an
/// `Extension` (contrast npm, whose publish decoder reads a raw `Body`).
///
/// **Zero** is the refuse-all-publishes kill switch rather than a
/// ceiling, and it is answered by
/// `hort_http_core::limits::refuse_publishes_when_disabled` — `503`,
/// before the PUT reaches the handler — not by the body limit. Through
/// the body limit a zero-byte publish was refused only because the
/// publish envelope failed to parse, which is a property of cargo's
/// payload grammar and not a promise the limit made.
///
/// `upstream_proxy` is the registry the mounted routes read through
/// `AppContext.upstream_proxy` — the composition root passes the
/// context's own. The builder asserts it holds an instance for cargo
/// before building anything, so a composition that mounts these routes
/// without wiring cargo's proxy fails at boot, naming the format, instead
/// of panicking on the first proxied request.
///
/// # Panics
///
/// When `upstream_proxy` has no instance for cargo, or
/// `served_formats` has no set for it.
///
/// `served_formats` is the map the mounted routes resolve every
/// repository through (`AppContext.served_formats`, via
/// [`AppContext::served_by`] with this crate's protocol) — the composition root
/// passes the context's own, and the builder asserts it holds cargo's
/// set for the same reason it asserts the proxy.
pub fn cargo_routes_with_publish_limit(
    upstream_proxy: &UpstreamProxyByFormat,
    served_formats: &ServedFormatsByProtocol,
    limit: usize,
) -> Router<Arc<AppContext>> {
    upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);
    served_formats.assert_wired(&UPSTREAM_PROXY_FORMAT);
    let routes = Router::new()
        .route("/{repo_key}/config.json", get(config_json))
        .route(
            "/{repo_key}/api/v1/crates/{name}/{version}/download",
            get(download),
        )
        .route(
            "/{repo_key}/api/v1/crates/new",
            put(publish).layer::<_, std::convert::Infallible>(DefaultBodyLimit::max(limit)),
        )
        .route("/{repo_key}/1/{crate_name}", get(sparse_index))
        .route("/{repo_key}/2/{crate_name}", get(sparse_index))
        .route(
            "/{repo_key}/3/{first_char}/{crate_name}",
            get(sparse_index_with_first_char),
        )
        .route(
            "/{repo_key}/{aa}/{bb}/{crate_name}",
            get(sparse_index_4plus),
        );
    refuse_publishes_when_disabled(routes, limit, publish_disabled_response)
}

// ---------------------------------------------------------------------------
// GET /{repo_key}/config.json
// ---------------------------------------------------------------------------

async fn config_json(
    State(ctx): State<Arc<AppContext>>,
    Extension(trust): Extension<RequestTrust>,
    BoundedPath(repo_key): BoundedPath<String>,
    // GET routes through `extract_optional_principal`, which writes the
    // `Option<AuthenticatedPrincipal>` slot (NOT the bare slot that
    // `require_principal` writes on writes). The outer `Option` tolerates the
    // no-auth-layer case (e.g. unit tests that inject neither slot) → anonymous.
    // `config.json` is now an anonymous-readable bootstrap endpoint (ADR 0035);
    // the principal slot is accepted by the extractor but not used here.
    _principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap before this
    // handler body runs.
    //
    // **Anti-enumeration reversal — deliberate, bounded give-up (ADR 0035).**
    //
    // Previously this handler resolved through the visibility-aware
    // `resolve(.., Read)` use case, which collapsed missing-repo and
    // invisible-private-repo into the same `NotFound` envelope. That is the
    // correct posture for content endpoints (index, download). It is WRONG for
    // the bootstrap endpoint.
    //
    // Cargo (RFC 3231) fetches `config.json` *anonymously* to learn
    // `auth-required`. It does NOT retry `config.json` with a configured token
    // on a 401/404 — so a gated repo that returns `NotFound` here produces a
    // dead-end: `error: config.json not found`. Cargo never gets to attach its
    // token.
    //
    // The bounded give-up: `config.json` now reveals to anonymous callers that
    // a repo exists, its `dl`/`api` URLs, and whether it requires auth. It does
    // NOT reveal any crate content — the sparse-index and download endpoints
    // still go through `resolve(.., Read)` and remain fully gated. The leak is
    // strictly "existence + auth shape"; the content plane is unchanged. This
    // trade-off is recorded in ADR 0035.
    //
    // `find_by_key_unchecked` returns `Ok(None)` for a genuinely missing repo
    // (→ 404) and `Ok(Some(repo))` for any existing repo regardless of
    // visibility. The principal is not needed for this path.
    let repo = ctx
        .repository_access_use_case
        .find_by_key_unchecked(served(&ctx), &repo_key)
        .await?
        .ok_or_else(|| {
            ApiError::from(hort_app::error::AppError::Domain(
                hort_domain::error::DomainError::NotFound {
                    entity: "Repository",
                    id: repo_key.clone(),
                },
            ))
        })?;

    // Public URL comes from `RequestTrust` (see `hort_http_core::middleware::trust`).
    // The trust middleware resolves `HORT_PUBLIC_BASE_URL` ↦ trusted-proxy
    // `X-Forwarded-*` ↦ `Host` ↦ bind-address in that precedence order,
    // so every branch is handled there — the resolver here is a pure
    // pass-through. See `crate::middleware::trust`.
    let base_url = ctx.url_resolver.resolve(&trust);
    let base = base_url.as_str().trim_end_matches('/');

    // `auth-required: true` on a private repo tells cargo (RFC 3231) to attach
    // the configured registry token to every subsequent index/download request.
    // `auth-required: false` on a public repo keeps the anonymous flow unchanged.
    let body = serde_json::json!({
        "dl":  format!("{base}/cargo/{repo_key}/api/v1/crates"),
        "api": format!("{base}/cargo/{repo_key}"),
        "auth-required": !repo.is_public,
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /{repo_key}/{...}/{crate} — sparse index variants
// ---------------------------------------------------------------------------

async fn sparse_index(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, crate_name)): BoundedPath<(String, String)>,
    // GET → `extract_optional_principal`'s `Option<AuthenticatedPrincipal>`
    // slot; outer `Option` tolerates the no-auth-layer case. See `config_json`.
    principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap on every
    // captured segment before this handler body runs. Unwrap the
    // `AuthenticatedPrincipal` newtype to `Option<&CallerPrincipal>`.
    let actor = principal
        .as_deref()
        .and_then(|opt| opt.as_ref())
        .map(AuthenticatedPrincipal::as_caller);
    serve_index(&ctx, &repo_key, &crate_name, actor).await
}

async fn sparse_index_with_first_char(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, first_char, crate_name)): BoundedPath<(String, String, String)>,
    // GET → `extract_optional_principal`'s `Option<AuthenticatedPrincipal>`
    // slot; outer `Option` tolerates the no-auth-layer case. See `config_json`.
    principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap on every
    // captured segment (including `first_char`, which the handler itself
    // doesn't read but still protects logging/tracing). Unwrap the
    // `AuthenticatedPrincipal` newtype to `Option<&CallerPrincipal>`.
    let _ = first_char;
    let actor = principal
        .as_deref()
        .and_then(|opt| opt.as_ref())
        .map(AuthenticatedPrincipal::as_caller);
    serve_index(&ctx, &repo_key, &crate_name, actor).await
}

async fn sparse_index_4plus(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, aa, bb, crate_name)): BoundedPath<(String, String, String, String)>,
    // GET → `extract_optional_principal`'s `Option<AuthenticatedPrincipal>`
    // slot; outer `Option` tolerates the no-auth-layer case. See `config_json`.
    principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap on every
    // captured segment. `aa`/`bb` are index-layout segments the handler
    // itself doesn't read but the cap still protects logging/tracing and
    // keeps every extraction systematically capped. Unwrap the
    // `AuthenticatedPrincipal` newtype to `Option<&CallerPrincipal>`.
    let _ = (aa, bb);
    let actor = principal
        .as_deref()
        .and_then(|opt| opt.as_ref())
        .map(AuthenticatedPrincipal::as_caller);
    serve_index(&ctx, &repo_key, &crate_name, actor).await
}

/// Generate the NDJSON body for one crate's sparse index entry.
///
/// Dispatches on `repository.repo_type`:
///
/// - `Proxy` → pull-through with `EphemeralStore`-backed caching via
///   [`index_cache::fetch_with_cache`]. The cached body is the
///   upstream's NDJSON verbatim — Cargo clients see whatever the
///   mirror would have served.
/// - All other types (`Hosted`, `Staging`, `Virtual`) → synthesise the
///   NDJSON from local artifacts. Returns 404 when no artifact with the
///   lowercased name exists in the repo — cargo treats a 404 index as
///   "crate does not exist" and fails cleanly.
///
/// Repo resolution goes through `RepositoryAccessUseCase::resolve(_,
/// actor, Read)` first so anonymous reads on private repos collapse to
/// the same 404 envelope as missing-repo (anti-enumeration, ADR 0008).
/// The sparse-index path is the most attractive enumeration target —
/// without this, an unauthenticated probe could enumerate every crate
/// (and its sha256 cksum) in any private repo whose key it could guess.
///
/// Both `Proxy` and `Hosted` / `Staging` / `Virtual` paths route
/// through the unified [`serve::serve_index_unified`] handler, which
/// dispatches a source by `repo.repo_type` internally and runs the
/// result through the Source → Filter → Builder pipeline.
async fn serve_index(
    ctx: &Arc<AppContext>,
    repo_key: &str,
    crate_name: &str,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    serve::serve_index_unified(ctx, repo_key, crate_name, actor).await
}

// ---------------------------------------------------------------------------
// GET /{repo_key}/api/v1/crates/{name}/{version}/download
// ---------------------------------------------------------------------------

async fn download(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, name, version)): BoundedPath<(String, String, String)>,
    // GET → `extract_optional_principal`'s `Option<AuthenticatedPrincipal>`
    // slot; outer `Option` tolerates the no-auth-layer case. See `config_json`.
    principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap on every
    // captured segment before this handler body runs.
    //
    // Resolve via the single SSOT path constructor, which lowercases
    // the name (`normalize_name`). This was previously the lone raw-form
    // outlier (`crates/{name}/...` with the un-lowercased URL segment),
    // inconsistent with publish (`lib.rs` `do_publish`) and the read-side
    // `parse_download_path` — both of which store/lookup the lowercased
    // canonical row. The retired "drift-resilience" rationale traded
    // publish/read coherence for resilience against a normalization change
    // that should be a re-projection migration, not a read-time guess.
    // A `Serde`-cased download now resolves the `serde`-stored row instead
    // of 404-ing.
    let artifact_path = CargoFormatHandler
        .build_artifact_logical_path(&name, &version, None)
        .map_err(ApiError::from)?;

    // `find_visible_by_path` resolves the repo via
    // `RepositoryAccessUseCase::resolve(_, actor, Read)` first, then
    // looks up the artifact scoped to that repo's id. Repo missing,
    // repo invisible to actor, and artifact missing all collapse to the
    // same `NotFound` envelope (anti-enumeration, ADR 0008).
    //
    // On a cache miss for a `RepositoryType::Proxy` repo, route through
    // [`upstream_pull::try_upstream_crate_pull`] and serve the freshly-
    // minted artifact via the existing quarantine + streaming code below.
    // Hosted/Staging/Virtual repos: cache miss → 404. The branch hinges
    // on the `entity` discriminator inside `find_visible_by_path`'s
    // `NotFound`: `"Repository"` (missing or invisible) propagates as 404
    // immediately — same envelope, no upstream side-effect; `"Artifact"`
    // (repo visible, path missing) falls through to the type-check
    // branch below. The use case carries the resolved `Repository` only
    // on the success arm, so the Proxy branch re-resolves via the
    // access use case to inspect `repo_type` (mirrors the OCI prior art
    // at `crates/hort-http-oci/src/blobs.rs:260`).
    // Unwrap the `AuthenticatedPrincipal` newtype to `Option<&CallerPrincipal>`.
    let actor = principal
        .as_deref()
        .and_then(|opt| opt.as_ref())
        .map(AuthenticatedPrincipal::as_caller);
    let (_repo, artifact) = match ctx
        .artifact_use_case
        .find_visible_by_path(served(&ctx), &repo_key, &artifact_path, actor)
        .await
    {
        Ok(pair) => pair,
        Err(hort_app::error::AppError::Domain(hort_domain::error::DomainError::NotFound {
            entity: "Artifact",
            ..
        })) => {
            // Repo is visible (the use case's access check already passed);
            // re-resolve to inspect `repo_type`. A race-deletion between
            // the two calls collapses to the same `NotFound` envelope as
            // the original (callers cannot distinguish the race from a
            // legitimate miss — anti-enumeration preserved).
            let repo = ctx
                .repository_access_use_case
                .resolve(served(&ctx), &repo_key, actor, AccessLevel::Read)
                .await?;
            match repo.repo_type {
                RepositoryType::Proxy => {
                    match upstream_pull::try_upstream_crate_pull(&ctx, &repo, &name, &version).await
                    {
                        Ok(artifact) => (repo, artifact),
                        Err(e) => return Ok(upstream_pull::map_upstream_pull_error(&e)),
                    }
                }
                RepositoryType::Virtual => {
                    // Transparent aggregation (ADR 0031): the member sources
                    // already enforce visibility + quarantine; the resolver
                    // picks the authoritative member and we render its gate
                    // through the SAME `render_cargo_crate_response` tail.
                    return serve_virtual_cargo_crate(
                        &ctx,
                        &repo,
                        &name,
                        &version,
                        &artifact_path,
                        actor,
                    )
                    .await;
                }
                RepositoryType::Hosted | RepositoryType::Staging => {
                    // Hosted / Staging cache miss → 404. Match the envelope the
                    // use case would have produced
                    // (`{"error":"not found: Artifact <repo>:<path>"}`) so the
                    // `download_not_found_returns_404` regression stays green
                    // and clients see no observable change.
                    return Err(ApiError::from(hort_app::error::AppError::Domain(
                        hort_domain::error::DomainError::NotFound {
                            entity: "Artifact",
                            id: format!("{repo_key}:{artifact_path}"),
                        },
                    )));
                }
            }
        }
        Err(other) => return Err(other.into()),
    };

    render_cargo_crate_response(&ctx, artifact, actor).await
}

/// Render the final crate-file HTTP response for a resolved artifact:
/// surface the per-artifact status gate
/// ([`hort_http_core::artifact_gate::non_servable_response`] — the one
/// definition the content routes share) or stream the bytes from CAS.
///
/// Shared by the hosted/proxy direct path and the virtual aggregation path
/// (ADR 0031) so the gate render + streaming live in exactly one place; the
/// virtual layer only chooses which member's artifact reaches here.
async fn render_cargo_crate_response(
    ctx: &Arc<AppContext>,
    artifact: hort_domain::entities::artifact::Artifact,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    if let Some(blocked) = non_servable_response(&artifact, ctx.quarantine_retry_after_floor_secs) {
        return Ok(blocked);
    }

    // Thread the resolved principal for opt-in download-audit attribution.
    // No per-handler auth code; the caller already proved Read on the
    // (member) repo via `find_visible_by_path`.
    let (_artifact, stream) = ctx.artifact_use_case.download(artifact.id, actor).await?;
    let body = stream_blob(stream, DEFAULT_STREAM_CAPACITY);

    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        CONTENT_TYPE,
        artifact
            .content_type
            .parse()
            .unwrap_or_else(|_| "application/octet-stream".parse().unwrap()),
    );
    // Always emit Content-Length — even for zero-byte artifacts. Without
    // it axum chunk-encodes the response and a mid-stream integrity
    // failure (the `VerifyingReader` EOF error) can terminate as a
    // *normal* chunked end, making the truncation client-undetectable.
    // Mirrors the OCI handler precedent
    // (`crates/hort-http-oci/src/blobs.rs::build_response`).
    out_headers.insert(CONTENT_LENGTH, artifact.size_bytes.into());

    Ok((StatusCode::OK, out_headers, body).into_response())
}

// ---------------------------------------------------------------------------
// Virtual (aggregating) download — ADR 0031
// ---------------------------------------------------------------------------

/// One virtual member's download outcome for the first-authoritative walk
/// (ADR 0031 §4.2): either the authoritative artifact, or a pre-rendered
/// response (a proxy member's upstream-pull error surfaced verbatim — 502 /
/// tampering / ingest-fail). The hosted/proxy member paths already enforce
/// visibility + quarantine; the virtual layer only chooses the member.
enum VirtualMemberDownload {
    /// Boxed: the artifact aggregate is several hundred bytes while the
    /// error arm is a pre-rendered response, and every `Ok` return would
    /// otherwise carry the larger of the two by value.
    Found(Box<hort_domain::entities::artifact::Artifact>),
    Rendered(Response),
}

/// Transparent virtual crate download (ADR 0031). Resolves the authoritative
/// member via
/// [`VirtualResolutionUseCase::resolve_download`](hort_app::use_cases::virtual_resolution::VirtualResolutionUseCase::resolve_download)
/// (name-level pinning + first-authoritative walk + the fail-closed member
/// rule all live in `hort-app`), then renders the chosen artifact's gate
/// through the same [`render_cargo_crate_response`] tail the hosted/proxy
/// path uses. `download` never special-cases `Virtual` past the dispatch.
async fn serve_virtual_cargo_crate(
    ctx: &Arc<AppContext>,
    virtual_repo: &hort_domain::entities::repository::Repository,
    name: &str,
    version: &str,
    artifact_path: &str,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    let resolved: Option<VirtualMemberDownload> = ctx
        .virtual_resolution_use_case
        .resolve_download(
            served(ctx),
            virtual_repo,
            actor,
            // Phase 1 — non-proxy name presence (reuses the member's own
            // index source so the pinning signal matches the index path).
            move |member| async move { cargo_member_name_presence(ctx, &member, name, actor).await },
            // Phase 2 — per-member coordinate fetch (hosted lookup / proxy
            // pull), classified for the first-authoritative walk.
            move |member| async move {
                cargo_member_coord_fetch(ctx, &member, name, version, artifact_path, actor).await
            },
        )
        .await?;

    match resolved {
        Some(VirtualMemberDownload::Found(artifact)) => {
            render_cargo_crate_response(ctx, *artifact, actor).await
        }
        Some(VirtualMemberDownload::Rendered(resp)) => Ok(resp),
        // No eligible member has the coordinate (or an owned name had the
        // version absent from every owner) → 404, never a proxy fall-through.
        None => Err(ApiError::from(hort_app::error::AppError::Domain(
            hort_domain::error::DomainError::NotFound {
                entity: "Artifact",
                id: format!("{}:{}", virtual_repo.key, artifact_path),
            },
        ))),
    }
}

/// Non-proxy member name presence for the download pinning decision
/// (ADR 0031 rule 2b). Reuses the member's own [`IndexSource`] — the same
/// path the index aggregation uses — so the ownership signal is identical
/// across the index and download paths. Only invoked for non-proxy members; a
/// member this protocol does not speak never reaches it — member resolution
/// refuses the virtual before reading any member — so a `NotFound` here is
/// the member's own absence, never the served-set gate's.
async fn cargo_member_name_presence(
    ctx: &Arc<AppContext>,
    member: &hort_domain::entities::repository::Repository,
    name: &str,
    actor: Option<&CallerPrincipal>,
) -> hort_app::use_cases::virtual_resolution::MemberNamePresence {
    use hort_app::use_cases::virtual_resolution::MemberNamePresence;

    match index_source::select_source(member)
        .fetch(ctx, member, name, actor)
        .await
    {
        Ok(out) if !out.entries.is_empty() => MemberNamePresence::Present,
        Ok(_) => MemberNamePresence::Absent,
        // A definitive "absent here" (invisible / missing repo / no rows)
        // collapses to `NotFound` → the member does not own the name.
        Err(hort_app::error::AppError::Domain(hort_domain::error::DomainError::NotFound {
            ..
        })) => MemberNamePresence::Absent,
        // Any other error is an infrastructure failure → ownership is
        // indeterminate; a non-proxy member that errors is treated
        // fail-closed as a potential owner (proxies suppressed for the name).
        Err(_) => MemberNamePresence::Unavailable,
    }
}

/// Per-member coordinate fetch for the first-authoritative walk
/// (ADR 0031 §4.2). Returns `Ok(Some(Found))` when the member has the
/// coordinate (cache hit, or a proxy pull mints it), `Ok(Some(Rendered))`
/// when an authoritative proxy member's pull failed (surfaced verbatim —
/// no fall-through), `Ok(None)` when the member definitively lacks it (the
/// walk continues), or `Err` on infrastructure failure (propagated).
async fn cargo_member_coord_fetch(
    ctx: &Arc<AppContext>,
    member: &hort_domain::entities::repository::Repository,
    name: &str,
    version: &str,
    artifact_path: &str,
    actor: Option<&CallerPrincipal>,
) -> Result<Option<VirtualMemberDownload>, hort_app::error::AppError> {
    // Local CAS hit on the member (any type) → authoritative.
    match ctx
        .artifact_use_case
        .find_visible_by_path(served(ctx), &member.key, artifact_path, actor)
        .await
    {
        Ok((_repo, artifact)) => return Ok(Some(VirtualMemberDownload::Found(Box::new(artifact)))),
        // Local path miss: a proxy member tries the upstream pull below; a
        // hosted/staging member simply lacks the coordinate.
        Err(hort_app::error::AppError::Domain(hort_domain::error::DomainError::NotFound {
            entity: "Artifact",
            ..
        })) => {}
        // Member vanished between resolve and fetch (Repository NotFound) →
        // treat as absent (continue the walk); other infra errors propagate.
        // Never a member this protocol does not speak: member resolution
        // refuses that virtual before any member is read.
        Err(hort_app::error::AppError::Domain(hort_domain::error::DomainError::NotFound {
            ..
        })) => return Ok(None),
        Err(other) => return Err(other),
    }

    if !matches!(member.repo_type, RepositoryType::Proxy) {
        return Ok(None);
    }

    // Proxy member: verified upstream pull (the same path the non-virtual
    // proxy download uses).
    match upstream_pull::try_upstream_crate_pull(ctx, member, name, version).await {
        Ok(_artifact) => {
            let (_repo, artifact) = ctx
                .artifact_use_case
                .find_visible_by_path(served(ctx), &member.key, artifact_path, actor)
                .await?;
            Ok(Some(VirtualMemberDownload::Found(Box::new(artifact))))
        }
        // A genuine upstream miss / no mapping / curation block means this
        // member cannot serve the coordinate → continue the walk (the
        // virtual's own 404 renders if no member serves it). CurationBlocked
        // already collapses to 404 (anti-enumeration).
        Err(upstream_pull::UpstreamPullError::NoUpstreamMapping)
        | Err(upstream_pull::UpstreamPullError::NotFoundUpstream)
        | Err(upstream_pull::UpstreamPullError::CurationBlocked) => Ok(None),
        // Any other failure (5xx-class, tampering, ingest fail) is the
        // authoritative proxy member's failure → surface it verbatim, never
        // fall through to a lower-priority member.
        Err(e) => Ok(Some(VirtualMemberDownload::Rendered(
            upstream_pull::map_upstream_pull_error(&e),
        ))),
    }
}

// ---------------------------------------------------------------------------
// PUT /{repo_key}/api/v1/crates/new
// ---------------------------------------------------------------------------

/// The coordinates a cargo publish is ingested under.
///
/// The stored path comes from the single SSOT constructor
/// (`crates/{n}/{v}/{n}-{v}.crate`, `n` lowercased), the exact string
/// `parse_download_path` and the download handler produce; cargo derives the
/// filename from name and version, so `filename = None`. `name_as_published`
/// keeps the crate name as it appeared in the publish metadata, before
/// cargo's case-folding normalisation.
///
/// `format` is the resolved repository's, not the protocol's key: ingest
/// requires it, and a key registered to the cargo handler later is served by
/// this same route.
fn publish_coords(
    handler: &CargoFormatHandler,
    repository_format: &RepositoryFormat,
    raw_name: &str,
    version: &str,
) -> Result<ArtifactCoords, ApiError> {
    let path = handler
        .build_artifact_logical_path(raw_name, version, None)
        .map_err(ApiError::from)?;
    Ok(ArtifactCoords {
        name: handler.normalize_name(raw_name),
        name_as_published: raw_name.to_string(),
        version: Some(version.to_string()),
        path,
        format: repository_format.clone(),
        metadata: serde_json::Value::Null,
    })
}

async fn publish(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath(repo_key): BoundedPath<String>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    // `BoundedPath` enforces the route-parameter length cap before this
    // handler body runs.
    //
    // Resolve the repo via the visibility-aware use case. `AccessLevel::Read`
    // gives anti-enumeration: an anonymous / unauthorised principal probing
    // for private-repo existence sees the same 404 envelope as a missing
    // repo. The subsequent `resolve_actor_user_id` call below keeps
    // enforcing the Write authz gate with its existing 403 +
    // `{"error":"insufficient permissions"}` body, so the deny envelope on
    // the WRITE permission stays verbatim. Unwrap the
    // `AuthenticatedPrincipal` newtype to `Option<&CallerPrincipal>`.
    let actor = principal.as_deref().map(AuthenticatedPrincipal::as_caller);
    let repo = ctx
        .repository_access_use_case
        .resolve(served(&ctx), &repo_key, actor, AccessLevel::Read)
        .await?;

    // Gate write on authorization. See
    // `handlers::pypi::resolve_actor_user_id` for the full contract.
    // The helper returns a pre-shaped `Response` on reject so the deny
    // body stays `{"error":"insufficient permissions"}` verbatim.
    let actor_user_id = match resolve_actor_user_id(&ctx, principal, repo.id) {
        Ok(id) => id,
        Err(response) => return Ok(*response),
    };

    // Read-only aggregator (ADR 0031): reject a publish to a `type: virtual`
    // repo, which would otherwise fall into the hosted arm below and write
    // the virtual's own (never-served) store. After the authz gate so a
    // caller without Write still sees the stable 403, not a repo-type oracle.
    reject_write_to_virtual(&repo)?;

    let (metadata_bytes, crate_bytes) = match parse_publish_body(&body) {
        Ok(parts) => parts,
        Err(response) => return Ok(*response),
    };

    // The WHOLE metadata object is parsed, not just `name`/`vers`: the
    // served sparse-index entry is built from the publish body's
    // `deps` / `features` / `links` / `rust_version`, so a body whose
    // metadata cannot be understood must fail the publish here rather
    // than be ingested as an entry that silently claims the crate has
    // no dependencies and no features.
    let metadata: PublishMetadata = serde_json::from_slice(metadata_bytes)
        .map_err(|e| validation_error(&format!("invalid publish metadata JSON: {e}")))?;

    // Validate the publish-side `name` and `vers` against the cargo
    // grammar BEFORE any storage path is constructed or any
    // side-effecting action is taken. Validators run on the
    // pre-normalised input — normalisation is for downstream consumption,
    // not a security boundary. Error messages emit the structured
    // `cargo.<field>` shape and never echo the offending input.
    hort_formats::cargo::validate_cargo_name(&metadata.name)
        .map_err(|e| ApiError::from(hort_app::error::AppError::Domain(e)))?;
    hort_formats::cargo::validate_cargo_version(&metadata.vers)
        .map_err(|e| ApiError::from(hort_app::error::AppError::Domain(e)))?;

    // What the `.crate` declares about itself must agree with what it is
    // being stored under, or the publish is refused. `name`/`vers` come
    // from the publish frame and the archive travels to CAS as opaque
    // bytes; the `cksum` the index serves is the SHA-256 of those bytes,
    // which proves byte integrity and says nothing about which package
    // they are. The archive-root `Cargo.toml` is the package's own
    // declaration, and it is also what `extract_dependency_specs` reads to
    // build the scan evidence — so a divergence files one crate's
    // dependencies under another crate's name.
    //
    // Runs AFTER the grammar validators so their negative paths keep
    // hitting THEIR error first, and BEFORE `ingest_direct` so a
    // divergence costs no CAS write.
    match read_declared_crate_identity(body.slice_ref(crate_bytes)).await {
        Ok(declared) => {
            if let Some(divergence) = declared.check(&metadata.name, &metadata.vers).divergence() {
                return Ok(cargo_publish_refusal(&divergence.message("cargo .crate")));
            }
        }
        Err(refusal) => return Ok(*refusal),
    }

    // Project the publish body onto the sparse-index entry document
    // before the name/version fields are consumed below.
    let payload_metadata = metadata.to_index_metadata();

    let handler = CargoFormatHandler;
    let coords = publish_coords(&handler, &repo.format, &metadata.name, &metadata.vers)?;

    let stream: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
        Box::new(std::io::Cursor::new(crate_bytes.to_vec()));

    let actor = ApiActor {
        user_id: actor_user_id,
    };

    ctx.ingest_use_case
        .ingest_direct(
            hort_app::use_cases::ingest_use_case::DirectIngestRequest {
                repository_id: repo.id,
                coords,
                content_type: "application/x-tar".into(),
                // Quarantine resolution is policy-driven (ADR 0007);
                // no caller-supplied override field. Operator
                // `ScanPolicy.quarantineDuration` or the default (24 h)
                // drives the decision inside `ingest_inner`.
                actor,
                legacy_sha1: None, // cargo's cksum IS the SHA-256 storage hash
                legacy_md5: None,
                // The publish body in sparse-index entry shape: what
                // the hosted index source serves back per version, and
                // what `CargoFormatHandler::extract_sbom` reads to
                // derive the crate's declared dependencies.
                payload_metadata,
            },
            stream,
            // Reuse the handler instantiated earlier for `normalize_name`
            // — one FormatHandler instance per request.
            &handler,
        )
        .await?;

    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "application/json")],
        serde_json::json!({"warnings": {"invalid_categories": [], "invalid_badges": [], "other": []}})
            .to_string(),
    )
        .into_response())
}

/// Read the identity the published `.crate` declares in its archive-root
/// `Cargo.toml`.
///
/// # Bounds and buffering
///
/// The read routes through `hort_formats::cargo::read_crate_identity`,
/// which is built on the audited
/// `hort_formats::archive_bounds::read_tar_gz_entry` — bounded
/// decompressed output (compression-ratio + ceiling), bounded entry count,
/// nested archives rejected. A publish path that opened the client's
/// archive with its own reader would re-create the decompression-bomb
/// surface that module exists to close.
///
/// Nothing is buffered that was not already in hand: the cargo publish
/// frame is length-prefixed, so the handler already holds the whole body
/// as an owned `Bytes`, and `Bytes::slice_ref` hands this read the same
/// allocation rather than a copy. Only the matched manifest entry, itself
/// capped, is materialised. ADR 0003's streaming CAS is untouched —
/// `ingest_direct` still streams from its own cursor.
///
/// # Blocking
///
/// gzip inflation is CPU-bound work on an async handler, so it happens
/// inside `spawn_blocking` (mirroring `index_cache`'s projector hop).
///
/// # Errors
///
/// The `Err` arm is the pre-shaped refusal response to return — the same
/// convention `resolve_actor_user_id` uses on this handler, so the Cargo
/// error envelope stays under this crate's control rather than `ApiError`'s.
/// A joined-task failure is a 503 and NOT an accept: an identity the server
/// failed to read is not one that agreed.
async fn read_declared_crate_identity(
    crate_bytes: Bytes,
) -> Result<hort_formats::cargo::CrateIdentity, Box<Response>> {
    let compressed_size = crate_bytes.len() as u64;
    let joined = tokio::task::spawn_blocking(move || {
        let mut reader = std::io::Cursor::new(crate_bytes);
        hort_formats::cargo::read_crate_identity(&mut reader, compressed_size)
    })
    .await
    .map_err(|join_err| {
        tracing::error!(error = %join_err, "publish identity read task failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(CONTENT_TYPE, "application/json")],
            errors_envelope("publish identity check failed"),
        )
            .into_response()
    })?;
    // The archive could not be read. An identity that could not be
    // established is not an identity that agreed — cargo's `.crate` format
    // requires a top-level `{name}-{version}/Cargo.toml`, so its absence or
    // corruption is a malformed publish, not a fact to wave through.
    joined.map_err(|domain_err| Box::new(cargo_publish_refusal(&domain_err.to_string())))
}

/// The cargo-shaped refusal for a publish rejected before ingest.
///
/// **400 + `{"errors":[{"detail": "<message>"}]}`.** The Cargo Book's
/// *Registry Web API* specifies that a registry reports a failure with an
/// `errors` array of objects carrying a `detail` string, and that cargo
/// displays each `detail` to the user. A `{"error": …}` body — the shape
/// generic validation errors on this handler emit through `ApiError` — is not
/// that envelope, so cargo falls back to printing the raw body with a
/// generic "the remote server responded with an error" line and the reason
/// never reaches the publisher legibly. The specification outranks the
/// convenience of a uniform shape.
fn cargo_publish_refusal(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(CONTENT_TYPE, "application/json")],
        errors_envelope(message),
    )
        .into_response()
}

/// The Cargo Book *Registry Web API* error envelope,
/// `{"errors":[{"detail": "<message>"}]}`.
fn errors_envelope(message: &str) -> String {
    serde_json::json!({ "errors": [{ "detail": message }] }).to_string()
}

/// Parse the cargo publish binary body:
/// `[u32 LE metadata_len][metadata JSON][u32 LE crate_len][crate bytes]`.
///
/// Returns `(metadata_bytes, crate_bytes)` as sub-slices of the input buffer,
/// or a 400 response on truncation, length overflow, or oversized metadata.
fn parse_publish_body(body: &[u8]) -> Result<(&[u8], &[u8]), Box<Response>> {
    // `DefaultBodyLimit` bounds the `Bytes` buffer. The metadata limit bounds
    // the next step, `serde_json::from_slice`, which allocates retained deps
    // and features on top of that buffer. The length prefix itself drives no
    // allocation: the checked split first rejects declarations past the body.

    let (meta_len_bytes, rest) = body.split_at_checked(4).ok_or_else(|| {
        Box::new(
            validation_error("publish body truncated: missing metadata length prefix")
                .into_response(),
        )
    })?;
    let meta_len = u32::from_le_bytes(meta_len_bytes.try_into().unwrap()) as usize;

    let (metadata, rest) = rest.split_at_checked(meta_len).ok_or_else(|| {
        Box::new(
            validation_error("publish body truncated: metadata shorter than declared")
                .into_response(),
        )
    })?;
    if metadata.len() > CARGO_PUBLISH_METADATA_LIMIT {
        return Err(Box::new(cargo_publish_refusal(&format!(
            "publish metadata JSON segment exceeds the {CARGO_PUBLISH_METADATA_LIMIT} byte limit (for example, a large README can cause this)"
        ))));
    }

    let (crate_len_bytes, rest) = rest.split_at_checked(4).ok_or_else(|| {
        Box::new(
            validation_error("publish body truncated: missing crate length prefix").into_response(),
        )
    })?;
    let crate_len = u32::from_le_bytes(crate_len_bytes.try_into().unwrap()) as usize;

    let crate_bytes = rest.get(..crate_len).ok_or_else(|| {
        Box::new(
            validation_error("publish body truncated: crate shorter than declared").into_response(),
        )
    })?;

    Ok((metadata, crate_bytes))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validation_error(msg: &str) -> ApiError {
    ApiError::from(hort_app::error::AppError::Domain(
        hort_domain::error::DomainError::Validation(msg.to_string()),
    ))
}

#[cfg(test)]
mod tests {

    /// Tripwire: the crate-level `UPSTREAM_PROXY_FORMAT` decides which
    /// per-format upstream-proxy instance every on-miss fetch from this
    /// crate goes through, and therefore the `format` label on
    /// `hort_upstream_fetch_*` and `hort_upstream_insecure_total`. The
    /// mock context maps every format it serves to one proxy, so a wrong
    /// constant here is invisible to the handler tests — this assertion
    /// is what catches it.
    #[test]
    fn upstream_proxy_format_is_this_crates_served_format() {
        assert_eq!(UPSTREAM_PROXY_FORMAT, RepositoryFormat::Cargo);
        assert_eq!(UPSTREAM_PROXY_FORMAT.to_string(), "cargo");
    }

    /// The route tree refuses to be built over a registry that has no
    /// instance for cargo, and says which format is missing. Through the
    /// default-limit builder, so both public constructors are shown to
    /// reach the assertion.
    #[test]
    #[should_panic(expected = "read path for format cargo built with no upstream proxy wired")]
    fn routes_refuse_to_mount_without_this_crates_upstream_proxy() {
        let _ = cargo_routes(
            &UpstreamProxyByFormat::new(std::iter::empty()),
            &ServedFormatsByProtocol::derive(&hort_formats::compiled_in_format_handlers()),
        );
    }

    /// The route tree refuses to be built over a served-format map that has
    /// no set for cargo, and says which protocol is missing: every
    /// repository its routes resolve is scoped by that set, so a mount
    /// without it fails at boot rather than on its first request.
    #[tokio::test]
    #[should_panic(expected = "routes for protocol cargo built with no served-format set")]
    async fn routes_refuse_to_mount_without_this_crates_served_formats() {
        let handle = metrics_exporter_prometheus::PrometheusBuilder::new()
            .build_recorder()
            .handle();
        let (ctx, _mocks) = build_mock_ctx(handle);
        let _ = cargo_routes(
            &ctx.upstream_proxy,
            &ServedFormatsByProtocol::declared(std::iter::empty()),
        );
    }

    /// A publish is ingested under the format of the repository it was
    /// resolved to — handed in, never the protocol's key — so a key the
    /// registry comes to map to the cargo handler is stored under its own
    /// format with no edit here. Name normalisation and the stored path are
    /// the handler's and do not depend on it.
    #[test]
    fn publish_coords_carry_the_repository_format_they_are_handed() {
        let handler = CargoFormatHandler;
        let alias = RepositoryFormat::Other("future-cargo-alias".into());

        let built = publish_coords(&handler, &alias, "Serde_Json", "1.0.0").ok();

        let expected = ArtifactCoords {
            name: handler.normalize_name("Serde_Json"),
            name_as_published: "Serde_Json".to_string(),
            version: Some("1.0.0".to_string()),
            path: handler
                .build_artifact_logical_path("Serde_Json", "1.0.0", None)
                .unwrap(),
            format: alias,
            metadata: serde_json::Value::Null,
        };
        assert_eq!(built, Some(expected));
    }

    use std::sync::Arc;

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;
    use uuid::Uuid;

    use hort_app::use_cases::test_support::{
        sample_artifact, sample_repository, MockArtifactRepository, MockRepositoryRepository,
        MockStoragePort,
    };
    use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
    use hort_domain::entities::repository::Repository;

    use super::*;
    use hort_http_core::context::AppContext;
    use hort_http_core::test_support::{
        assert_axis_is_the_wire_kind_for_every_variant,
        assert_axis_less_refusal_emits_no_axis_field, assert_refusal_leaks_no_uuid_or_cve,
        build_mock_ctx, seed_indefinite_hold_policy, seed_timed_hold_policy,
        trust_config_untrusted_peer_fallback, with_provenance_hold_hydration, with_trust_config,
    };

    struct TestHarness {
        ctx: Arc<AppContext>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
        storage: Arc<MockStoragePort>,
        /// Curation-gate seed handle for the
        /// `publish_curation_block_returns_403` test.
        curation_rules: Arc<hort_app::use_cases::test_support::MockCurationRuleRepository>,
        /// Read-back handle for what a publish persisted as the
        /// artifact's format metadata.
        artifact_metadata: Arc<hort_app::use_cases::test_support::MockArtifactMetadataRepository>,
        /// Artifact-stream seed handle for the status-gate tests: the
        /// rejection axis and the indefinite-hold flag are both derived
        /// from the stream, never from a fixture field.
        events: Arc<hort_app::use_cases::test_support::MockEventStore>,
        /// Scan-policy seed handle for the status-gate tests — the
        /// observation window and the provenance mode decide which of
        /// the two holds a quarantined artifact is in.
        policy_projections: Arc<hort_app::use_cases::test_support::MockPolicyProjectionRepository>,
    }

    fn harness() -> TestHarness {
        let metrics_handle = metrics_exporter_prometheus::PrometheusBuilder::new()
            .build_recorder()
            .handle();
        let (ctx, mocks) = build_mock_ctx(metrics_handle);
        // Cargo tests drive `config.json` through the request-trust
        // layer. `TrustConfig::default()` pins
        // `http://hort-server:8080`, which would short-circuit every
        // `Host: registry.example.com` → `https://registry.example.com/...`
        // assertion. Override with the untrusted-peer fallback so the
        // layer actually falls back to `Host` + `https`.
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        TestHarness {
            ctx,
            artifacts: mocks.artifacts,
            repositories: mocks.repositories,
            storage: mocks.storage,
            curation_rules: mocks.curation_rules,
            artifact_metadata: mocks.artifact_metadata,
            events: mocks.events,
            policy_projections: mocks.policy_projections,
        }
    }

    /// Build a router with the request-trust layer attached.
    ///
    /// `config_json` pulls the public URL from `RequestTrust`.
    /// Router helpers in this test module replicate the production
    /// wiring so handler tests exercise the same path as the
    /// integration stack.
    fn router(ctx: Arc<AppContext>) -> Router {
        let trust_cfg = ctx.trust_config.clone();
        Router::new()
            .nest(
                "/cargo",
                cargo_routes(&ctx.upstream_proxy, &ctx.served_formats),
            )
            .layer(hort_http_core::middleware::trust::request_trust_layer(
                trust_cfg,
            ))
            .with_state(ctx)
    }

    fn router_with_publish_limit(ctx: Arc<AppContext>, limit: usize) -> Router {
        let trust_cfg = ctx.trust_config.clone();
        Router::new()
            .nest(
                "/cargo",
                cargo_routes_with_publish_limit(&ctx.upstream_proxy, &ctx.served_formats, limit),
            )
            .layer(hort_http_core::middleware::trust::request_trust_layer(
                trust_cfg,
            ))
            .with_state(ctx)
    }

    fn insert_repo(h: &TestHarness, key: &str) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.to_string();
        repo.format = RepositoryFormat::Cargo;
        h.repositories.insert(repo.clone());
        repo
    }

    fn insert_crate_artifact(
        h: &TestHarness,
        repo_id: Uuid,
        name: &str,
        version: &str,
        content: &[u8],
        status: QuarantineStatus,
    ) -> Artifact {
        use sha2::{Digest, Sha256};
        let hash_hex = hex::encode(Sha256::digest(content));
        let sha256 = hash_hex.parse().unwrap();

        let mut artifact = sample_artifact(status);
        artifact.repository_id = repo_id;
        artifact.name = name.to_string();
        artifact.version = Some(version.to_string());
        artifact.path = format!("crates/{name}/{version}/{name}-{version}.crate");
        artifact.sha256_checksum = sha256;
        artifact.size_bytes = content.len() as i64;
        h.artifacts.insert(artifact.clone());
        h.storage
            .insert_content(artifact.sha256_checksum.clone(), content.to_vec());
        artifact
    }

    /// Build a well-formed cargo publish body.
    /// A REAL minimal `.crate` whose archive-root `Cargo.toml` declares
    /// `[package] name` / `version`.
    ///
    /// The publish path reads that declaration and refuses a disagreement,
    /// so opaque bytes here would make every publish test a test of the
    /// refusal path. The directory segment is `{name}-{version}`, which is
    /// what `cargo package` writes.
    fn crate_for(name: &str, version: &str) -> Vec<u8> {
        hort_formats::test_support::build_cargo_crate(&format!("{name}-{version}"), name, version)
    }

    fn build_publish_body(metadata_json: &[u8], crate_bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(8 + metadata_json.len() + crate_bytes.len());
        body.extend_from_slice(&(metadata_json.len() as u32).to_le_bytes());
        body.extend_from_slice(metadata_json);
        body.extend_from_slice(&(crate_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(crate_bytes);
        body
    }

    // -- config.json ----------------------------------------------------------

    #[tokio::test]
    async fn config_json_returns_absolute_urls_with_default_https_scheme() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/config.json")
                    .header("host", "registry.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["dl"].as_str().unwrap(),
            "https://registry.example.com/cargo/cargo-test/api/v1/crates"
        );
        assert_eq!(
            json["api"].as_str().unwrap(),
            "https://registry.example.com/cargo/cargo-test"
        );
        // Public repo → auth-required: false (ADR 0035).
        assert_eq!(json["auth-required"].as_bool(), Some(false));
    }

    /// `X-Forwarded-Proto` is ONLY honoured when the socket peer is in
    /// `HORT_TRUSTED_PROXY_CIDRS`. The test harness has no trusted
    /// proxies, so an `X-Forwarded-Proto: http` sent from an untrusted
    /// peer is ignored — the trust layer still publishes an `https://…`
    /// URL built from the `Host` header. The old resolver would have
    /// rewritten the scheme; the trusted-proxy check closes that attack
    /// vector. (Trusted-proxy-forwarding coverage lives in
    /// `middleware::trust::tests`.)
    #[tokio::test]
    async fn config_json_ignores_untrusted_x_forwarded_proto() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/config.json")
                    .header("host", "registry.example.com")
                    .header("x-forwarded-proto", "http")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json["dl"].as_str().unwrap().starts_with("https://"),
            "untrusted X-Forwarded-Proto must not downgrade scheme: {}",
            json["dl"]
        );
    }

    /// A request with no `Host` header no longer produces a 400. The
    /// trust layer guarantees `RequestTrust.public_url` is populated
    /// via the bind-address fallback, so `config.json` serves a 200
    /// with URLs built from that fallback. The test harness pins the
    /// bind-address default to `http://0.0.0.0:8080/`.
    #[tokio::test]
    async fn config_json_missing_host_falls_back_to_bind_address() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/config.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["dl"].as_str().unwrap(),
            "http://0.0.0.0:8080/cargo/cargo-test/api/v1/crates"
        );
        assert_eq!(
            json["api"].as_str().unwrap(),
            "http://0.0.0.0:8080/cargo/cargo-test"
        );
    }

    #[tokio::test]
    async fn config_json_unknown_repo_returns_404() {
        let h = harness();
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/missing/config.json")
                    .header("host", "registry.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    /// Anonymous request on a **private** repo returns 200 with
    /// `auth-required: true` (ADR 0035 — cargo RFC 3231 bootstrap).
    #[tokio::test]
    async fn config_json_private_repo_anon_returns_200_with_auth_required_true() {
        let h = harness();
        // Override is_public so the repo is private.
        let mut repo = sample_repository();
        repo.key = "gated-crates".to_string();
        repo.format = RepositoryFormat::Cargo;
        repo.is_public = false;
        h.repositories.insert(repo);
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/gated-crates/config.json")
                    .header("host", "registry.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["auth-required"].as_bool(),
            Some(true),
            "private repo must advertise auth-required: true for cargo RFC 3231 bootstrap"
        );
        assert_eq!(
            json["dl"].as_str().unwrap(),
            "https://registry.example.com/cargo/gated-crates/api/v1/crates"
        );
    }

    /// Anonymous request on a **public** repo returns 200 with
    /// `auth-required: false` (no credentials needed).
    #[tokio::test]
    async fn config_json_public_repo_anon_returns_200_with_auth_required_false() {
        let h = harness();
        // insert_repo uses sample_repository() which has is_public: true
        insert_repo(&h, "public-crates");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/public-crates/config.json")
                    .header("host", "registry.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["auth-required"].as_bool(),
            Some(false),
            "public repo must advertise auth-required: false"
        );
    }

    /// Regression guard (ADR 0035): `sparse_index` anon on a private repo
    /// must still return `NotFound` — only `config.json` is bootstrap-readable.
    #[tokio::test]
    async fn sparse_index_private_repo_anon_still_returns_404() {
        let h = harness();
        let mut repo = sample_repository();
        repo.key = "gated-crates".to_string();
        repo.format = RepositoryFormat::Cargo;
        repo.is_public = false;
        h.repositories.insert(repo);
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/gated-crates/se/rd/serde")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "sparse_index on a private repo must remain gated (ADR 0035 regression guard)"
        );
    }

    // -- download -------------------------------------------------------------

    #[tokio::test]
    async fn download_not_found_returns_404() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/missing/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn download_happy_path_returns_bytes() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"crate contents here",
            QuarantineStatus::None,
        );
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        assert_eq!(&body[..], b"crate contents here");
    }

    /// When the served repo opted in to download audit, an anonymous
    /// cargo download (no principal) emits one `ArtifactDownloaded` on
    /// the per-(repo, UTC-date) DownloadAudit stream with
    /// `DownloadActor::Anonymous` (no audit gap). Threaded adapter-free
    /// via `build_mock_ctx` (no hand-rolled AppContext).
    #[tokio::test]
    async fn download_audit_emits_anonymous_when_repo_opted_in() {
        use hort_domain::events::{DomainEvent, DownloadActor, StreamCategory};

        // Adapter-free wiring via build_mock_ctx — own the MockPorts
        // handle so the captured ArtifactDownloaded batch is
        // assertable on `mocks.events`.
        let (ctx, mocks) = build_mock_ctx(
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .build_recorder()
                .handle(),
        );
        let mut repo2 = sample_repository();
        repo2.key = "cargo-audit".into();
        repo2.format = RepositoryFormat::Cargo;
        repo2.download_audit_enabled = true;
        let repo2_id = repo2.id;
        mocks.repositories.insert(repo2);
        {
            use sha2::{Digest, Sha256};
            let content = b"crate contents here";
            let sha256 = hex::encode(Sha256::digest(content)).parse().unwrap();
            let mut a = sample_artifact(QuarantineStatus::None);
            a.repository_id = repo2_id;
            a.name = "serde".into();
            a.version = Some("1.0.0".into());
            a.path = "crates/serde/1.0.0/serde-1.0.0.crate".into();
            a.sha256_checksum = sha256;
            a.size_bytes = content.len() as i64;
            mocks.artifacts.insert(a.clone());
            mocks
                .storage
                .insert_content(a.sha256_checksum.clone(), content.to_vec());
        }
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let router = router(ctx);

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-audit/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let batches = mocks.events.appended_batches();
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
            hort_domain::events::StreamId::artifact(repo2_id),
            "never the artifact aggregate stream"
        );
        match ev {
            DomainEvent::ArtifactDownloaded(e) => {
                assert_eq!(e.repository_id, repo2_id);
                assert!(
                    matches!(e.actor, DownloadActor::Anonymous),
                    "anonymous cargo pull → DownloadActor::Anonymous"
                );
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn download_quarantined_returns_503_with_retry_after() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::Quarantined,
        );
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(res.headers().get("Retry-After").is_some());
    }

    /// The boundary the index hold-read is built to preserve: the
    /// exemption is metadata-only. A write-granted publisher resolves a
    /// held sibling's *index entry*, but the `.crate` BYTES stay behind
    /// the quarantine gate for that same principal. The gate is
    /// status-only by construction — it never consults the caller — and
    /// this pins that it stays so.
    #[tokio::test]
    async fn download_quarantined_stays_503_for_a_write_granted_caller() {
        use chrono::Utc;
        use hort_domain::entities::caller::CallerPrincipal;

        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        let artifact = insert_crate_artifact(
            &h,
            repo.id,
            "hort-domain",
            "0.11.0",
            b"held payload",
            QuarantineStatus::Quarantined,
        );
        let publisher = CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:ci-publisher".into(),
            username: "ci-publisher".into(),
            email: "ci-publisher@example.com".into(),
            claims: vec!["ci-publisher".into(), "admin".into()],
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        };

        let Ok(res) = render_cargo_crate_response(&h.ctx, artifact, Some(&publisher)).await else {
            panic!("the quarantine gate renders a response, not an error");
        };
        assert_eq!(
            res.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "held bytes must stay unserved to EVERY caller — the index hold-read is \
             metadata-only, and a downloadable held crate would break the invariant \
             the whole exemption exists to preserve"
        );
    }

    #[tokio::test]
    async fn download_rejected_returns_403() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::Rejected,
        );
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    // -- the status gate: the axis, and the hold with no deadline ---------
    //
    // These drive the real download route, not the gate function, which
    // is the point: the axis and the indefinite-hold flag are hydrated by
    // the use-case layer during the load, so a test that hands the gate a
    // hand-built artifact proves only that the gate reads two fields. The
    // question here is whether cargo's own download path arrives at the
    // gate carrying them.

    /// Seed a `Rejected` crate whose stream carries `axis` (or, for
    /// `None`, carries nothing at all — the ADR 0039 D6 illegal state),
    /// pull it, and return the refusal.
    ///
    /// The fixture entity's `rejection_reason` is deliberately never set:
    /// `MockArtifactRepository` clears it on read exactly as the one
    /// `row -> Artifact` mapper in `hort-adapters-postgres` does, so only
    /// `ArtifactUseCase`'s hydration can put it back — which is what
    /// makes this about the production derivation and not about the
    /// fixture.
    async fn rejected_crate_response(
        axis: Option<hort_domain::events::RejectionReason>,
    ) -> (StatusCode, serde_json::Value) {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        let artifact = insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::Rejected,
        );
        h.events.set_stream(
            &hort_domain::events::StreamId::artifact(artifact.id),
            axis.map(|reason| {
                vec![
                    hort_app::use_cases::test_support::persisted_artifact_rejected(
                        artifact.id,
                        reason,
                        1,
                    ),
                ]
            })
            .unwrap_or_default(),
        );
        // Opt into the read-path hydration: without the event-store
        // handle wired the axis cannot be recovered and the route would
        // answer the axis-less form for a harness reason rather than a
        // production one.
        let router = router(with_provenance_hold_hydration(&h.ctx));
        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = to_bytes(res.into_body(), 4 * 1024).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// **Every** `RejectionReason` variant reaches a cargo client as its
    /// own `wire_kind()` token, iterated off `ALL_KIND_SAMPLES` rather
    /// than a hand-written list — so a variant added tomorrow is covered
    /// the moment it joins that constant, and cannot reach a client
    /// undecided.
    #[tokio::test]
    async fn download_rejected_403_names_the_axis_for_every_variant() {
        assert_axis_is_the_wire_kind_for_every_variant(rejected_crate_response).await;
    }

    /// The refusal is a diagnosis of an artifact, not a disclosure about
    /// a person, a rule, or a weakness. Asserted over every variant,
    /// which is what makes it meaningful: `Curator { curator_id }` and
    /// `CurationRetroactive { rule_id }` are the two that carry a uuid,
    /// so a body built from the payload rather than the discriminator
    /// would leak here and nowhere else.
    #[tokio::test]
    async fn download_rejected_403_leaks_no_uuid_and_no_cve_identifier() {
        assert_refusal_leaks_no_uuid_or_cve(rejected_crate_response).await;
    }

    /// ADR 0039 D6's illegal state: the projection says `Rejected` and no
    /// `ArtifactRejected` stands behind it on the stream. The caller is
    /// still refused — but no axis field is emitted and no `unknown`
    /// token is invented, because a token would make an inconsistency
    /// read as a verdict.
    #[tokio::test]
    async fn download_rejected_without_an_axis_on_the_stream_names_none() {
        assert_axis_less_refusal_emits_no_axis_field(rejected_crate_response).await;
    }

    /// ADR 0039 D5 — a quarantined crate still waiting on a signature
    /// after its observation window elapsed has no deadline to advertise:
    /// what it waits for is an external event, not the clock. Before
    /// this, cargo answered a `Retry-After` on every pull of such a
    /// crate, forever — a number no value of which could be right.
    #[tokio::test]
    async fn download_indefinite_hold_is_503_with_no_retry_after() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        seed_indefinite_hold_policy(&h.policy_projections, repo.id);
        // No `ProvenanceVerified` seeded on the artifact's stream, so the
        // read-path clearance stays `Pending` under `Required`.
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::Quarantined,
        );
        let router = router(with_provenance_hold_hydration(&h.ctx));

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            res.headers().get("Retry-After").is_none(),
            "an unsigned hold past its window has no self-resolving deadline"
        );
        let body = to_bytes(res.into_body(), 4 * 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Same body as the time-bounded hold: which hold this is stays
        // opaque to the client.
        assert_eq!(parsed["error"], "artifact is quarantined");
    }

    /// The converse, on the same wiring: a hold still inside its window
    /// has a real deadline, so its `Retry-After` is correct and useful
    /// and must survive.
    #[tokio::test]
    async fn download_hold_inside_its_window_keeps_its_retry_after() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        seed_timed_hold_policy(&h.policy_projections, repo.id);
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::Quarantined,
        );
        let router = router(with_provenance_hold_hydration(&h.ctx));

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let secs: i64 = res
            .headers()
            .get("Retry-After")
            .expect("an in-window hold keeps its computed Retry-After")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (1..=3600).contains(&secs),
            "retry-after out of range: {secs}"
        );
    }

    /// The download handler resolves via the single SSOT path constructor,
    /// which lowercases the name (`normalize_name`). A case-mismatched
    /// hand-constructed URL (`/Serde/1.0.0/download`) therefore RESOLVES
    /// the canonical `serde` row instead of 404-ing. This was previously
    /// the lone raw-form outlier (inconsistent with publish +
    /// `parse_download_path`, both of which store/lookup the lowercased
    /// canonical row). The retired "drift-resilience" rationale traded
    /// publish/read coherence for resilience against a normalization change
    /// that should be a re-projection migration, not a read-time guess.
    #[tokio::test]
    async fn download_resolves_case_variant_to_canonical_row() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"payload",
            QuarantineStatus::None,
        );
        let router = router(h.ctx.clone());

        // Case-mismatched request: stored `path = crates/serde/...`, URL
        // asks for `crates/Serde/...`. The handler lowercases via the SSOT
        // constructor and hits the canonical `serde` row.
        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/Serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        assert_eq!(&body[..], b"payload");
    }

    // -- Proxy-repo pull-through wiring --------------------------------------
    //
    // Regression coverage for the cache-miss + Proxy branch in the
    // `download` handler. The fixture loop mirrors `upstream_pull::tests`:
    // seed a Cargo Proxy repo + upstream mapping, preload `config.json`
    // and the per-crate NDJSON entry on the mock upstream proxy, then
    // exercise the `download` route end-to-end.
    //
    // The handler routes a Proxy cache miss through `try_upstream_crate_pull`,
    // ingests the freshly-fetched + cksum-verified bytes via
    // `IngestUseCase::ingest_verified` (no quarantine_until passed → the
    // returned artifact is `QuarantineStatus::None`), and falls into the
    // existing quarantine + streaming path. Result on the happy path:
    // 200 + verified bytes.
    //
    // Hosted/Staging/Virtual repos must NOT enter the Proxy branch — the
    // `local_repo_cache_miss_still_returns_404` test pins this.

    mod proxy_pull_through {
        use std::sync::Arc;

        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use chrono::Utc;
        use metrics_exporter_prometheus::PrometheusBuilder;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;
        use uuid::Uuid;

        use hort_app::use_cases::test_support::sample_repository;
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::repository::{Repository, RepositoryFormat, RepositoryType};
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };
        use hort_http_core::test_support::{build_mock_ctx, MockPorts};

        use super::*;

        /// Crates.io-style minimal config.json — placeholder-free `dl`.
        /// `compose_download_url` then appends `/{name}/{version}/download`,
        /// matching the fixture in `upstream_pull::tests`.
        const CRATES_IO_CONFIG: &[u8] =
            br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#;

        fn handle() -> metrics_exporter_prometheus::PrometheusHandle {
            PrometheusBuilder::new().build_recorder().handle()
        }

        fn proxy_cargo_repo(key: &str) -> Repository {
            let mut r = sample_repository();
            r.key = key.into();
            r.format = RepositoryFormat::Cargo;
            r.repo_type = RepositoryType::Proxy;
            r.upstream_url = Some("https://crates.io".into());
            // These tests seed no `package_version_status` rows; under
            // `ReleasedOnly` (the production default) the quarantine
            // filter would drop the upstream NDJSON. `IncludePending`
            // preserves the upstream catalog when no local status is
            // known, so these tests keep their original behaviour.
            // Mirrors `index_cache::tests::proxy_cargo_repo`.
            r.index_mode = hort_domain::entities::repository::IndexMode::IncludePending;
            r
        }

        fn seed_mapping(mocks: &MockPorts, repo_id: Uuid) -> Uuid {
            let id = Uuid::new_v4();
            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id,
                repository_id: repo_id,
                path_prefix: "".into(),
                upstream_url: "https://crates.io".into(),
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
                not_found_cache_seconds: None,
                created_at: now,
                updated_at: now,
            });
            id
        }

        fn ndjson_entry(name: &str, version: &str, cksum: &str) -> Vec<u8> {
            format!(
                r#"{{"name":"{name}","vers":"{version}","deps":[],"cksum":"{cksum}","features":{{}},"yanked":false}}"#
            )
            .into_bytes()
        }

        fn artifact_url(name: &str, version: &str) -> String {
            format!("https://static.crates.io/crates/{name}/{version}/download")
        }

        fn router_for(ctx: Arc<AppContext>) -> Router {
            let trust_cfg = ctx.trust_config.clone();
            Router::new()
                .nest(
                    "/cargo",
                    cargo_routes(&ctx.upstream_proxy, &ctx.served_formats),
                )
                .layer(hort_http_core::middleware::trust::request_trust_layer(
                    trust_cfg,
                ))
                .with_state(ctx)
        }

        /// Cache miss + Proxy + happy upstream → 200 with verified bytes.
        ///
        /// `IngestUseCase::ingest_verified` is invoked with no
        /// `quarantine_until` (the `VerifiedIngestRequest::UpstreamPublished`
        /// shape has no quarantine field), so the freshly-minted artifact
        /// reaches the streaming path with `QuarantineStatus::None` and
        /// the response is 200 + body. If a future change wires a
        /// quarantine window into the upstream-pull path, this test will
        /// flip to 503 + Retry-After — at that point the assertion needs
        /// to be split per-config; today the harness has no quarantine
        /// window so 200 is the contract.
        #[tokio::test]
        async fn download_proxy_repo_cache_miss_success_returns_200() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            let body = b"the actual crate body".to_vec();
            let cksum = hex::encode(Sha256::digest(&body));
            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            mocks.upstream_proxy.insert_metadata(
                "",
                "/se/rd/serde",
                ndjson_entry("serde", "1.0.214", &cksum),
            );
            mocks.upstream_proxy.insert_artifact(
                "",
                &artifact_url("serde", "1.0.214"),
                body.clone(),
            );

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.214/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            assert_eq!(&bytes[..], body.as_slice());
        }

        /// Cache miss + Proxy + upstream serves bytes that disagree with
        /// the advertised cksum → 502 + `X-Hort-Reason: upstream-checksum-mismatch`.
        /// Pins the security primitive against upstream tampering: the
        /// rehash inside `ingest_verified` rejects, the orchestrator
        /// surfaces `ChecksumMismatch`, and the wire-map renders 502.
        #[tokio::test]
        async fn download_proxy_repo_cache_miss_checksum_mismatch_returns_502() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            let actual = b"actual-bytes".to_vec();
            let lying_cksum = hex::encode(Sha256::digest(b"different-bytes"));
            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            mocks.upstream_proxy.insert_metadata(
                "",
                "/se/rd/serde",
                ndjson_entry("serde", "1.0.0", &lying_cksum),
            );
            mocks
                .upstream_proxy
                .insert_artifact("", &artifact_url("serde", "1.0.0"), actual);

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                res.headers()
                    .get("X-Hort-Reason")
                    .and_then(|v| v.to_str().ok()),
                Some("upstream-checksum-mismatch"),
            );
        }

        /// Cache miss + Proxy + upstream NDJSON entry has no `cksum` →
        /// `parse_upstream_checksum` returns `Validation`, the
        /// orchestrator surfaces `ParseError`, and the wire-map renders
        /// 502 + `X-Hort-Reason: upstream-metadata-malformed`.
        #[tokio::test]
        async fn download_proxy_repo_cache_miss_no_cksum_returns_502() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            // Index entry for the right (name, version) but missing
            // the `cksum` field — `parse_upstream_checksum` returns
            // `Validation` ⇒ orchestrator surfaces `ParseError`.
            let body = br#"{"name":"serde","vers":"1.0.0","deps":[],"features":{},"yanked":false}"#;
            mocks
                .upstream_proxy
                .insert_metadata("", "/se/rd/serde", body.to_vec());

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                res.headers()
                    .get("X-Hort-Reason")
                    .and_then(|v| v.to_str().ok()),
                Some("upstream-metadata-malformed"),
            );
        }

        /// A malformed upstream sparse-index NDJSON body must not leak
        /// its content into the client-facing response on the index
        /// (listing) route: the marker string appears only
        /// as the `yanked` value, whose type mismatch (a string where a
        /// bool is expected) drives `serde_json`'s error message to echo
        /// it verbatim server-side — the reflection vector the typed
        /// `UpstreamMetadataInvalid` boundary closes. Status/headers
        /// mirror the established `upstream_pull::map_upstream_pull_error`
        /// `ParseError` wire shape (same as the download-path test above),
        /// unifying the previously-inconsistent 400 the index-serve path
        /// used to return for this failure class.
        #[tokio::test]
        async fn sparse_index_proxy_malformed_upstream_body_does_not_leak_cause() {
            const MARKER: &str = "XSENTINEL_CARGO_UPSTREAM_LEAK_MARKER";

            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            let body = format!(
                r#"{{"name":"serde","vers":"1.0.0","cksum":"abc","deps":[],"features":{{}},"yanked":"{MARKER}"}}"#
            );
            mocks
                .upstream_proxy
                .insert_metadata("", "/se/rd/serde", body.into_bytes());

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/se/rd/serde")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                res.headers()
                    .get("X-Hort-Reason")
                    .and_then(|v| v.to_str().ok()),
                Some("upstream-metadata-malformed"),
            );
            let body = to_bytes(res.into_body(), 4 * 1024).await.unwrap();
            let body_str = std::str::from_utf8(&body).unwrap();
            assert!(
                !body_str.contains(MARKER),
                "client response must not contain the upstream-derived marker: {body_str}"
            );
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["error"], "upstream metadata invalid");
        }

        /// Hosted (the `sample_repository` default) cache miss MUST NOT
        /// enter the Proxy pull-through branch — pre-Item-5 behaviour
        /// is preserved as a clean 404. Regression test: a routing
        /// regression that fired pull-through unconditionally would
        /// either return 200 (if upstream were seeded — it isn't) or
        /// surface a 502 from the orchestrator's `NoUpstreamMapping`
        /// path. Both fail the 404 assertion.
        #[tokio::test]
        async fn download_hosted_repo_cache_miss_still_returns_404() {
            let h = harness();
            insert_repo(&h, "cargo-hosted"); // sample_repository → Hosted
            let router = router(h.ctx.clone());

            let res = router
                .oneshot(
                    Request::get("/cargo/cargo-hosted/api/v1/crates/serde/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // -- Upstream-verification framework-invariant assertions -----------
        //
        // The three tests above pin the wire shape: status code, body,
        // `X-Hort-Reason` header. The three tests below extend that
        // coverage to the upstream-verification audit invariants
        // (ADR 0006):
        //
        // 1. Happy path emits exactly one `ChecksumVerified` in the SAME
        //    `commit_transition` batch as `ArtifactIngested` (the
        //    "atomic with the mint" rule); the blob lands in the CAS.
        // 2. Tampered crate emits exactly one `ChecksumMismatch` on the
        //    REPOSITORY stream (never the artifact stream); no
        //    `ArtifactIngested` and no `ChecksumVerified` fire anywhere;
        //    no artifact row is minted (mint-after-verify).
        // 3. Missing-cksum surfaces as a parser failure that runs
        //    BEFORE `ingest_verified` is invoked — therefore no event
        //    of any kind appears on either stream and `storage.put`
        //    is never called.
        //
        // Assertions ride on the existing mock ports. The framework
        // boundary worth verifying here is the use-case + orchestrator
        // layer; the HTTP-adapter's network plumbing is covered by
        // `hort-adapters-upstream-http`'s own wiremock tests, and
        // dragging wiremock into `hort-http-cargo` would re-test that
        // boundary at the wrong layer.

        /// Happy path: cache miss + Proxy + upstream serves the
        /// advertised crate body.
        ///
        /// This test asserts the FRAMEWORK invariants:
        /// - `ChecksumVerified` and `ArtifactIngested` ride in the
        ///   SAME `commit_transition` batch (atomic with the mint),
        ///   and that batch lands on the `StreamCategory::Artifact`
        ///   stream.
        /// - The freshly-fetched body is present in the CAS at its
        ///   computed hash (`storage.put` ran exactly once and the
        ///   bytes are recoverable).
        #[tokio::test]
        async fn download_proxy_happy_path_emits_checksum_verified_and_writes_cas() {
            use hort_domain::events::StreamCategory;
            use hort_domain::types::ContentHash;

            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            let body = b"the actual crate body".to_vec();
            let cksum = hex::encode(Sha256::digest(&body));
            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            mocks.upstream_proxy.insert_metadata(
                "",
                "/se/rd/serde",
                ndjson_entry("serde", "1.0.214", &cksum),
            );
            mocks.upstream_proxy.insert_artifact(
                "",
                &artifact_url("serde", "1.0.214"),
                body.clone(),
            );

            let lifecycle = mocks.lifecycle.clone();
            let storage = mocks.storage.clone();

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.214/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);

            // Audit invariant 1: ArtifactIngested + ChecksumVerified
            // (+ ScanRequested, DefaultPolicy fallback) land in the
            // SAME commit_transition batch on the artifact stream.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "exactly one commit_transition on the happy path"
            );
            let (_artifact, batch, _meta) = &transitions[0];
            assert_eq!(
                batch.stream_id.category,
                StreamCategory::Artifact,
                "ingest commit must land on the artifact stream"
            );
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
                "ArtifactIngested + ChecksumVerified + ScanRequested (DefaultPolicy \
                 fallback) must ride atomically in the same batch"
            );

            // Audit invariant 2: the blob is in the CAS at its
            // computed hash. `storage.put` ran exactly once for the
            // pull-through fetch.
            assert_eq!(
                storage.put_call_count(),
                1,
                "exactly one storage.put on the happy path (the pull-through fetch)"
            );
            let expected_hash: ContentHash = cksum
                .parse()
                .expect("computed cksum must parse as a ContentHash");
            let stored = storage.stored_hashes();
            assert!(
                stored.contains(&expected_hash),
                "freshly-fetched body must be recoverable from the CAS at its computed hash; \
                 stored hashes: {stored:?}"
            );
        }

        /// Tampered crate: cache miss + Proxy + upstream serves bytes
        /// that disagree with the advertised cksum.
        ///
        /// This test asserts the FRAMEWORK invariants:
        /// - `ChecksumMismatch` is appended to the REPOSITORY stream
        ///   (never the artifact stream — there is no artifact yet
        ///   under mint-after-verify).
        /// - `ArtifactIngested` is NEVER emitted.
        /// - `ChecksumVerified` is NEVER emitted (it is only minted
        ///   on the success branch).
        /// - No artifact row is minted (no `commit_transition`).
        /// - CAS net state is empty: every put is matched by a
        ///   delete (rollback fired).
        #[tokio::test]
        async fn download_proxy_tampered_emits_checksum_mismatch_and_no_cas_residue() {
            use hort_domain::events::{DomainEvent, StreamCategory};

            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            let actual = b"actual-bytes".to_vec();
            let lying_cksum = hex::encode(Sha256::digest(b"different-bytes"));
            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            mocks.upstream_proxy.insert_metadata(
                "",
                "/se/rd/serde",
                ndjson_entry("serde", "1.0.0", &lying_cksum),
            );
            mocks
                .upstream_proxy
                .insert_artifact("", &artifact_url("serde", "1.0.0"), actual);

            let lifecycle = mocks.lifecycle.clone();
            let events = mocks.events.clone();
            let storage = mocks.storage.clone();

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);

            // Audit invariant: no commit_transition runs — under
            // mint-after-verify no artifact row exists for the
            // mismatch.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "mismatch must not mint an artifact row; got {} commit(s)",
                lifecycle.committed_transitions().len()
            );

            // Audit invariant: ChecksumMismatch is appended once on
            // the REPOSITORY stream — never the artifact stream.
            let batches = events.appended_batches();
            let mismatch_total = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumMismatch(_)))
                .count();
            assert_eq!(
                mismatch_total, 1,
                "exactly one ChecksumMismatch on the mismatch path"
            );
            let mismatch_on_repo = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumMismatch(_)))
                .count();
            assert_eq!(
                mismatch_on_repo, 1,
                "ChecksumMismatch must ride on the repository stream — never the artifact stream"
            );

            // Audit invariant: ChecksumVerified MUST NOT fire anywhere
            // (neither in the EventStore mock nor in any
            // commit_transition batch — and the latter is empty
            // anyway).
            let verified_in_event_store = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumVerified(_)))
                .count();
            assert_eq!(
                verified_in_event_store, 0,
                "ChecksumVerified must NOT fire on the mismatch path"
            );
            // ArtifactIngested likewise NEVER fires (no artifact
            // exists under mint-after-verify).
            let ingested_total = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
                .count();
            assert_eq!(
                ingested_total, 0,
                "ArtifactIngested must NOT fire on the mismatch path"
            );

            // Audit invariant: CAS net state is empty — every put
            // was matched by a rollback delete.
            assert_eq!(
                storage.put_call_count(),
                1,
                "exactly one put (the rehash) on the mismatch path"
            );
            assert_eq!(
                storage.delete_call_count(),
                1,
                "rollback must delete the rehashed bytes from the CAS"
            );
        }

        /// Missing cksum: NDJSON entry for the requested
        /// (name, version) lacks the `cksum` field.
        ///
        /// This test asserts the FRAMEWORK invariants:
        /// - `parse_upstream_checksum` fails BEFORE `ingest_verified`
        ///   is called, so no event is ever emitted on either stream.
        /// - `storage.put` is never called (the parser short-circuits
        ///   ahead of the artifact-fetch + storage.put sequence).
        #[tokio::test]
        async fn download_proxy_missing_cksum_writes_no_event_and_no_cas() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_cargo_repo("crates-mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(&mocks, repo.id);

            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            // Index entry for the right (name, version) but missing
            // `cksum` — `parse_upstream_checksum` returns `Validation`,
            // the orchestrator surfaces `ParseError`, and the
            // pull-through path bails before `ingest_verified` is
            // invoked.
            let body = br#"{"name":"serde","vers":"1.0.0","deps":[],"features":{},"yanked":false}"#;
            mocks
                .upstream_proxy
                .insert_metadata("", "/se/rd/serde", body.to_vec());

            let lifecycle = mocks.lifecycle.clone();
            let events = mocks.events.clone();
            let storage = mocks.storage.clone();

            let router = router_for(ctx);
            let res = router
                .oneshot(
                    Request::get("/cargo/crates-mirror/api/v1/crates/serde/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);

            // Audit invariant: no event is emitted on either stream —
            // the parser fails before `ingest_verified` runs.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no commit_transition on the parse-fail path"
            );
            let total_appended: usize = events
                .appended_batches()
                .iter()
                .map(|b| b.events.len())
                .sum();
            assert_eq!(
                total_appended, 0,
                "parse-fail must emit no event of any kind on any stream"
            );

            // Audit invariant: storage is never touched — the
            // parser short-circuits ahead of the artifact fetch and
            // before any put.
            assert_eq!(
                storage.put_call_count(),
                0,
                "parse-fail must short-circuit before any storage.put"
            );
        }

        // -- Virtual (aggregating) download — ADR 0031 --------------------
        //
        // The download handler is transparent (no `Virtual` branch past the
        // source dispatch); these drive `download` end-to-end through
        // `serve_virtual_cargo_crate` → `resolve_download` → member sources,
        // reusing this submodule's proxy-upstream helpers for proxy members.

        use hort_domain::entities::artifact::QuarantineStatus;

        /// crates.io sparse-index sharding for 4+ char names: `/ab/cd/name`.
        /// All test crate names below are 4+ chars.
        fn index_path(name: &str) -> String {
            let b = name.as_bytes();
            format!(
                "/{}{}/{}{}/{name}",
                b[0] as char, b[1] as char, b[2] as char, b[3] as char
            )
        }

        /// Seed a hosted cargo member with one crate artifact (+ CAS bytes).
        fn hosted_member_with_crate(
            mocks: &MockPorts,
            key: &str,
            name: &str,
            version: &str,
            bytes: &[u8],
            status: QuarantineStatus,
        ) -> Repository {
            use hort_app::use_cases::test_support::sample_artifact;
            let mut repo = sample_repository();
            repo.key = key.into();
            repo.format = RepositoryFormat::Cargo;
            repo.repo_type = RepositoryType::Hosted;
            mocks.repositories.insert(repo.clone());

            let sha256 = hex::encode(Sha256::digest(bytes)).parse().unwrap();
            let mut artifact = sample_artifact(status);
            artifact.repository_id = repo.id;
            artifact.name = name.into();
            artifact.version = Some(version.into());
            artifact.path = format!("crates/{name}/{version}/{name}-{version}.crate");
            artifact.sha256_checksum = sha256;
            artifact.size_bytes = bytes.len() as i64;
            mocks.artifacts.insert(artifact.clone());
            mocks
                .storage
                .insert_content(artifact.sha256_checksum.clone(), bytes.to_vec());
            repo
        }

        /// Seed an empty hosted cargo member (no artifacts).
        fn empty_hosted_member(mocks: &MockPorts, key: &str) -> Repository {
            let mut repo = sample_repository();
            repo.key = key.into();
            repo.format = RepositoryFormat::Cargo;
            repo.repo_type = RepositoryType::Hosted;
            mocks.repositories.insert(repo.clone());
            repo
        }

        /// Insert a proxy cargo member with an upstream mapping seeded.
        fn proxy_member(mocks: &MockPorts, key: &str) -> Repository {
            let repo = proxy_cargo_repo(key);
            mocks.repositories.insert(repo.clone());
            seed_mapping(mocks, repo.id);
            repo
        }

        /// Seed a `type: virtual` cargo repo aggregating `members` (priority
        /// order, first = highest).
        fn virtual_member_repo(
            mocks: &MockPorts,
            key: &str,
            members: &[&Repository],
        ) -> Repository {
            let mut repo = sample_repository();
            repo.key = key.into();
            repo.format = RepositoryFormat::Cargo;
            repo.repo_type = RepositoryType::Virtual;
            mocks.repositories.insert(repo.clone());
            for m in members {
                mocks.repositories.seed_virtual_member(repo.id, m.id);
            }
            repo
        }

        /// Seed the upstream config.json + NDJSON index + crate file for a
        /// proxy member so a virtual pull through it succeeds (verified).
        fn seed_upstream_crate(mocks: &MockPorts, name: &str, version: &str, bytes: &[u8]) {
            let cksum = hex::encode(Sha256::digest(bytes));
            mocks
                .upstream_proxy
                .insert_metadata("", "/config.json", CRATES_IO_CONFIG.to_vec());
            mocks.upstream_proxy.insert_metadata(
                "",
                &index_path(name),
                ndjson_entry(name, version, &cksum),
            );
            mocks
                .upstream_proxy
                .insert_artifact("", &artifact_url(name, version), bytes.to_vec());
        }

        async fn get_download(ctx: Arc<AppContext>, path: &str) -> Response {
            router_for(ctx)
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn virtual_download_served_from_hosted_member() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let a = hosted_member_with_crate(
                &mocks,
                "cargo-a",
                "mycrate",
                "1.0.0",
                b"from-a",
                QuarantineStatus::Released,
            );
            let b = empty_hosted_member(&mocks, "cargo-b");
            virtual_member_repo(&mocks, "cargo-virt", &[&a, &b]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/mycrate/1.0.0/download",
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK);
            let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            assert_eq!(&body[..], b"from-a");
        }

        /// An authoritative proxy member whose upstream serves bytes that
        /// disagree with the index's advertised `cksum` surfaces its own
        /// `502` through the virtual, and the bytes are never served. The
        /// hosted member holds another name, so it owns nothing here and the
        /// proxy is the authoritative member.
        #[tokio::test]
        async fn virtual_download_proxy_member_tampered_surfaces_502() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let proxy = proxy_member(&mocks, "cargo-proxy");
            seed_upstream_crate(&mocks, "evilcrate", "1.0.0", b"lying-bytes");
            mocks.upstream_proxy.insert_artifact(
                "",
                &artifact_url("evilcrate", "1.0.0"),
                b"actual-bytes".to_vec(),
            );
            let private = hosted_member_with_crate(
                &mocks,
                "cargo-private",
                "othercrate",
                "1.0.0",
                b"x",
                QuarantineStatus::Released,
            );
            virtual_member_repo(&mocks, "cargo-virt", &[&private, &proxy]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/evilcrate/1.0.0/download",
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                res.headers()
                    .get("X-Hort-Reason")
                    .and_then(|v| v.to_str().ok()),
                Some("upstream-checksum-mismatch"),
            );
        }

        /// Every format a `type: virtual` repository of this protocol may be
        /// declared with is served through one. Apply admits a virtual for
        /// each key the handler registry files under a protocol whose crate
        /// states `SERVES_VIRTUAL`, so the loop runs over that derived set
        /// and not a list of its own: an alias the handler gains becomes a
        /// case here, and is either served or fails here.
        #[tokio::test]
        async fn every_derived_virtual_format_is_served_through_a_virtual() {
            const { assert!(<CargoProtocol as ServingProtocol>::SERVES_VIRTUAL) };
            let formats =
                hort_formats::test_support::compiled_in_formats_speaking(&UPSTREAM_PROXY_FORMAT);
            // Guards an empty loop without restating the handler's aliases:
            // cargo declares none today, and one it gains joins the loop.
            assert!(formats.contains(&UPSTREAM_PROXY_FORMAT), "{formats:?}");
            for format in &formats {
                let (ctx, mocks) = build_mock_ctx(handle());
                let mut a = hosted_member_with_crate(
                    &mocks,
                    "member",
                    "mycrate",
                    "1.0.0",
                    b"from-a",
                    QuarantineStatus::Released,
                );
                a.format = format.clone();
                mocks.repositories.insert(a.clone());
                let mut virt = virtual_member_repo(&mocks, "virt", &[&a]);
                virt.format = format.clone();
                mocks.repositories.insert(virt);

                let res =
                    get_download(ctx, "/cargo/virt/api/v1/crates/mycrate/1.0.0/download").await;
                assert_eq!(res.status(), StatusCode::OK, "{format}");
                let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
                assert_eq!(&body[..], b"from-a", "{format}");
            }
        }

        #[tokio::test]
        async fn virtual_download_first_authoritative_prefers_higher_priority() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let hi = hosted_member_with_crate(
                &mocks,
                "cargo-hi",
                "mycrate",
                "1.0.0",
                b"hi-bytes",
                QuarantineStatus::Released,
            );
            let lo = hosted_member_with_crate(
                &mocks,
                "cargo-lo",
                "mycrate",
                "1.0.0",
                b"lo-bytes",
                QuarantineStatus::Released,
            );
            virtual_member_repo(&mocks, "cargo-virt", &[&hi, &lo]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/mycrate/1.0.0/download",
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK);
            let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            assert_eq!(
                &body[..],
                b"hi-bytes",
                "highest-priority holder is authoritative"
            );
        }

        #[tokio::test]
        async fn virtual_download_held_primary_returns_503_not_secondary_copy() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let hi = hosted_member_with_crate(
                &mocks,
                "cargo-hi",
                "mycrate",
                "1.0.0",
                b"held",
                QuarantineStatus::Quarantined,
            );
            let lo = hosted_member_with_crate(
                &mocks,
                "cargo-lo",
                "mycrate",
                "1.0.0",
                b"released",
                QuarantineStatus::Released,
            );
            virtual_member_repo(&mocks, "cargo-virt", &[&hi, &lo]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/mycrate/1.0.0/download",
            )
            .await;
            assert_eq!(
                res.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "held primary's gate surfaces; never the secondary's released copy"
            );
        }

        #[tokio::test]
        async fn virtual_download_new_version_pinning_excludes_proxy() {
            // Dependency-confusion regression (new-version): the hosted member
            // OWNS `internalpkg` (has 1.0.0). The proxy upstream WOULD serve
            // `internalpkg@9.9.9` (the attacker's public publish). The virtual
            // MUST 404 — pinning excludes the proxy for the owned name.
            let (ctx, mocks) = build_mock_ctx(handle());
            let private = hosted_member_with_crate(
                &mocks,
                "cargo-private",
                "internalpkg",
                "1.0.0",
                b"legit",
                QuarantineStatus::Released,
            );
            let proxy = proxy_member(&mocks, "cargo-proxy");
            seed_upstream_crate(&mocks, "internalpkg", "9.9.9", b"ATTACKER-PAYLOAD");
            virtual_member_repo(&mocks, "cargo-virt", &[&private, &proxy]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/internalpkg/9.9.9/download",
            )
            .await;
            assert_eq!(
                res.status(),
                StatusCode::NOT_FOUND,
                "owned name: the attacker's proxy-only version is NOT served"
            );
        }

        /// The new-version pinning fixture above with one change: the
        /// non-proxy owner declares a format the cargo protocol does not
        /// speak. A member the protocol cannot read is not a member that
        /// lacks the name — reading it as absent would hand the owner's name
        /// to the proxy's upstream, which is the substitution the pinning
        /// rule exists to close. The virtual refuses the request instead,
        /// before any member is read, so the proxy's upstream is never asked.
        fn unserved_owner_fixture() -> (Arc<AppContext>, MockPorts) {
            let (ctx, mocks) = build_mock_ctx(handle());
            let mut owner = hosted_member_with_crate(
                &mocks,
                "cargo-private",
                "internalpkg",
                "1.0.0",
                b"legit",
                QuarantineStatus::Released,
            );
            owner.format = RepositoryFormat::Pypi;
            mocks.repositories.insert(owner.clone());
            let proxy = proxy_member(&mocks, "cargo-proxy");
            seed_upstream_crate(&mocks, "internalpkg", "9.9.9", b"ATTACKER-PAYLOAD");
            let mut virt = virtual_member_repo(&mocks, "cargo-virt", &[&owner, &proxy]);
            // So an upstream version the index aggregated would be listed
            // rather than filtered as never ingested.
            virt.index_mode = hort_domain::entities::repository::IndexMode::IncludePending;
            mocks.repositories.insert(virt);
            (ctx, mocks)
        }

        /// What the virtual answers when a member is withheld: the opaque
        /// server error, naming neither the member nor its format, with no
        /// member read and the proxy's upstream never contacted.
        async fn assert_refused_unread(res: Response, mocks: &MockPorts) {
            let status = res.status();
            let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert!(!body.contains("ATTACKER-PAYLOAD"), "{body}");
            assert!(!body.contains("pypi"), "the member's format leaks: {body}");
            assert!(!body.contains("cargo-private"), "the member leaks: {body}");
            assert_eq!(mocks.upstream_proxy.metadata_calls(), 0);
            assert_eq!(mocks.upstream_proxy.artifact_calls(), 0);
        }

        #[tokio::test]
        async fn virtual_download_an_unserved_owner_does_not_unpin_its_name() {
            let (ctx, mocks) = unserved_owner_fixture();
            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/internalpkg/9.9.9/download",
            )
            .await;
            assert_refused_unread(res, &mocks).await;
        }

        #[tokio::test]
        async fn virtual_index_an_unserved_owner_does_not_unpin_its_name() {
            let (ctx, mocks) = unserved_owner_fixture();
            let res = get_download(ctx, "/cargo/cargo-virt/in/te/internalpkg").await;
            assert_refused_unread(res, &mocks).await;
        }

        #[tokio::test]
        async fn virtual_download_unowned_name_served_from_proxy() {
            // Positive control: the hosted member does NOT own `leftpad`, so
            // the proxy participates and serves it (verified pull).
            let (ctx, mocks) = build_mock_ctx(handle());
            let private = hosted_member_with_crate(
                &mocks,
                "cargo-private",
                "otherpkg",
                "1.0.0",
                b"x",
                QuarantineStatus::Released,
            );
            let proxy = proxy_member(&mocks, "cargo-proxy");
            seed_upstream_crate(&mocks, "leftpad", "1.0.0", b"LEFTPAD-BYTES");
            virtual_member_repo(&mocks, "cargo-virt", &[&private, &proxy]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/leftpad/1.0.0/download",
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK);
            let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            assert_eq!(&body[..], b"LEFTPAD-BYTES", "served from the proxy member");
        }

        #[tokio::test]
        async fn virtual_download_missing_everywhere_returns_404() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let a = empty_hosted_member(&mocks, "cargo-a");
            virtual_member_repo(&mocks, "cargo-virt", &[&a]);

            let res = get_download(
                ctx,
                "/cargo/cargo-virt/api/v1/crates/missing/1.0.0/download",
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }
    }

    // -- publish --------------------------------------------------------------

    #[tokio::test]
    async fn publish_happy_path_returns_200() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, &crate_for("mycrate", "0.1.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// The persist half of the index metadata contract: a publish
    /// writes the body's dependency graph onto the artifact in index
    /// shape, so the hosted index source has something real to serve
    /// and the scanner has something real to extract an SBOM from.
    #[tokio::test]
    async fn publish_persists_the_body_in_index_shape() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{
            "name":"mycrate",
            "vers":"0.1.0",
            "deps":[{"name":"serde","version_req":"^1.0","kind":"normal"}],
            "features":{"extras":["dep:serde"]},
            "cksum":"a-publisher-supplied-digest-that-must-be-ignored"
        }"#;
        let body = build_publish_body(metadata, &crate_for("mycrate", "0.1.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let artifact = h
            .artifacts
            .snapshot_all()
            .into_iter()
            .find(|a| a.name == "mycrate")
            .expect("publish stored the artifact");
        use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
        let stored = h
            .artifact_metadata
            .find_by_artifact_id(artifact.id)
            .await
            .unwrap()
            .expect("publish stored a metadata row")
            .metadata;

        assert_eq!(
            stored["deps"][0]["req"], "^1.0",
            "the publish body's `version_req` is stored as the index's `req`"
        );
        assert_eq!(
            stored["features2"],
            serde_json::json!({"extras": ["dep:serde"]})
        );
        assert_eq!(stored["v"], 2);
        assert!(
            stored.get("cksum").is_none(),
            "a publisher-supplied checksum is never persisted"
        );
    }

    #[tokio::test]
    async fn publish_to_virtual_repo_is_rejected() {
        // Virtual repos are read-only aggregators (ADR 0031): a publish must
        // be rejected, not silently written to the virtual's own store.
        let h = harness();
        let mut repo = sample_repository();
        repo.key = "cargo-virt".into();
        repo.format = RepositoryFormat::Cargo;
        repo.repo_type = RepositoryType::Virtual;
        h.repositories.insert(repo);
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        // Opaque bytes are fine here: the virtual-repo rejection fires
        // before anything opens the archive.
        let body = build_publish_body(metadata, b"fake crate tarball content");
        let res = router
            .oneshot(
                Request::put("/cargo/cargo-virt/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// `cargo publish` on a repository with a matching `Block` curation
    /// rule must surface as 403 (the default `DomainError::CurationBlocked`
    /// mapping). Cargo has no pull-through fetch handler today, so the
    /// per-format 404 override does not apply — this test pins the
    /// default-mapping behaviour for the publish path.
    #[tokio::test]
    async fn publish_curation_block_returns_403() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;

        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        let rule = CurationRule {
            id: Uuid::new_v4(),
            name: "block-mycrate".into(),
            format: None,
            package_pattern: "mycrate".into(),
            action: CurationRuleAction::Block,
            reason: "yanked upstream".into(),
            managed_by: ManagedBy::GitOps,
            managed_by_digest: Some([0xab; 32]),
        };
        h.curation_rules.set_rules_for_repo(repo.id, vec![rule]);
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, &crate_for("mycrate", "0.1.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "client-upload publish keeps the default 403 mapping"
        );
        let body_bytes = to_bytes(res.into_body(), 4 * 1024).await.unwrap();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(body_str.contains("block-mycrate"));
        assert!(body_str.contains("yanked upstream"));
    }

    #[tokio::test]
    async fn publish_then_download_roundtrip_matches() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"roundtrip","vers":"2.3.4","deps":[],"features":{}}"#;
        let crate_bytes = crate_for("roundtrip", "2.3.4");
        let body = build_publish_body(metadata, &crate_bytes);

        let pub_res = router
            .clone()
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pub_res.status(), StatusCode::OK);

        let dl_res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/roundtrip/2.3.4/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_res.status(), StatusCode::OK);
        let body_bytes = to_bytes(dl_res.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(&body_bytes[..], crate_bytes);
    }

    #[tokio::test]
    async fn publish_lowercases_crate_name_on_store() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"MyCrate","vers":"0.1.0"}"#;
        // `cargo package` writes the manifest's own spelling, pre-folding —
        // the comparison reads the frame's raw `name`, not the normalised
        // one the row is stored under.
        let body = build_publish_body(metadata, &crate_for("MyCrate", "0.1.0"));

        let res = router
            .clone()
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Download via lowercased path should succeed.
        let dl_res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/mycrate/0.1.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn publish_truncated_body_returns_400() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        // Declare 100-byte metadata but supply only 10 bytes.
        let mut body = Vec::new();
        body.extend_from_slice(&100u32.to_le_bytes());
        body.extend_from_slice(b"short meta");
        // Missing crate_len entirely.

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn publish_empty_body_returns_400() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn publish_invalid_metadata_json_returns_400() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let body = build_publish_body(b"{not valid json", b"bytes");
        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // -- the identity the `.crate` declares --------------------------------
    //
    // cargo's coordinates come from the publish frame's `name`/`vers`,
    // checked only against the grammar; the `.crate` travels to CAS as
    // opaque bytes. The `cksum` the index serves is the SHA-256 of those
    // bytes, which proves byte integrity and says nothing about which
    // package they are.

    #[tokio::test]
    async fn publish_refuses_a_crate_declaring_another_name() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, &crate_for("evilcrate", "0.1.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // The Cargo Book's Registry Web API specifies the error envelope
        // `{"errors":[{"detail":"…"}]}`; cargo prints each `detail`.
        let detail = json["errors"][0]["detail"]
            .as_str()
            .expect("an `errors[].detail` member");
        assert!(
            detail.contains("evilcrate") && detail.contains("mycrate"),
            "the refusal must name BOTH identities: {detail}"
        );
        assert_eq!(
            h.storage.put_call_count(),
            0,
            "the identity check must short-circuit before any storage.put"
        );
    }

    #[tokio::test]
    async fn publish_refuses_a_crate_declaring_another_version() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, &crate_for("mycrate", "9.9.9"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let detail = json["errors"][0]["detail"].as_str().expect("detail");
        assert!(
            detail.contains("9.9.9") && detail.contains("0.1.0"),
            "the refusal must name both versions: {detail}"
        );
        assert_eq!(h.storage.put_call_count(), 0);
    }

    /// The gap `is_top_level_entry` leaves open: it already requires
    /// exactly one directory segment before `/Cargo.toml`, but not that
    /// the segment be `{name}-{version}` — and nothing read the manifest
    /// inside it. The manifest is what the check stands on, so a `.crate`
    /// whose directory segment matches the frame while its manifest does
    /// not is still refused.
    #[tokio::test]
    async fn publish_refuses_a_crate_whose_manifest_disagrees_under_a_matching_directory() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let crate_bytes = hort_formats::test_support::build_cargo_crate(
            "mycrate-0.1.0", // the directory the frame leads a reader to expect
            "evilcrate",     // what the manifest inside it actually declares
            "0.1.0",
        );
        let body = build_publish_body(metadata, &crate_bytes);

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(h.storage.put_call_count(), 0);
    }

    /// The counter-test: a correct publish still succeeds.
    #[tokio::test]
    async fn publish_of_an_agreeing_crate_still_succeeds() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, &crate_for("mycrate", "0.1.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// A `.crate` payload that is not a gzip-tar at all cannot show that
    /// it declares the coordinates it is published under.
    #[tokio::test]
    async fn publish_refuses_a_crate_payload_that_is_not_an_archive() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"mycrate","vers":"0.1.0"}"#;
        let body = build_publish_body(metadata, b"fake crate tarball content");

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(h.storage.put_call_count(), 0);
    }

    // -- publish-handler input validators ------------------------------------
    //
    // `validate_cargo_name` / `validate_cargo_version` guard both the
    // download and publish paths. These three tests pin the publish-side
    // validation: each rejection case proves that storage is never touched
    // when the validator fires (fail closed before any side-effecting
    // action), and the happy-path regression catches anyone re-introducing
    // a wildcard bypass.

    /// A traversal-shaped name (`../../../etc/passwd`) is rejected at
    /// the validator and storage is never written to. The rejection
    /// grammar is already test-locked in `hort-formats::cargo`; this
    /// test pins the wiring at the HTTP boundary.
    #[tokio::test]
    async fn publish_rejects_traversal_in_name_returns_400() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"../../../etc/passwd","vers":"1.0.0"}"#;
        // Opaque bytes are fine here: the name grammar validator rejects
        // before anything opens the archive.
        let body = build_publish_body(metadata, b"fake crate tarball content");

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Audit invariant: validator short-circuits before the ingest
        // use case is awaited, so no storage write is ever attempted.
        assert_eq!(
            h.storage.put_call_count(),
            0,
            "validator must short-circuit before any storage.put"
        );
    }

    /// A version with embedded CRLF (`1.0\r\nInjected`) is rejected at
    /// the validator. Pins the response-header / log-injection class
    /// shut at the publish boundary symmetrically with the download
    /// path's existing coverage.
    #[tokio::test]
    async fn publish_rejects_crlf_in_version_returns_400() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        // Use a JSON-escaped CRLF — `serde_json::from_slice` decodes
        // `\r\n` to the actual control bytes, which is what the
        // validator must catch.
        let metadata = br#"{"name":"valid_crate","vers":"1.0\r\nInjected"}"#;
        // Opaque bytes are fine here: the version grammar validator
        // rejects before anything opens the archive.
        let body = build_publish_body(metadata, b"fake crate tarball content");

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            h.storage.put_call_count(),
            0,
            "validator must short-circuit before any storage.put"
        );
    }

    /// Happy-path regression — a valid `name`/`vers` pair flows through
    /// the validators unchanged and the publish completes with 200.
    #[tokio::test]
    async fn publish_valid_name_and_version_returns_200() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"valid_crate","vers":"1.0.0"}"#;
        let body = build_publish_body(metadata, &crate_for("valid_crate", "1.0.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn publish_body_exceeding_limit_is_rejected() {
        // Use a small publish limit so we can realistically exceed it in a test.
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router_with_publish_limit(h.ctx.clone(), 1024);

        // Construct a body that's larger than 1 KiB.
        let metadata = br#"{"name":"big","vers":"1.0.0"}"#;
        let crate_bytes = vec![0u8; 4096];
        let body = build_publish_body(metadata, &crate_bytes);

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        // axum returns 413 Payload Too Large when the layer rejects.
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    // -- route-parameter length cap -------------------------------------------

    /// A 1 KiB crate version in a download URL → 400 + stable JSON body
    /// naming the offending parameter.
    #[tokio::test]
    async fn download_rejects_oversized_version() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let huge = "9".repeat(1024);
        let res = router
            .oneshot(
                Request::get(format!(
                    "/cargo/cargo-test/api/v1/crates/serde/{huge}/download"
                ))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(res.into_body(), 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "route parameter too long");
        assert_eq!(json["parameter"], "version");
    }

    /// Boundary regression: exactly 512 bytes stays under the cap (no
    /// 400). Falls through to 404 because no artifact of that name
    /// exists. Pins the comparator as `>` not `>=`.
    #[tokio::test]
    async fn download_accepts_version_at_cap_boundary() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let at_cap = "9".repeat(hort_http_core::limits::MAX_ROUTE_PARAM_BYTES);
        let res = router
            .oneshot(
                Request::get(format!(
                    "/cargo/cargo-test/api/v1/crates/serde/{at_cap}/download"
                ))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        // 512 bytes — under the cap. Not 400.
        assert_ne!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Oversized `repo_key` on the publish path → 400 + `repo_key`
    /// parameter label. Covers the publish-handler extraction point.
    #[tokio::test]
    async fn publish_rejects_oversized_repo_key() {
        let h = harness();
        let router = router(h.ctx.clone());

        let huge = "a".repeat(600);
        let metadata = br#"{"name":"x","vers":"1.0.0"}"#;
        let body = build_publish_body(metadata, b"crate-bytes");
        let res = router
            .oneshot(
                Request::put(format!("/cargo/{huge}/api/v1/crates/new"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body_bytes = to_bytes(res.into_body(), 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["parameter"], "repo_key");
    }

    // -- sparse index ---------------------------------------------------------

    #[tokio::test]
    async fn sparse_index_returns_ndjson_with_correct_cksum() {
        use sha2::{Digest, Sha256};

        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        let content: &[u8] = b"serde-1.0.0 bytes";
        let expected_cksum = hex::encode(Sha256::digest(content));
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            content,
            QuarantineStatus::None,
        );
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/se/rd/serde")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let text = std::str::from_utf8(&body).unwrap();

        // One line of NDJSON.
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let entry: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(entry["name"].as_str().unwrap(), "serde");
        assert_eq!(entry["vers"].as_str().unwrap(), "1.0.0");
        assert_eq!(entry["cksum"].as_str().unwrap(), expected_cksum);
        assert!(!entry["yanked"].as_bool().unwrap());
    }

    /// Normalisation-drift regression. The index-emission drift recovery
    /// is UNCHANGED: a raw client name that doesn't match the current
    /// normalise is still recovered via the `name_as_published` fallback
    /// (`list_by_raw_name`), and the NDJSON `name` still carries the
    /// stored form. The DOWNLOAD handler resolves via the single SSOT path
    /// constructor, which lowercases the name — so the canonical projection
    /// row is stored at the lowercased path and a follow-up download via
    /// the canonical-cased URL hits it. (Storing the row at a mixed-case
    /// path and serving it via a mixed-case download URL was the retired
    /// raw-form "drift-resilience" hack — the wrong tool for a
    /// normalization change, which is a re-projection migration.)
    ///
    /// The test asserts:
    /// (a) `list_by_raw_name` recovers the row via `name_as_published`
    ///     fallback (the raw index request doesn't match the normalise),
    /// (b) NDJSON entry's `name` is the STORED `"Legacy-Crate"`,
    /// (c) a follow-up download via the canonical lowercased URL hits the
    ///     canonical projection row.
    #[tokio::test]
    async fn sparse_index_recovers_drift_era_artifact_and_canonical_download_hits() {
        use sha2::{Digest, Sha256};

        let h = harness();
        let repo = insert_repo(&h, "cargo-test");

        let content: &[u8] = b"drift crate bytes";
        let sha256 = hex::encode(Sha256::digest(content)).parse().unwrap();
        let mut artifact = sample_artifact(QuarantineStatus::None);
        artifact.repository_id = repo.id;
        // The NDJSON `name` field echoes the stored mixed-case name (the
        // index-emission drift case is unchanged). The PROJECTION row is
        // keyed on the canonical lowercased path — publish and the
        // read-side `parse_download_path` both store/lookup the
        // lowercased canonical path.
        artifact.name = "Legacy-Crate".into();
        artifact.name_as_published = "drift-crate".into();
        artifact.version = Some("0.1.0".into());
        artifact.path = "crates/legacy-crate/0.1.0/legacy-crate-0.1.0.crate".into();
        artifact.sha256_checksum = sha256;
        artifact.size_bytes = content.len() as i64;
        h.artifacts.insert(artifact.clone());
        h.storage
            .insert_content(artifact.sha256_checksum.clone(), content.to_vec());

        let router = router(h.ctx.clone());

        // (1) Index request with the raw client name — routes through the
        // four-char index variant (dr/if/drift-crate). `list_by_raw_name`
        // normalises to `"drift-crate"`, finds nothing, falls back to
        // `find_by_name_as_published("drift-crate")` and recovers the row.
        let res = router
            .clone()
            .oneshot(
                Request::get("/cargo/cargo-test/dr/if/drift-crate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        let entry: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        // (2) NDJSON `name` carries the STORED mixed-case name.
        assert_eq!(entry["name"].as_str().unwrap(), "Legacy-Crate");

        // (3) Follow-up download via the canonical (lowercased) URL hits
        // the canonical projection row — the SSOT constructor lowercases,
        // so `/Legacy-Crate/...` and `/legacy-crate/...` both resolve it.
        let dl = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/Legacy-Crate/0.1.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        let dl_body = to_bytes(dl.into_body(), 8192).await.unwrap();
        assert_eq!(&dl_body[..], content);
    }

    #[tokio::test]
    async fn sparse_index_single_char_route() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(&h, repo.id, "a", "0.1.0", b"x", QuarantineStatus::None);
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/1/a")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sparse_index_two_char_route() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(&h, repo.id, "ab", "0.1.0", b"x", QuarantineStatus::None);
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/2/ab")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sparse_index_three_char_route() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(&h, repo.id, "abc", "0.1.0", b"x", QuarantineStatus::None);
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/3/a/abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sparse_index_missing_crate_returns_404() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/se/rd/serde")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    /// Unknown-repo regression — pinned at the dispatcher layer, which
    /// resolves the repo BEFORE branching on `repo_type`. A regression
    /// that swallowed `NotFound` and routed to either branch
    /// unconditionally would surface as a 200/502 for a non-existent
    /// `repo_key` instead of the expected 404.
    #[tokio::test]
    async fn sparse_index_unknown_repo_returns_404() {
        let h = harness();
        // Deliberately do NOT insert the repo.
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/missing/se/rd/serde")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    // -- Proxy/Hosted dispatch regression -------------------------------------

    /// `RepositoryType::Hosted` MUST NOT route through the
    /// `index_cache` path. Pin the regression by seeding bogus bytes
    /// at the cache key shape — if the dispatcher ever accidentally
    /// routed Hosted reads through `fetch_with_cache`, the test would
    /// either return the bogus body or 502. Both fail the `OK` +
    /// actual-NDJSON assertion.
    #[tokio::test]
    async fn local_repo_uses_existing_local_index_path() {
        use sha2::{Digest, Sha256};

        let h = harness();
        let repo = insert_repo(&h, "cargo-test"); // sample_repository → Hosted
        let content: &[u8] = b"local-bytes";
        let expected_cksum = hex::encode(Sha256::digest(content));
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            content,
            QuarantineStatus::None,
        );

        // Seed the old cache key pattern with garbage. Hosted dispatch must
        // ignore it. The cargo per-crate index cache key is
        // `cargo_index_proj:` (renamed from `cargo_index:`).
        for mapping_id_seed in &["aaaaaaaa", "bbbbbbbb"] {
            let key = format!("cargo_index_proj:{mapping_id_seed}:se/rd/serde");
            h.ctx
                .ephemeral_evictable
                .put(
                    &key,
                    Bytes::from_static(b"poison"),
                    std::time::Duration::from_secs(60),
                )
                .await
                .unwrap();
        }

        let router = router(h.ctx.clone());
        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/se/rd/serde")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 8192).await.unwrap();
        let entry: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&body).unwrap().lines().next().unwrap())
                .unwrap();
        // The entry came from the local artifact, NOT from the poisoned
        // cache row.
        assert_eq!(entry["cksum"].as_str().unwrap(), expected_cksum);
    }

    // -- route precedence regression ------------------------------------------

    /// The PUT publish route `/api/v1/crates/new` must win over the dynamic
    /// 4-plus-char sparse-index route `/:aa/:bb/:crate_name` — axum's
    /// static-segment priority should route the publish request to the
    /// publish handler, not to an index handler that treats `api/v1/crates`
    /// as a crate name (and would then 400 because the body isn't NDJSON).
    #[tokio::test]
    async fn route_precedence_publish_beats_three_segment_index() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let metadata = br#"{"name":"precedence","vers":"1.0.0"}"#;
        let body = build_publish_body(metadata, &crate_for("precedence", "1.0.0"));

        let res = router
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        // If the request had mis-matched to the index handler (GET-only), we'd
        // get 405. If it matched the download handler (6 segments), we'd get
        // 404 or 405. Publish returns 200 on happy path.
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// A GET to the literal 3-segment path `api/v1/crates` lands on the
    /// sparse-index 4-plus handler (`:aa=api, :bb=v1, :crate_name=crates`)
    /// and returns 404 when no `crates` crate exists — it must NOT match the
    /// publish route and must NOT 500 or succeed with 200.
    #[tokio::test]
    async fn route_precedence_api_v1_crates_without_new_returns_404() {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let router = router(h.ctx.clone());

        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    /// The download route `/api/v1/crates/{name}/{version}/download` must
    /// win over any dynamic 4-plus match — prove by issuing a GET with a
    /// crate name that happens to be `api` (or similarly collides in the
    /// generic 3-segment pattern) and verifying the download handler is hit.
    #[tokio::test]
    async fn route_precedence_download_path_is_not_mis_routed() {
        let h = harness();
        let repo = insert_repo(&h, "cargo-test");
        insert_crate_artifact(
            &h,
            repo.id,
            "serde",
            "1.0.0",
            b"content",
            QuarantineStatus::None,
        );
        let router = router(h.ctx.clone());

        // Exercises /api/v1/crates/:name/:version/download with 5 path
        // segments after the repo_key. No dynamic 3-segment route could
        // match this, but the test guards against future route additions
        // regressing priority.
        let res = router
            .oneshot(
                Request::get("/cargo/cargo-test/api/v1/crates/serde/1.0.0/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // -- authz tests ---------------------------------------------------------
    //
    // Two handler tests (allow + deny). Helpers mirror pypi's `authz`
    // submodule; since `resolve_actor_user_id` + `emit_authz_metric` live
    // in `handlers::pypi`, the pure-helper unit test lives there too.
    // These tests verify cargo's specific handler signature wires the
    // principal through correctly.

    mod authz {
        use super::*;

        use chrono::Utc;
        use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshot};
        use metrics_util::{CompositeKey, MetricKind};

        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
        use hort_app::use_cases::test_support::{MockIdentityProvider, MockUserRepository};
        use hort_domain::entities::caller::CallerPrincipal;
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
        use hort_domain::ports::identity_provider::IdentityProvider;
        use hort_domain::ports::user_repository::UserRepository;

        use hort_http_core::context::AuthContext;
        use hort_http_core::test_support::with_auth;

        type MetricEntry = (
            CompositeKey,
            Option<metrics::Unit>,
            Option<metrics::SharedString>,
            DebugValue,
        );

        // Wraps the evaluator in `Arc<ArcSwap<_>>`, matching the
        // pypi/npm helpers. Tests hold a static snapshot reachable via
        // `.load()`; the refresh path is exercised in
        // `hort-server::cli::serve::rbac_refresh`.
        /// Evaluator where the `developer` claim grants global `Write`
        /// (flat `GrantSubject::Claims` grant set per ADR 0012).
        fn developer_write_evaluator() -> Arc<arc_swap::ArcSwap<RbacEvaluator>> {
            let grant = PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["developer".into()]),
                repository_id: None,
                permission: Permission::Write,
                created_at: Utc::now(),
                managed_by: ManagedBy::Local,
                managed_by_digest: None,
            };
            Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
                grant,
            ])))
        }

        /// Build a principal whose resolved claim set is `claims`.
        /// The `developer` claim matches the [`developer_write_evaluator`]
        /// grant.
        fn principal_with_claims(claims: &[&str]) -> CallerPrincipal {
            CallerPrincipal {
                user_id: Uuid::from_u128(0xBEEF),
                external_id: "kc:bob".into(),
                username: "bob".into(),
                email: "bob@example.com".into(),
                claims: claims.iter().map(|s| (*s).to_string()).collect(),
                token_kind: None,
                issued_at: Utc::now(),
                token_cap: None,
            }
        }

        fn enabled_harness() -> TestHarness {
            let h = harness();
            let idp = Arc::new(MockIdentityProvider::new());
            let users = Arc::new(MockUserRepository::new());
            let authenticate = Arc::new(AuthenticateUseCase::new(
                idp as Arc<dyn IdentityProvider>,
                users as Arc<dyn UserRepository>,
                Vec::new(),
            ));
            let rbac = developer_write_evaluator();
            let ctx = with_auth(
                &h.ctx,
                AuthContext::Enabled {
                    authenticate,
                    rbac,
                    // Cargo tests don't exercise the WWW-Authenticate
                    // selector.
                    issuer_url: None,
                },
            );
            TestHarness {
                ctx,
                artifacts: h.artifacts,
                repositories: h.repositories,
                storage: h.storage,
                curation_rules: h.curation_rules,
                artifact_metadata: h.artifact_metadata,
                events: h.events,
                policy_projections: h.policy_projections,
            }
        }

        fn capture<T, F: FnOnce() -> T>(f: F) -> (Snapshot, T) {
            let recorder = DebuggingRecorder::new();
            let snap = recorder.snapshotter();
            let out = metrics::with_local_recorder(&recorder, f);
            (snap.snapshot(), out)
        }

        fn find_counter<'a>(
            entries: &'a [MetricEntry],
            name: &str,
            expected: &[(&str, &str)],
        ) -> Option<&'a DebugValue> {
            entries.iter().find_map(|(ck, _, _, dv)| {
                if ck.kind() != MetricKind::Counter || ck.key().name() != name {
                    return None;
                }
                let ok = expected
                    .iter()
                    .all(|(k, v)| ck.key().labels().any(|l| l.key() == *k && l.value() == *v));
                ok.then_some(dv)
            })
        }

        async fn put_publish_with_principal(
            ctx: Arc<AppContext>,
            principal: Option<CallerPrincipal>,
        ) -> (StatusCode, Vec<u8>) {
            let router = router(ctx);
            let metadata = br#"{"name":"authz","vers":"1.0.0"}"#;
            let body_bytes = build_publish_body(metadata, &crate_for("authz", "1.0.0"));
            let mut req = Request::put("/cargo/cargo-test/api/v1/crates/new")
                .body(Body::from(body_bytes))
                .unwrap();
            // Wrap in `AuthenticatedPrincipal` via the test-support
            // helper.
            if let Some(p) = principal {
                hort_http_core::middleware::auth::test_support::inject_principal(&mut req, p);
            }
            let res = router.oneshot(req).await.unwrap();
            let status = res.status();
            let body = to_bytes(res.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        }

        #[test]
        fn publish_authorized_principal_proceeds_to_success_path() {
            let (snap, (status, _)) = capture(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let h = enabled_harness();
                        insert_repo(&h, "cargo-test");
                        put_publish_with_principal(
                            h.ctx.clone(),
                            Some(principal_with_claims(&["developer"])),
                        )
                        .await
                    })
            });
            assert_eq!(status, StatusCode::OK);
            let entries = snap.into_vec();
            let v = find_counter(
                &entries,
                "hort_authz_decisions_total",
                &[("result", "allow"), ("permission", "write")],
            )
            .expect("allow counter absent");
            assert!(matches!(v, DebugValue::Counter(n) if *n == 1));
        }

        #[test]
        fn publish_denied_principal_returns_403() {
            let (snap, (status, body)) = capture(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let h = enabled_harness();
                        insert_repo(&h, "cargo-test");
                        put_publish_with_principal(h.ctx.clone(), Some(principal_with_claims(&[])))
                            .await
                    })
            });
            assert_eq!(status, StatusCode::FORBIDDEN);
            let body_str = String::from_utf8(body).unwrap();
            assert!(
                body_str.contains(r#""error":"insufficient permissions""#),
                "unexpected body: {body_str}"
            );
            let entries = snap.into_vec();
            let v = find_counter(
                &entries,
                "hort_authz_decisions_total",
                &[("result", "deny"), ("permission", "write")],
            )
            .expect("deny counter absent");
            assert!(matches!(v, DebugValue::Counter(n) if *n == 1));
        }
    }

    // -- Read-side anti-enumeration (ADR 0008) --------------------------------
    //
    // Mirrors the OCI canary regression test
    // (`anonymous_get_on_private_repo_returns_404_name_unknown` in
    // `crates/hort-http-oci/src/blobs.rs::tests`). Proves that anonymous
    // read paths on a private repo collapse to `404` indistinguishably
    // from a missing-repo response.
    //
    // Two scenarios per route family:
    // 1. Missing repo + anonymous → 404 (baseline, already worked).
    // 2. Private repo + anonymous → 404 (the regression — cargo's
    //    `find_by_key` formerly admitted every read with no visibility
    //    check, so this used to return 200 + index body / config JSON).
    //
    // The sparse-index path is the most attractive enumeration target
    // (lists every version of a crate plus its sha256 cksum), so it's
    // the one we lock down as the canonical regression. `config.json`
    // and `download` are exercised in their own assertions to prove the
    // visibility check was wired on every read site, not just one.

    mod anti_enumeration {
        use std::sync::Arc;

        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
        use hort_domain::entities::artifact::QuarantineStatus;
        use hort_http_core::test_support::with_repository_access;

        use super::*;

        /// Flip the harness's `RepositoryAccessUseCase` from the
        /// default `Disabled` (admit-everything dev mode) to `Enabled`
        /// with an empty RBAC evaluator. Anonymous + private repo now
        /// collapses to `NotFound` — the realistic deployment scenario
        /// the regression test exists to lock in.
        fn enabled_rbac_harness() -> TestHarness {
            let h = harness();
            // Construct the access use case from the harness's MockPorts
            // handle (`h.repositories`), which is the same `Arc` wired into
            // the ctx.
            let access = Arc::new(RepositoryAccessUseCase::new(
                h.repositories.clone(),
                RbacAccess::Enabled(Arc::new(arc_swap::ArcSwap::from_pointee(
                    RbacEvaluator::new(Vec::new()),
                ))),
                true,
            ));
            let ctx = with_repository_access(&h.ctx, access);
            TestHarness {
                ctx,
                artifacts: h.artifacts,
                repositories: h.repositories,
                storage: h.storage,
                curation_rules: h.curation_rules,
                artifact_metadata: h.artifact_metadata,
                events: h.events,
                policy_projections: h.policy_projections,
            }
        }

        fn insert_private_repo(h: &TestHarness, key: &str) -> Repository {
            let mut repo = sample_repository();
            repo.key = key.to_string();
            repo.format = RepositoryFormat::Cargo;
            repo.is_public = false;
            h.repositories.insert(repo.clone());
            repo
        }

        /// Compare two `(StatusCode, Vec<u8>)` 404 responses for
        /// anti-enumeration equivalence: status MUST match and the
        /// JSON envelope shape (`{"error":"not found: Repository
        /// <id>"}`) MUST be identical except for the id token. Both
        /// are the canonical `not found: Repository <id>` envelope,
        /// differing only in the id token — format equality is what
        /// an operator-side enumeration probe would observe.
        fn assert_anti_enumeration_envelope(
            private: &(StatusCode, Vec<u8>),
            missing: &(StatusCode, Vec<u8>),
        ) {
            assert_eq!(
                private.0, missing.0,
                "anti-enumeration: status codes must match"
            );
            assert_eq!(private.0, StatusCode::NOT_FOUND);

            let private_json: serde_json::Value =
                serde_json::from_slice(&private.1).expect("private body must be JSON");
            let missing_json: serde_json::Value =
                serde_json::from_slice(&missing.1).expect("missing body must be JSON");

            // Same set of keys (envelope shape).
            let private_keys: Vec<&str> = private_json
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let missing_keys: Vec<&str> = missing_json
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                private_keys, missing_keys,
                "anti-enumeration: envelope keys must match"
            );

            // Both messages must be the canonical Repository NotFound
            // string, differing only in the id token. An attacker
            // observing either body learns nothing beyond "no such
            // repository (or invisible)".
            let private_msg = private_json["error"].as_str().expect("error key");
            let missing_msg = missing_json["error"].as_str().expect("error key");
            assert!(
                private_msg.starts_with("not found: Repository "),
                "private envelope shape: {private_msg}"
            );
            assert!(
                missing_msg.starts_with("not found: Repository "),
                "missing envelope shape: {missing_msg}"
            );
        }

        /// Anti-enumeration regression: anonymous GET on a sparse-index
        /// path of a **private** repo MUST return the same 404 envelope
        /// as the missing-repo case. The cargo handler previously reached
        /// `ctx.repositories.find_by_key` directly with no visibility
        /// check, so anonymous callers could enumerate every crate (and
        /// its sha256 cksum) in any private repo whose key they could
        /// guess.
        #[tokio::test]
        async fn anonymous_get_sparse_index_on_private_repo_returns_404() {
            let h = enabled_rbac_harness();
            let repo = insert_private_repo(&h, "private-cargo");
            // Seed an artifact so the missing-vs-private collapse can't
            // be explained by "no rows match the lookup" — the row
            // exists, only the visibility check rejects it.
            insert_crate_artifact(
                &h,
                repo.id,
                "secret-crate",
                "1.0.0",
                b"secret bytes",
                QuarantineStatus::None,
            );
            let router = router(h.ctx.clone());

            let private_resp = router
                .clone()
                .oneshot(
                    Request::get("/cargo/private-cargo/se/cr/secret-crate")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                private_resp.status(),
                StatusCode::NOT_FOUND,
                "anonymous read on private cargo repo MUST be 404 (anti-enumeration)"
            );
            let private_status = private_resp.status();
            let private_body = to_bytes(private_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            let missing_resp = router
                .oneshot(
                    Request::get("/cargo/ghost-cargo/se/cr/secret-crate")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let missing_status = missing_resp.status();
            let missing_body = to_bytes(missing_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            assert_anti_enumeration_envelope(
                &(private_status, private_body),
                &(missing_status, missing_body),
            );
        }

        /// `config.json` on a private repo now returns **200 + auth-required: true**
        /// (ADR 0035 — cargo RFC 3231 bootstrap).
        ///
        /// The previous behavior was to return 404 (anti-enumeration), but cargo
        /// does not retry `config.json` with a token after a 404, which made gated
        /// proxy repos unreachable by `cargo build`.  The anti-enumeration give-up
        /// is bounded: only repo existence + auth shape is revealed; index/download
        /// remain fully gated.  A genuinely missing repo still returns 404.
        #[tokio::test]
        async fn config_json_private_repo_returns_200_with_auth_required() {
            let h = enabled_rbac_harness();
            insert_private_repo(&h, "private-cargo");
            let router = router(h.ctx.clone());

            // Private repo → 200 + auth-required: true (bootstrap-readable)
            let private_resp = router
                .clone()
                .oneshot(
                    Request::get("/cargo/private-cargo/config.json")
                        .header("host", "registry.example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                private_resp.status(),
                StatusCode::OK,
                "private repo config.json must be 200 (bootstrap-readable, ADR 0035)"
            );
            let body = to_bytes(private_resp.into_body(), 4 * 1024).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                json["auth-required"].as_bool(),
                Some(true),
                "private repo must advertise auth-required: true"
            );

            // Missing repo → 404 (genuinely absent, not a visibility collapse)
            let missing_resp = router
                .oneshot(
                    Request::get("/cargo/ghost-cargo/config.json")
                        .header("host", "registry.example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                missing_resp.status(),
                StatusCode::NOT_FOUND,
                "genuinely missing repo must still return 404"
            );
        }

        /// Same invariant, on the `download` route. The leak shape
        /// here would be "the crate doesn't exist in this repo" vs
        /// "this repo doesn't exist" — both must be the same envelope.
        #[tokio::test]
        async fn anonymous_get_download_on_private_repo_returns_404() {
            let h = enabled_rbac_harness();
            let repo = insert_private_repo(&h, "private-cargo");
            insert_crate_artifact(
                &h,
                repo.id,
                "secret-crate",
                "1.0.0",
                b"secret bytes",
                QuarantineStatus::None,
            );
            let router = router(h.ctx.clone());

            let private_resp = router
                .clone()
                .oneshot(
                    Request::get("/cargo/private-cargo/api/v1/crates/secret-crate/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                private_resp.status(),
                StatusCode::NOT_FOUND,
                "anonymous download on private cargo repo MUST be 404"
            );
            let private_status = private_resp.status();
            let private_body = to_bytes(private_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            let missing_resp = router
                .oneshot(
                    Request::get("/cargo/ghost-cargo/api/v1/crates/secret-crate/1.0.0/download")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let missing_status = missing_resp.status();
            let missing_body = to_bytes(missing_resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();

            assert_anti_enumeration_envelope(
                &(private_status, private_body),
                &(missing_status, missing_body),
            );
        }

        /// Positive counterpart to the anonymous-private-repo 404 tests: an
        /// authenticated reader holding a Read grant MUST be able to read a
        /// private repo's sparse index. This pins the GET-path principal-
        /// threading fix.
        ///
        /// The GET read handlers route through `extract_optional_principal`,
        /// which writes the `Option<AuthenticatedPrincipal>` extension slot —
        /// exactly what `inject_optional_principal_some` reproduces here. The
        /// handlers previously extracted `Option<Extension<AuthenticatedPrincipal>>`
        /// (the *bare* slot only `require_principal` populates on writes), so on
        /// GET the principal was silently dropped and every authenticated read
        /// fell back to anonymous: a private-repo read 404'd even for a caller
        /// explicitly granted Read. Injecting via `inject_optional_principal_some`
        /// (NOT `inject_principal`) is load-bearing — it reproduces the GET
        /// shape the bare-slot extractor cannot see.
        #[tokio::test]
        async fn authenticated_reader_get_sparse_index_on_private_repo_succeeds() {
            use chrono::Utc;
            use hort_domain::entities::caller::CallerPrincipal;
            use hort_domain::entities::managed_by::ManagedBy;
            use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};

            // RBAC enabled with a global Read grant for the `developer` claim.
            let base = harness();
            let read_grant = PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["developer".into()]),
                repository_id: None,
                permission: Permission::Read,
                created_at: Utc::now(),
                managed_by: ManagedBy::Local,
                managed_by_digest: None,
            };
            let access = Arc::new(RepositoryAccessUseCase::new(
                base.repositories.clone(),
                RbacAccess::Enabled(Arc::new(arc_swap::ArcSwap::from_pointee(
                    RbacEvaluator::new(vec![read_grant]),
                ))),
                true,
            ));
            let h = TestHarness {
                ctx: with_repository_access(&base.ctx, access),
                artifacts: base.artifacts,
                repositories: base.repositories,
                storage: base.storage,
                curation_rules: base.curation_rules,
                artifact_metadata: base.artifact_metadata,
                events: base.events,
                policy_projections: base.policy_projections,
            };

            let repo = insert_private_repo(&h, "private-cargo");
            insert_crate_artifact(
                &h,
                repo.id,
                "secret-crate",
                "1.0.0",
                b"secret bytes",
                QuarantineStatus::None,
            );

            let principal = CallerPrincipal {
                user_id: Uuid::from_u128(0xCAFE),
                external_id: "kc:carol".into(),
                username: "carol".into(),
                email: "carol@example.com".into(),
                claims: vec!["developer".into()],
                token_kind: None,
                issued_at: Utc::now(),
                token_cap: None,
            };

            let mut req = Request::get("/cargo/private-cargo/se/cr/secret-crate")
                .header("host", "registry.example.com")
                .body(Body::empty())
                .unwrap();
            hort_http_core::middleware::auth::test_support::inject_optional_principal_some(
                &mut req, principal,
            );

            let resp = router(h.ctx.clone()).oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "authenticated reader holding a Read grant MUST read a private repo's \
                 sparse index — the GET-path principal must be threaded, not dropped"
            );
        }
    }

    // -- cargo publish frame boundaries --------------------------------------

    async fn assert_publish_metadata_size_accepted(metadata_len: usize) {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let empty = br#"{"name":"mycrate","vers":"0.1.0","readme":""}"#;
        let readme = "a".repeat(metadata_len - empty.len());
        let metadata = format!(r#"{{"name":"mycrate","vers":"0.1.0","readme":"{readme}"}}"#);
        assert_eq!(metadata.len(), metadata_len);
        let body = build_publish_body(metadata.as_bytes(), &crate_for("mycrate", "0.1.0"));

        let response = router(h.ctx.clone())
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn publish_accepts_metadata_at_serde_saphyr_readme_size() {
        // serde-saphyr 2.2.0 has a 78,445-byte JSON-encoded README.
        assert_publish_metadata_size_accepted(78_445).await;
    }

    #[tokio::test]
    async fn publish_accepts_metadata_at_cargo_make_readme_size() {
        // cargo-make 0.37.24 has a 169,436-byte JSON-encoded README.
        assert_publish_metadata_size_accepted(169_436).await;
    }

    #[tokio::test]
    async fn publish_refuses_metadata_just_over_default_parse_limit() {
        let limit = CARGO_PUBLISH_METADATA_LIMIT;
        let metadata = format!(
            "{{\"name\":\"mycrate\",\"vers\":\"0.1.0\",\"readme\":\"{}\"}}",
            "a".repeat(limit + 1 - br#"{"name":"mycrate","vers":"0.1.0","readme":""}"#.len())
        );
        assert_eq!(metadata.len(), limit + 1);
        let h = harness();
        insert_repo(&h, "cargo-test");
        let response = router(h.ctx.clone())
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(build_publish_body(metadata.as_bytes(), b"")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            envelope,
            serde_json::json!({"errors": [{"detail": format!(
                "publish metadata JSON segment exceeds the {limit} byte limit (for example, a large README can cause this)"
            )}]})
        );
    }

    async fn assert_publish_validation(body: Vec<u8>, expected_message: &str) {
        let h = harness();
        insert_repo(&h, "cargo-test");
        let response = router(h.ctx.clone())
            .oneshot(
                Request::put("/cargo/cargo-test/api/v1/crates/new")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            envelope,
            serde_json::json!({"error": format!("validation: {expected_message}")})
        );
    }

    #[tokio::test]
    async fn publish_frame_refusals_keep_exact_validation_messages() {
        assert_publish_validation(
            Vec::new(),
            "publish body truncated: missing metadata length prefix",
        )
        .await;
        assert_publish_validation(
            build_publish_body(b"nope", b""),
            "invalid publish metadata JSON: expected ident at line 1 column 2",
        )
        .await;
        assert_publish_validation(
            build_publish_body(br#"{"vers":"1.0.0"}"#, b""),
            "invalid publish metadata JSON: missing field `name` at line 1 column 16",
        )
        .await;
        // The checked split rejects an impossible declaration without panicking.
        assert_publish_validation(
            u32::MAX.to_le_bytes().to_vec(),
            "publish body truncated: metadata shorter than declared",
        )
        .await;
        let metadata = br#"{}"#;
        let mut missing_crate_prefix = Vec::new();
        missing_crate_prefix.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
        missing_crate_prefix.extend_from_slice(metadata);
        assert_publish_validation(
            missing_crate_prefix,
            "publish body truncated: missing crate length prefix",
        )
        .await;
        let mut short_crate = build_publish_body(metadata, b"");
        let crate_length_offset = short_crate.len() - 4;
        short_crate[crate_length_offset] = 1;
        assert_publish_validation(
            short_crate,
            "publish body truncated: crate shorter than declared",
        )
        .await;
    }
}
