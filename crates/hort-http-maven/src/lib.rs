//! Maven / Gradle repository protocol handlers (hosted path).
//!
//! Routes (mounted under `/maven`; the server nests this tree):
//! - `GET  /{repo_key}/*artifact_path` — file / sidecar / metadata download
//! - `HEAD /{repo_key}/*artifact_path` — same, headers only
//! - `PUT  /{repo_key}/*artifact_path` — file / sidecar / metadata deploy
//!
//! A single wildcard-tail route (like OCI's `/v2/*`) captures the whole
//! Maven coordinate path; the handler parses it via
//! [`MavenFormatHandler::parse_download_path`] and dispatches on the
//! path-shape marker (`file` / `metadata_a` / `metadata_v`).
//!
//! ## Scope (Item 6 — HOSTED only)
//!
//! - **PUT** content files → [`IngestUseCase::ingest_direct`] (group
//!   membership forms automatically via the post-commit
//!   `classify_group_member` hook — the handler never calls it). Client
//!   `maven-metadata.xml` and checksum-sidecar PUTs are accepted and
//!   **discarded** (the server regenerates metadata on GET; Item 7
//!   generates sidecars on GET).
//! - **GET/HEAD** content files → exact-path lookup + quarantine gate +
//!   CAS stream. `maven-metadata.xml` → server-generated via the
//!   Source → Filter → Builder pipeline ([`serve`]). A checksum-sidecar GET
//!   is generated on demand over the same resolved target ([`sidecar`]).
//!
//! On-demand sidecar generation (Item 7) and unresolved-SNAPSHOT
//! resolution + V-level metadata (Item 8) are wired. Pull-through (Item 9)
//! is a later backlog item; its hook points carry `// Item N:` markers.
//!
//! ## Auth
//!
//! Reads are anonymous-by-default — the use-case visibility filter
//! (`find_visible_by_path` / `list_by_raw_name_visible`) is the ONLY read
//! authz gate; a Read denial collapses to 404 (anti-enumeration). Writes
//! go through the global `require_principal` middleware (PUT is a non-safe
//! method) + the `resolve_actor_user_id` Write authz gate.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::handler::Handler;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};

use hort_app::use_cases::repository_access::AccessLevel;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::{Repository, RepositoryFormat, RepositoryType};
use hort_domain::events::ApiActor;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::upstream_proxy::UpstreamProxyByFormat;
use hort_domain::serving::ServedFormatsByProtocol;
use hort_domain::types::ArtifactCoords;
use hort_formats::maven::coords::{self, MAVEN_KIND_METADATA_A, MAVEN_KIND_METADATA_V};
use hort_formats::maven::MavenFormatHandler;
use hort_http_core::serving::ServingProtocol;

use hort_http_core::authz::write::{reject_write_to_virtual, resolve_actor_user_id};
use hort_http_core::body::{stream_blob, DEFAULT_STREAM_CAPACITY};
use hort_http_core::context::AppContext;
use hort_http_core::error::ApiError;
use hort_http_core::limits::{
    publish_disabled_response, refuse_publishes_when_disabled, BoundedPath,
    DEFAULT_PUBLISH_BODY_LIMIT,
};
use hort_http_core::middleware::auth::AuthenticatedPrincipal;

pub(crate) mod serve;
pub(crate) mod sidecar;

// Upstream pull-through orchestrator (Item 9, design §8, ADR 0033). Wired to
// the read path in `serve_file`: a Proxy-repo cache miss on an artifact FILE
// routes here for the `.sha512`→`.sha256`→`.sha1` verified pull. Declared
// here so the module + its tests are reachable under
// `cargo test -p hort-http-maven`.
pub(crate) mod upstream_pull;

use serve::MetadataLevel;

/// The one format this crate's read path serves — the key into
/// `AppContext.upstream_proxy` ([`hort_domain::ports::upstream_proxy::UpstreamProxyByFormat`]).
///
/// Every on-miss upstream fetch from this crate goes through the proxy
/// instance registered under this key, which is what puts the correct
/// `format` label on `hort_upstream_fetch_total`,
/// `hort_upstream_fetch_duration_seconds` and — security-relevant —
/// `hort_upstream_insecure_total`.
///
/// [`maven_routes_with_publish_limit`] asserts this key is wired while the
/// routes are built: this crate is the party that looks it up, so it is
/// the party that states it must be present.
pub(crate) const UPSTREAM_PROXY_FORMAT: RepositoryFormat = RepositoryFormat::Maven;

/// This crate's serving protocol: every repository its routes resolve is
/// scoped by the formats it serves ([`AppContext::served_by`]), so a key
/// naming a repository of another protocol answers as a missing key.
///
/// Public for the composition root, which reads the protocol and
/// [`ServingProtocol::SERVES_VIRTUAL`] from it to derive the formats gitops
/// apply admits a `type: virtual` repository for — the same constant
/// expressions the routes read, so the two cannot be stated apart.
pub struct MavenProtocol;

impl ServingProtocol for MavenProtocol {
    const FORMAT: RepositoryFormat = UPSTREAM_PROXY_FORMAT;
    /// `serve_file`'s `RepositoryType::Virtual` branch resolves the
    /// authoritative member for the whole request (A-level metadata merge,
    /// V-level snapshot walk and file download, ADR 0031).
    const SERVES_VIRTUAL: bool = true;
}

/// The served-format set this crate's routes resolve repositories through.
pub(crate) fn served(ctx: &AppContext) -> &hort_domain::serving::ServedFormats {
    ctx.served_by::<MavenProtocol>()
}

/// Build the Maven route tree with the default publish body limit
/// (GET / HEAD / PUT on a wildcard tail).
///
/// PUT carries the shared publish body limit
/// ([`DEFAULT_PUBLISH_BODY_LIMIT`] — 300 MiB) so a large `.jar` is not
/// rejected by axum's default 2 MiB ceiling. Operators can override it
/// via `HORT_PUBLISH_BODY_MAX_SIZE`; the override is threaded through
/// `AppContext` and reaches this builder as
/// [`maven_routes_with_publish_limit`] in `http.rs::build_router`. The
/// server mounts this tree under `/maven`.
///
/// Delegates to [`maven_routes_with_publish_limit`], so the router it
/// returns has passed the same upstream-proxy assertion.
pub fn maven_routes(
    upstream_proxy: &UpstreamProxyByFormat,
    served_formats: &ServedFormatsByProtocol,
) -> Router<Arc<AppContext>> {
    maven_routes_with_publish_limit(upstream_proxy, served_formats, DEFAULT_PUBLISH_BODY_LIMIT)
}

/// Build the Maven route tree with a custom publish body limit (in bytes).
///
/// `http.rs::build_router` calls this with the effective limit
/// (`HORT_PUBLISH_BODY_MAX_SIZE` or the default). Tests also use it
/// directly to exercise the body-limit reject path without sending
/// hundreds of megabytes.
///
/// A **size** is carried by `DefaultBodyLimit` alone: [`upload`]
/// consumes the body through the buffering `Bytes` extractor, which
/// consults the `DefaultBodyLimit` marker, so there is no streaming
/// consumer that would need the value handed to it a second time as an
/// `Extension` (contrast npm, whose publish decoder reads a raw
/// `Body`).
///
/// **Zero** is the refuse-all-publishes kill switch rather than a
/// ceiling, and it is answered by
/// `hort_http_core::limits::refuse_publishes_when_disabled` — `503`,
/// before the PUT reaches the handler — not by the body limit. Leaving
/// it to `DefaultBodyLimit::max(0)` admitted a zero-byte `.jar`,
/// because this PUT has no envelope that could fail on empty input:
/// the switch was on and an empty artifact was ingested.
///
/// `upstream_proxy` is the registry the mounted routes read through
/// `AppContext.upstream_proxy` — the composition root passes the
/// context's own. The builder asserts it holds an instance for Maven
/// before building anything, so a composition that mounts these routes
/// without wiring Maven's proxy fails at boot, naming the format, instead
/// of panicking on the first proxied request.
///
/// # Panics
///
/// When `upstream_proxy` has no instance for Maven, or
/// `served_formats` has no set for it.
///
/// `served_formats` is the map the mounted routes resolve every
/// repository through (`AppContext.served_formats`, via
/// [`AppContext::served_by`] with this crate's protocol) — the composition root
/// passes the context's own, and the builder asserts it holds Maven's
/// set for the same reason it asserts the proxy.
pub fn maven_routes_with_publish_limit(
    upstream_proxy: &UpstreamProxyByFormat,
    served_formats: &ServedFormatsByProtocol,
    limit: usize,
) -> Router<Arc<AppContext>> {
    upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);
    served_formats.assert_wired(&UPSTREAM_PROXY_FORMAT);
    let routes = Router::new().route(
        "/{repo_key}/{*artifact_path}",
        get(download)
            .head(download)
            .put(upload.layer(DefaultBodyLimit::max(limit))),
    );
    refuse_publishes_when_disabled(routes, limit, publish_disabled_response)
}

/// Resolve the repo for a Maven request, scoped by the formats the Maven
/// protocol serves ([`served`]). Returns the same `NotFound` 404 envelope
/// for a wrong-format repo as for a missing/invisible one — a Maven
/// client hitting a non-Maven repo key sees "not here", never a format
/// oracle.
///
/// `actor` is threaded so a Read denial on a private repo collapses to the
/// same 404 (anti-enumeration).
async fn resolve_maven_repo(
    ctx: &Arc<AppContext>,
    repo_key: &str,
    actor: Option<&CallerPrincipal>,
) -> Result<Repository, ApiError> {
    Ok(ctx
        .repository_access_use_case
        .resolve(served(ctx), repo_key, actor, AccessLevel::Read)
        .await?)
}

// ---------------------------------------------------------------------------
// GET / HEAD /{repo_key}/*artifact_path
// ---------------------------------------------------------------------------

async fn download(
    State(ctx): State<Arc<AppContext>>,
    method: axum::http::Method,
    BoundedPath((repo_key, artifact_path)): BoundedPath<(String, String)>,
    // GET/HEAD route through `extract_optional_principal`'s
    // `Option<AuthenticatedPrincipal>` slot (anonymous is allowed); the
    // outer `Option` tolerates the no-auth-layer case (unit tests that
    // inject neither slot) → anonymous.
    principal: Option<Extension<Option<AuthenticatedPrincipal>>>,
) -> Result<Response, ApiError> {
    // The resolver probes this optional convention file before deploying.
    // Answer before repo resolution so its absence reveals no repo visibility.
    if artifact_path == ".meta/prefixes.txt" {
        return Err(hort_domain::error::DomainError::NotFound {
            entity: "Artifact",
            id: artifact_path,
        }
        .into());
    }

    let actor = principal
        .as_deref()
        .and_then(|opt| opt.as_ref())
        .map(AuthenticatedPrincipal::as_caller);

    // Parse + per-format grammar validation BEFORE any lookup. A grammar
    // violation maps to 400 `maven.coordinate:` (design §17), never echoing
    // bytes; the parser already runs `validate_maven_coordinate` internally.
    let coords = MavenFormatHandler.parse_download_path(&artifact_path)?;

    // Resolve + format-gate the repo (404 on missing/invisible/wrong-format).
    let repo = resolve_maven_repo(&ctx, &repo_key, actor).await?;

    let is_head = method == axum::http::Method::HEAD;

    // A metadata path can itself carry a sidecar extension
    // (`maven-metadata.xml.sha1`, both A-level and V-level). The metadata
    // marker is set whether or not the trailing `.{ext}` is present (the
    // parser strips it to detect `maven-metadata.xml`), so detect the
    // sidecar here and digest the SERVER-GENERATED XML bytes rather than
    // serving the document.
    let metadata_sidecar_algo = metadata_sidecar_algorithm(&artifact_path);

    match coords::path_kind(&coords) {
        Some(MAVEN_KIND_METADATA_A) => {
            serve_metadata_maybe_sidecar(
                &ctx,
                &repo,
                &coords.name,
                MetadataLevel::Artifact,
                None,
                metadata_sidecar_algo,
                is_head,
                actor,
            )
            .await
        }
        Some(MAVEN_KIND_METADATA_V) => {
            serve_metadata_maybe_sidecar(
                &ctx,
                &repo,
                &coords.name,
                MetadataLevel::Snapshot,
                coords.version.as_deref(),
                metadata_sidecar_algo,
                is_head,
                actor,
            )
            .await
        }
        // file shape (the default marker) — a real file or its sidecar.
        _ => serve_file(&ctx, &repo, &coords, &artifact_path, is_head, actor).await,
    }
}

/// If the request tail's last segment is `maven-metadata.xml.{ext}`
/// (a metadata-checksum sidecar), return the sidecar algorithm token;
/// otherwise `None` (a plain `maven-metadata.xml` GET).
fn metadata_sidecar_algorithm(artifact_path: &str) -> Option<&str> {
    let last = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    let (base, ext) = coords::strip_sidecar_ext(last);
    if base == coords::MAVEN_METADATA_FILENAME {
        ext
    } else {
        None
    }
}

/// Serve a `maven-metadata.xml` GET, or — when `sidecar_algo` is `Some` —
/// the on-demand checksum sidecar over the SAME generated bytes (design
/// §6). The metadata bytes are built once via [`serve::build_metadata_bytes`]
/// (which enforces the same anti-enumeration + unknown-artifact 404 as the
/// plain GET); the sidecar branch then digests those exact bytes.
#[allow(clippy::too_many_arguments)]
async fn serve_metadata_maybe_sidecar(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    level: MetadataLevel,
    version: Option<&str>,
    sidecar_algo: Option<&str>,
    is_head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    match sidecar_algo {
        Some(algo) => {
            let xml = serve::build_metadata_bytes(ctx, repo, name, level, version, actor).await?;
            sidecar::serve_metadata_sidecar(&xml, algo, is_head)
        }
        None => serve::serve_metadata(ctx, repo, name, level, version, actor)
            .await
            .map(|r| strip_body_if_head(r, is_head)),
    }
}

/// Serve a Maven artifact file, or its on-demand checksum sidecar, by
/// exact stored path.
///
/// A sidecar GET (`<file>.{sha1,sha256,sha512,md5}`) resolves the SAME
/// target file — through the same single [`resolve_unresolved_snapshot`]
/// call, so an unresolved `-SNAPSHOT` sidecar lands on the timestamped
/// build its file request lands on — and applies the SAME status gate,
/// then returns the digest of the stored bytes: `.sha256` is the CAS
/// `ContentHash` (free); `.sha1`/`.sha512`/`.md5` stream the blob through
/// the hasher, memoised in the Evictable `mavensum:` keyspace
/// ([`sidecar`]). A held target's sidecar inherits its file's 503 / 403 —
/// the digest is never computed.
///
/// For a real file: `find_visible_by_path` → quarantine gate → CAS stream.
/// A miss → 404 (hosted; pull-through is Item 9). The caller is threaded
/// for anti-enumeration: missing repo, invisible repo, and missing path
/// all collapse to the same `NotFound` envelope.
async fn serve_file(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    coords: &ArtifactCoords,
    artifact_path: &str,
    is_head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    // A virtual repo owns no artifacts: resolve the authoritative member and
    // serve the file from there (ADR 0031). Done before any local lookup so
    // sidecar digest / SNAPSHOT resolution / proxy pull-through all run against
    // the member through the recursed per-member `serve_file`.
    if matches!(repo.repo_type, RepositoryType::Virtual) {
        return serve_virtual_maven_file(ctx, repo, coords, artifact_path, is_head, actor).await;
    }

    // A `<file>.{sha1,sha256,sha512,md5}` sidecar request addresses the digest
    // of the stored `<file>`, computed on demand (design §6). Split that
    // suffix off FIRST, without dispatching yet: the sidecar's base path is
    // the path that names the content file, and it is what the resolver below
    // must see. The parser already validated the whole tail (the file-shape
    // branch runs on the sidecar's base coords, so `coords.version` is the
    // base version either way).
    let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    let (base_filename, sidecar_algorithm) = coords::strip_sidecar_ext(filename);
    let sidecar_base_path = sidecar_algorithm.map(|_| {
        // Rebuild the base path: replace the final filename segment with its
        // sidecar-stripped form. A file-shape tail always has a directory
        // part — `parse_download_path` rejects fewer than four segments
        // (groupId/artifactId/version/filename) — so the second arm is the
        // compiler's, not a request any route can produce.
        match artifact_path.rsplit_once('/') {
            Some((dir, _last)) => format!("{dir}/{base_filename}"),
            None => base_filename.to_string(),
        }
    });
    // The path that names the CONTENT file: a sidecar's base, or the request
    // path itself. Resolving this — never the `.{algorithm}` path — is the
    // whole point of doing the split first: `resolve_mutable_version` derives
    // the requested `(classifier, extension)` from the filename, so handed
    // `…jar.sha1` it asks for extension `sha1`, no stored timestamped build
    // matches, and the sidecar of an unresolved SNAPSHOT 404s while its file
    // serves.
    let content_path = sidecar_base_path.as_deref().unwrap_or(artifact_path);

    // An unresolved `foo-X-SNAPSHOT.jar` GET resolves via
    // `resolve_mutable_version` to the latest timestamped build BEFORE the
    // exact-path lookup: a `mvn deploy` stores only the timestamped files
    // (`foo-X-{ts}-N.jar`), so the literal `-SNAPSHOT` filename has no stored
    // row. Resolution gathers the base version's stored timestamped paths and
    // picks the highest `(timestamp, buildNumber)` build matching the
    // requested `(classifier, extension)`. On a match we serve THAT concrete
    // path through the normal exact-path lookup + quarantine gate (so a
    // resolved-but-held build still 503s / 403s). On no match we fall through
    // to the exact-path lookup (which 404s unless a literal `-SNAPSHOT`-named
    // file was stored, e.g. a non-Maven-3 deploy) (design §7).
    //
    // ONE call, ahead of the branch, and both branches inherit its answer —
    // which is what makes "the file GET and the sidecar GET resolve the same
    // target artifact" ([`non_servable_response`], design §11) structural: a
    // single resolver call cannot resolve two different targets.
    let resolved_path = resolve_unresolved_snapshot(ctx, repo, coords, content_path, actor).await?;
    let lookup_path = resolved_path.as_deref().unwrap_or(content_path);

    // Sidecar branch: digest the resolved target. The status gate is the file
    // GET's own ([`non_servable_response`]), applied before any CAS read, so a
    // held build's digest is never computed.
    if let Some(algorithm) = sidecar_algorithm {
        return sidecar::serve_sidecar(ctx, repo, lookup_path, algorithm, is_head, actor).await;
    }

    // A hosted CAS hit serves straight from local storage. On a miss, a
    // `RepositoryType::Proxy` repo routes the FILE request through the
    // verified upstream pull (Item 9, design §8); every other type stays a
    // 404. The `entity` discriminator inside `find_visible_by_path`'s
    // `NotFound` separates "repo missing/invisible" (`"Repository"` —
    // propagate 404 immediately, no upstream side-effect) from "repo visible,
    // path missing" (`"Artifact"` — the proxy branch). Mirrors the cargo
    // dispatch precisely.
    match ctx
        .artifact_use_case
        .find_visible_by_path(served(ctx), &repo.key, lookup_path, actor)
        .await
    {
        Ok((_repo, artifact)) => render_file_response(ctx, artifact, is_head, actor).await,
        Err(hort_app::error::AppError::Domain(hort_domain::error::DomainError::NotFound {
            entity: "Artifact",
            ..
        })) if matches!(repo.repo_type, RepositoryType::Proxy) => {
            // Pull-through applies to artifact FILES only — metadata / sidecar
            // GETs stay server-generated (handled before `serve_file`), so by
            // the time control reaches here the request is a real file. A
            // resolved-but-unresolved SNAPSHOT request whose timestamped form
            // is absent locally pulls the literal requested path (Maven
            // Central serves SNAPSHOT files by their timestamped name; an
            // unresolved `-SNAPSHOT` request only reaches here when no
            // timestamped build was found locally, in which case the literal
            // path is what the upstream is asked for).
            let pull_path = lookup_path;
            match upstream_pull::try_upstream_maven_pull(ctx, repo, coords, pull_path).await {
                // Serve the freshly-ingested artifact through the SAME
                // quarantine gate + streaming tail — a pulled artifact may be
                // quarantined (→ 503 + Retry-After).
                Ok(artifact) => render_file_response(ctx, artifact, is_head, actor).await,
                Err(e) => Ok(upstream_pull::map_upstream_pull_error(&e)),
            }
        }
        Err(other) => Err(other.into()),
    }
}

/// Transparent virtual file download (ADR 0031): resolve the authoritative
/// member via [`VirtualResolutionUseCase::resolve_download`] (name-level
/// pinning + first-authoritative walk, all in `hort-app`), then serve the file
/// from that member through the SAME per-member [`serve_file`] path — so
/// sidecar digests, SNAPSHOT resolution, quarantine gating, and proxy
/// pull-through all apply unchanged.
///
/// A member whose `serve_file` renders a 404 is "absent here" → the walk
/// continues; any other status (200 / 503 / 403 / 502) is the served outcome
/// and stops the walk (no fall-through), mirroring the pypi virtual file path.
/// `Box::pin` breaks the `serve_file → serve_virtual_maven_file → serve_file`
/// async-recursion type cycle; `resolve_members` excludes virtual members, so
/// the recursion is depth-1 (virtual → member).
///
/// [`VirtualResolutionUseCase::resolve_download`]: hort_app::use_cases::virtual_resolution::VirtualResolutionUseCase::resolve_download
async fn serve_virtual_maven_file(
    ctx: &Arc<AppContext>,
    virtual_repo: &Repository,
    coords: &ArtifactCoords,
    artifact_path: &str,
    is_head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    let resolved: Option<Response> = ctx
        .virtual_resolution_use_case
        .resolve_download(
            served(ctx),
            virtual_repo,
            actor,
            move |member| async move {
                serve::maven_member_name_presence(ctx, &member, &coords.name, actor).await
            },
            move |member| async move {
                // Serve against the member through the full per-member path.
                let resp = match Box::pin(serve_file(
                    ctx,
                    &member,
                    coords,
                    artifact_path,
                    is_head,
                    actor,
                ))
                .await
                {
                    Ok(r) => r,
                    Err(api) => api.into_response(),
                };
                // 404 = this member does not have the coordinate → continue the
                // walk; anything else is the served outcome.
                if resp.status() == StatusCode::NOT_FOUND {
                    Ok::<Option<Response>, hort_app::error::AppError>(None)
                } else {
                    Ok(Some(resp))
                }
            },
        )
        .await
        .map_err(ApiError::from)?;

    resolved.ok_or_else(|| {
        ApiError::from(hort_app::error::AppError::Domain(
            hort_domain::error::DomainError::NotFound {
                entity: "Artifact",
                id: format!("{}:{}", virtual_repo.key, artifact_path),
            },
        ))
    })
}

/// Resolve an unresolved base-`-SNAPSHOT` file request to the concrete
/// stored timestamped path, or `None` when the request is not an unresolved
/// snapshot (already concrete / non-snapshot) or no build matches.
///
/// `content_path` names the CONTENT file — for a checksum-sidecar request
/// that is the base path, never the `.{algorithm}` path:
/// `resolve_mutable_version` reads the requested `(classifier, extension)`
/// off the filename it is handed, so a `…jar.sha1` argument asks for
/// extension `sha1`, matches no stored timestamped build, and answers
/// `None` for a request that does have one.
///
/// Only runs the (extra) group load when the content filename actually
/// carries the literal `-SNAPSHOT` token — a release / already-timestamped
/// path skips the load entirely and falls straight through to the exact-path
/// lookup. The available timestamped paths come from
/// [`ArtifactUseCase::list_by_raw_name_visible`] (the same drift-resilient,
/// caller-threaded read the metadata source uses — a Read denial / missing
/// repo collapses to the same `NotFound`), filtered to the requested base
/// version.
async fn resolve_unresolved_snapshot(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    coords: &ArtifactCoords,
    content_path: &str,
    actor: Option<&CallerPrincipal>,
) -> Result<Option<String>, ApiError> {
    // Cheap pre-filter: only a request whose version segment is a base
    // `X-SNAPSHOT` AND whose filename carries the literal `-SNAPSHOT` token
    // can be an unresolved snapshot. (A timestamped file's version segment is
    // still `X-SNAPSHOT` but its filename carries the timestamp, not the
    // literal token — `resolve_mutable_version` would return `None` for it
    // anyway; this guard just avoids the group load.) The sidecar path's
    // coords are the base coords, so `coords.version` is the base version for
    // a `.{algorithm}` request too and the filename guard is what keeps a
    // concrete sidecar off the group load.
    let Some(version) = coords.version.as_deref() else {
        return Ok(None);
    };
    if !version.ends_with("-SNAPSHOT") {
        return Ok(None);
    }
    let filename = content_path.rsplit('/').next().unwrap_or(content_path);
    if !filename.contains("-SNAPSHOT") {
        return Ok(None);
    }

    // Gather the stored timestamped paths for this `group:artifact`,
    // filtered to the requested base version. Same read entry point as the
    // metadata source (anti-enumeration: a Read denial collapses to 404).
    let (_resolved_repo, artifact_list) = ctx
        .artifact_use_case
        .list_by_raw_name_visible(
            served(ctx),
            &repo.key,
            &MavenFormatHandler,
            &coords.name,
            actor,
        )
        .await?;
    let available: Vec<String> = artifact_list
        .items
        .into_iter()
        .filter(|a| a.version.as_deref() == Some(version))
        .map(|a| a.path)
        .collect();
    let available_refs: Vec<&str> = available.iter().map(String::as_str).collect();

    Ok(MavenFormatHandler.resolve_mutable_version(content_path, &available_refs)?)
}

/// Surface the per-artifact status gate as the non-servable HTTP
/// response, or `None` when the artifact is servable. The answer itself
/// is [`hort_http_core::artifact_gate::non_servable_response`], the one
/// definition the content routes share; what this wrapper adds is the
/// Maven-specific invariant that makes it worth a name here.
///
/// That invariant: the file GET ([`render_file_response`]) and the
/// checksum-sidecar GET ([`sidecar::serve_sidecar`]) resolve the same
/// target artifact and must reach the **same** answer (design §11) — a
/// quarantined file and its sidecar both 503, a rejected file and its
/// sidecar both 403. Both halves of that are structural rather than
/// restated. *The same target*: [`serve_file`] strips the sidecar suffix
/// before it dispatches and runs [`resolve_unresolved_snapshot`] ONCE on
/// the path naming the content file, so the two branches cannot resolve
/// to two different builds of a `-SNAPSHOT`. *The same answer*: both
/// route through this one call. And it is why the gate runs *before* any
/// CAS read or cache lookup: the digest of a held version is never
/// computed, so the sidecar reveals nothing the file's own status
/// response does not.
pub(crate) fn non_servable_response(
    artifact: &hort_domain::entities::artifact::Artifact,
    retry_after_floor_secs: std::num::NonZeroU32,
) -> Option<Response> {
    hort_http_core::artifact_gate::non_servable_response(artifact, retry_after_floor_secs)
}

/// Render the final file HTTP response: surface the quarantine gate via
/// [`non_servable_response`] or stream the bytes from CAS (design §11 /
/// §17). On a HEAD the status + headers are identical to GET but the body
/// is dropped.
async fn render_file_response(
    ctx: &Arc<AppContext>,
    artifact: hort_domain::entities::artifact::Artifact,
    is_head: bool,
    actor: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    if let Some(blocked) = non_servable_response(&artifact, ctx.quarantine_retry_after_floor_secs) {
        return Ok(blocked);
    }

    let content_type: axum::http::HeaderValue = artifact
        .content_type
        .parse()
        .unwrap_or_else(|_| "application/octet-stream".parse().unwrap());
    let size_bytes = artifact.size_bytes;

    let mut out_headers = HeaderMap::new();
    out_headers.insert(CONTENT_TYPE, content_type);
    // Always emit Content-Length — even for zero-byte artifacts — so a
    // mid-stream integrity failure cannot terminate as a normal chunked
    // end (mirrors the cargo / OCI precedent).
    out_headers.insert(CONTENT_LENGTH, size_bytes.into());

    if is_head {
        // HEAD: identical status + headers, empty body. No CAS read.
        return Ok((StatusCode::OK, out_headers, Body::empty()).into_response());
    }

    // Thread the resolved principal for opt-in download-audit attribution;
    // the caller already proved Read via `find_visible_by_path`.
    let (_artifact, stream) = ctx.artifact_use_case.download(artifact.id, actor).await?;
    let body = stream_blob(stream, DEFAULT_STREAM_CAPACITY);
    Ok((StatusCode::OK, out_headers, body).into_response())
}

/// Drop the body of an already-built response for a HEAD request, keeping
/// the status + headers byte-identical (used for the metadata serve path,
/// whose builder always produces a full body).
fn strip_body_if_head(resp: Response, is_head: bool) -> Response {
    if !is_head {
        return resp;
    }
    let (parts, _body) = resp.into_parts();
    Response::from_parts(parts, Body::empty())
}

// ---------------------------------------------------------------------------
// PUT /{repo_key}/*artifact_path
// ---------------------------------------------------------------------------

async fn upload(
    State(ctx): State<Arc<AppContext>>,
    BoundedPath((repo_key, artifact_path)): BoundedPath<(String, String)>,
    // PUT is a non-safe method → routed through `require_principal`, which
    // writes the bare `AuthenticatedPrincipal` slot. The outer `Option`
    // tolerates the no-auth-layer case (auth-disabled fixtures).
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    // Own a `CallerPrincipal` for the read-side hops (anti-enumeration
    // resolve, pre-existence check, audit attribution) — `principal` itself
    // is moved into `resolve_actor_user_id` below for the Write authz gate.
    let actor_owned: Option<CallerPrincipal> = principal.as_deref().map(|p| p.as_caller().clone());
    let actor = actor_owned.as_ref();

    // Parse + per-format grammar validation BEFORE any persistence side
    // effect (design §5 / §17): a grammar violation maps to 400
    // `maven.coordinate:`, never echoing bytes. The parser runs
    // `validate_maven_coordinate` internally.
    let coords = MavenFormatHandler.parse_download_path(&artifact_path)?;

    // Resolve + format-gate the repo (Read level for anti-enumeration; the
    // Write authz gate is `resolve_actor_user_id` below, which keeps the
    // stable 403 deny envelope).
    let repo = resolve_maven_repo(&ctx, &repo_key, actor).await?;

    // Gate write on authorization. `resolve_actor_user_id` returns a
    // pre-shaped 403 Response on deny (`{"error":"insufficient
    // permissions"}`) and 401 when no principal is present.
    let actor_user_id = match resolve_actor_user_id(&ctx, principal, repo.id) {
        Ok(id) => id,
        Err(response) => return Ok(*response),
    };

    // Read-only aggregator (ADR 0031): reject a publish to a virtual repo.
    // After the authz gate so a caller without Write still sees the stable
    // 403, not a repo-type oracle.
    reject_write_to_virtual(&repo)?;

    // maven-metadata.xml and checksum sidecars are ACCEPTED and DISCARDED
    // (design §6 / §17): the server regenerates metadata on GET (a
    // client copy could advertise quarantined versions) and generates
    // sidecars on GET (Item 7). Returning 200 keeps Maven clients happy —
    // they PUT these as part of a deploy and expect a success.
    match coords::path_kind(&coords) {
        Some(MAVEN_KIND_METADATA_A) | Some(MAVEN_KIND_METADATA_V) => {
            return Ok(StatusCode::OK.into_response());
        }
        _ => {}
    }
    // A checksum-sidecar PUT (file shape, sidecar extension) is likewise
    // accepted-and-discarded.
    let filename = artifact_path.rsplit('/').next().unwrap_or(&artifact_path);
    if coords::strip_sidecar_ext(filename).1.is_some() {
        return Ok(StatusCode::OK.into_response());
    }

    // What the deployed file declares about itself must agree with the
    // coordinate it is being stored under, or the PUT is refused. The GAV
    // comes wholly from the request URL and the body travels on with
    // `payload_metadata: Null`, so nothing in the pipeline has ever looked
    // at what the bytes say they are — and the scan subject is built from
    // the stored coordinate while the dependencies are read out of the POM,
    // which puts one artifact's dependencies under another's name in the
    // scan record.
    //
    // After the metadata / sidecar early-returns above (those bodies are
    // accepted and discarded, so they have no identity to compare) and
    // before `ingest_direct`, so a divergence costs no CAS write.
    if let Some(refusal) = identity_refusal_for(&coords, filename, &body).await {
        return Ok(refusal);
    }

    // A real content file → ingest_direct. The coords already carry the
    // stored logical path (= the request tail) and the GA:V identity from
    // the parser; content files become group members via the post-commit
    // `classify_group_member` hook inside IngestUseCase (the handler never
    // calls classify itself).
    let ingest_coords = ArtifactCoords {
        name: coords.name.clone(),
        name_as_published: coords.name_as_published.clone(),
        version: coords.version.clone(),
        path: coords.path.clone(),
        format: repo.format.clone(),
        // The path-shape marker is request-routing scaffolding, not
        // persisted artifact metadata — clear it for the stored row.
        metadata: serde_json::Value::Null,
    };

    // New vs re-deploy (design §17): a new path is 201 Created; re-PUTting
    // an existing path (a mutable SNAPSHOT redeploy) is 200. `IngestOutcome`
    // does not expose the created/duplicate bit, so detect existence with a
    // cheap repo-scoped path lookup before ingest. The window between this
    // check and the commit is benign — a concurrent first-writer at worst
    // shifts a 201 to a 200 (both are success; Maven clients accept either).
    let preexisting = ctx
        .artifact_use_case
        .find_visible_by_path(served(&ctx), &repo.key, &artifact_path, actor)
        .await
        .is_ok();

    let content_type = content_type_for(filename);
    // `body` is already an owned `Bytes`; `Bytes: AsRef<[u8]> + Unpin`, so
    // `Cursor<Bytes>` satisfies the `AsyncRead + Send + Unpin` bound without a
    // second full-body copy (`to_vec()` would clone up to the 300 MiB cap).
    let stream: Box<dyn tokio::io::AsyncRead + Send + Unpin> = Box::new(std::io::Cursor::new(body));
    let actor = ApiActor {
        user_id: actor_user_id,
    };

    ctx.ingest_use_case
        .ingest_direct(
            hort_app::use_cases::ingest_use_case::DirectIngestRequest {
                repository_id: repo.id,
                coords: ingest_coords,
                content_type,
                actor,
                // Maven sidecars are server-generated on demand (Item 7);
                // nothing is precomputed at ingest. CAS key is SHA-256.
                legacy_sha1: None,
                legacy_md5: None,
                payload_metadata: serde_json::Value::Null,
            },
            stream,
            &MavenFormatHandler,
        )
        .await?;

    let status = if preexisting {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok(status.into_response())
}

/// Compare what the deployed file declares about itself against the
/// coordinate the PUT is storing it under, returning the refusal response
/// when they disagree.
///
/// # Which PUTs this is decidable on
///
/// A Maven deploy is one PUT per file, and only some of those files carry
/// a coordinate:
///
/// - **`.pom`** — the POM document *is* the coordinate declaration, with
///   Maven's own `<parent>` fallback for `groupId`/`version`. Decidable.
///   A `.pom` that does not parse as a `<project>` document is refused:
///   the stored bytes are what the metadata generator and the dependency
///   reader go on to read as a POM, so a `.pom` that is not one is a
///   malformed deploy rather than a fact to wave through.
/// - **`.jar` / `.war` / `.ear` / `.par`** — a Java archive declares its
///   coordinate only in an **optional**
///   `META-INF/maven/{g}/{a}/pom.properties`, so an absent descriptor
///   proceeds. See `hort_formats::maven::read_jar_descriptor_identity` for
///   why more than one descriptor also proceeds.
/// - **everything else** (`.module`, `.aar`, `.zip`, `.asc`, a classifier
///   artifact, any other packaging) — no coordinate declaration this
///   function reads, so nothing to compare.
///
/// # Bounds and buffering
///
/// Both reads route through `hort-formats`, which routes through the
/// audited `archive_bounds` helpers (`iter_zip_entries` for the jar) and
/// the `POM_MAX_BYTES` capped read for the POM. Nothing is buffered that
/// was not already in hand: `upload` takes the body as an owned `Bytes`
/// (one PUT of one file), and this borrows it. ADR 0003's streaming CAS is
/// untouched — `ingest_direct` still streams from its own cursor over the
/// same `Bytes`.
///
/// # Blocking
///
/// ZIP central-directory reads and inflation are CPU/IO-bound, so the work
/// happens inside `spawn_blocking`. A joined-task failure is a 503 rather
/// than an accept: an identity the server failed to read is not one that
/// agreed.
async fn identity_refusal_for(
    coords: &ArtifactCoords,
    filename: &str,
    body: &Bytes,
) -> Option<Response> {
    use hort_formats::maven::{is_java_archive_filename, is_pom_filename};

    if !is_pom_filename(filename) && !is_java_archive_filename(filename) {
        return None;
    }

    // `parse_download_path` guarantees the file shape carries both halves
    // of the GA name and a version; split them back out for the comparison.
    let (group_id, artifact_id) = hort_formats::maven::split_ga(&coords.name).ok()?;
    let version = coords.version.as_deref()?;

    let is_pom = is_pom_filename(filename);
    let bytes = body.clone();
    let joined = tokio::task::spawn_blocking(move || {
        if is_pom {
            hort_formats::maven::pom::parse_pom_identity(&mut std::io::Cursor::new(bytes))
                .map(DeclaredMavenIdentity::Pom)
        } else {
            Ok(DeclaredMavenIdentity::JarDescriptor(
                hort_formats::maven::read_jar_descriptor_identity(&bytes),
            ))
        }
    })
    .await;

    let declared = match joined {
        Ok(Ok(declared)) => declared,
        // A `.pom` that is not a parseable `<project>` document. Only the
        // POM arm can produce this — the jar arm degrades to `Undeclared`.
        Ok(Err(domain_err)) => {
            return Some(plain_refusal(
                StatusCode::BAD_REQUEST,
                &domain_err.to_string(),
            ))
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "maven identity read task failed");
            return Some(plain_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "deploy identity check failed",
            ));
        }
    };

    let check = match &declared {
        DeclaredMavenIdentity::Pom(identity) => identity.check(group_id, artifact_id, version),
        DeclaredMavenIdentity::JarDescriptor(identity) => {
            identity.check(group_id, artifact_id, version)
        }
    };
    let noun = if is_pom { "maven pom" } else { "maven archive" };
    check
        .divergence()
        .map(|divergence| plain_refusal(StatusCode::BAD_REQUEST, &divergence.message(noun)))
}

/// Which declaration a deployed file carried, so one comparison site can
/// handle both shapes.
enum DeclaredMavenIdentity {
    Pom(hort_formats::maven::pom::PomIdentity),
    JarDescriptor(hort_formats::maven::JarDescriptorIdentity),
}

/// A Maven-shaped refusal: a status code and a short `text/plain` body.
///
/// Maven deploys over plain HTTP PUT — the repository layout defines the
/// path, not a wire error envelope, and `maven-resolver-transport-http`
/// surfaces a transfer failure as the status line plus (for a short 4xx)
/// the response body text. A JSON envelope would be noise in a Maven build
/// log; the status code and a one-sentence body are what the client
/// actually shows the publisher.
fn plain_refusal(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        message.to_string(),
    )
        .into_response()
}

/// Best-effort `Content-Type` for a Maven filename by extension. Maven
/// clients do not rely on the stored content-type (they fetch by exact
/// path), so this is a sensible default, not a contract.
///
/// Shared with the upstream pull-through path
/// ([`upstream_pull`](crate::upstream_pull)) so a proxied artifact stores the
/// same content-type a directly-deployed one would.
pub(crate) fn content_type_for(filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    let ct = if lower.ends_with(".jar") || lower.ends_with(".war") || lower.ends_with(".ear") {
        "application/java-archive"
    } else if lower.ends_with(".pom") || lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".module") || lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    };
    ct.to_string()
}

#[cfg(test)]
mod tests;

// A route of this protocol answers for another protocol's repository as it
// answers for a missing one.
#[cfg(test)]
#[path = "protocol_gate_tests.rs"]
mod protocol_gate_tests;
