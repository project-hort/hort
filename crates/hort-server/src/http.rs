//! Top-level router assembly for the v2 service binary.
//!
//! Nests each `hort-http-<format>` crate under its path prefix, merges the
//! OCI `/v2/*` subtree (OCI Distribution spec mandates the exact path),
//! and hands the resulting tree to
//! [`hort_http_core::router::wrap_with_middleware`] for the shared
//! cross-cutting layers (trust, security headers, metrics, rate limit,
//! auth). The per-format route trees themselves live in their dedicated
//! `hort-http-<format>` crates (ADR 0008); routing authority and API
//! versioning are covered by ADR 0011.
//!
//! The assembly intentionally lives in the binary crate: it is the only
//! place in the workspace that knows the full catalogue of mounted
//! formats, and keeping it here means the compile-time adapter-free
//! property of `hort-http-core` + `hort-http-<format>` holds without a
//! separate enforcement crate.

use std::sync::Arc;

use axum::routing::get;
use axum::Router;

use hort_http_core::context::AppContext;
use hort_http_core::handlers::admin;
use hort_http_core::handlers::health::{healthz, readyz};
use hort_http_core::handlers::metrics::render_metrics;
use hort_http_core::middleware;
use hort_http_core::router::wrap_with_middleware;
use hort_http_oci::OciHttpConfig;

/// Build the top-level axum router with every per-format handler mounted.
///
/// Test-only convenience: production callers in `cli::serve` go through
/// [`build_router_with_oci_config`] so they can thread the
/// `HORT_OCI_LEGACY_CATALOG_ENABLED` operator flag in.
///
/// `/metrics` is NEVER mounted on this router (#113 item 3) — it is served
/// exclusively by [`build_admin_router`] on its own listener, gated by
/// `MetricsReaderPrincipal`. See `docs/metrics-catalog.md` and ADR 0017.
///
/// Default: token exchange (`POST /api/v1/auth/exchange`, ADR 0013) is
/// **OFF**. Tests that need the route mount go through
/// [`build_router_with_oci_config`] with `enable_token_exchange = true`.
pub fn build_router(ctx: Arc<AppContext>) -> Router {
    build_router_with_oci_config(ctx, &OciHttpConfig::default(), false, false)
}

/// The internal-only control-plane route subtree.
///
/// Exactly the routes classified as the
/// internal-only **control plane**: the legacy repository-admin API
/// (`/admin/*`), the `/api/v1/admin/tasks` admin-task surface, and the
/// `/api/v1/subscriptions` subscription-*management* surface (including
/// the `/api/v1/admin/subscriptions` admin list). These are the routes
/// operators reasonably assume are internal but which today share the
/// public listener.
///
/// **Deliberately NOT here** (public by requirement — moving any of
/// these onto the internal tier is the anti-pattern this split exists
/// to avoid):
/// `/api/v1/auth/exchange`, `/api/v1/auth`, OCI `/v2/auth`, every
/// artifact-pull route, the `/api/v1/events` pull-resync read API, the
/// `/api/v1/...security-score` read surface, and the self-service
/// `/api/v1/users/me/tokens` token endpoints. The token-generation
/// plane is public *by requirement* — its only protections are
/// app-layer (rate limiting + credential hygiene), and that is
/// intentional.
///
/// Used by both [`build_control_router`] (when `HORT_CONTROL_BIND` is
/// set) and the main assembly (merged in when the split is OFF, so
/// behaviour is byte-identical to the unsplit layout).
fn control_plane_routes() -> Router<Arc<AppContext>> {
    Router::new()
        // Mounted at `/api/v1/admin`, matching every consumer —
        // hort-cli's admin subcommands request
        // `/api/v1/admin/{users,quarantine,rbac}/...`, the per-user
        // `claim_based_authority` hint points there, and the sibling
        // `/api/v1/admin/{curation,policies,tasks}` nests below share
        // the prefix.
        .nest("/api/v1/admin", admin::admin_routes())
        // Curator decision surface
        // (`POST /api/v1/admin/curation/quarantine/:id/{waive,block}` +
        // `POST /api/v1/admin/curation/block-versions`). The three
        // routes are gated by `CurateOrAdminPrincipal` (NOT the global
        // `AdminPrincipal` that protects `/admin/*`) so a non-admin
        // curator can drive the day-to-day decision surface without
        // elevating to admin.
        .nest("/api/v1/admin/curation", admin::curation::curation_routes())
        // Retention's held-set overview
        // (`GET /api/v1/admin/retention/{overview,held}`) — the surface
        // ADR 0039 D4 names when it declines to put a deadline on an
        // unsigned hold, so an operator can see the held set and its
        // age. Its own nest beside `curation_routes()` and under the
        // same `CurateOrAdminPrincipal` gate: `Curate` is already the
        // decision authority over the quarantined artifacts this view
        // enumerates, so no new permission. Read-only — disposal is
        // operator-confirmed and is not part of this surface.
        .nest(
            "/api/v1/admin/retention",
            admin::retention::retention_routes(),
        )
        // Finding-exclusion write surface
        // (`POST/DELETE /api/v1/admin/policies/:policy_id/exclusions[/:cve_id]`).
        // Same `CurateOrAdminPrincipal` gate as `/api/v1/admin/curation/*`
        // — curator-driven exclusion-management does not require admin
        // elevation. The use case (`PolicyUseCase::{add,remove}_exclusion`)
        // signature is permission-neutral; the HTTP layer is the single
        // permission source of truth for this surface (gitops apply
        // continues to call the same use case with `Actor::Gitops`).
        .nest("/api/v1/admin/policies", admin::policies::policies_routes())
        // Admin-task REST surface
        // (`POST/GET /api/v1/admin/tasks...`).
        .nest("/api/v1/admin/tasks", hort_http_admin_tasks::router())
        // Admin native-API-token routes
        // (`POST /api/v1/admin/users/:user_id/tokens` service-account
        // mint, `DELETE /api/v1/admin/tokens/:id` admin-revoke). These
        // were factored out of `api_token_routes()` (which keeps the
        // public self-service `/users/me/tokens*` plane) so they move
        // to the control listener with the rest of `/api/v1/admin/*`.
        // `admin_token_routes()` returns `/api/v1`-relative paths, so
        // `.nest("/api/v1", ...)` (same shape as the public mount).
        .nest(
            "/api/v1",
            hort_http_core::handlers::api_tokens::admin_token_routes(),
        )
        // Subscription *management* surface.
        // The crate defines absolute `/api/v1/subscriptions...` (and
        // `/api/v1/admin/subscriptions`) paths inside `router()`, so we
        // `.merge` rather than `.nest` (same pattern as the other
        // absolute-path route trees).
        .merge(hort_http_subscriptions::router())
}

/// Extended variant of [`build_router`] that threads a per-handler
/// [`OciHttpConfig`] into the OCI route tree.
///
/// `cli::serve` parses the `HORT_OCI_*` environment variables into the
/// config and calls this function; tests call the default-config
/// [`build_router`] unless they specifically exercise a legacy-catalog
/// path. Per-handler config lives in the per-format crate (`hort-http-oci`)
/// to keep the shared [`AppContext`] OCI-agnostic.
///
/// `control_split`: when `false` (the default,
/// and the value `cli::serve` passes whenever `HORT_CONTROL_BIND` is
/// unset) the control-plane routes ([`control_plane_routes`]) are
/// merged into this public/main tree — **byte-identical to the
/// unsplit layout, no migration**. When `true`, those routes
/// are omitted here because they are served on the dedicated internal
/// control listener instead ([`build_control_router`]); the public
/// listener then genuinely cannot reach the admin / subscription-
/// management surface.
pub fn build_router_with_oci_config(
    ctx: Arc<AppContext>,
    oci_http_config: &OciHttpConfig,
    enable_token_exchange: bool,
    control_split: bool,
) -> Router {
    // Per-publish body-size ceiling. npm, PyPI and Maven share the same
    // 300 MiB default (`DEFAULT_PUBLISH_BODY_LIMIT`) and take the
    // `HORT_PUBLISH_BODY_MAX_SIZE` override at face value. Cargo keeps
    // its own fixed 200 MiB ceiling against any non-zero override, but a
    // zero one is the refuse-all-publishes kill switch rather than a
    // ceiling and must close every publish surface, so cargo's number
    // goes through `cargo_publish_body_limit` — the single site of that
    // split (see `hort_http_core::limits::CARGO_PUBLISH_BODY_LIMIT`).
    //
    // What a zero then *does* is not this function's business either:
    // each of the five publish subtrees applies
    // `hort_http_core::limits::refuse_publishes_when_disabled`, which
    // answers the publish methods with `503`. The refusal is deliberately
    // not left to `DefaultBodyLimit::max(0)` — a zero-byte ceiling
    // admits a zero-byte body, and a Maven PUT has no envelope that
    // could fail on one.
    let publish_limit = ctx
        .publish_body_limit_bytes
        .unwrap_or(hort_http_core::limits::DEFAULT_PUBLISH_BODY_LIMIT);
    let cargo_publish_limit = hort_http_core::limits::cargo_publish_body_limit(publish_limit);

    // Per-request deadline.
    //
    // The non-OCI subtree (admin + cargo + npm + pypi) gets the global
    // default request deadline applied here before the merge with the
    // OCI subtree. The OCI subtree (`oci_routes_with_config`) applies
    // its own pair of timeout layers internally — the longer 60-minute
    // ceiling on POST/PATCH/PUT against `/v2/.../blobs/uploads/...`
    // and the global default on the metadata/pull routes.
    //
    // Why apply timeouts BEFORE the merge? `Router::merge` preserves
    // per-router layer stacks; if we instead applied a global timeout
    // post-merge via `Router::layer`, it would wrap the OCI uploads'
    // own override and the longer ceiling would never take effect.
    // The merge-then-don't-relayer pattern is the only structural way
    // to give merged subtrees independent per-request deadlines.
    // See `docs/operator/http-transport-timeouts.md` for the operator
    // summary.
    // When `HORT_TOKEN_EXCHANGE_ENABLED=true`, merge
    // the `/auth/exchange` route (ADR 0013) into the same `/api/v1`
    // subtree as the existing token endpoints. When `false`, the route
    // is not mounted and axum's default 404 fires (matches the
    // "no surface advertised" requirement). The `/exchange` route is
    // mounted regardless of `AuthConfig` variant — the federated-JWT
    // branch works without an interactive IdP configured.
    let mut api_v1: Router<Arc<AppContext>> =
        hort_http_core::handlers::api_tokens::api_token_routes();
    if enable_token_exchange {
        api_v1 = api_v1.merge(hort_http_core::handlers::exchange::token_exchange_routes());
    }
    let mut non_oci: Router<Arc<AppContext>> = Router::new()
        // PUBLIC self-service API token endpoints (ADR 0012).
        // Mounted under `/api/v1`:
        //   POST   /api/v1/users/me/tokens             — self-mint
        //   DELETE /api/v1/users/me/tokens/:id         — self-revoke
        //   GET    /api/v1/users/me/tokens             — list own
        // When token exchange is enabled, also:
        //   POST   /api/v1/auth/exchange               — RFC 8693 exchange
        // The two ADMIN token routes
        // (`POST /api/v1/admin/users/:user_id/tokens` admin-mint,
        // `DELETE /api/v1/admin/tokens/:id` admin-revoke) are NOT
        // here — they live in `admin_token_routes()` and
        // ride `control_plane_routes()` with the rest of
        // `/api/v1/admin/*`. `api_v1` is still a *mixed* nest
        // (self-service token mint + the public-by-requirement
        // `/auth/exchange`), so it stays on the public listener.
        .nest("/api/v1", api_v1)
        // Admin security-score REST surface.
        //   GET /api/v1/repositories/:name/security-score
        //   GET /api/v1/security-score?cursor=...&limit=...
        // No adapter imports in `hort-http-admin-security`; depends only
        // on `hort-app` use cases + `hort-http-core` AppContext.
        // Deliberately NOT under `/api/v1/admin/*` and not subscription
        // management — stays on the public listener (authz-gated).
        .nest("/api/v1", hort_http_admin_security::router::routes())
        // JWT-only discovery + self-service prefetch REST surface
        // (see `docs/architecture/explanation/prefetch-pipeline.md`).
        //   GET  /api/v1/repositories/:repo_key/discovery/versions/:package_name
        //   POST /api/v1/repositories/:repo_key/prefetch
        // No adapter imports in `hort-http-discovery`; depends only on
        // `hort-app` use cases + `hort-http-core` AppContext.
        // Deliberately NOT under `/api/v1/admin/*` and not subscription
        // management — stays on the public listener (token-kind +
        // RBAC gated by the use case). Mounted as a second
        // `.nest("/api/v1", ...)` alongside `hort-http-admin-security`
        // above (axum supports
        // two `.nest` calls at the same prefix as long as the inner
        // path sets don't collide; `/repositories/:repo_key/discovery/...`
        // and `/repositories/:repo_key/prefetch` do not collide with the
        // admin-security `/repositories/:name/security-score`).
        .nest("/api/v1", hort_http_discovery::routes())
        // Auth surface.
        //   GET /api/v1/auth/whoami  — return current principal
        .nest(
            "/api/v1/auth",
            hort_http_core::handlers::auth::auth_routes(),
        )
        // Event-notification *read* surface (see
        // `docs/architecture/explanation/event-notifications.md`).
        //   GET /api/v1/events?category=...&after=...  — pull resync
        // The subscription-*management* surface
        // (`POST/GET/PATCH/DELETE /api/v1/subscriptions`,
        // `/api/v1/admin/subscriptions`) is control-plane and lives in
        // `control_plane_routes()`; only the events pull-resync read
        // API stays here. When `HORT_NOTIFICATIONS_ENABLED=false`, the
        // routes stay mounted but the dispatcher is not spawned
        // ("flag-off short-circuits").
        .merge(hort_http_events::router())
        // Each format builder is handed the registry its routes will read
        // through `ctx.upstream_proxy`, and the served-format map they
        // resolve repositories through (`ctx.served_formats`), and asserts
        // its own protocol's entry in both before it builds anything (the
        // OCI builder below reads both off `ctx`). A format mounted here
        // without them in `build_app_context` therefore fails boot,
        // naming the format, rather than its first request.
        .nest(
            "/cargo",
            hort_http_cargo::cargo_routes_with_publish_limit(
                &ctx.upstream_proxy,
                &ctx.served_formats,
                cargo_publish_limit,
            ),
        )
        .nest(
            "/npm",
            hort_http_npm::npm_routes_with_publish_limit(
                &ctx.upstream_proxy,
                &ctx.served_formats,
                publish_limit,
            ),
        )
        .nest(
            "/pypi",
            hort_http_pypi::pypi_routes_with_publish_limit(
                &ctx.upstream_proxy,
                &ctx.served_formats,
                publish_limit,
            ),
        )
        .nest(
            "/maven",
            hort_http_maven::maven_routes_with_publish_limit(
                &ctx.upstream_proxy,
                &ctx.served_formats,
                publish_limit,
            ),
        );
    // Control-plane placement.
    //
    // When the control split is OFF (`HORT_CONTROL_BIND` unset — the
    // default), the admin / admin-task / subscription-management routes
    // are merged into this public/main tree,
    // so behaviour is byte-identical to the unsplit layout and no
    // migration is required. When ON, they are omitted here because
    // `build_control_router` serves them on the dedicated internal
    // listener — the public listener then genuinely cannot reach them.
    if !control_split {
        non_oci = non_oci.merge(control_plane_routes());
    }
    // Anonymous client-bootstrap discovery
    // doc at the absolute path `/.well-known/hort-client-config`
    // (ADR 0013). Only served when the interactive-OIDC path is fully
    // configured (`client_config` present in `AppContext`). Under
    // federation-only deployments (`AuthConfig::Disabled`),
    // `client_config` is `None` and the discovery doc is absent —
    // `hort-cli` device-flow is not supported and serving a half-formed
    // doc would be misleading.
    // `/exchange` itself is mounted unconditionally when
    // `enable_token_exchange=true` (the federated-JWT branch works
    // without the interactive config).
    if ctx.client_config.is_some() {
        non_oci = non_oci.merge(hort_http_core::handlers::well_known::well_known_routes());
    }
    let non_oci = non_oci.layer(middleware::request_timeout::request_timeout_layer(
        ctx.http_timeout_config.request_timeout,
    ));

    let inner: Router<Arc<AppContext>> = non_oci
        // OCI Distribution routes. Merged (not
        // nested) because axum 0.7's `Router::nest` refuses a nested
        // route at `/` — and the OCI spec mandates that the probe live
        // at the exact path `/v2/`. `oci_routes_with_config` registers
        // routes under `/v2/...` absolute and the outer router merges
        // them in. The OCI subtree carries its own per-request
        // deadline layers (long for uploads, short for reads), so the
        // merge intentionally inherits per-side layer stacks.
        // The publish limit reaches the OCI subtree for its
        // kill-switch meaning only: `0` refuses every push (blob
        // upload POST/PATCH/PUT and manifest PUT), while a non-zero
        // *size* changes nothing there — the upload path bounds each
        // chunk through its own session accounting instead of capping
        // a whole-blob request body (see
        // `oci_routes_with_publish_limit`).
        .merge(hort_http_oci::oci_routes_with_publish_limit(
            oci_http_config,
            ctx.clone(),
            publish_limit,
        ));

    // The OCI crate authenticates its own `/v2` surface and declares so;
    // the shared auth dispatch passes that space through untouched.
    let wrapped = wrap_with_middleware(ctx.clone(), inner, hort_http_oci::AUTH_CARVE_OUT);

    // `/healthz` + `/readyz` kubelet probes.
    //
    // Merged at the TOP level, AFTER `wrap_with_middleware` runs over
    // the rest of the tree, so the probe routes do NOT inherit the
    // auth-dispatch / rate-limit / load-shed / security-headers /
    // request-trust chain. kubelet probes do not carry credentials,
    // and a saturated workspace concurrency cap must not be allowed
    // to flip readiness to a false-positive 503: the whole point of
    // the readiness probe is to signal "ask the kubelet to drain me",
    // and that signal has to survive the very condition (overload)
    // it's trying to communicate.
    //
    // `Router::merge` preserves per-router layer stacks (the same
    // property the OCI subtree relies on for its per-route
    // timeouts), so the wrapped public tree stays wrapped while the
    // probes stay bare.
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(ctx)
        .merge(wrapped)
}

/// Admin-port router containing only `GET /metrics`.
///
/// Bind to a separate admin listener (e.g. via `HORT_METRICS_BIND=127.0.0.1:9090`)
/// so network policy can restrict scrape traffic to the Prometheus namespace
/// without touching the main API listener. The endpoint reveals repository
/// names, error ratios, and traffic volumes — it must never be exposed to
/// the public internet.
///
/// # Middleware stack
///
/// A bare `/metrics` route would be an open
/// reconnaissance surface even when ingress restricted the listener:
/// any attacker reaching the port would see repository names,
/// auth-failure rates, and traffic shape — exactly the signal that lets
/// them time probes around real traffic. The router therefore applies,
/// in builder-chain order (LIFO at runtime, OUTER wraps INNER):
///
/// 1. `require_principal` (innermost) — unconditional whenever
///    `AuthContext::Enabled` (see below for the `Disabled` exception).
///    Anonymous scrapes return 401. `GET /metrics` then goes through
///    `render_metrics`'s own `MetricsReaderPrincipal` extractor, which
///    requires `Permission::ReadMetrics` — an authenticated caller without
///    the grant gets 403 (#113 item 3: no more `HORT_METRICS_REQUIRE_AUTH`
///    opt-out; the grant is the only gate, `require_principal` here just
///    turns "no token at all" into a clean 401 instead of the extractor's
///    router-wiring-bug 500).
/// 2. Write-rate-limit (skips on GET — `/metrics` is unaffected at
///    runtime but the layer is attached to mirror the public stack).
/// 3. `http_metrics` — counts the scrape requests themselves so
///    operators see meta-metrics on Prometheus health.
/// 4. `security_headers` — `X-Content-Type-Options`, `X-Frame-Options`,
///    `Referrer-Policy` injected on the scrape response.
/// 5. `request_trust` (outermost) — populates `RequestTrust` so the
///    auth layer's audit-log line carries `client_ip`.
pub fn build_admin_router(ctx: Arc<AppContext>) -> Router {
    let mut router: Router<Arc<AppContext>> = Router::new().route("/metrics", get(render_metrics));

    // Only skipped when auth isn't wired at all (`AuthContext::Disabled`).
    // The runtime-startup guard (`ensure_auth_enabled`) refuses to boot
    // under `AUTH=disabled`, so that branch only fires from mock-context
    // tests; we mirror the public router's gate to keep those tests'
    // anonymous-pass-through behaviour intact (under `Disabled`, every
    // extractor — including `MetricsReaderPrincipal` — grants
    // unconditionally once a principal is present in extensions).
    //
    // The layer also answers every unmatched path on this listener, so it
    // is handed the OCI crate's carve-out: an unmatched `/v2` path is
    // challenged with the lone `Basic` scheme there, as on any router that
    // attaches `require_principal` directly.
    if ctx.auth.has_auth() {
        router = router.layer(axum::middleware::from_fn_with_state(
            middleware::auth::RequirePrincipalState::new(
                ctx.clone(),
                hort_http_oci::AUTH_CARVE_OUT,
            ),
            middleware::auth::require_principal,
        ));
    }

    // Same five-layer hardening stack the public router gets via
    // `wrap_with_middleware` (minus the auth-rate-limit layer — the
    // admin scrape path doesn't run the IdP-bearer pipeline that the
    // auth-rate-limit defends). Builder-chain order (LIFO at runtime):
    //
    //   1. require_principal     (innermost — attached above)
    //   2. write_rate_limit      (wraps 1)
    //   3. http_metrics          (wraps 2)
    //   4. security_headers      (wraps 3)
    //   5. request_trust         (outermost — wraps 4)
    //
    // `request_trust` MUST be outermost so `client_ip` is populated
    // before the auth layer's audit log reads it; same invariant as
    // the public router (see `wrap_with_middleware`).
    router
        .layer(middleware::rate_limit::write_rate_limit_layer(
            &ctx.rate_limit_config,
        ))
        .layer(axum::middleware::from_fn(
            middleware::metrics::http_metrics_middleware,
        ))
        .layer(axum::middleware::from_fn(
            middleware::security_headers::security_headers_middleware,
        ))
        .layer(middleware::trust::request_trust_layer(
            ctx.trust_config.clone(),
        ))
        .with_state(ctx)
}

/// Internal-only **control-plane** router.
///
/// Carries exactly the control-plane surface ([`control_plane_routes`]):
/// the `/admin` API, `/api/v1/admin/tasks`, and `/api/v1/subscriptions`
/// management. Bind it to a separate internal listener via
/// `HORT_CONTROL_BIND=127.0.0.1:9443` (or a concrete internal interface)
/// so a NetworkPolicy / firewall can restrict the admin + subscription-
/// management surface to the operator network without touching the
/// public artifact or token-generation planes. Mirrors the
/// `HORT_METRICS_BIND` / [`build_admin_router`] split exactly.
///
/// The token-generation plane (`/api/v1/auth/exchange`, `/api/v1/auth`,
/// OCI `/v2/auth`) and the artifact-pull plane are deliberately **not**
/// on this router — they are public *by requirement* (external push
/// clients / CI must reach them) and are hardened at the application
/// layer instead (anti-replay, audience binding, per-issuer
/// rate-limiting, short TTLs). This listener is **defense-in-depth on
/// top of — never instead of — the admin authorization gate (ADR 0012)
/// and the webhook allowlist**; network position is
/// never a substitute for authz.
///
/// # Middleware stack
///
/// The control routes get the **same** cross-cutting stack the main
/// router applies to them — `request_timeout` (mirroring the non-OCI
/// subtree) then [`wrap_with_middleware`] (auth dispatch, rate limits,
/// load shed, metrics-meta, security headers, request trust).
/// `wrap_with_middleware` never mounts `/metrics` on any router (#113 item
/// 3) — that stays exclusively `build_admin_router`'s job.
pub fn build_control_router(ctx: Arc<AppContext>) -> Router {
    let control = control_plane_routes().layer(middleware::request_timeout::request_timeout_layer(
        ctx.http_timeout_config.request_timeout,
    ));
    // No OCI route is mounted here, but the dispatch still passes the OCI
    // crate's declared space through to the unmatched-route `404` exactly
    // as the main listener's dispatch does.
    wrap_with_middleware(ctx, control, hort_http_oci::AUTH_CARVE_OUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use chrono::Utc;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;
    use uuid::Uuid;

    use hort_app::use_cases::test_support::{
        sample_artifact, sample_repository, MockUserRepository,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::caller::CallerPrincipal;

    use hort_http_core::context::AuthContext;
    use hort_http_core::middleware::auth::test_support::inject_principal;
    use hort_http_core::middleware::trust::TrustConfig;
    use hort_http_core::test_support::{
        build_mock_ctx as build_base_ctx, with_auth, with_trust_config,
    };

    use std::net::SocketAddr;

    /// Build a `GET /metrics` request carrying a pre-validated principal
    /// in the `AuthenticatedPrincipal` extension slot — the shape
    /// `require_principal` writes in production. Needed because
    /// `MetricsReaderPrincipal` (#113 item 2) now gates `render_metrics`;
    /// under the `AuthContext::Disabled` mock context these tests use, no
    /// auth middleware is attached at all (mirrors production: boot
    /// refuses `Disabled`), so a bare anonymous request never reaches the
    /// extension-populated shape any real deployment's dispatch layer
    /// produces. `Disabled` still grants the RBAC leg unconditionally
    /// once a principal is present — see `authorize()`'s `Disabled` arm.
    fn metrics_request_with_principal() -> Request<Body> {
        let principal = CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "scraper".into(),
            email: "scraper@example.com".into(),
            claims: vec![],
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        };
        let mut req = Request::get("/metrics").body(Body::empty()).unwrap();
        inject_principal(&mut req, principal);
        req
    }

    /// The path the seeded PyPI artifact is served at.
    const PYPI_FIXTURE_PATH: &str = "/pypi/pypi-test/simple/pkg/pkg-1.0.tar.gz";

    /// Seed a `pypi-test` repository + one downloadable artifact onto the
    /// shared mock context, so PyPI routes have something to serve.
    fn seed_pypi_fixture(mocks: &hort_http_core::test_support::MockPorts) {
        let mut repo = sample_repository();
        repo.key = "pypi-test".to_string();
        repo.format = hort_domain::entities::repository::RepositoryFormat::Pypi;
        mocks.repositories.insert(repo.clone());

        let mut artifact = sample_artifact(QuarantineStatus::None);
        artifact.repository_id = repo.id;
        artifact.name = "pkg".to_string();
        artifact.path = "simple/pkg/pkg-1.0.tar.gz".to_string();
        mocks.artifacts.insert(artifact.clone());
        mocks
            .storage
            .insert_content(artifact.sha256_checksum.clone(), b"payload".to_vec());
    }

    fn build_mock_ctx(handle: metrics_exporter_prometheus::PrometheusHandle) -> Arc<AppContext> {
        let (ctx, mocks) = build_base_ctx(handle);
        seed_pypi_fixture(&mocks);
        ctx
    }

    /// An `AuthContext::Enabled` context whose `scrape-token` resolves to
    /// a principal holding a global `read_metrics` grant — the scraper
    /// service-account shape the metrics listener is built for.
    fn scrape_ctx(handle: metrics_exporter_prometheus::PrometheusHandle) -> Arc<AppContext> {
        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
        use hort_app::use_cases::test_support::MockIdentityProvider;
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::rbac::{
            ClaimMapping, GrantSubject, Permission, PermissionGrant,
        };
        use hort_domain::ports::identity_provider::{IdentityProvider, IdpClaims};
        use hort_domain::ports::user_repository::UserRepository;

        let (base, mocks) = build_base_ctx(handle);
        seed_pypi_fixture(&mocks);
        let idp = Arc::new(MockIdentityProvider::new());
        idp.register_token(
            "scrape-token",
            IdpClaims {
                subject: "scrape-subject".into(),
                username: "scraper".into(),
                email: "scraper@example.com".into(),
                groups: vec!["scrape-group".into()],
                issued_at: Utc::now(),
            },
        );
        let authenticate = Arc::new(AuthenticateUseCase::new(
            idp as Arc<dyn IdentityProvider>,
            mocks.users as Arc<dyn UserRepository>,
            vec![ClaimMapping {
                id: Uuid::new_v4(),
                idp_group: "scrape-group".into(),
                claim: "scraper".into(),
                managed_by: ManagedBy::Local,
                managed_by_digest: None,
            }],
        ));
        let grant = PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(vec!["scraper".into()]),
            repository_id: None,
            permission: Permission::ReadMetrics,
            created_at: Utc::now(),
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        };
        let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
            grant,
        ])));
        with_auth(
            &base,
            AuthContext::Enabled {
                authenticate,
                rbac,
                issuer_url: None,
            },
        )
    }

    /// `GET /metrics` from a loopback peer carrying the scrape token,
    /// against a router whose `ctx` is the caller's.
    fn loopback_scrape(
        ctx: Arc<AppContext>,
    ) -> impl std::future::Future<Output = axum::response::Response> {
        let request = Request::get("/metrics")
            .header(axum::http::header::AUTHORIZATION, "Bearer scrape-token")
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))))
            .body(Body::empty())
            .unwrap();
        let router = build_admin_router(ctx);
        async move { router.oneshot(request).await.unwrap() }
    }

    /// The scrape presents a credential, so the admin listener's
    /// `require_principal` applies the transport decision to it like any
    /// other surface. A sidecar scrape over loopback has no TLS evidence,
    /// so the deployment declares that hop — the shape the chart's
    /// metrics listener needs — and the scrape is served while the
    /// evidence it reports stays `unknown`.
    #[test]
    fn admin_listener_scrape_records_metrics_transport_evidence() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let body = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = with_trust_config(
                        &scrape_ctx(handle),
                        TrustConfig::default().with_tls_not_required_from(vec!["127.0.0.1/32"
                            .parse()
                            .expect("loopback CIDR parses")]),
                    );
                    let response = loopback_scrape(ctx).await;
                    assert_eq!(response.status(), StatusCode::OK);
                    String::from_utf8(
                        to_bytes(response.into_body(), 64 * 1024)
                            .await
                            .unwrap()
                            .to_vec(),
                    )
                    .unwrap()
                })
        });
        assert!(
            body.contains(
                "hort_credential_transport_total{entry_point=\"metrics\",evidence=\"unknown\"}"
            ),
            "admin scrape did not observe credential transport: {body}"
        );
        assert!(
            body.contains(
                "hort_credential_transport_waived_total{entry_point=\"metrics\",scope=\"declared\"}"
            ),
            "a waived scrape must be counted apart from an allowed one: {body}"
        );
    }

    /// The same scrape with no declared hop is refused `426` before
    /// `render_metrics` runs. This is a behaviour change for a plaintext
    /// metrics listener: the declared waiver above is what a deployment
    /// that cannot put TLS in front of it uses instead.
    #[test]
    fn admin_listener_scrape_without_evidence_or_waiver_is_refused() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let status = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async { loopback_scrape(scrape_ctx(handle)).await.status() })
        });
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
    }

    /// ADR 0021: a public read is still served over an unproven transport,
    /// on a real serving endpoint, through the real router, with
    /// authentication **enabled**. The credential-transport decision runs
    /// on the credential-present branches only, so the request that
    /// presents nothing is untouched — this is the blast-radius statement
    /// the refusal rests on, and it is asserted here rather than only at
    /// the middleware because the read path's layer is attached by the
    /// router's method dispatch.
    #[test]
    fn anonymous_read_over_plaintext_is_served_by_the_real_router() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let status = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    build_router(scrape_ctx(handle))
                        .oneshot(
                            Request::get(PYPI_FIXTURE_PATH)
                                .extension(axum::extract::ConnectInfo(SocketAddr::from((
                                    [203, 0, 113, 7],
                                    40000,
                                ))))
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap()
                        .status()
                })
        });
        assert_eq!(status, StatusCode::OK);
    }

    /// End-to-end wiring check: drive a PyPI request through the real main
    /// router, then scrape `/metrics` on the admin router built from the
    /// SAME `ctx` (shared `metrics_handle` — #113 item 3 moved `/metrics`
    /// off the main router entirely, see
    /// `build_router_without_metrics_returns_404_for_scrape`) and assert
    /// the HTTP counters are present with the **matched route template**
    /// as the path label.
    #[test]
    fn build_router_mounts_middleware_and_drops_metrics_to_admin_router() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let body_text = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let router = build_router(ctx.clone());

                    let response = router
                        .clone()
                        .oneshot(Request::get(PYPI_FIXTURE_PATH).body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    let _ = to_bytes(response.into_body(), 1024).await.unwrap();

                    // `/metrics` gone from the main listener is covered by
                    // `build_router_without_metrics_returns_404_for_scrape`.
                    let admin_router = build_admin_router(ctx);
                    let scrape = admin_router
                        .oneshot(metrics_request_with_principal())
                        .await
                        .unwrap();
                    assert_eq!(scrape.status(), StatusCode::OK);
                    let ct = scrape
                        .headers()
                        .get(axum::http::header::CONTENT_TYPE)
                        .expect("Content-Type header missing")
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert!(
                        ct.starts_with("text/plain"),
                        "unexpected content type: {ct}"
                    );
                    let bytes = to_bytes(scrape.into_body(), 64 * 1024).await.unwrap();
                    String::from_utf8(bytes.to_vec()).unwrap()
                })
        });

        assert!(
            body_text.contains("hort_http_responses_total{"),
            "hort_http_responses_total not present in scrape output:\n{body_text}"
        );
        assert!(
            body_text.contains("path=\"/pypi/{repo_key}/simple/{project}/{filename}\""),
            "matched route template missing in scrape output:\n{body_text}"
        );
        assert!(
            !body_text.contains("pypi-test/simple/pkg/pkg-1.0.tar.gz"),
            "concrete URL leaked into /metrics output:\n{body_text}"
        );

        assert!(
            body_text.contains("hort_http_requests_in_flight"),
            "hort_http_requests_in_flight not present:\n{body_text}"
        );

        assert!(
            body_text.contains("hort_http_requests_received_total{"),
            "hort_http_requests_received_total not present:\n{body_text}"
        );
    }

    /// `/v2/` API-version probe is mounted on the
    /// main router and drives through the full middleware stack.
    #[test]
    fn build_router_mounts_oci_v2_version_probe() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (status, header, body_bytes) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let router = build_router(ctx);

                    let response = router
                        .oneshot(Request::get("/v2/").body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    let status = response.status();
                    let header = response
                        .headers()
                        .get("docker-distribution-api-version")
                        .map(|v| v.to_str().unwrap().to_string());
                    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
                    (status, header, bytes.to_vec())
                })
        });

        assert_eq!(status, StatusCode::OK);
        assert_eq!(header.as_deref(), Some("registry/2.0"));
        assert_eq!(body_bytes, b"{}");
    }

    /// Guard against a future `.layer()` chain
    /// rearrangement silently stripping hardening from the `/v2/` subtree.
    #[test]
    fn build_router_applies_security_headers_on_oci_v2() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let headers = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let router = build_router(ctx);

                    let response = router
                        .oneshot(Request::get("/v2/").body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    response.headers().clone()
                })
        });

        assert_eq!(
            headers
                .get("x-content-type-options")
                .map(|v| v.to_str().unwrap()),
            Some("nosniff"),
        );
        assert_eq!(
            headers.get("x-frame-options").map(|v| v.to_str().unwrap()),
            Some("DENY"),
        );
    }

    #[test]
    fn build_admin_router_exposes_metrics_only() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (metrics_status, pypi_status) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    // The mock context here is `AuthContext::Disabled`, so
                    // the `require_principal` layer is skipped (mirrors
                    // the public router's gate; boot refuses `Disabled`
                    // in production). `render_metrics` still requires
                    // `MetricsReaderPrincipal` (#113 item 2) — under
                    // `Disabled` the RBAC leg grants unconditionally, but
                    // `extract_principal` still needs a principal in
                    // extensions, hence the manual injection.
                    let router = build_admin_router(ctx);

                    let metrics_res = router
                        .clone()
                        .oneshot(metrics_request_with_principal())
                        .await
                        .unwrap();
                    let pypi_res = router
                        .oneshot(
                            Request::get("/pypi/pypi-test/simple/")
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    (metrics_res.status(), pypi_res.status())
                })
        });

        assert_eq!(metrics_status, StatusCode::OK);
        assert_eq!(pypi_status, StatusCode::NOT_FOUND);
    }

    /// The internal-only control-plane
    /// listener split, mirroring `build_admin_router_exposes_metrics_only`.
    ///
    /// `build_control_router` carries the control-plane surface (`/admin`,
    /// `/api/v1/admin/tasks`, `/api/v1/subscriptions`) and NOT the public
    /// artifact plane. When the main router is built with the control
    /// split ON (`control_split=true`), `/admin` returns 404 there while
    /// a public PyPI route still serves — proving the admin surface is
    /// genuinely not reachable on the public listener.
    #[test]
    fn build_control_router_carries_control_plane_only_and_main_drops_it() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (control_admin, control_pypi, main_admin, main_pypi) =
            metrics::with_local_recorder(&recorder, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let ctx = build_mock_ctx(handle.clone());

                        // Control router: mock ctx is
                        // `AuthContext::Disabled`, so `require_principal`
                        // is skipped (mirrors the admin-router gate).
                        let control = build_control_router(ctx.clone());
                        // `/admin/repositories/:key` — the seeded
                        // `pypi-test` repo resolves under
                        // `AuthContext::Disabled` (AdminPrincipal grants
                        // unconditionally), so a routed request is 200.
                        let control_admin_res = control
                            .clone()
                            .oneshot(
                                Request::get("/api/v1/admin/repositories/pypi-test")
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let control_pypi_res = control
                            .oneshot(
                                Request::get("/pypi/pypi-test/simple/")
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();

                        // Main router with the control split ON: the
                        // control surface is removed; the public artifact
                        // plane still serves.
                        let main = build_router_with_oci_config(
                            ctx,
                            &OciHttpConfig::default(),
                            false,
                            true,
                        );
                        let main_admin_res = main
                            .clone()
                            .oneshot(
                                Request::get("/api/v1/admin/repositories/pypi-test")
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let main_pypi_res = main
                            .oneshot(
                                Request::get("/pypi/pypi-test/simple/pkg/pkg-1.0.tar.gz")
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();

                        (
                            control_admin_res.status(),
                            control_pypi_res.status(),
                            main_admin_res.status(),
                            main_pypi_res.status(),
                        )
                    })
            });

        // Control listener: admin route PRESENT (not the axum default
        // 404 — the handler is reached; its concrete status depends on
        // the mock use-case and is not what this test asserts), public
        // artifact NOT present. This mirrors
        // `build_admin_router_exposes_metrics_only`, which discriminates
        // routed-vs-absent by `OK`-vs-`NOT_FOUND` on a bare router.
        assert_ne!(
            control_admin,
            StatusCode::NOT_FOUND,
            "/admin must be routed on the control listener"
        );
        assert_eq!(
            control_pypi,
            StatusCode::NOT_FOUND,
            "public PyPI route must NOT be on the control listener"
        );
        // Public/main listener with split ON: admin gone, public served.
        assert_eq!(
            main_admin,
            StatusCode::NOT_FOUND,
            "/admin must be removed from the public listener when split is ON"
        );
        assert_eq!(
            main_pypi,
            StatusCode::OK,
            "public PyPI artifact pull must still serve on the main listener"
        );
    }

    /// The two ADMIN token routes
    /// (`POST /api/v1/admin/users/:user_id/tokens` admin-mint,
    /// `DELETE /api/v1/admin/tokens/:id` admin-revoke) must ride
    /// the control listener with the rest of `/api/v1/admin/*`, while
    /// the PUBLIC self-service `/api/v1/users/me/tokens*` routes stay on
    /// the public listener. If they lived in
    /// `api_token_routes()`, the admin routes would answer on the
    /// public listener even with `HORT_CONTROL_BIND` set — contradicting
    /// the hardening-checklist tier-(iii) `/api/v1/admin/*`-is-control
    /// claim. The CliSession revocation pair in the same tree has its
    /// own test (`cli_session_revocation_routes_ride_the_control_listener`).
    ///
    /// Discriminates routed-vs-absent by `NOT_FOUND`, exactly like
    /// `build_control_router_carries_control_plane_only_and_main_drops_it`
    /// (the mock ctx is `AuthContext::Disabled`, so `AdminPrincipal` /
    /// `AuthenticatedCaller` grant unconditionally and a routed request
    /// reaches the handler with a non-404 status; the concrete status is
    /// not what this test asserts).
    #[test]
    fn control_split_moves_admin_token_routes_off_the_public_listener() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (
            control_admin_mint,
            control_admin_revoke,
            control_self_mint,
            main_admin_mint,
            main_admin_revoke,
            main_self_mint,
        ) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let target = Uuid::new_v4();
                    let token = Uuid::new_v4();

                    let control = build_control_router(ctx.clone());
                    // Admin-mint and admin-revoke must be ROUTED here.
                    let control_admin_mint_res = control
                        .clone()
                        .oneshot(
                            Request::post(format!("/api/v1/admin/users/{target}/tokens"))
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    r#"{"name":"ci","declared_permissions":["read"]}"#,
                                ))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let control_admin_revoke_res = control
                        .clone()
                        .oneshot(
                            Request::delete(format!("/api/v1/admin/tokens/{token}"))
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    // The public self-service mint must NOT be here.
                    let control_self_mint_res = control
                        .oneshot(
                            Request::post("/api/v1/users/me/tokens")
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    r#"{"name":"ci","declared_permissions":["read"]}"#,
                                ))
                                .unwrap(),
                        )
                        .await
                        .unwrap();

                    // Main router with the control split ON.
                    let main =
                        build_router_with_oci_config(ctx, &OciHttpConfig::default(), false, true);
                    // Both admin token routes must be GONE here.
                    let main_admin_mint_res = main
                        .clone()
                        .oneshot(
                            Request::post(format!("/api/v1/admin/users/{target}/tokens"))
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    r#"{"name":"ci","declared_permissions":["read"]}"#,
                                ))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let main_admin_revoke_res = main
                        .clone()
                        .oneshot(
                            Request::delete(format!("/api/v1/admin/tokens/{token}"))
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    // The self-service mint must STILL serve here.
                    let main_self_mint_res = main
                        .oneshot(
                            Request::post("/api/v1/users/me/tokens")
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    r#"{"name":"ci","declared_permissions":["read"]}"#,
                                ))
                                .unwrap(),
                        )
                        .await
                        .unwrap();

                    (
                        control_admin_mint_res.status(),
                        control_admin_revoke_res.status(),
                        control_self_mint_res.status(),
                        main_admin_mint_res.status(),
                        main_admin_revoke_res.status(),
                        main_self_mint_res.status(),
                    )
                })
        });

        // Control listener: both admin token routes PRESENT, self-service ABSENT.
        assert_ne!(
            control_admin_mint,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/users/{{id}}/tokens must be routed on the control listener"
        );
        assert_ne!(
            control_admin_revoke,
            StatusCode::NOT_FOUND,
            "DELETE /api/v1/admin/tokens/{{id}} must be routed on the control listener"
        );
        assert_eq!(
            control_self_mint,
            StatusCode::NOT_FOUND,
            "self-service /api/v1/users/me/tokens must NOT be on the control listener"
        );
        // Public/main listener with split ON: admin token routes GONE, self-service served.
        assert_eq!(
            main_admin_mint,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/users/{{id}}/tokens must be removed from the public listener \
             when the control split is ON"
        );
        assert_eq!(
            main_admin_revoke,
            StatusCode::NOT_FOUND,
            "DELETE /api/v1/admin/tokens/{{id}} must be removed from the public listener \
             when the control split is ON"
        );
        assert_ne!(
            main_self_mint,
            StatusCode::NOT_FOUND,
            "self-service POST /api/v1/users/me/tokens must STAY on the public listener"
        );
    }

    /// The two CliSession emergency-revocation routes
    /// (`POST /api/v1/admin/cli-sessions/revoke`,
    /// `POST /api/v1/admin/users/:user_id/cli-sessions/revoke`) ride
    /// the control listener with the rest of `/api/v1/admin/*`.
    ///
    /// Worth its own test rather than trusting the sibling above:
    /// these are the surfaces an operator reaches for when a session
    /// must die *now*, and both failure directions are silent. A route
    /// left on the public listener puts an identity kill switch on the
    /// internet-facing tier; a route missing from the control listener
    /// is discovered mid-incident, which is the worst possible moment.
    ///
    /// Same `NOT_FOUND`-discriminates-routing technique as
    /// `control_split_moves_admin_token_routes_off_the_public_listener`
    /// (mock ctx is `AuthContext::Disabled`, so the concrete non-404
    /// status is not what is asserted).
    #[test]
    fn cli_session_revocation_routes_ride_the_control_listener() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (control_jti, control_subject, main_jti, main_subject) =
            metrics::with_local_recorder(&recorder, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let ctx = build_mock_ctx(handle.clone());
                        let target = Uuid::new_v4();
                        let revoke_body = format!(
                            r#"{{"jti":"{}","expires_at":"2030-01-01T00:00:00Z"}}"#,
                            Uuid::new_v4()
                        );

                        let control = build_control_router(ctx.clone());
                        let control_jti_res = control
                            .clone()
                            .oneshot(
                                Request::post("/api/v1/admin/cli-sessions/revoke")
                                    .header("content-type", "application/json")
                                    .body(Body::from(revoke_body.clone()))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let control_subject_res = control
                            .oneshot(
                                Request::post(format!(
                                    "/api/v1/admin/users/{target}/cli-sessions/revoke"
                                ))
                                .body(Body::empty())
                                .unwrap(),
                            )
                            .await
                            .unwrap();

                        let main = build_router_with_oci_config(
                            ctx,
                            &OciHttpConfig::default(),
                            false,
                            true,
                        );
                        let main_jti_res = main
                            .clone()
                            .oneshot(
                                Request::post("/api/v1/admin/cli-sessions/revoke")
                                    .header("content-type", "application/json")
                                    .body(Body::from(revoke_body))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let main_subject_res = main
                            .oneshot(
                                Request::post(format!(
                                    "/api/v1/admin/users/{target}/cli-sessions/revoke"
                                ))
                                .body(Body::empty())
                                .unwrap(),
                            )
                            .await
                            .unwrap();

                        (
                            control_jti_res.status(),
                            control_subject_res.status(),
                            main_jti_res.status(),
                            main_subject_res.status(),
                        )
                    })
            });

        assert_ne!(
            control_jti,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/cli-sessions/revoke must be routed on the control listener"
        );
        assert_ne!(
            control_subject,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/users/{{id}}/cli-sessions/revoke must be routed on the \
             control listener"
        );
        assert_eq!(
            main_jti,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/cli-sessions/revoke must leave the public listener when the \
             control split is ON"
        );
        assert_eq!(
            main_subject,
            StatusCode::NOT_FOUND,
            "POST /api/v1/admin/users/{{id}}/cli-sessions/revoke must leave the public \
             listener when the control split is ON"
        );
    }

    /// Split OFF (`control_split=false`, the
    /// default) is byte-identical to today: the control surface stays
    /// on the main listener. This is the zero-behaviour-change /
    /// no-migration guarantee.
    #[test]
    fn build_router_without_control_split_keeps_admin_on_main() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let main_admin = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    // `control_split=false` — the production/dev default
                    // when `HORT_CONTROL_BIND` is unset.
                    let router =
                        build_router_with_oci_config(ctx, &OciHttpConfig::default(), false, false);
                    let res = router
                        .oneshot(
                            Request::get("/api/v1/admin/repositories/pypi-test")
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    res.status()
                })
        });

        assert_ne!(
            main_admin,
            StatusCode::NOT_FOUND,
            "with control split OFF /admin must remain ROUTED on the main \
             listener (zero behaviour change when HORT_CONTROL_BIND is unset; \
             the handler is reached exactly as in the unsplit layout)"
        );
    }

    /// With `include_metrics = false`, the main router must NOT expose
    /// `/metrics` — the scrape endpoint is served exclusively from the
    /// admin listener in production.
    #[test]
    fn build_router_without_metrics_returns_404_for_scrape() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let metrics_status = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let router = build_router(ctx);

                    let res = router
                        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    res.status()
                })
        });

        assert_eq!(metrics_status, StatusCode::NOT_FOUND);
    }

    /// Security-response-headers middleware is
    /// attached globally. Drive one HTML response (PyPI simple index)
    /// through the main router and one plain-text response (`/metrics`,
    /// gone from the main router since #113 item 3) through the admin
    /// router built from the SAME `ctx` — both go through
    /// `wrap_with_middleware`, so this still proves the security-header
    /// layer applies uniformly regardless of content type or which
    /// listener served the response.
    #[test]
    fn build_router_attaches_security_headers_globally() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (html_headers, plain_headers) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let ctx = build_mock_ctx(handle.clone());
                    let router = build_router(ctx.clone());

                    let html_res = router
                        .oneshot(
                            Request::get("/pypi/pypi-test/simple/pkg/")
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(html_res.status(), StatusCode::OK);
                    let html_ct = html_res
                        .headers()
                        .get(axum::http::header::CONTENT_TYPE)
                        .expect("html response missing Content-Type")
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert!(
                        html_ct.starts_with("text/html"),
                        "expected text/html from simple index, got {html_ct}"
                    );
                    let html_headers = html_res.headers().clone();

                    let admin_router = build_admin_router(ctx);
                    let plain_res = admin_router
                        .oneshot(metrics_request_with_principal())
                        .await
                        .unwrap();
                    assert_eq!(plain_res.status(), StatusCode::OK);
                    let plain_ct = plain_res
                        .headers()
                        .get(axum::http::header::CONTENT_TYPE)
                        .expect("metrics response missing Content-Type")
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert!(
                        plain_ct.starts_with("text/plain"),
                        "expected text/plain from /metrics, got {plain_ct}"
                    );
                    let plain_headers = plain_res.headers().clone();

                    (html_headers, plain_headers)
                })
        });

        assert_eq!(
            html_headers
                .get("x-content-type-options")
                .map(|v| v.to_str().unwrap()),
            Some("nosniff"),
        );
        assert_eq!(
            html_headers
                .get("x-frame-options")
                .map(|v| v.to_str().unwrap()),
            Some("DENY"),
        );
        assert_eq!(
            html_headers
                .get("referrer-policy")
                .map(|v| v.to_str().unwrap()),
            Some("no-referrer"),
        );
        assert_eq!(
            html_headers
                .get("content-security-policy")
                .map(|v| v.to_str().unwrap()),
            Some("default-src 'none'; style-src 'unsafe-inline'"),
        );
        assert!(
            html_headers.get("strict-transport-security").is_none(),
            "HSTS must not be injected (operator's reverse-proxy concern)"
        );

        assert_eq!(
            plain_headers
                .get("x-content-type-options")
                .map(|v| v.to_str().unwrap()),
            Some("nosniff"),
        );
        assert_eq!(
            plain_headers
                .get("x-frame-options")
                .map(|v| v.to_str().unwrap()),
            Some("DENY"),
        );
        assert_eq!(
            plain_headers
                .get("referrer-policy")
                .map(|v| v.to_str().unwrap()),
            Some("no-referrer"),
        );
        // The defensive default
        // CSP `default-src 'none'; frame-ancestors 'none'; sandbox`
        // applies to every non-HTML response, including the Prometheus
        // scrape output. The policy is deliberate and this assertion
        // locks it.
        assert_eq!(
            plain_headers
                .get("content-security-policy")
                .map(|v| v.to_str().unwrap()),
            Some("default-src 'none'; frame-ancestors 'none'; sandbox"),
            "default CSP must apply to text/plain scrape output"
        );
        assert!(
            plain_headers.get("strict-transport-security").is_none(),
            "HSTS must not be injected on /metrics either"
        );
    }

    /// Read-anonymous carve-out (ADR 0021): under `AuthContext::Enabled`, GET
    /// reads pass through `extract_optional_principal` (anonymous reads
    /// stay public), while write methods go through `require_principal`
    /// and return 401 without a bearer token.
    #[test]
    fn build_router_splits_auth_layers_by_method() {
        use chrono::Utc;
        use uuid::Uuid;

        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
        use hort_app::use_cases::test_support::MockIdentityProvider;
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
        use hort_domain::ports::identity_provider::IdentityProvider;
        use hort_domain::ports::user_repository::UserRepository;

        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (get_status, post_status) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let base = build_mock_ctx(handle.clone());

                    let idp = Arc::new(MockIdentityProvider::new());
                    let users = Arc::new(MockUserRepository::new());
                    let authenticate = Arc::new(AuthenticateUseCase::new(
                        idp as Arc<dyn IdentityProvider>,
                        users as Arc<dyn UserRepository>,
                        Vec::new(),
                    ));
                    // Flat `GrantSubject::Claims` grant (ADR 0012 —
                    // the `developer` claim carries global Write);
                    // there is no role-keyed grant map.
                    let grant = PermissionGrant {
                        id: Uuid::new_v4(),
                        subject: GrantSubject::Claims(vec!["developer".into()]),
                        repository_id: None,
                        permission: Permission::Write,
                        created_at: Utc::now(),
                        managed_by: ManagedBy::Local,
                        managed_by_digest: None,
                    };
                    let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
                        grant,
                    ])));

                    let ctx = with_auth(
                        &base,
                        AuthContext::Enabled {
                            authenticate,
                            rbac,
                            // http-router
                            // tests don't exercise the WWW-Authenticate
                            // selector.
                            issuer_url: None,
                        },
                    );

                    let router = build_router(ctx);

                    let get_res = router
                        .clone()
                        .oneshot(Request::get(PYPI_FIXTURE_PATH).body(Body::empty()).unwrap())
                        .await
                        .unwrap();

                    let post_res = router
                        .oneshot(
                            Request::post("/pypi/pypi-test/")
                                .header("content-type", "multipart/form-data; boundary=x")
                                .body(Body::from("--x--\r\n"))
                                .unwrap(),
                        )
                        .await
                        .unwrap();

                    (get_res.status(), post_res.status())
                })
        });

        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(post_status, StatusCode::UNAUTHORIZED);
    }

    /// `/healthz` + `/readyz` are mounted on the
    /// public router and return 200 anonymously. Both probes survive
    /// `AuthContext::Enabled` because they are merged at the top level
    /// after `wrap_with_middleware` runs (so neither
    /// `require_principal` nor any other layer wraps them).
    #[test]
    fn build_router_mounts_anonymous_health_probes() {
        use chrono::Utc;
        use uuid::Uuid;

        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
        use hort_app::use_cases::test_support::MockIdentityProvider;
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
        use hort_domain::ports::identity_provider::IdentityProvider;
        use hort_domain::ports::user_repository::UserRepository;

        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let (healthz_status, readyz_status) = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let base = build_mock_ctx(handle.clone());

                    // Flip auth ON so the test verifies the probes
                    // bypass `require_principal`. If the layer wrapped
                    // the probes, an anonymous request would 401.
                    let idp = Arc::new(MockIdentityProvider::new());
                    let users = Arc::new(MockUserRepository::new());
                    let authenticate = Arc::new(AuthenticateUseCase::new(
                        idp as Arc<dyn IdentityProvider>,
                        users as Arc<dyn UserRepository>,
                        Vec::new(),
                    ));
                    // Flat `GrantSubject::Claims` grant (ADR 0012 —
                    // the `developer` claim carries global Write);
                    // there is no role-keyed grant map.
                    let grant = PermissionGrant {
                        id: Uuid::new_v4(),
                        subject: GrantSubject::Claims(vec!["developer".into()]),
                        repository_id: None,
                        permission: Permission::Write,
                        created_at: Utc::now(),
                        managed_by: ManagedBy::Local,
                        managed_by_digest: None,
                    };
                    let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
                        grant,
                    ])));

                    let ctx = with_auth(
                        &base,
                        AuthContext::Enabled {
                            authenticate,
                            rbac,
                            // http-router
                            // tests don't exercise the WWW-Authenticate
                            // selector.
                            issuer_url: None,
                        },
                    );

                    let router = build_router(ctx);

                    let healthz_res = router
                        .clone()
                        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    let readyz_res = router
                        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
                        .await
                        .unwrap();

                    (healthz_res.status(), readyz_res.status())
                })
        });

        assert_eq!(
            healthz_status,
            StatusCode::OK,
            "/healthz must return 200 anonymously even with AuthContext::Enabled"
        );
        assert_eq!(
            readyz_status,
            StatusCode::OK,
            "/readyz must return 200 anonymously when the mock event store is healthy"
        );
    }

    /// The composition root's wired set against the production mount, in
    /// both directions. `build_app_context` builds one proxy instance per
    /// entry of `WIRED_READ_PATH_PROXY_FORMATS`, and each crate this router
    /// mounts asserts its own entry while its routes are built — so the
    /// set must cover every read path mounted here (and every format the
    /// upstream-metadata adapter dispatches to), and every entry must be
    /// one a mounted read path actually asserts, or the composition root
    /// is wiring an instance no route reads. A real boot proves the first
    /// half only against a database; this proves both without one.
    #[tokio::test]
    async fn the_composition_roots_wired_set_is_exactly_what_the_production_mount_asserts() {
        use hort_domain::ports::upstream_proxy::{UpstreamProxy, UpstreamProxyByFormat};
        use hort_http_core::test_support::with_upstream_proxy;

        use crate::composition::WIRED_READ_PATH_PROXY_FORMATS;

        let (base, mocks) = build_base_ctx(PrometheusBuilder::new().build_recorder().handle());
        let proxy: Arc<dyn UpstreamProxy> = mocks.upstream_proxy.clone();
        let wired = |formats: Vec<_>| {
            with_upstream_proxy(&base, UpstreamProxyByFormat::uniform(formats, &proxy))
        };

        let ctx = wired(WIRED_READ_PATH_PROXY_FORMATS.to_vec());
        let _ = build_router(ctx.clone());
        let _ = hort_formats_upstream::UpstreamMetadataAdapter::new(
            ctx.upstream_resolver.clone(),
            ctx.ephemeral_evictable.clone(),
            ctx.upstream_proxy.clone(),
            ctx.pull_dedup.clone(),
            hort_formats::compiled_in_format_handlers(),
        );

        for missing in WIRED_READ_PATH_PROXY_FORMATS {
            let rest: Vec<_> = WIRED_READ_PATH_PROXY_FORMATS
                .into_iter()
                .filter(|format| *format != missing)
                .collect();
            let ctx = wired(rest);
            let refused =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_router(ctx)))
                    .expect_err(&format!(
                        "the production router mounted without an instance for {missing}: no \
                         mounted read path asserts it, so the composition root wires it for \
                         nothing"
                    ));
            let message = refused
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(
                message.contains(&format!("read path for format {missing} built")),
                "the refusal must name the missing format {missing}: {message}"
            );
        }
    }

    /// Per-route-class posture of the OCI auth carve-out on the routers
    /// this module builds.
    ///
    /// `hort-http-oci` declares the path space it authenticates itself
    /// (`AUTH_CARVE_OUT`) and this composition root hands it to the core
    /// router builder and to the metrics listener's `require_principal`.
    /// Each test below pins one route class's answer to an anonymous
    /// request under `AuthContext::Enabled`: the status, the
    /// `WWW-Authenticate` fields in order, the body, and whether the shared
    /// hosted-format auth pipeline ran on it at all. The last is what
    /// separates "passed through" from "challenged by the core" on a read,
    /// where both can answer alike: that pipeline counts every request it
    /// sees on `hort_auth_attempts_total`, and the OCI crate's own
    /// middleware does not.
    mod oci_auth_carve_out {
        use super::*;

        use axum::http::{header, Method};

        use hort_app::rbac::RbacEvaluator;
        use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
        use hort_app::use_cases::test_support::MockIdentityProvider;
        use hort_domain::ports::identity_provider::IdentityProvider;
        use hort_domain::ports::user_repository::UserRepository;

        const IDP_REALM: &str = "https://idp.example/realms/hort";

        /// The pair the shared write path answers a missing credential
        /// with outside the carve-out, one challenge per field.
        fn bearer_then_basic() -> Vec<String> {
            vec![
                format!(r#"Bearer realm="{IDP_REALM}""#),
                r#"Basic realm="hort""#.to_string(),
            ]
        }

        /// The lone challenge a carved-out path gets, from either side.
        fn basic_alone() -> Vec<String> {
            vec![r#"Basic realm="hort""#.to_string()]
        }

        /// The shared write path's missing-credential body.
        const HOSTED_MISSING_HEADER: &str = r#"{"error":"missing Authorization header"}"#;

        /// The OCI crate's own anonymous challenge body (Distribution Spec
        /// envelope; no OCI signing key is wired in the mock context).
        const OCI_CHALLENGE: &str =
            r#"{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}"#;

        #[derive(Clone, Copy)]
        enum Listener {
            Public,
            Control,
            Metrics,
        }

        #[derive(Debug, PartialEq, Eq)]
        struct Answer {
            status: StatusCode,
            challenges: Vec<String>,
            body: String,
            shared_auth_ran: bool,
        }

        fn answer(listener: Listener, method: Method, path: &str) -> Answer {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            let (status, challenges, body) = metrics::with_local_recorder(&recorder, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let base = build_mock_ctx(handle.clone());
                        let authenticate = Arc::new(AuthenticateUseCase::new(
                            Arc::new(MockIdentityProvider::new()) as Arc<dyn IdentityProvider>,
                            Arc::new(MockUserRepository::new()) as Arc<dyn UserRepository>,
                            Vec::new(),
                        ));
                        let rbac =
                            Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![])));
                        let ctx = with_auth(
                            &base,
                            AuthContext::Enabled {
                                authenticate,
                                rbac,
                                issuer_url: Some(IDP_REALM.to_string()),
                            },
                        );
                        let router = match listener {
                            Listener::Public => build_router(ctx),
                            Listener::Control => build_control_router(ctx),
                            Listener::Metrics => build_admin_router(ctx),
                        };
                        let request = Request::builder()
                            .method(method)
                            .uri(path)
                            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                                [10, 0, 0, 7],
                                40000,
                            ))))
                            .body(Body::empty())
                            .unwrap();
                        let response = router.oneshot(request).await.unwrap();
                        let status = response.status();
                        let challenges = response
                            .headers()
                            .get_all(header::WWW_AUTHENTICATE)
                            .iter()
                            .map(|value| value.to_str().unwrap().to_string())
                            .collect::<Vec<_>>();
                        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
                        (
                            status,
                            challenges,
                            String::from_utf8(body.to_vec()).unwrap(),
                        )
                    })
            });
            Answer {
                status,
                challenges,
                body,
                shared_auth_ran: handle.render().contains("hort_auth_attempts_total"),
            }
        }

        fn expect(
            status: StatusCode,
            challenges: Vec<String>,
            body: &str,
            shared_auth_ran: bool,
        ) -> Answer {
            Answer {
                status,
                challenges,
                body: body.to_string(),
                shared_auth_ran,
            }
        }

        /// A consume path and a push path under `/v2/`: the shared
        /// dispatch passes both through, and the OCI crate's own
        /// middleware answers with its Distribution-Spec challenge.
        #[test]
        fn an_oci_consume_path_is_answered_by_the_oci_crate_alone() {
            assert_eq!(
                answer(
                    Listener::Public,
                    Method::GET,
                    "/v2/r/library/nginx/manifests/latest"
                ),
                expect(
                    StatusCode::UNAUTHORIZED,
                    basic_alone(),
                    OCI_CHALLENGE,
                    false
                ),
            );
            assert_eq!(
                answer(
                    Listener::Public,
                    Method::POST,
                    "/v2/r/library/nginx/blobs/uploads/"
                ),
                expect(
                    StatusCode::UNAUTHORIZED,
                    basic_alone(),
                    OCI_CHALLENGE,
                    false
                ),
            );
        }

        /// The token endpoint validates its own credential: the shared
        /// dispatch never runs on it, whatever the method.
        #[test]
        fn the_oci_token_endpoint_is_answered_by_the_oci_crate_alone() {
            let get = answer(
                Listener::Public,
                Method::GET,
                "/v2/auth?service=hort&scope=repository:r/library/nginx:pull",
            );
            assert_eq!(get.status, StatusCode::NOT_FOUND);
            assert!(get.challenges.is_empty(), "{get:?}");
            assert!(
                get.body.starts_with(r#"{"errors":[{"code":"NAME_UNKNOWN""#),
                "{get:?}"
            );
            assert!(!get.shared_auth_ran, "{get:?}");
            assert_eq!(
                answer(Listener::Public, Method::POST, "/v2/auth"),
                expect(StatusCode::METHOD_NOT_ALLOWED, vec![], "", false),
            );
        }

        /// npm, PyPI and cargo stay behind the shared dispatch: a read
        /// passes through it, a write is challenged by it with the
        /// Bearer + Basic pair.
        #[test]
        fn hosted_format_paths_stay_behind_the_shared_dispatch() {
            for (method, path) in [
                (Method::POST, "/npm/r/pkg"),
                (Method::POST, "/pypi/pypi-test/"),
                (Method::PUT, "/cargo/r/api/v1/crates/new"),
            ] {
                assert_eq!(
                    answer(Listener::Public, method.clone(), path),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        bearer_then_basic(),
                        HOSTED_MISSING_HEADER,
                        true
                    ),
                    "{method} {path}"
                );
            }
            let read = answer(Listener::Public, Method::GET, "/npm/r/pkg");
            assert_eq!(read.status, StatusCode::NOT_FOUND);
            assert!(read.shared_auth_ran, "{read:?}");
        }

        /// The admin surface stays behind the shared dispatch.
        #[test]
        fn admin_paths_stay_behind_the_shared_dispatch() {
            for path in ["/admin/repositories", "/api/v1/admin/users"] {
                assert_eq!(
                    answer(Listener::Public, Method::POST, path),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        bearer_then_basic(),
                        HOSTED_MISSING_HEADER,
                        true
                    ),
                    "POST {path}"
                );
                let read = answer(Listener::Public, Method::GET, path);
                assert_eq!(read.status, StatusCode::NOT_FOUND, "GET {path}");
                assert!(read.shared_auth_ran, "GET {path}: {read:?}");
            }
        }

        /// `/v2` with no trailing slash is carved out although no route is
        /// registered there: it falls through to the unmatched-route `404`
        /// unchallenged, where a hosted-format path would be challenged.
        #[test]
        fn the_bare_v2_edge_is_carved_out() {
            for method in [Method::GET, Method::POST] {
                assert_eq!(
                    answer(Listener::Public, method.clone(), "/v2"),
                    expect(StatusCode::NOT_FOUND, vec![], "", false),
                    "{method} /v2"
                );
            }
        }

        /// `/v2/` — the version probe — is carved out: the OCI crate's
        /// middleware challenges it, the shared dispatch never sees it.
        #[test]
        fn the_v2_slash_edge_is_carved_out() {
            for method in [Method::GET, Method::POST] {
                assert_eq!(
                    answer(Listener::Public, method.clone(), "/v2/"),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        basic_alone(),
                        OCI_CHALLENGE,
                        false
                    ),
                    "{method} /v2/"
                );
            }
        }

        /// A path sharing only the characters of the prefix is not in the
        /// carve-out, and is challenged by the shared dispatch.
        #[test]
        fn a_path_that_only_shares_the_prefix_is_not_carved_out() {
            for path in ["/v2x", "/v20/", "/api/v2/auth/exchange"] {
                assert_eq!(
                    answer(Listener::Public, Method::POST, path),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        bearer_then_basic(),
                        HOSTED_MISSING_HEADER,
                        true
                    ),
                    "POST {path}"
                );
            }
        }

        /// The control listener mounts no OCI route, yet its dispatch
        /// passes the declared space through to the `404` just as the
        /// main listener's does.
        #[test]
        fn the_control_listener_passes_the_carve_out_through_to_404() {
            for path in ["/v2", "/v2/", "/v2/r/library/nginx/blobs/uploads/"] {
                assert_eq!(
                    answer(Listener::Control, Method::POST, path),
                    expect(StatusCode::NOT_FOUND, vec![], "", false),
                    "POST {path}"
                );
            }
            assert_eq!(
                answer(Listener::Control, Method::POST, "/v2x"),
                expect(
                    StatusCode::UNAUTHORIZED,
                    bearer_then_basic(),
                    HOSTED_MISSING_HEADER,
                    true
                ),
            );
        }

        /// The metrics listener attaches `require_principal` directly, so
        /// every unmatched path reaches it: a carved-out one is challenged
        /// with `Basic` alone, any other with the Bearer + Basic pair.
        #[test]
        fn the_metrics_listener_challenges_the_carve_out_with_basic_alone() {
            for path in ["/v2", "/v2/", "/v2/r/library/nginx/manifests/latest"] {
                assert_eq!(
                    answer(Listener::Metrics, Method::GET, path),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        basic_alone(),
                        HOSTED_MISSING_HEADER,
                        true
                    ),
                    "GET {path}"
                );
            }
            for path in ["/v2x", "/metrics"] {
                assert_eq!(
                    answer(Listener::Metrics, Method::GET, path),
                    expect(
                        StatusCode::UNAUTHORIZED,
                        bearer_then_basic(),
                        HOSTED_MISSING_HEADER,
                        true
                    ),
                    "GET {path}"
                );
            }
        }
    }
}
