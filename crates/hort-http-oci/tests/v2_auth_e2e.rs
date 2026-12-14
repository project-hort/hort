//! End-to-end `/v2/auth` token-exchange integration test.
//!
//! Drives the FULL Distribution-Spec dance through the production
//! handler chain via `axum::Router`'s `oneshot` — the same wire shape
//! `docker login` would walk:
//!
//! 1. Anonymous `GET /v2/.../manifests/v1` → `401` with
//!    `WWW-Authenticate: Bearer realm=…/v2/auth, service=…, scope=…`
//!    pointing at the production handler.
//! 2. `GET /v2/auth?service=…&scope=…` with `Authorization: Basic
//!    <b64("oauth2:<PAT>")>` → `200` with `{"token": "<jwt>",
//!    "access_token": "<jwt>", "expires_in": 300, "issued_at": "..."}`
//!    where the JWT is signed by the wired
//!    `OciTokenSigningKey`.
//! 3. `GET /v2/.../manifests/v1` with `Authorization: Bearer <jwt>` →
//!    NOT `401` (i.e. the auth gate passed). The downstream dispatch
//!    may surface 403 / 404 / 200 depending on the granted access — the
//!    test contract is that the auth middleware accepts the JWT.
//!
//! No DB; the test is fully in-memory. The harness mirrors the
//! production composition layout: every Arc<dyn …> handed to the
//! `OciTokenExchangeUseCase` is the SAME shape `composition.rs` builds.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use base64::Engine as _;
use chrono::Utc;
use tower::ServiceExt;
use uuid::Uuid;

use hort_app::argon2_hash::hash_token;
use hort_app::oci_token_signing::OciTokenSigningKey;
use hort_app::rbac::RbacEvaluator;
use hort_app::use_cases::api_token_use_case::{ApiTokenIssuanceConfig, ApiTokenUseCase};
use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
use hort_app::use_cases::oci_token_exchange_use_case::{
    OciTokenExchangeConfig, OciTokenExchangeUseCase, MAX_SCOPES,
};
use hort_app::use_cases::pat_cache::{PatCache, SystemClock};
use hort_app::use_cases::pat_validation_use_case::{PatLockoutConfig, PatValidationUseCase};
use hort_app::use_cases::test_support::{sample_repository, MockEventStore, MockIdentityProvider};

use hort_domain::entities::api_token::{ApiToken, IssuedVia, TokenKind};
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::entities::user::{AuthProvider, User};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::api_token_repository::ApiTokenRepository;
use hort_domain::ports::identity_provider::IdentityProvider;
use hort_domain::ports::user_repository::UserRepository;
use hort_domain::ports::BoxFuture;
use hort_domain::types::{Page, PageRequest};

use hort_adapters_ephemeral_memory::{InMemoryEphemeralStore, MeteredEphemeralStore};
use hort_app::metrics::client_ip_bucket;
use hort_app::use_cases::pat_validation_use_case::{
    PAT_LOCKOUT_BY_IP_COUNTER_PREFIX, PAT_LOCKOUT_BY_IP_FLAG_PREFIX,
};
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_http_core::context::{AppContext, AuthContext};
use hort_http_core::middleware::trust::{
    request_trust_layer, RequestTrust, TransportSecurity, TrustConfig,
};
use hort_http_core::test_support::{
    build_mock_ctx, with_api_token_use_case, with_auth, with_oci_public_base_url,
    with_oci_signing_key, with_oci_token_exchange,
};

use hort_http_oci::oci_routes_with_config;
use hort_http_oci::OciHttpConfig;

use ed25519_dalek::SigningKey;
use metrics_exporter_prometheus::PrometheusBuilder;

// ===========================================================================
// Custom ApiTokenRepository — `MockApiTokenRepository` returns `None` from
// `find_by_prefix`, but the PAT validator needs a real lookup. Smallest
// possible repo that supports both `find_by_prefix` (validator hot path)
// and `find_by_id` (unused here, but the trait demands it).
// ===========================================================================

#[derive(Default)]
struct InMemoryApiTokenRepo {
    by_prefix: Mutex<Vec<ApiToken>>,
    /// How many times the validator's hot-path lookup ran.
    ///
    /// "The credential was refused before it was validated" has no wire
    /// representation — a refusal and a rejection are different status
    /// codes but neither says whether the PAT was looked up. This counter
    /// is the observable: `PatValidationUseCase` cannot reach a verdict
    /// on a `hort_pat_*` plaintext without resolving its prefix here, so
    /// zero lookups means no validator ran.
    prefix_lookups: std::sync::atomic::AtomicUsize,
}

impl InMemoryApiTokenRepo {
    fn new() -> Self {
        Self::default()
    }

    fn seed(&self, token: ApiToken) {
        self.by_prefix.lock().unwrap().push(token);
    }

    fn prefix_lookups(&self) -> usize {
        self.prefix_lookups
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl ApiTokenRepository for InMemoryApiTokenRepo {
    fn insert(&self, token: &ApiToken) -> BoxFuture<'_, DomainResult<()>> {
        self.by_prefix.lock().unwrap().push(token.clone());
        Box::pin(async { Ok(()) })
    }

    fn find_by_prefix(&self, prefix: &str) -> BoxFuture<'_, DomainResult<Option<ApiToken>>> {
        self.prefix_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Snapshot the row eagerly so the returned future doesn't
        // carry a borrow of `prefix`.
        let result = self
            .by_prefix
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.token_prefix == prefix)
            .cloned();
        Box::pin(async move { Ok(result) })
    }

    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<ApiToken>> {
        let result = self
            .by_prefix
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                entity: "ApiToken",
                id: id.to_string(),
            });
        Box::pin(async move { result })
    }

    fn list_for_user(
        &self,
        _user_id: Uuid,
        _page: PageRequest,
    ) -> BoxFuture<'_, DomainResult<Page<ApiToken>>> {
        Box::pin(async {
            Ok(Page {
                items: Vec::new(),
                total: 0,
            })
        })
    }

    fn revoke(&self, _token_id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

// ===========================================================================
// Test harness
// ===========================================================================

struct Harness {
    ctx: Arc<AppContext>,
    /// The plaintext PAT the test uses on the `/v2/auth` Basic header.
    plaintext_pat: String,
    /// The repo key the test issues scopes against.
    repo_key: String,
    /// The image name segment under the repo (`<repo_key>/<image>`).
    image_name: String,
    /// The DURABLE ephemeral store the PAT validator keys its
    /// brute-force lockout into (`pat-attempt:` /
    /// `pat-attempt-counter:`). Held so the attribution tests can read
    /// WHICH bucket a failed `/v2/auth` credential landed in — the
    /// wire response is a constant `401 invalid credential` for every
    /// `PatValidationError` arm, lockout included, so the bucket key is
    /// the only observable.
    ephemeral_durable: Arc<MeteredEphemeralStore<InMemoryEphemeralStore>>,
    /// The token repository the PAT validator reads. Held so a test can
    /// assert that a refused credential reached no validator at all.
    token_repo: Arc<InMemoryApiTokenRepo>,
}

/// Build a fully-wired `AppContext` with native tokens enabled, an
/// OCI signing key wired, and one PAT seeded for `username = "alice"`.
fn build_harness() -> Harness {
    build_harness_with_lockout(PatLockoutConfig::DEFAULT)
}

/// [`build_harness`] with an operator-chosen lockout policy.
///
/// The attribution tests lower `threshold` because every failed
/// validation costs one real Argon2id verify at the production
/// parameters, which is ~9 ms in release mode but ~220 ms in the debug
/// profile the test suite runs under. Thirty of those is seven seconds
/// in one test for no additional coverage: the gate's arithmetic
/// ("engages at `threshold` failures, not before") is identical at
/// `threshold = 2`, and the threshold value itself is pinned by
/// `PatLockoutConfig::DEFAULT`'s own unit test.
fn build_harness_with_lockout(lockout: PatLockoutConfig) -> Harness {
    let handle = PrometheusBuilder::new().build_recorder().handle();
    let (ctx, mocks) = build_mock_ctx(handle);

    // -- 1. User row + active = true. --------------------------------
    let user_id = Uuid::new_v4();
    let now = Utc::now();
    let alice = User {
        id: user_id,
        username: "alice".into(),
        email: "alice@example.com".into(),
        auth_provider: AuthProvider::Local,
        external_id: None,
        display_name: Some("Alice".into()),
        is_active: true,
        is_admin: false,
        is_service_account: false,
        last_login_at: None,
        created_at: now,
        updated_at: now,
    };
    mocks.users.insert(alice);

    // -- 2. Public OCI repo so the third call (Bearer JWT to manifest)
    //       has a deterministic dispatch downstream of the auth gate.
    let mut repo = sample_repository();
    repo.key = "myrepo".into();
    repo.format = RepositoryFormat::Oci;
    repo.is_public = true;
    let repo_id = repo.id;
    mocks.repositories.insert(repo);
    let mut private_repo = sample_repository();
    private_repo.key = "private-repo".into();
    private_repo.format = RepositoryFormat::Oci;
    private_repo.is_public = false;
    mocks.repositories.insert(private_repo);

    // -- 3. PAT plaintext + Argon2id hash + `token_prefix` row. ------
    //
    // Format per `parse_pat_token_format`: `hort_pat_<32-char-base32>`,
    // total 41 bytes (9-byte `hort_pat_` prefix + 32-char body), base32
    // alphabet is `[a-z2-7]`. Build a token whose first 8 body chars are
    // the prefix index value — the validator pulls bytes [9..17] of the
    // plaintext to look up.
    let plaintext = "hort_pat_aaaaaaaabbbbbbbbccccccccdddddddd".to_string();
    assert_eq!(plaintext.len(), 41, "fixture invariant: PAT length 41");
    let token_prefix = "aaaaaaaa".to_string();
    let token_hash = hash_token(&plaintext).expect("hash");
    let token = ApiToken {
        id: Uuid::new_v4(),
        user_id,
        name: "alice-pat".into(),
        description: None,
        kind: TokenKind::Pat,
        token_hash,
        token_prefix,
        // Read-only cap: keeps the test deterministic under
        // RbacEvaluator's two-leg AND. The cap value travels into
        // the JWT only via the `evaluate_scope` path, which AND-
        // composes against the user's RBAC grants. The JWT mint
        // succeeds even if the granted subset is empty (an empty
        // granted subset is NOT an error).
        declared_permissions: vec![Permission::Read],
        repository_ids: None,
        expires_at: None,
        revoked_at: None,
        created_by_user_id: user_id,
        created_at: now,
        issued_via: IssuedVia::HttpMint,
    };

    let token_repo = Arc::new(InMemoryApiTokenRepo::new());
    token_repo.seed(token);

    // -- 4. Build the PAT validator FIRST — it threads into both the
    //       AuthenticateUseCase (so Bearer/Basic-PAT shapes route
    //       through the validator on the OCI middleware path) AND
    //       the OciTokenExchangeUseCase (handler path). Same shape as
    //       composition.rs.
    let users_for_auth: Arc<dyn UserRepository> = mocks.users.clone();
    let pat_cache = Arc::new(PatCache::new(16, Duration::from_secs(300)));
    let pat_validation_uc = Arc::new(PatValidationUseCase::new(
        token_repo.clone() as Arc<dyn ApiTokenRepository>,
        users_for_auth.clone(),
        // PAT validation writes to `pat-attempt:` /
        // `pat-attempt-counter:` keyspaces, registered as Durable.
        mocks.ephemeral_durable.clone(),
        pat_cache,
        Arc::new(SystemClock),
        lockout,
    ));

    // -- 5. Switch the AppContext to enabled-auth + wire RBAC swap.
    //       The exchange use case takes the SAME ArcSwap shape as
    //       composition (Arc<ArcSwap<RbacEvaluator>>). Crucially we
    //       call `with_pat_validation` so the bearer-auth middleware's
    //       fall-through path routes the PAT through the validator
    //       INSTEAD of the OIDC IdP (which would reject every PAT).
    let idp: Arc<dyn IdentityProvider> = Arc::new(MockIdentityProvider::new());
    let authenticate = Arc::new(
        AuthenticateUseCase::new(idp, users_for_auth.clone(), Vec::new())
            .with_pat_validation(pat_validation_uc.clone()),
    );
    // alice holds a direct `User`-subject Read grant on `myrepo` (the
    // service-account grant pattern — ADR 0012), so a scoped
    // `repository:myrepo:pull` request mints a JWT whose `access[]`
    // actually carries the granted pull action. `push` (Write) is NOT
    // granted — no Write grant and the seeded PAT cap is Read-only — so
    // the repeated-scope test can assert pull-granted / push-denied.
    let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
        PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::User(user_id),
            repository_id: Some(repo_id),
            permission: Permission::Read,
            created_at: now,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        },
    ])));
    let ctx = with_auth(
        &ctx,
        AuthContext::Enabled {
            authenticate,
            rbac: rbac.clone(),
            issuer_url: None,
        },
    );

    // -- 6. Build the OCI token exchange use case. -------------------
    let signing_key = Arc::new(OciTokenSigningKey::new(
        SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
        None,
    ));
    let public_base = "https://hort.example.com";
    let cfg = OciTokenExchangeConfig::new(
        format!("{public_base}/v2/auth"),
        "hort.example.com".to_string(),
    );
    let exchange = Arc::new(OciTokenExchangeUseCase::new(
        pat_validation_uc,
        users_for_auth.clone(),
        rbac.clone(),
        ctx.repository_access_use_case.clone(),
        ctx.served_formats
            .for_protocol(&RepositoryFormat::Oci)
            .clone(),
        signing_key.clone(),
        cfg,
    ));

    // Replace the api_token_use_case so it shares the same RBAC swap
    // (matching production wiring) — irrelevant for this test but
    // keeps the harness consistent for future scope additions.
    let api_token_use_case = Arc::new(ApiTokenUseCase::new(
        Arc::new(test_helpers_dummy_token_repo()),
        users_for_auth,
        hort_app::event_store_publisher::wrap_for_test(Arc::new(MockEventStore::new())),
        rbac,
        ApiTokenIssuanceConfig::default(),
    ));
    let ctx = with_api_token_use_case(&ctx, api_token_use_case);

    // -- 7. Wire the OCI slots on AppContext. ------------------------
    let ctx = with_oci_signing_key(&ctx, Some(signing_key));
    let ctx = with_oci_token_exchange(&ctx, Some(exchange));
    let ctx = with_oci_public_base_url(&ctx, Some(public_base.to_string()));

    Harness {
        ctx,
        plaintext_pat: plaintext,
        repo_key: "myrepo".into(),
        image_name: "library/nginx".into(),
        ephemeral_durable: mocks.ephemeral_durable.clone(),
        token_repo,
    }
}

/// `with_api_token_use_case` requires SOME ApiTokenRepository under
/// the use case — the test doesn't drive admin issuance, so a stub
/// is fine. Dummy on `find_by_prefix` (returns None) since the
/// admin path doesn't use it.
fn test_helpers_dummy_token_repo() -> impl ApiTokenRepository {
    InMemoryApiTokenRepo::new()
}

/// The production OCI router under positive evidence of TLS.
///
/// Both OCI credential boundaries refuse a presented *or issued*
/// credential on a transport with no evidence and no operator waiver, and
/// a bare `oneshot` carries no `RequestTrust` at all — which is the
/// refusing row, not a harness detail. So every flow test below runs the
/// posture a documented deployment runs: a trusted TLS-terminating proxy
/// in front. The tests that are *about* the transport decision build
/// their own trust instead, and
/// [`router_behind_trusted_proxy`] drives the real trust layer.
fn router_over_tls(ctx: &Arc<AppContext>) -> axum::Router {
    let trust = RequestTrust {
        client_ip: "203.0.113.7".parse().expect("test client address parses"),
        public_url: "https://hort.example.com/"
            .parse()
            .expect("test URL parses"),
        transport: TransportSecurity::Tls,
        peer_trusted: true,
        tls_requirement_waived: false,
    };
    oci_routes_with_config(&OciHttpConfig::default(), ctx.clone())
        .with_state(ctx.clone())
        .layer(axum::Extension(trust))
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

// ===========================================================================
// Step 1 — Request with an invalid bearer token → 401 + Bearer challenge
// with realm=…/v2/auth and service=…
//
// Why a bad-bearer probe rather than a bare anonymous GET: the
// production OCI dispatcher admits anonymous reads on public repos and
// collapses missing-on-private to NAME_UNKNOWN (anti-enumeration).
// The `oci_bearer_auth` middleware emits the Bearer challenge ONLY on
// the explicit reject path — i.e. when a token IS presented but fails
// validation. Real OCI clients trigger this same shape: docker pull
// against a private repo first probes anonymously, then on the second
// attempt presents a stale token, then on the third sees this challenge
// and goes to /v2/auth. The test pins the second attempt.
// ===========================================================================

#[test]
fn step1_invalid_bearer_emits_bearer_challenge_to_v2_auth() {
    let (status, www) = run(async {
        let h = build_harness();
        let router = router_over_tls(&h.ctx);
        let path = format!("/v2/{}/{}/manifests/v1", h.repo_key, h.image_name);
        let resp = router
            .oneshot(
                Request::get(&path)
                    // A token that:
                    // - has the JWT-shape so it does NOT route through the
                    //   PAT-prefix grammar branch in AuthenticateUseCase
                    //   (which would Argon2-verify and short-circuit with
                    //   PrefixNotFound), and
                    // - fails OCI-key verification (it's not signed by our
                    //   key), and fails OIDC validation (no IdP knows it).
                    // Result: middleware's `unauthorized_response` path,
                    // which emits the Bearer challenge.
                    .header(header::AUTHORIZATION, "Bearer not.a.real.jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let www = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_string());
        (status, www)
    });
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let www = www.expect("WWW-Authenticate header must be present");
    assert!(
        www.starts_with("Bearer"),
        "expected Bearer challenge when native tokens enabled, got: {www}"
    );
    assert!(
        www.contains(r#"realm="https://hort.example.com/v2/auth""#),
        "challenge realm must point at the production /v2/auth endpoint: {www}"
    );
    assert!(
        www.contains(r#"service="hort.example.com""#),
        "challenge service must echo the public base URL host: {www}"
    );
    assert!(
        www.contains(r#"scope="repository:myrepo/library/nginx:pull""#),
        "challenge scope must reflect the requested resource: {www}"
    );
}

#[test]
fn malformed_credential_challenge_is_identical_across_repo_visibility() {
    run(async {
        let h = build_harness();
        let ctx = with_oci_signing_key(&h.ctx, None);
        let router = router_over_tls(&ctx);
        let mut responses = Vec::new();
        for repo in ["private-repo", "myrepo", "nonexistent-repo"] {
            let path = format!("/v2/{repo}/library/nginx/manifests/v1");
            let response = router
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header::AUTHORIZATION, "Basic !!!not-base64!!!")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(headers.contains_key(header::WWW_AUTHENTICATE));
            responses.push((status, headers, body));
        }
        assert_eq!(responses[0], responses[1]);
        assert_eq!(responses[1], responses[2]);
    });
}

#[test]
fn malformed_credential_cannot_mint_an_anonymous_token() {
    // The worst of the three sites this closes: the caller asked for a
    // token, presented credential material, and used to receive one —
    // carrying public-`pull`-only authority while every request it then
    // signed believed it had authenticated. `Bearer` is in the corpus
    // for the same reason: the mint exchanges a Basic-carried PAT, so a
    // Bearer is material this surface cannot use, and minting
    // anonymously for it is the same silent downgrade.
    run(async {
        let h = build_harness();
        let colonless = base64::engine::general_purpose::STANDARD.encode("useronly");
        let non_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff]);
        for value in [
            "Basic !!!not-base64!!!".to_string(),
            format!("Basic {colonless}"),
            format!("Basic {non_utf8}"),
            "Digest secret".to_string(),
            "Bearer some.jwt.value".to_string(),
        ] {
            let response = router_over_tls(&h.ctx)
                .oneshot(
                    Request::get("/v2/auth?service=hort.example.com&scope=repository:myrepo:pull")
                        .header(header::AUTHORIZATION, value.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{value} was not refused"
            );
            assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert!(
                !body.windows(7).any(|chunk| chunk == b"\"token\""),
                "{value} was handed a token: {}",
                String::from_utf8_lossy(&body)
            );
        }
    });
}

#[test]
fn empty_credential_material_still_mints_an_anonymous_token() {
    // The other half of the split, on this surface: a scheme with
    // nothing after it and a Basic payload with an empty password carry
    // no credential, so they keep the anonymous mint that a
    // challenge-following `docker pull` of a public repository needs.
    // Only *unusable material* is refused.
    run(async {
        let h = build_harness();
        let empty_password = base64::engine::general_purpose::STANDARD.encode("user:");
        for value in [
            "Bearer   ".to_string(),
            "Basic ".to_string(),
            format!("Basic {empty_password}"),
        ] {
            let uri = format!(
                "/v2/auth?service=hort.example.com&scope=repository:{}:pull",
                h.repo_key
            );
            let response = router_over_tls(&h.ctx)
                .oneshot(
                    Request::get(&uri)
                        .header(header::AUTHORIZATION, value.clone())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{value:?} should carry no credential material"
            );
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let token = parsed["token"]
                .as_str()
                .unwrap_or_else(|| panic!("{value:?} minted no token: {parsed}"));
            assert_eq!(token.split('.').count(), 3, "anonymous token is a JWT");
        }
    });
}

// ===========================================================================
// Step 2 — `/v2/auth` with Basic <b64("oauth2:<PAT>")> → 200 + JWT body.
// ===========================================================================

#[test]
fn step2_v2_auth_with_valid_pat_mints_jwt() {
    // This pins the no-scope "ping" path: `?service=…` with no
    // `scope=` deserialises to `vec![]` and mints a token with an empty
    // `access[]`. Real `docker login` opens with exactly this scope-less
    // ping. The SCOPED paths (single + repeated `scope=`) — the ones a
    // real pull/push token request carries — are pinned by
    // `v2_auth_single_scope_mints_200_with_granted_pull` and
    // `v2_auth_repeated_scope_mints_200` below. (Before the
    // `axum_extra::extract::Query` fix those scoped requests 400'd with
    // serde_urlencoded's "expected a sequence" — the regression these
    // tests now guard.)
    let (status, body_json) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (status, body_json)
    });
    assert_eq!(status, StatusCode::OK, "PAT must mint a token: {body_json}");
    let token = body_json["token"]
        .as_str()
        .expect("response must carry `token`");
    let access_token = body_json["access_token"]
        .as_str()
        .expect("response must carry `access_token`");
    assert_eq!(
        token, access_token,
        "Distribution-Spec: `token` and `access_token` must be byte-identical"
    );
    assert_eq!(body_json["expires_in"].as_u64(), Some(300));
    assert!(
        body_json["issued_at"].as_str().is_some(),
        "issued_at must be present"
    );
    // JWT structural sanity: header.payload.signature.
    assert_eq!(
        token.split('.').count(),
        3,
        "minted token must be a JWT (header.payload.signature)"
    );
}

// ===========================================================================
// Step 2b (MR !29 regression) — the SAME mint as step 2, but under
// `AuthContext::Disabled`, driven through the REAL `oci_routes_with_config`
// router (the production `route_layer` over the merged router), NOT a
// standalone test router. The bug is masked under `Enabled` (step 2): there
// the middleware's `authenticate_bearer` validates the Basic-PAT and passes it
// through. Under a non-`Enabled` context (the deploy's disabled / BearerOnly
// shape) the PAT verifies as `NotOurToken` and, pre-fix, hit the middleware's
// `auth_disabled_token_rejected` 401 BEFORE the handler. The `/v2/auth`
// path-skip lets the request reach the handler, which mints independently of
// the auth provider. Locks the real wiring in fast CI — the `oci_auth` unit
// test only covers the middleware in isolation, on a standalone router.
// ===========================================================================

#[test]
fn step2b_v2_auth_mints_under_disabled_auth_through_real_router() {
    let (status, body_json) = run(async {
        let h = build_harness();
        // Flip the wired ctx to Disabled. `with_auth` rebuilds preserving the
        // OCI signing-key + token-exchange slots, so the mint path (which never
        // consults `AuthContext`) stays fully wired while the middleware now
        // sees a non-`Enabled` context — exactly the deploy shape that 401'd
        // pre-fix.
        let ctx = with_auth(&h.ctx, AuthContext::Disabled);
        let creds =
            base64::engine::general_purpose::STANDARD.encode(format!("oauth2:{}", h.plaintext_pat));
        let uri = format!(
            "/v2/auth?service=hort.example.com&scope=repository:{}:pull",
            h.repo_key
        );
        let router = router_over_tls(&ctx);
        let resp = router
            .oneshot(
                Request::get(&uri)
                    .header(header::AUTHORIZATION, format!("Basic {creds}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (status, body_json)
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "Basic-PAT GET /v2/auth must mint under Disabled through the REAL router, \
         not the middleware 401: {body_json}"
    );
    let token = body_json["token"]
        .as_str()
        .expect("response must carry `token`");
    assert_eq!(
        token.split('.').count(),
        3,
        "minted token must be a JWT (header.payload.signature)"
    );
}

// ===========================================================================
// Step 3 — `/v2/auth` with no Authorization now mints an ANONYMOUS token
// (#48). Rather than a 401, the Distribution-Spec token flow returns 200
// with a token so anonymous `docker pull` of a PUBLIC repo works. The 401
// Bearer challenge moves to the RESOURCE endpoint (manifest/blob), which
// still gates private repos. This SUPERSEDES the pre-#48 behaviour where
// `/v2/auth` itself 401'd on missing credentials.
// ===========================================================================

#[test]
fn step3_v2_auth_without_credentials_mints_anonymous_token() {
    // No `Authorization`, no `scope=` — a bare anonymous ping. Must be a
    // 200 with a JWT (empty `access[]`), NOT a 401 challenge.
    let recorder = PrometheusBuilder::new().build_recorder();
    let metric_handle = recorder.handle();
    let (status, www, body_json) = metrics::with_local_recorder(&recorder, || {
        run(async {
            let h = build_harness();
            let router = router_over_tls(&h.ctx);
            let resp = router
                .oneshot(
                    Request::get("/v2/auth?service=hort.example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let www = resp
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
            let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, www, body_json)
        })
    });
    // An anonymous mint is still a credential surface — the response is
    // a bearer — so it is observed, under the evidence this router
    // actually carries.
    assert!(metric_handle
        .render()
        .contains("hort_credential_transport_total{entry_point=\"oci_mint\",evidence=\"tls\"} 1"));
    assert_eq!(
        status,
        StatusCode::OK,
        "#48: /v2/auth without creds mints an anonymous token, not a 401: {body_json}"
    );
    assert!(
        www.is_none(),
        "a 200 anonymous mint carries no WWW-Authenticate challenge: {www:?}"
    );
    let token = body_json["token"]
        .as_str()
        .expect("response carries `token`");
    assert_eq!(
        token.split('.').count(),
        3,
        "anonymous token is a JWT (header.payload.signature)"
    );
}

#[test]
fn step3b_v2_auth_anonymous_public_repo_scope_mints_token() {
    // No credential + a PUBLIC-repo pull scope → 200 with a JWT. The
    // token's `access[]` (proven pull-only, nil-subject at the use-case
    // layer) lets an anonymous client pull the public repo.
    let (status, body_json) = run(async {
        let h = build_harness();
        let uri = format!(
            "/v2/auth?service=hort.example.com&scope=repository:{}:pull",
            h.repo_key
        );
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (status, body_json)
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "anonymous pull of a public repo mints a token: {body_json}"
    );
    let token = body_json["token"]
        .as_str()
        .expect("response carries `token`");
    assert_eq!(token.split('.').count(), 3, "minted token is a JWT");
}

// ===========================================================================
// `GET /v2/auth?service=<wrong-host>` → 400 with the byte-exact
// `UNSUPPORTED` envelope + `Docker-Distribution-API-Version` header.
// Credential is valid — the gate fires BEFORE PAT validation, so a valid
// credential still 400s when `service=` does not match the configured
// `aud`. The body MUST be constant `"service mismatch"` — it never echoes
// the requested/expected host (values go to the audit log only).
// ===========================================================================

#[test]
fn v2_auth_service_mismatch_returns_400_unsupported_envelope() {
    let (status, body_text, api_ver) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                // Configured aud is `hort.example.com`; the client sends a
                // different host → service= mismatch.
                Request::get("/v2/auth?service=evil.attacker.example")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let api_ver = resp
            .headers()
            .get("Docker-Distribution-API-Version")
            .map(|v| v.to_str().unwrap().to_string());
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        let body_text = String::from_utf8(body.to_vec()).unwrap();
        (status, body_text, api_ver)
    });
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "service= mismatch must be a 400 (credential never evaluated)"
    );
    // Byte-exact envelope: the SAME `UNSUPPORTED` wire shape
    // `OciError::Unsupported` already renders for the established
    // `invalid scope` 400. That shape carries `detail:null` (the
    // `WireError.detail` field has no skip_serializing_if). The message
    // is the CONSTANT `"service mismatch"` — NO reflected
    // requested/expected value in the body (the load-bearing contract is
    // "identical to the existing invalid-scope 400").
    assert_eq!(
        body_text,
        r#"{"errors":[{"code":"UNSUPPORTED","message":"service mismatch","detail":null}]}"#,
        "service-mismatch 400 body must be byte-identical to the established UNSUPPORTED \
         envelope and must NOT echo the host"
    );
    assert!(
        !body_text.contains("evil.attacker.example") && !body_text.contains("hort.example.com"),
        "the body must never reflect the requested or configured host"
    );
    assert_eq!(
        api_ver.as_deref(),
        Some("registry/2.0"),
        "Docker-Distribution-API-Version header must be present on the service-mismatch 400"
    );
}

#[test]
fn f28_v2_auth_matching_service_still_mints_200() {
    // Control: the EXACT configured host (case-insensitive — RFC 3986
    // §3.2.2) still mints a JWT. Proves the gate is a precise equality
    // check, not a blanket reject, and that the one observable change
    // is strictly the mismatch case.
    let status = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                // Mixed-case echo of the configured `hort.example.com` —
                // a conformant client echoing the challenge host with
                // different casing must NOT 400 (case-insensitive host).
                Request::get("/v2/auth?service=HORT.Example.Com")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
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
        "case-insensitive host match must still mint (no spurious service-mismatch 400)"
    );
}

// ===========================================================================
// Step 4 — Use the minted JWT to drive `GET /v2/<repo>/<name>/manifests/v1`
// AGAIN. The auth gate must accept the JWT (no 401); the downstream
// dispatch may surface 200 / 403 / 404 depending on grants — the test
// invariant is "auth passed, status != 401".
// ===========================================================================

#[test]
fn step4_minted_jwt_passes_oci_auth_gate_on_subsequent_request() {
    let final_status = run(async {
        let h = build_harness();
        let router = router_over_tls(&h.ctx);

        // First, mint the JWT via /v2/auth (no scope — see step2 note).
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let resp = router
            .clone()
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let jwt = body_json["token"].as_str().expect("token").to_string();

        // Now use it to fetch a manifest. The repo is public; a missing
        // manifest is `NAME_UNKNOWN` (404) — auth gate has CLEARLY
        // passed. Any 4xx other than 401 (or a 200) is acceptable; 401
        // would mean auth failed, which is the regression we guard.
        let path = format!("/v2/{}/{}/manifests/v1", h.repo_key, h.image_name);
        let resp = router
            .oneshot(
                Request::get(&path)
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        resp.status()
    });
    assert_ne!(
        final_status,
        StatusCode::UNAUTHORIZED,
        "JWT minted via /v2/auth must be accepted at the OCI auth gate"
    );
}

// ===========================================================================
// Step 5 — Full DOCKER LOGIN dance, hands-off: every step uses ONLY the
// data the previous step's response handed back. This is the strongest
// shape the test takes — the "Distribution-Spec-conformant mock client" path.
// ===========================================================================

#[test]
fn step5_docker_login_dance_end_to_end_via_oneshot() {
    run(async {
        let h = build_harness();
        let router = router_over_tls(&h.ctx);

        // ---- (a) Manifest GET with an invalid bearer → 401 + Bearer
        //         challenge (production OCI dispatcher admits anonymous
        //         reads on public repos and returns NAME_UNKNOWN for
        //         missing manifests; the Bearer-challenge path is
        //         reached only on the explicit-reject branch where a
        //         token IS presented but fails validation). Real
        //         clients walk this exact shape: docker pull retries
        //         with a stale token after a first anonymous probe.
        let path = format!("/v2/{}/{}/manifests/v1", h.repo_key, h.image_name);
        let resp = router
            .clone()
            .oneshot(
                Request::get(&path)
                    .header(header::AUTHORIZATION, "Bearer not.a.real.jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let www = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .expect("must challenge")
            .to_str()
            .unwrap()
            .to_string();
        let realm = parse_challenge_param(&www, "realm").expect("realm");
        let service = parse_challenge_param(&www, "service").expect("service");
        // The realm is an absolute URL — production code should never
        // hand a client a relative realm.
        assert!(
            realm.starts_with("https://"),
            "realm must be absolute: {realm}"
        );

        // ---- (b) Build the /v2/auth request from the challenge.
        //         `scope` is omitted to keep this challenge-replay
        //         minimal — it exercises the spec-required (realm,
        //         service, credential) round-trip. The scoped /v2/auth
        //         path is pinned by the dedicated scope tests below.
        let realm_url: url::Url = realm.parse().expect("realm is a URL");
        let auth_path = format!(
            "{}?service={}",
            realm_url.path(),
            urlencoding::encode(&service),
        );
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let resp = router
            .clone()
            .oneshot(
                Request::get(&auth_path)
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "step 5(b): /v2/auth with valid PAT must mint"
        );
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let jwt = v["token"].as_str().expect("token").to_string();

        // ---- (c) Replay the manifest GET with the JWT. -------------
        let resp = router
            .oneshot(
                Request::get(&path)
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "step 5(c): JWT replay must clear the OCI auth gate"
        );
    });
}

// ===========================================================================
// Scope-deserialisation regression suite (the `axum_extra::extract::Query`
// fix). Before the fix, EVERY request carrying a `scope=` query parameter
// — i.e. every real pull/push token request — failed query deserialisation
// with HTTP 400 `Failed to deserialize query string: invalid type: string
// "…", expected a sequence`, because `axum::extract::Query`
// (serde_urlencoded) cannot deserialise repeated keys into a `Vec`. These
// tests drive a real query string through the production router so the
// extractor binding (not just `parse_scope`) is exercised.
// ===========================================================================

// PRIMARY REGRESSION: a SINGLE `scope=` (exactly what crane / docker / oras
// send) must mint a 200 with a token whose `access[]` carries the granted
// action — this is the exact request that returned `400 expected a
// sequence` before the fix. `resource_name == "myrepo"` (the repo key) so
// the grant resolves deterministically.
#[test]
fn v2_auth_single_scope_mints_200_with_granted_pull() {
    let (status, body_json) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com&scope=repository:myrepo:pull")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "a single scope= must mint (not 400 expected-a-sequence): {body_json}"
    );
    let jwt = body_json["token"].as_str().expect("token present");
    let access = decode_jwt_access(jwt);
    assert!(
        access.iter().any(|e| {
            e["type"] == "repository"
                && e["name"] == "myrepo"
                && e["actions"]
                    .as_array()
                    .map(|a| a.iter().any(|x| x == "pull"))
                    .unwrap_or(false)
        }),
        "minted JWT must grant pull on myrepo: access={access:?}"
    );
}

// Real-client-shaped scope: the FULL Distribution-Spec name
// `<repo_key>/<image>` (what crane/docker actually send) must resolve to
// the hort repo keyed by the FIRST segment (`/v2/:repo_key/*tail`), grant
// the action, and the minted access[] echoes the full name. Regression for
// the scope→repo-key resolution bug, where the full name was looked up
// whole as a key → always missed → empty access[] → gated pull-through and
// hosted push silently denied.
#[test]
fn v2_auth_full_image_name_scope_resolves_and_grants_pull() {
    let (status, body_json) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        // repo key is "myrepo"; the image segment "library/nginx" rides
        // the tail. The scope carries the FULL Distribution-Spec name.
        let resp = router
            .oneshot(
                Request::get(
                    "/v2/auth?service=hort.example.com\
                     &scope=repository:myrepo/library/nginx:pull",
                )
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "full-name scope must mint: {body_json}"
    );
    let jwt = body_json["token"].as_str().expect("token present");
    let access = decode_jwt_access(jwt);
    let entry = access
        .iter()
        .find(|e| e["name"] == "myrepo/library/nginx")
        .unwrap_or_else(|| {
            panic!("full-name scope must resolve to repo `myrepo` and grant pull: {access:?}")
        });
    assert_eq!(
        entry["type"], "repository",
        "AccessEntry echoes the full requested name: {access:?}"
    );
    assert!(
        entry["actions"]
            .as_array()
            .map(|a| a.iter().any(|x| x == "pull"))
            .unwrap_or(false),
        "full-name scope must grant pull: {access:?}"
    );
}

// Repeated `scope=a&scope=b` — serde_html_form (via axum_extra) aggregates
// the repeated keys into a Vec; serde_urlencoded never could. Pull on the
// granted `myrepo` is present; push on the unknown `other/x` is not.
#[test]
fn v2_auth_repeated_scope_mints_200() {
    let (status, body_json) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                Request::get(
                    "/v2/auth?service=hort.example.com\
                     &scope=repository:myrepo:pull&scope=repository:other/x:push",
                )
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "repeated scope= must mint (not 400 expected-a-sequence): {body_json}"
    );
    let jwt = body_json["token"].as_str().expect("token present");
    let access = decode_jwt_access(jwt);
    assert!(
        access.iter().any(|e| e["name"] == "myrepo"),
        "pull on the granted myrepo must appear: {access:?}"
    );
    assert!(
        !access.iter().any(|e| e["name"] == "other/x"),
        "push on an unknown repo must not be granted: {access:?}"
    );
}

// A malformed scope must reach the INTENDED `UNSUPPORTED invalid scope`
// 400 — and must be distinguishable from the old serde_urlencoded
// "expected a sequence" 400. After the fix `not-a-valid-scope`
// deserialises fine (a 1-element Vec) and `parse_scope` is what rejects it.
#[test]
fn v2_auth_malformed_scope_returns_400_invalid_scope() {
    let (status, body_text) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com&scope=not-a-valid-scope")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    });
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a malformed scope must 400: {body_text}"
    );
    assert!(
        body_text.contains("UNSUPPORTED") && body_text.contains("invalid scope"),
        "must be the intended invalid-scope UNSUPPORTED envelope: {body_text}"
    );
    assert!(
        !body_text.contains("expected a sequence"),
        "must NOT be the serde_urlencoded deserialisation error: {body_text}"
    );
}

// Over-grant prevention on a VISIBLE repo: alice holds Read (pull) on
// `myrepo` but no Write. A `push` scope (which implies pull) must mint a
// 200 whose `access[]` carries pull but NOT push — the repo is visible, the
// action is denied, and the cap/grant AND-leg excludes it rather than
// over-granting. Rounds out the matrix alongside the unknown-repo case in
// `v2_auth_repeated_scope_mints_200`.
#[test]
fn v2_auth_scope_on_visible_repo_without_permission_excludes_push() {
    let (status, body_json) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let resp = router
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com&scope=repository:myrepo:push")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    });
    assert_eq!(
        status,
        StatusCode::OK,
        "a partial grant is not an error — must mint: {body_json}"
    );
    let jwt = body_json["token"].as_str().expect("token present");
    let access = decode_jwt_access(jwt);
    let entry = access
        .iter()
        .find(|e| e["name"] == "myrepo")
        .unwrap_or_else(|| {
            panic!("expected a myrepo access entry with the granted pull: {access:?}")
        });
    let actions: Vec<&str> = entry["actions"]
        .as_array()
        .expect("actions array")
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(
        actions.contains(&"pull"),
        "pull must be granted on the visible repo: {access:?}"
    );
    assert!(
        !actions.contains(&"push"),
        "push must be EXCLUDED — no Write grant + Read-only cap (no over-grant): {access:?}"
    );
}

// The LOW-1 scope-count cap, end-to-end through the real extractor:
// `MAX_SCOPES + 1` repeated `scope=` params deserialise fine via
// `axum_extra::extract::Query` (proving the repeated-key path scales to
// many keys) and are THEN rejected by the use-case cap with `400 too many
// scopes` — NOT a serde "expected a sequence" error and NOT a 200.
#[test]
fn v2_auth_too_many_scopes_returns_400() {
    let (status, body_text) = run(async {
        let h = build_harness();
        let creds = format!("oauth2:{}", h.plaintext_pat);
        let basic = base64::engine::general_purpose::STANDARD.encode(creds);
        let router = router_over_tls(&h.ctx);
        let mut qs = String::from("/v2/auth?service=hort.example.com");
        for i in 0..=MAX_SCOPES {
            // MAX_SCOPES + 1 entries
            qs.push_str(&format!("&scope=repository:repo{i}:pull"));
        }
        let resp = router
            .oneshot(
                Request::get(&qs)
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 8 * 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    });
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "more than MAX_SCOPES scope= params must 400: {body_text}"
    );
    assert!(
        body_text.contains("UNSUPPORTED") && body_text.contains("too many scopes"),
        "must be the too-many-scopes UNSUPPORTED envelope: {body_text}"
    );
    assert!(
        !body_text.contains("expected a sequence"),
        "must be the cap, not a serde deserialisation error: {body_text}"
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode the `access[]` array from a minted OCI JWT's payload WITHOUT
/// verifying the signature. The e2e test only needs to read the granted
/// scopes back; the signing key is internal to the use case. JWT payloads
/// are base64url (no padding) per RFC 7519.
fn decode_jwt_access(jwt: &str) -> Vec<serde_json::Value> {
    let payload_b64 = jwt.split('.').nth(1).expect("jwt has a payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("jwt payload is base64url");
    let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("jwt payload is json");
    payload
        .get("access")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default()
}

/// Pull `key="value"` (Distribution-Spec parameter shape) out of a
/// `WWW-Authenticate: Bearer …` challenge string. Returns the raw
/// (unescaped) value or `None` if the parameter is absent.
fn parse_challenge_param(www: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = www.find(&needle)? + needle.len();
    let rest = &www[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

// ===========================================================================
// Client attribution — `/v2/auth` must key the PAT brute-force lockout on
// the proxy-trust-resolved caller, not on the socket peer.
//
// The handler used to read `ConnectInfo` directly, which behind a reverse
// proxy is ONE address for every caller on earth. Thirty bad credentials
// from anywhere then locked out every `docker login`, every authenticated
// pull and every push for fifteen minutes, presenting as
// `401 invalid credential` while anonymous pulls kept working.
//
// Both tests drive the REAL `request_trust_layer` over the REAL OCI router
// so the whole chain is under test: socket peer → proxy-trust evaluation →
// `RequestTrust` extension → handler → `OciTokenExchangeRequest.client_ip`
// → `LockoutKeys`. A handler that went back to `ConnectInfo` fails them
// both, because every request below arrives from the same peer.
// ===========================================================================

/// The trusted-proxy CIDR both attribution tests deploy behind, and a
/// peer address inside it.
const PROXY_CIDR: &str = "10.0.0.0/8";
const PROXY_PEER: &str = "10.0.0.5:4444";

/// A PAT-shaped plaintext whose 8-char body prefix matches no seeded
/// row: parses, so it reaches the Argon2id sentinel verify and the
/// failure bookkeeping, and never validates.
const UNKNOWN_PAT: &str = "hort_pat_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";

/// Wrap the production OCI router in the production trust layer,
/// configured with no pinned public URL so `client_ip` comes from the
/// `X-Forwarded-For` walk for peers inside `PROXY_CIDR`.
fn router_behind_trusted_proxy(h: &Harness) -> axum::Router {
    let trust = TrustConfig::new(
        None,
        vec![PROXY_CIDR.parse().unwrap()],
        "http://0.0.0.0:8080/".parse().unwrap(),
    );
    oci_routes_with_config(&OciHttpConfig::default(), h.ctx.clone())
        .with_state(h.ctx.clone())
        .layer(request_trust_layer(trust))
}

/// One `/v2/auth` request carrying `pat` as the Basic password and
/// `forwarded_for` as the proxy-supplied client chain.
async fn v2_auth_through_proxy(
    router: &axum::Router,
    forwarded_for: &str,
    pat: &str,
) -> StatusCode {
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("oauth2:{pat}"));
    router
        .clone()
        .oneshot(
            Request::get("/v2/auth?service=hort.example.com")
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .header("x-forwarded-for", forwarded_for)
                // The same trusted proxy that supplies the client chain
                // reports the scheme it terminated. Without it the mint
                // is refused for want of transport evidence and no
                // credential reaches the validator, so neither test
                // below would observe a lockout at all.
                .header("x-forwarded-proto", "https")
                .extension(axum::extract::ConnectInfo(
                    PROXY_PEER.parse::<std::net::SocketAddr>().unwrap(),
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn lockout_flag_is_set(h: &Harness, client: &str) -> bool {
    let key = format!(
        "{PAT_LOCKOUT_BY_IP_FLAG_PREFIX}{}",
        client_ip_bucket(client.parse().unwrap())
    );
    h.ephemeral_durable.get(&key).await.unwrap().is_some()
}

async fn failure_counter(h: &Harness, client: &str) -> Option<u64> {
    let key = format!(
        "{PAT_LOCKOUT_BY_IP_COUNTER_PREFIX}{}",
        client_ip_bucket(client.parse().unwrap())
    );
    h.ephemeral_durable
        .get(&key)
        .await
        .unwrap()
        .map(|v| u64::from_be_bytes(v.as_ref().try_into().expect("8-byte counter")))
}

#[test]
fn v2_auth_lockout_buckets_are_per_forwarded_client_not_per_proxy() {
    // Two callers behind ONE trusted proxy. Both reach us from the same
    // socket peer; only `X-Forwarded-For` distinguishes them. Caller A
    // burns its budget; caller B must be untouched — and neither bucket
    // may be the proxy's.
    const CLIENT_A: &str = "203.0.113.7";
    const CLIENT_B: &str = "198.51.100.9";
    run(async {
        let h = build_harness_with_lockout(PatLockoutConfig {
            threshold: 2,
            ..PatLockoutConfig::DEFAULT
        });
        let router = router_behind_trusted_proxy(&h);

        for _ in 0..2 {
            let status = v2_auth_through_proxy(&router, CLIENT_A, UNKNOWN_PAT).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "an unknown PAT must 401 regardless of attribution"
            );
        }
        v2_auth_through_proxy(&router, CLIENT_B, UNKNOWN_PAT).await;

        assert!(
            lockout_flag_is_set(&h, CLIENT_A).await,
            "caller A reached the configured threshold and must be locked out"
        );
        assert!(
            !lockout_flag_is_set(&h, CLIENT_B).await,
            "caller B had one failure and must NOT be locked out: a shared \
             bucket would have locked it out on A's traffic"
        );
        assert_eq!(
            failure_counter(&h, CLIENT_B).await,
            Some(1),
            "caller B's own bucket must hold exactly its own one failure"
        );
        // The socket peer is a proxy, never a client. Attributing to it
        // is the deployment-wide lockout this test exists to prevent —
        // and it is what `ConnectInfo` would have produced for every
        // request above.
        assert!(
            !lockout_flag_is_set(&h, "10.0.0.5").await,
            "the proxy's own address must never carry a lockout"
        );
        assert_eq!(
            failure_counter(&h, "10.0.0.5").await,
            None,
            "the proxy's own address must never carry a failure count"
        );
    });
}

#[test]
fn v2_auth_lockout_engages_only_at_the_configured_failure_count() {
    // The arithmetic of the gate, through the real handler: below
    // threshold the bucket counts but does not trip; at threshold it
    // trips. A handler threading `None` (the pre-fix
    // `authenticate_bearer`-shaped mistake, and what `ConnectInfo`
    // yields on a router with no `ConnectInfo`) disables the lockout
    // entirely and leaves BOTH the counter and the flag absent, so this
    // fails on the first assertion rather than silently passing.
    const CLIENT: &str = "203.0.113.7";
    run(async {
        let h = build_harness_with_lockout(PatLockoutConfig {
            threshold: 3,
            ..PatLockoutConfig::DEFAULT
        });
        let router = router_behind_trusted_proxy(&h);

        v2_auth_through_proxy(&router, CLIENT, UNKNOWN_PAT).await;
        assert_eq!(
            failure_counter(&h, CLIENT).await,
            Some(1),
            "the first failure must land in the forwarded client's bucket"
        );
        assert!(
            !lockout_flag_is_set(&h, CLIENT).await,
            "one failure of three must not trip the lockout"
        );

        v2_auth_through_proxy(&router, CLIENT, UNKNOWN_PAT).await;
        assert!(
            !lockout_flag_is_set(&h, CLIENT).await,
            "two failures of three must not trip the lockout"
        );

        v2_auth_through_proxy(&router, CLIENT, UNKNOWN_PAT).await;
        assert!(
            lockout_flag_is_set(&h, CLIENT).await,
            "the third failure must trip the configured threshold"
        );
    });
}

// ===========================================================================
// The mint's credential-transport boundary.
//
// `/v2/auth` is one of the two surfaces in the system that ISSUE a
// credential, and the only one whose response is a credential on a request
// that presented none. The position this handler states, and these tests
// pin, is that a mint requires evidence of TLS or an operator waiver
// either way: the refusal protects a secret that does not exist yet, so
// keying it on what the caller sent would leave the surface that creates a
// secret out of nothing as the one with no transport rule.
//
// What each test proves is the thing the wire cannot show on its own —
// that the refusal lands BEFORE the PAT is looked up and BEFORE anything
// is minted — plus the two waiver instruments, and the envelope shape.
// The precedence table itself is specified and pinned at the predicate in
// `hort-http-core`; these are about this surface's use of it.
// ===========================================================================

/// What one `/v2/auth` request observed, beyond its status code.
struct MintOutcome {
    status: StatusCode,
    body: serde_json::Value,
    www_authenticate: Option<String>,
    metrics: String,
    /// PAT prefix lookups the validator ran during the request.
    prefix_lookups: usize,
}

/// `GET /v2/auth` under an explicit trust, with an optional Basic
/// credential and an optional unscoped waiver.
///
/// Builds its own harness **inside** the runtime, as every test here
/// must: `build_harness` constructs an in-memory ephemeral store whose
/// background timer needs a reactor.
fn mint_under_trust(
    unscoped_waiver: bool,
    trust: Option<RequestTrust>,
    with_credential: bool,
) -> MintOutcome {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (status, body, www_authenticate, prefix_lookups) =
        metrics::with_local_recorder(&recorder, || {
            run(async {
                let h = build_harness();
                let ctx = if unscoped_waiver {
                    hort_http_core::test_support::with_pat_over_http_allowed(&h.ctx, true)
                } else {
                    h.ctx.clone()
                };
                let router = {
                    let base = oci_routes_with_config(&OciHttpConfig::default(), ctx.clone())
                        .with_state(ctx);
                    match trust {
                        Some(trust) => base.layer(axum::Extension(trust)),
                        None => base,
                    }
                };
                let mut request = Request::get("/v2/auth?service=hort.example.com");
                if with_credential {
                    let basic = base64::engine::general_purpose::STANDARD
                        .encode(format!("oauth2:{}", h.plaintext_pat));
                    request = request.header(header::AUTHORIZATION, format!("Basic {basic}"));
                }
                let resp = router
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let www = resp
                    .headers()
                    .get(header::WWW_AUTHENTICATE)
                    .map(|v| v.to_str().unwrap().to_string());
                let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                (status, body, www, h.token_repo.prefix_lookups())
            })
        });
    MintOutcome {
        status,
        body,
        www_authenticate,
        metrics: handle.render(),
        prefix_lookups,
    }
}

/// A `RequestTrust` with no evidence and no waiver — the shape an
/// undeclared plaintext hop produces.
fn trust_without_evidence() -> RequestTrust {
    RequestTrust {
        client_ip: "203.0.113.7".parse().expect("test client address parses"),
        public_url: "https://hort.example.com/"
            .parse()
            .expect("test URL parses"),
        transport: TransportSecurity::Unknown,
        peer_trusted: false,
        tls_requirement_waived: false,
    }
}

/// A presented PAT on an unproven transport is refused before it is
/// validated and before anything is minted. Both halves are asserted:
/// the status alone cannot distinguish "refused the transport" from
/// "validated the PAT and then refused".
#[test]
fn a_credentialed_mint_on_an_unproven_transport_is_refused_before_validate_and_mint() {
    let outcome = mint_under_trust(false, Some(trust_without_evidence()), true);

    assert_eq!(
        outcome.status,
        StatusCode::UPGRADE_REQUIRED,
        "{}",
        outcome.body
    );
    assert_eq!(
        outcome.prefix_lookups, 0,
        "the PAT reached the validator: a refusal that happens after \
         validation has already spent an Argon2id verify on a credential it \
         was never going to accept"
    );
    assert!(
        !outcome.metrics.contains("hort_oci_v2_auth_total"),
        "the mint path ran: `/v2/auth` must be refused before either \
         `exchange` call, so no token is minted: {}",
        outcome.metrics
    );
    assert!(
        outcome
            .metrics
            .contains("hort_credential_transport_refusals_total{entry_point=\"oci_mint\"} 1"),
        "{}",
        outcome.metrics
    );
    assert_eq!(
        outcome.www_authenticate, None,
        "a refused transport advertises no challenge: the client cannot \
         satisfy one, and `/v2/auth` is exactly where a Bearer realm would \
         send it"
    );
    assert!(
        outcome.body["token"].is_null() && outcome.body["access_token"].is_null(),
        "the refusal body carries no credential: {}",
        outcome.body
    );
}

/// The stated anonymous-mint position, on the wire: a mint with no
/// credential presented is refused on the same terms, because the
/// response would still be a bearer this server signed.
#[test]
fn an_anonymous_mint_on_an_unproven_transport_is_refused_too() {
    let outcome = mint_under_trust(false, Some(trust_without_evidence()), false);
    assert_eq!(
        outcome.status,
        StatusCode::UPGRADE_REQUIRED,
        "an anonymous mint is still an issuance: {}",
        outcome.body
    );
    assert!(
        !outcome.metrics.contains("hort_oci_v2_auth_total"),
        "no anonymous token may be minted onto an unproven transport: {}",
        outcome.metrics
    );
    assert!(
        outcome
            .metrics
            .contains("hort_credential_transport_refusals_total{entry_point=\"oci_mint\"} 1"),
        "{}",
        outcome.metrics
    );
}

/// The refusing shapes a scope cannot rescue, each named: no trust
/// extension at all, positive evidence of cleartext, and a trusted proxy
/// that reported nothing. Each fixture declares a waiver, so a row passes
/// because the predicate refused one and not because the fixture forgot
/// to offer it.
#[test]
fn the_mint_refuses_the_shapes_no_scope_can_rescue() {
    for (name, trust) in [
        ("no RequestTrust on the router", None),
        (
            "Plaintext, scope declared",
            Some(RequestTrust {
                transport: TransportSecurity::Plaintext,
                tls_requirement_waived: true,
                ..trust_without_evidence()
            }),
        ),
        (
            "Unknown from a trusted proxy, scope declared",
            Some(RequestTrust {
                peer_trusted: true,
                tls_requirement_waived: true,
                ..trust_without_evidence()
            }),
        ),
    ] {
        let outcome = mint_under_trust(false, trust, true);
        assert_eq!(
            outcome.status,
            StatusCode::UPGRADE_REQUIRED,
            "{name} must be refused: {}",
            outcome.body
        );
        assert_eq!(
            outcome.prefix_lookups, 0,
            "{name}: the PAT reached the validator"
        );
        assert!(
            !outcome.metrics.contains("hort_oci_v2_auth_total"),
            "{name}: the mint path ran: {}",
            outcome.metrics
        );
    }
}

/// The refusal's wire shape on the mint: the Distribution-Spec envelope,
/// the `Upgrade` RFC 9110 §15.6.7 requires, the API-version header, and
/// the same reason literal the hosted-format plane sends.
#[test]
fn the_mint_refusal_is_the_distribution_spec_envelope_with_upgrade() {
    let (status, body, upgrade, api) = run(async {
        let h = build_harness();
        let router = oci_routes_with_config(&OciHttpConfig::default(), h.ctx.clone())
            .with_state(h.ctx.clone())
            .layer(axum::Extension(trust_without_evidence()));
        let resp = router
            .oneshot(
                Request::get("/v2/auth?service=hort.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let header_str = |name: &str| {
            resp.headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        };
        let upgrade = header_str("upgrade");
        let api = header_str("Docker-Distribution-API-Version");
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, body, upgrade, api)
    });
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(upgrade.as_deref(), Some("TLS/1.2, HTTP/1.1"));
    assert_eq!(api.as_deref(), Some("registry/2.0"));
    let errors = body["errors"].as_array().expect("errors array");
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["code"], "DENIED");
    assert_eq!(errors[0]["message"], "credential transport refused");
    assert!(errors[0]["detail"].is_null());
}

/// A declared waiver mints, and the evidence stays what was derived: a
/// waived mint reports `unknown`, not `tls`, so an operator can still see
/// how much of their token traffic has no TLS evidence behind it.
#[test]
fn a_declared_waiver_mints_and_leaves_the_evidence_alone() {
    let waived = RequestTrust {
        tls_requirement_waived: true,
        ..trust_without_evidence()
    };
    let outcome = mint_under_trust(false, Some(waived), true);
    assert_eq!(outcome.status, StatusCode::OK, "{}", outcome.body);
    assert_eq!(
        outcome.body["token"].as_str().map(|t| t.split('.').count()),
        Some(3),
        "a waived mint still mints: {}",
        outcome.body
    );
    assert_eq!(
        outcome.prefix_lookups, 1,
        "the PAT was validated on the accepted path"
    );
    assert!(
        outcome.metrics.contains(
            "hort_credential_transport_waived_total{entry_point=\"oci_mint\",scope=\"declared\"} 1"
        ),
        "{}",
        outcome.metrics
    );
    assert!(
        outcome.metrics.contains(
            "hort_credential_transport_total{entry_point=\"oci_mint\",evidence=\"unknown\"} 1"
        ),
        "a declared waiver must not restate the evidence as tls: {}",
        outcome.metrics
    );
}

/// `HORT_BEARER_ALLOW_OVER_HTTP=true` restores today's behaviour on this
/// surface. The design deliberately gives the unscoped flag to the OCI
/// mint and withholds it from `/api/v1/auth/exchange`, so this is the
/// asymmetry's OCI half. It also reaches positive evidence of cleartext,
/// which no scope can waive.
#[test]
fn the_unscoped_waiver_restores_the_mint_over_plaintext() {
    for (name, trust) in [
        (
            // What a plaintext deployment actually produces: nobody
            // reported a scheme, so there is no evidence either way.
            "Unknown",
            trust_without_evidence(),
        ),
        (
            // Positive evidence of cleartext, which no scope can waive —
            // the blunt instrument reaches it and that is the difference
            // between the two.
            "Plaintext from a trusted peer",
            RequestTrust {
                transport: TransportSecurity::Plaintext,
                peer_trusted: true,
                ..trust_without_evidence()
            },
        ),
    ] {
        let outcome = mint_under_trust(true, Some(trust), true);
        assert_eq!(outcome.status, StatusCode::OK, "{name}: {}", outcome.body);
        assert!(
            outcome.metrics.contains(
                "hort_credential_transport_waived_total{entry_point=\"oci_mint\",scope=\"unscoped\"} 1"
            ),
            "{name}: {}",
            outcome.metrics
        );
    }
}
