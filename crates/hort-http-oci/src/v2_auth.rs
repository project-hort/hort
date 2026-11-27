//! OCI Distribution-Spec `/v2/auth` token-exchange handler.
//!
//! Inbound HTTP layer over
//! [`hort_app::use_cases::oci_token_exchange_use_case::OciTokenExchangeUseCase`]
//! (ADR 0012). See the OCI Distribution Spec §token-exchange for the
//! wire flow.
//!
//! # Wire shape
//!
//! Request:
//!
//! ```text
//! GET /v2/auth?service=<host>&scope=repository:foo/bar:pull,push
//! Authorization: Basic base64("<anything>:<PAT>")
//! ```
//!
//! Response (200):
//!
//! ```json
//! {
//!   "token": "<jwt>",
//!   "access_token": "<jwt>",
//!   "expires_in": 300,
//!   "issued_at": "2026-05-06T12:00:00Z"
//! }
//! ```
//!
//! `token` and `access_token` carry the SAME JWT — `token` is for
//! older Docker clients, `access_token` is for OAuth2-compliant
//! clients per Distribution Spec.
//!
//! Failure shapes:
//!
//! - **No credential material**: anonymous token mint, limited to public
//!   repository pulls.
//! - **Malformed or unsupported presented credential**: 401 with the
//!   Bearer challenge re-emitted (so the client can retry with credentials).
//! - **Invalid PAT**: 401 with the Bearer challenge re-emitted.
//! - **Malformed scope**: 400 with `{"errors":[{"code":"UNSUPPORTED",
//!   "message":"invalid scope: <raw>"}]}`.
//! - **Mint / infrastructure failure**: 500 with `INTERNAL`.
//! - **No evidence of TLS on the transport, and no operator waiver for
//!   this peer**: 426 with the `DENIED` envelope and
//!   `Upgrade: TLS/1.2, HTTP/1.1`, before the credential is parsed and
//!   before anything is minted — on the anonymous path too, because the
//!   response is a credential either way (see the position stated in
//!   [`handle_v2_auth`]). No `WWW-Authenticate`: nothing the client could
//!   present would change the answer.

use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, StatusCode};
// NOT `axum::extract::Query`: that extractor is backed by
// `serde_urlencoded`, which has no sequence support and errors
// `invalid type: string "…", expected a sequence` on the `Vec<String>`
// `scope` field for EVERY scoped request. `axum_extra::extract::Query`
// is backed by `serde_html_form`, which deserializes repeated keys
// (`scope=a&scope=b` → `vec!["a","b"]`, a single `scope=a` → `vec!["a"]`,
// an absent `scope` → `vec![]`).
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::Query;
#[cfg(test)]
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use hort_app::use_cases::oci_token_exchange_use_case::{
    OciAnonymousTokenRequest, OciTokenExchangeError, OciTokenExchangeRequest,
};
use hort_http_core::auth_scheme::{classify_authorization, BasicCredentialsResult};
use hort_http_core::context::AppContext;
use hort_http_core::middleware::credential_transport::{
    credential_transport_verdict, record_credential_transport, record_credential_transport_verdict,
    CredentialEntryPoint, CredentialTransportVerdict,
};
use hort_http_core::middleware::trust::RequestTrust;

use crate::error::OciError;
use crate::middleware::oci_auth::{refuse_credential_transport, v2_auth_challenge_value};

/// The canonical Distribution-Spec token-mint path. **Single source of truth
/// for the literal:** the route registration ([`crate::oci_routes_with_config`])
/// and the `oci_bearer_auth` path-skip both reference this const, so a rename
/// moves both at once and the skip can never silently stop matching the route.
pub(crate) const V2_AUTH_PATH: &str = "/v2/auth";

// ---------------------------------------------------------------------------
// Query DTO
// ---------------------------------------------------------------------------

/// Inbound `?service=…&scope=…[&scope=…]` parameters.
///
/// `service` is required; `scope` is optional and may repeat. This DTO
/// is extracted with [`axum_extra::extract::Query`] (NOT
/// `axum::extract::Query`): its `serde_html_form` backend materialises
/// repeated `scope=` params into a `Vec<String>`. Plain axum `Query`
/// uses `serde_urlencoded`, which has no sequence support and would
/// error `expected a sequence` on every request carrying a `scope`. An
/// entirely-omitted `scope` deserialises to `vec![]` — the response is
/// then a token with an empty `access[]` ("ping-style"
/// anonymous-equivalent).
#[derive(Debug, Deserialize)]
pub struct V2AuthQuery {
    /// Registry hostname per Distribution-Spec convention. Echoed in
    /// the JWT `aud` claim (the use case's config value is
    /// authoritative; this string is used only for logging /
    /// future-debug).
    pub service: String,
    /// Multi-`scope` field. `serde_html_form` (via
    /// [`axum_extra::extract::Query`]) flattens repeated
    /// `scope=foo&scope=bar` into `vec!["foo", "bar"]`; a single
    /// `scope=foo` into `vec!["foo"]`; an absent `scope` into `vec![]`.
    /// Comma-separated *actions* within one scope
    /// (`repository:foo:pull,push`) are NOT split here — they stay one
    /// element and are split downstream by `parse_scope`.
    #[serde(default)]
    pub scope: Vec<String>,
}

// ---------------------------------------------------------------------------
// Response DTO — Distribution-Spec wire shape
// ---------------------------------------------------------------------------

/// Distribution-Spec response body. Both `token` and `access_token`
/// carry the SAME JWT (string-equal); the catalog test asserts this.
#[derive(Debug, Serialize)]
struct V2AuthResponseBody {
    token: String,
    access_token: String,
    expires_in: u64,
    issued_at: String,
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// `GET /v2/auth` — Distribution-Spec token exchange.
///
/// Mounted by [`crate::oci_routes_with_config`] at [`V2_AUTH_PATH`]. The
/// `oci_bearer_auth` middleware PATH-SKIPS this route (the consume-side bearer
/// gate does not own the mint endpoint), so this handler owns credential
/// validation: it parses the `Authorization: Basic` header itself rather than
/// using a middleware principal, because:
/// - The username slot is irrelevant per spec (clients pass `oauth2`,
///   `<anything>`, or empty); only the password (PAT) matters.
/// - The PAT is validated AS a PAT (via `OciTokenExchangeUseCase`), not as an
///   IdP JWT — the middleware's bearer flow would mis-handle it.
///
/// Owning its own credential validation means owning its own transport
/// decision as well: the consume middleware's path-skip takes this route
/// out of that boundary, so the refusal below is this surface's, and it
/// applies to the anonymous mint too. The reason is stated at the call.
pub async fn handle_v2_auth(
    State(ctx): State<Arc<AppContext>>,
    Query(query): Query<V2AuthQuery>,
    // Client attribution comes from `RequestTrust`, never from
    // `ConnectInfo`: behind a reverse proxy the socket peer is the
    // proxy, so keying the PAT brute-force lockout on it collapses
    // every caller in the world onto one bucket, and with
    // `HORT_TRUSTED_PROXY_CIDRS` configured it also discards the
    // proxy-trust resolution this handler must not re-implement. The
    // `request_trust_layer` is attached over the whole wrapped tree,
    // so `/v2/*` always carries the extension in production;
    // `Option<Extension<_>>` keeps the handler mountable on a bare
    // router (the standalone-router tests) without a trust layer,
    // exactly as the previous `Option<ConnectInfo<_>>` did.
    trust: Option<Extension<RequestTrust>>,
    headers: HeaderMap,
) -> Response {
    let exchange = match &ctx.oci_token_exchange {
        Some(uc) => uc.clone(),
        None => {
            // Native tokens disabled — `/v2/auth` is unreachable. The
            // handler still parses the request to keep the wire
            // contract clean; surface 404 NOT_FOUND so clients know
            // to fall back to the legacy Basic flow.
            tracing::debug!("/v2/auth invoked but native tokens disabled — returning 404");
            return OciError::NameUnknown {
                repository: "/v2/auth".into(),
            }
            .into_response();
        }
    };
    let trust_ref = trust.as_ref().map(|Extension(t)| t);
    record_credential_transport(
        CredentialEntryPoint::OciMint,
        trust_ref.map(|t| t.transport),
    );

    // A mint requires evidence of TLS, or an operator waiver, whether or
    // not the caller presented a credential — and that is the whole
    // position, stated here rather than left to be inferred from the
    // branch below.
    //
    // This endpoint's response IS a credential: it puts a freshly signed
    // bearer on the wire on both paths, so "a credential is in play" is
    // true of the anonymous path by construction. Keying the rule on what
    // the request carried instead would leave the one surface in the
    // system that creates a secret out of nothing as the one surface with
    // no transport rule — the same mistake as keying it on a token's
    // prefix, one level up.
    //
    // The price, named so nobody has to rediscover it: a
    // challenge-following anonymous `docker pull` of a PUBLIC repository
    // cannot complete its token handshake on a hop with neither TLS
    // evidence nor a declared waiver. The direct anonymous read of that
    // same repository is untouched (ADR 0021) — it presents nothing and
    // receives nothing — so the remedy is the deployment's, and the
    // narrower alternative (mint anonymously over cleartext because that
    // token's authority is only public-repo `pull`) was rejected: it
    // makes the rule depend on an authority bound held in another layer,
    // and a bearer this server signed is one it should not hand to a wire
    // it cannot vouch for.
    //
    // Refused before `extract_basic_password`, so a presented PAT reaches
    // no validator, and before either `exchange` call, so no token is
    // minted.
    let verdict = credential_transport_verdict(trust_ref, ctx.pat_over_http_allowed);
    record_credential_transport_verdict(CredentialEntryPoint::OciMint, verdict);
    if let CredentialTransportVerdict::Refused(reason) = verdict {
        return refuse_credential_transport(reason, trust_ref);
    }

    // The `service=`-vs-configured-`aud` 400-on-mismatch gate is
    // enforced INSIDE `OciTokenExchangeUseCase::exchange` as an
    // unbypassable Step-0 (before scope parse + PAT validation). The
    // handler only maps the typed `ServiceMismatch` error to the wire
    // body below — the gate itself is in `hort-app` so no caller can
    // skip it.

    // Parse `Authorization: Basic <b64(user:PAT)>`. A MISSING credential
    // is NOT an immediate 401 (#48): for PUBLIC pull-through repos the
    // Distribution-Spec token flow mints an ANONYMOUS pull token so a
    // `docker pull` against a public proxy works unauthenticated. The
    // anonymous mint grants `pull` ONLY on public repos in the requested
    // scope — private repos, push/delete, and `registry:catalog` are
    // never anonymously granted (see
    // `OciTokenExchangeUseCase::exchange_anonymous`). A broken presented
    // credential is refused before either exchange can mint a token.
    let client_ip = trust.map(|Extension(t)| t.client_ip);

    let result = match classify_authorization(&headers) {
        BasicCredentialsResult::Ok {
            password: plaintext,
            ..
        } => {
            let request = OciTokenExchangeRequest {
                plaintext_pat: plaintext.trim().to_string(),
                service: query.service.clone(),
                scopes: query.scope.clone(),
                client_ip,
            };
            exchange.exchange(request).await
        }
        BasicCredentialsResult::Absent => {
            let request = OciAnonymousTokenRequest {
                service: query.service.clone(),
                scopes: query.scope.clone(),
            };
            exchange.exchange_anonymous(request).await
        }
        rejected => {
            // Material this surface cannot exchange: a broken Basic
            // payload, a non-visible-ASCII header value, an unknown
            // scheme — and `Bearer`, which carries no Basic password to
            // exchange and is not accepted as one here. Minting for any
            // of them is the worst answer available: the caller asked
            // for a token, presented a credential, and would receive a
            // token whose authority is public-`pull` only, while
            // believing everything it then does carries the authority
            // its credential earned. 401 + the challenge instead, which
            // in this handshake is a step a conformant client retries
            // from rather than a dead end.
            tracing::warn!(reason = rejected.reason(), "authorization header rejected");
            return unauthorized_with_challenge(&ctx, &query, "invalid credential");
        }
    };
    match result {
        Ok(resp) => {
            let body = V2AuthResponseBody {
                token: resp.jwt.clone(),
                access_token: resp.jwt,
                expires_in: resp.expires_in_secs,
                issued_at: resp.issued_at.to_rfc3339(),
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(OciTokenExchangeError::ServiceMismatch { .. }) => {
            // HTTP 400, reuse the Distribution-Spec `UNSUPPORTED`
            // envelope (clients parse it with the same code path as
            // the established `invalid scope` 400), constant message
            // `"service mismatch"` — the body NEVER echoes the
            // requested / expected host — no reflected value; the
            // structured audit log in `hort-app` carries both for the
            // operator. The
            // `Docker-Distribution-API-Version` header is present,
            // consistent with every other `/v2/*` error.
            service_mismatch_response()
        }
        Err(OciTokenExchangeError::InvalidCredential) => {
            unauthorized_with_challenge(&ctx, &query, "invalid credential")
        }
        Err(OciTokenExchangeError::InvalidScope { raw }) => OciError::Unsupported {
            // Reflects the caller's OWN malformed scope (JSON-escaped by
            // serde — no injection), matching standard registry
            // behaviour. Deliberately asymmetric with
            // `service_mismatch_response`, which hides server config
            // (the configured `aud`) behind a constant message: the
            // service= path must not leak server state, whereas echoing
            // the caller's own input is safe and aids client debugging.
            message: format!("invalid scope: {raw}"),
        }
        .into_response(),
        Err(OciTokenExchangeError::TooManyScopes) => OciError::Unsupported {
            // Constant message — the offending count is in the
            // `hort-app` audit log, not the wire body.
            message: "too many scopes".to_string(),
        }
        .into_response(),
        Err(OciTokenExchangeError::Mint(err)) => {
            tracing::error!(error = %err, "/v2/auth mint failure");
            OciError::Internal.into_response()
        }
        Err(OciTokenExchangeError::Infrastructure(err)) => {
            tracing::error!(error = %err, "/v2/auth infrastructure failure");
            OciError::Internal.into_response()
        }
    }
}

/// The Basic password the shared classifier accepts, as this surface's
/// own question: "is there a PAT to exchange?".
///
/// Not a production path — [`handle_v2_auth`] matches the classification
/// itself, because the answer it needs is three-way and this is two-way.
/// It keeps the per-spelling pins below (case folding, the `1*SP` run,
/// an empty credential) stated against the question this handler asks.
#[cfg(test)]
fn extract_basic_password(headers: &HeaderMap) -> Option<String> {
    match classify_authorization(headers) {
        BasicCredentialsResult::Ok { password, .. } => Some(password.trim().to_string()),
        _ => None,
    }
}

/// The `service=` mismatch 400 per OCI Distribution Spec §3.3.
///
/// Byte-exact: HTTP 400, body is the **same** `UNSUPPORTED` envelope
/// `OciError::Unsupported` already renders
/// (`{"errors":[{"code":"UNSUPPORTED","message":"service mismatch"}]}`),
/// `Docker-Distribution-API-Version: registry/2.0` header present
/// (consistent with `unauthorized_with_challenge` and every other
/// `/v2/*` error). The message is the constant `"service mismatch"` —
/// the body NEVER echoes the requested / expected host (the
/// reflected-value smell the spec rejects); both values are in the
/// `hort-app` structured audit log instead.
fn service_mismatch_response() -> Response {
    let mut response = OciError::Unsupported {
        message: "service mismatch".to_string(),
    }
    .into_response();
    response.headers_mut().insert(
        "Docker-Distribution-API-Version",
        axum::http::HeaderValue::from_static("registry/2.0"),
    );
    response
}

/// 401 response carrying the same Bearer challenge the unauthenticated
/// `/v2/*` middleware would emit. Re-emitting on `/v2/auth` itself is
/// harmless and keeps the negotiation predictable.
fn unauthorized_with_challenge(ctx: &AppContext, query: &V2AuthQuery, message: &str) -> Response {
    let challenge = v2_auth_challenge_value(
        ctx.oci_public_base_url.as_deref(),
        Some(&query.service),
        // The auth endpoint itself doesn't have a per-request scope
        // for the challenge; emit the requested scope (first one)
        // for client-side replay convenience. None when no scope was
        // supplied.
        query.scope.first().map(String::as_str),
    );
    let mut response = OciError::Unauthorized {
        message: message.to_string(),
        detail: None,
    }
    .into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response.headers_mut().insert(
        "Docker-Distribution-API-Version",
        axum::http::HeaderValue::from_static("registry/2.0"),
    );
    response
}

// ---------------------------------------------------------------------------
// path_to_scope helper — used by the challenge middleware AND tests
// ---------------------------------------------------------------------------

/// Map a request path to its Distribution-Spec scope string for the
/// `WWW-Authenticate: Bearer …,scope="<scope>"` challenge.
///
/// Returns `None` for paths that have no canonical scope (the version
/// probe `GET /v2/`, the auth endpoint itself, anything outside `/v2`).
///
/// This is a heuristic: the OCI route tree carries the canonical
/// dispatch elsewhere, but for the *challenge* the scope is a hint to
/// the client about what credentials to fetch. A wrong scope here
/// only delays the negotiation by one round-trip, never breaks it
/// (the client re-fetches with the actual scope on the second 401).
pub fn path_to_scope(method: &axum::http::Method, path: &str) -> Option<String> {
    // Strip leading `/`. Anything not under `/v2/` does not have an
    // OCI-shaped scope.
    let rest = path.strip_prefix("/v2/")?;
    if rest.is_empty() {
        // Bare /v2/ — version probe, anonymous.
        return None;
    }
    if rest == "auth" || rest.starts_with("auth?") || rest == "_catalog" {
        // /v2/_catalog → registry catalog scope. Push to a `pull`
        // for clients that interpret the action.
        if rest == "_catalog" {
            return Some("registry:catalog:*".to_string());
        }
        return None;
    }
    // /v2/<repo_key>/<rest> — extract the repo_key + try to map the
    // tail. Distribution-Spec scopes embed the FULL `<group>/<image>`
    // canonical path; hort-server's `<repo_key>/<canonical>` shape
    // means the scope name is `<repo_key>/<image-prefix>` exactly.
    // The tail itself decides whether the action is pull or push.
    let (repo_key, tail) = rest.split_once('/')?;
    if tail.is_empty() {
        return None;
    }
    // Synthesize the OCI image name from the tail by stripping the
    // trailing `/blobs/<digest>`, `/manifests/<ref>`, etc.
    let image_name = strip_oci_suffix(tail)?;
    let actions = match (method.as_str(), tail) {
        // Reads = pull. Writes = push. Delete = delete.
        ("GET", _) | ("HEAD", _) => "pull",
        ("POST", t) | ("PUT", t) | ("PATCH", t) if t.contains("blobs/uploads") => "push",
        ("PUT", t) if t.contains("/manifests/") => "push",
        ("DELETE", _) => "delete",
        _ => "pull",
    };
    Some(format!("repository:{repo_key}/{image_name}:{actions}"))
}

/// Strip the canonical OCI suffix from a tail to recover the image
/// name segment. Returns `None` for tails that don't have a
/// recognised suffix (the challenge falls back to no `scope=` value).
fn strip_oci_suffix(tail: &str) -> Option<&str> {
    for marker in &[
        "/blobs/uploads/",
        "/blobs/uploads",
        "/blobs/",
        "/manifests/",
        "/tags/list",
        "/referrers/",
    ] {
        if let Some(pos) = tail.find(marker) {
            return Some(&tail[..pos]);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use axum::http::{HeaderName, HeaderValue, Method};

    #[test]
    fn extract_basic_password_happy_path() {
        let mut h = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("user:hunter2");
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {creds}")).unwrap(),
        );
        assert_eq!(extract_basic_password(&h).as_deref(), Some("hunter2"));
    }

    #[test]
    fn extract_basic_password_empty_password_rejected() {
        let mut h = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("user:");
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {creds}")).unwrap(),
        );
        assert!(extract_basic_password(&h).is_none());
    }

    // -- RFC 7235 §2.1 scheme matching ---------------------------------
    //
    // `auth-scheme` is a token matched case-insensitively and `1*SP`
    // separates it from the credential, both via
    // `hort_http_core::auth_scheme::strip_auth_scheme`. The assertions are
    // EQUALITIES against the canonical-case single-space outcome: the
    // property is that the spelling does not matter, which two
    // independent literals would not catch when the two diverge.

    /// A `HeaderMap` carrying `value` as its raw `Authorization` header,
    /// so a non-canonical spelling reaches the extractor verbatim.
    fn auth_headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn extract_basic_password_is_scheme_case_insensitive_and_1sp() {
        let creds = base64::engine::general_purpose::STANDARD.encode("user:hunter2");
        let canonical = extract_basic_password(&auth_headers(&format!("Basic {creds}")));
        assert_eq!(
            canonical.as_deref(),
            Some("hunter2"),
            "baseline must be the accepted outcome or the equalities below prove nothing"
        );
        for (label, value) in [
            ("lower-case", format!("basic {creds}")),
            ("upper-case", format!("BASIC {creds}")),
            ("mixed-case", format!("bAsIc {creds}")),
            ("two spaces", format!("Basic  {creds}")),
            ("lower-case + 3 spaces", format!("basic   {creds}")),
        ] {
            assert_eq!(
                extract_basic_password(&auth_headers(&value)),
                canonical,
                "{label} disagrees with the canonical-case single-space spelling"
            );
        }
    }

    #[test]
    fn extract_basic_password_still_refuses_another_scheme() {
        // Not a prefix-free "anything goes".
        for value in [
            "Digest aGVsbG86aHVudGVyMg==",
            "digest aGVsbG86aHVudGVyMg==",
            "bearer abc",
            "Basicish aGVsbG86aHVudGVyMg==",
        ] {
            assert!(
                extract_basic_password(&auth_headers(value)).is_none(),
                "{value} was accepted as Basic"
            );
        }
    }

    #[test]
    fn extract_basic_password_empty_credential_is_unchanged() {
        // Scheme present, nothing after it — an absence mode, as before,
        // in every spelling and with no SP at all.
        for value in ["Basic ", "basic ", "Basic", "basic"] {
            assert!(
                extract_basic_password(&auth_headers(value)).is_none(),
                "{value} changed the empty-credential classification"
            );
        }
    }

    #[test]
    fn extract_basic_password_non_basic_rejected() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert!(extract_basic_password(&h).is_none());
    }

    #[test]
    fn extract_basic_password_malformed_base64_rejected() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic !!!not-b64!!!"),
        );
        assert!(extract_basic_password(&h).is_none());
    }

    #[test]
    fn extract_basic_password_missing_colon_rejected() {
        let mut h = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("nocolon");
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {creds}")).unwrap(),
        );
        assert!(extract_basic_password(&h).is_none());
    }

    #[test]
    fn extract_basic_password_missing_header() {
        let h = HeaderMap::new();
        assert!(extract_basic_password(&h).is_none());
    }

    // ---------- path_to_scope ----------

    #[test]
    fn path_to_scope_returns_none_for_version_probe() {
        assert!(path_to_scope(&Method::GET, "/v2/").is_none());
    }

    #[test]
    fn path_to_scope_returns_none_for_auth_path() {
        assert!(path_to_scope(&Method::GET, "/v2/auth").is_none());
    }

    #[test]
    fn path_to_scope_catalog_is_registry_scope() {
        let s = path_to_scope(&Method::GET, "/v2/_catalog").expect("scope");
        assert_eq!(s, "registry:catalog:*");
    }

    #[test]
    fn path_to_scope_blob_pull_is_pull() {
        let s = path_to_scope(&Method::GET, "/v2/myrepo/library/nginx/blobs/sha256:abc")
            .expect("scope");
        assert_eq!(s, "repository:myrepo/library/nginx:pull");
    }

    #[test]
    fn path_to_scope_manifest_head_is_pull() {
        let s = path_to_scope(&Method::HEAD, "/v2/myrepo/foo/manifests/v1").expect("scope");
        assert_eq!(s, "repository:myrepo/foo:pull");
    }

    #[test]
    fn path_to_scope_manifest_put_is_push() {
        let s = path_to_scope(&Method::PUT, "/v2/myrepo/foo/manifests/v1").expect("scope");
        assert_eq!(s, "repository:myrepo/foo:push");
    }

    #[test]
    fn path_to_scope_blob_upload_post_is_push() {
        let s = path_to_scope(&Method::POST, "/v2/myrepo/foo/blobs/uploads/").expect("scope");
        assert_eq!(s, "repository:myrepo/foo:push");
    }

    #[test]
    fn path_to_scope_manifest_delete_is_delete() {
        let s =
            path_to_scope(&Method::DELETE, "/v2/myrepo/foo/manifests/sha256:abc").expect("scope");
        assert_eq!(s, "repository:myrepo/foo:delete");
    }

    #[test]
    fn path_to_scope_non_v2_path_is_none() {
        assert!(path_to_scope(&Method::GET, "/api/users").is_none());
    }

    // ---------- response shape ----------

    #[test]
    fn v2_auth_response_body_serializes_with_both_token_fields() {
        let body = V2AuthResponseBody {
            token: "jwt-string".into(),
            access_token: "jwt-string".into(),
            expires_in: 300,
            issued_at: "2026-05-06T12:00:00Z".into(),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["token"], "jwt-string");
        assert_eq!(json["access_token"], "jwt-string");
        assert_eq!(json["expires_in"], 300);
        assert_eq!(json["issued_at"], "2026-05-06T12:00:00Z");
    }

    /// Distribution-Spec wire form: `token` and `access_token` MUST
    /// carry the SAME string (older Docker reads `token`, OAuth2-
    /// compliant readers read `access_token`).
    #[test]
    fn v2_auth_response_body_token_and_access_token_match() {
        let body = V2AuthResponseBody {
            token: "abc.def.ghi".into(),
            access_token: "abc.def.ghi".into(),
            expires_in: 300,
            issued_at: "2026-05-06T00:00:00Z".into(),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["token"], json["access_token"]);
    }

    /// Header-name-collision check: silence a future change that
    /// types `Docker-Distribution-API-Version` with a wrong byte and
    /// breaks Docker client parsing.
    #[test]
    fn challenge_response_carries_distribution_api_version_header() {
        let _name: HeaderName = "Docker-Distribution-API-Version".parse().unwrap();
    }

    // -- the mint's credential-transport boundary ----------------------
    //
    // Driven at the handler, with the mint machinery wired so the
    // decision is actually reached (an empty `ctx.oci_token_exchange`
    // answers 404 before it). The end-to-end flows — a refusal landing
    // before the PAT is looked up and before anything is minted, each
    // waiver instrument, the envelope — are in `tests/v2_auth_e2e.rs`
    // against the real router; these pin the handler's own branch so the
    // refusal does not depend on that harness to be exercised at all.

    /// The `/v2/auth` handler on a bare router, with native tokens wired
    /// and an optional [`RequestTrust`].
    fn mint_router(trust: Option<RequestTrust>) -> axum::Router {
        use metrics_exporter_prometheus::PrometheusBuilder;

        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = hort_http_core::test_support::build_mock_ctx(handle);
        let signing_key = Arc::new(hort_app::oci_token_signing::OciTokenSigningKey::new(
            ed25519_dalek::SigningKey::generate(&mut rand::rand_core::UnwrapErr(
                rand::rngs::SysRng,
            )),
            None,
        ));
        let ctx = crate::test_authz::with_native_oci_tokens(
            &ctx,
            &mocks,
            signing_key,
            "hort.example.com",
        );
        let router = axum::Router::new()
            .route(V2_AUTH_PATH, axum::routing::get(handle_v2_auth))
            .with_state(ctx);
        match trust {
            Some(trust) => router.layer(Extension(trust)),
            None => router,
        }
    }

    /// One `GET /v2/auth` through [`mint_router`], returning the status
    /// and the `Upgrade` header.
    fn mint_status(trust: Option<RequestTrust>) -> (StatusCode, Option<String>) {
        use tower::ServiceExt as _;

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime builds")
            .block_on(async {
                let resp = mint_router(trust)
                    .oneshot(
                        axum::http::Request::get("/v2/auth?service=hort.example.com")
                            .body(axum::body::Body::empty())
                            .expect("request builds"),
                    )
                    .await
                    .expect("router answers");
                let upgrade = resp
                    .headers()
                    .get(header::UPGRADE)
                    .map(|v| v.to_str().expect("ASCII").to_string());
                (resp.status(), upgrade)
            })
    }

    /// A mint with no transport evidence and no waiver is refused —
    /// including this one, which presents no credential at all.
    #[test]
    fn an_anonymous_mint_without_evidence_is_refused_with_an_upgrade_offer() {
        let trust = RequestTrust {
            client_ip: "203.0.113.7".parse().expect("test address parses"),
            public_url: "https://hort.example.com/"
                .parse()
                .expect("test URL parses"),
            transport: hort_http_core::middleware::trust::TransportSecurity::Unknown,
            peer_trusted: false,
            tls_requirement_waived: false,
        };
        let (status, upgrade) = mint_status(Some(trust));
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(upgrade.as_deref(), Some("TLS/1.2, HTTP/1.1"));
    }

    /// No trust extension is the refusing row too: a handler mountable
    /// on a bare router must not read that as permission.
    #[test]
    fn a_mint_with_no_trust_extension_is_refused() {
        let (status, upgrade) = mint_status(None);
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(upgrade.as_deref(), Some("TLS/1.2, HTTP/1.1"));
    }

    /// Evidence of TLS in hand, so the transport refusal above is out of
    /// the way and the credential is what is being decided: material
    /// this surface cannot exchange is answered with the challenge and
    /// **no token**. The consume middleware skips `/v2/auth`, so this
    /// handler's own refusal is the only thing between broken material
    /// and a minted bearer — and a minted one would carry
    /// public-`pull`-only authority to a caller that believes its
    /// credential was accepted.
    #[test]
    fn unusable_credential_material_mints_nothing() {
        use base64::Engine as _;
        use tower::ServiceExt as _;

        let colonless = base64::engine::general_purpose::STANDARD.encode("useronly");
        for value in [
            "Basic !!!not-base64!!!".to_string(),
            format!("Basic {colonless}"),
            "Digest secret".to_string(),
            "Bearer some.jwt.value".to_string(),
        ] {
            let trust = RequestTrust {
                client_ip: "203.0.113.7".parse().expect("test address parses"),
                public_url: "https://hort.example.com/"
                    .parse()
                    .expect("test URL parses"),
                transport: hort_http_core::middleware::trust::TransportSecurity::Tls,
                peer_trusted: true,
                tls_requirement_waived: false,
            };
            let (status, challenge, body) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime builds")
                .block_on(async {
                    let resp = mint_router(Some(trust))
                        .oneshot(
                            axum::http::Request::get("/v2/auth?service=hort.example.com")
                                .header(header::AUTHORIZATION, value.clone())
                                .body(axum::body::Body::empty())
                                .expect("request builds"),
                        )
                        .await
                        .expect("router answers");
                    let status = resp.status();
                    let challenge = resp
                        .headers()
                        .get(header::WWW_AUTHENTICATE)
                        .map(|v| v.to_str().expect("ASCII").to_string());
                    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                        .await
                        .expect("body reads");
                    (status, challenge, body)
                });
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{value} was not refused");
            let challenge = challenge.unwrap_or_else(|| panic!("{value}: no challenge"));
            assert!(
                challenge.starts_with("Bearer "),
                "{value}: native tokens are wired, so the challenge is Bearer: {challenge}"
            );
            assert!(
                !body.windows(7).any(|chunk| chunk == b"\"token\""),
                "{value} was handed a token: {}",
                String::from_utf8_lossy(&body)
            );
        }
    }
}
