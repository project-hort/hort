//! OCI Distribution-Spec `/v2/auth` token-exchange use case.
//!
//! Orchestrates the full flow (see `docs/auth-catalog.md`):
//!
//! 1. Validate the Basic-as-PAT credential via [`PatValidationUseCase`].
//! 2. Parse each `scope` query parameter against the spec grammar:
//!    `<resource_type>:<resource_name>:<action>[,<action>...]`.
//! 3. For every scope: resolve the repo (or admit `registry:catalog`),
//!    map actions to `Permission` variants, evaluate via the live
//!    [`RbacEvaluator::authorize`].
//! 4. Mint a Distribution-Spec-shaped JWT carrying the granted subset,
//!    signed with the dedicated Ed25519 JWT signing key.
//!
//! # Failure model
//!
//! - [`OciTokenExchangeError::InvalidCredential`] — every
//!   [`PatValidationError`] variant collapses here. The handler maps
//!   to 401 with the Bearer challenge re-emitted.
//! - [`OciTokenExchangeError::InvalidScope`] — malformed scope, unknown
//!   resource_type, unknown action, or wildcard resource_name. Maps
//!   to 400 with the Distribution-Spec `UNSUPPORTED` envelope.
//! - **Empty granted subset is NOT an error** — the
//!   flow returns 200 with an empty `access[]` array (clients
//!   interpret it as "anonymous-equivalent"). Increments
//!   `hort_oci_v2_auth_total{result="no_grant"}`.
//!
//! # Replayability
//!
//! See [`crate::oci_token_signing`] module-level doc — the minted JWT
//! is replayable within the 5-min `exp` window. The use case ships the
//! exact wire shape the spec mandates; the handler attaches the
//! response.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use hort_domain::entities::api_token::TokenCap;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::rbac::Permission;
use hort_domain::error::DomainError;
use hort_domain::ports::user_repository::UserRepository;
use hort_domain::serving::ServedFormats;

use crate::metrics::labels;
use crate::oci_token_signing::{
    AccessEntry, OciAccessClaims, OciTokenSigningKey, RepoScopeEntry, SigningError,
    VerificationError, DEFAULT_MINT_TTL,
};
use crate::rbac::RbacEvaluator;
use crate::use_cases::pat_validation_use_case::{PatValidationError, PatValidationUseCase};
use crate::use_cases::repository_access::{AccessLevel, RepositoryAccessUseCase};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Maximum number of `scope=` parameters accepted on a single
/// `/v2/auth` request. Each repository scope drives one indexed DB
/// lookup in the Step-4 authorization loop, so an unbounded count is a
/// (PAT-gated) DoS amplification surface; this cap is the
/// defense-in-depth bound. Real OCI clients (crane / docker / oras) send
/// 1–2 scopes — 64 is generous headroom, not a protocol limit. Enforced
/// in [`OciTokenExchangeUseCase::exchange`] as a cheap, deterministic
/// request-shape gate BEFORE the Argon2 PAT verify, so no inbound
/// adapter can bypass it (mirrors the unbypassable `service=` Step-0
/// gate).
pub const MAX_SCOPES: usize = 64;

/// Raw input the handler hands to the use case.
///
/// `service` and `scopes` echo the query-string. `client_ip` is
/// threaded through so PAT validation's brute-force-lockout gate
/// continues to apply on the `/v2/auth` path.
pub struct OciTokenExchangeRequest {
    /// PAT plaintext (the password slot of the inbound `Basic` header).
    /// The username field is ignored per Distribution-Spec convention.
    pub plaintext_pat: String,
    /// Echoed `service` query parameter; logged but not currently used
    /// for routing (every hort-server instance answers for itself).
    pub service: String,
    /// Multi-`scope` query parameter values (the spec allows repeated
    /// `scope=…` entries; the inbound handler extracts them with
    /// `axum_extra::extract::Query` / `serde_html_form`, which surfaces
    /// repeated keys as a `Vec<String>`).
    pub scopes: Vec<String>,
    /// Client IP for the brute-force-lockout gate — the
    /// proxy-trust-resolved caller, which the inbound handler reads
    /// from the `RequestTrust` request extension. NEVER the raw socket
    /// peer: behind a reverse proxy that is one address for every
    /// caller, and a lockout keyed on it locks out the deployment.
    /// `None` for in-process callers (tests / CLI).
    pub client_ip: Option<IpAddr>,
}

/// Raw input for the ANONYMOUS mint path (`/v2/auth` with NO `Basic`
/// header). Carries no credential — the ABSENCE of a `plaintext_pat`
/// (this type vs [`OciTokenExchangeRequest`]) is what selects the
/// anonymous flow. No `client_ip`: there is no PAT to rate-limit. #48.
pub struct OciAnonymousTokenRequest {
    /// Echoed `service` query parameter — subject to the same
    /// Step-0 `service=`-vs-`aud` gate as the credentialed path.
    pub service: String,
    /// Multi-`scope` query parameter values (as [`OciTokenExchangeRequest`]).
    pub scopes: Vec<String>,
}

/// Successful response payload — the handler wraps this in the
/// Distribution-Spec response shape (`token` / `access_token` /
/// `expires_in` / `issued_at`).
pub struct OciTokenExchangeResponse {
    /// The minted JWT — placed in BOTH the `token` AND `access_token`
    /// response fields (the former for older Docker clients, the
    /// latter for OAuth2-compliant ones).
    pub jwt: String,
    /// `expires_in` per the spec — seconds until the JWT expires.
    pub expires_in_secs: u64,
    /// `issued_at` per the spec — ISO-8601 timestamp of mint.
    pub issued_at: DateTime<Utc>,
    /// Granted subset (echo of the JWT `access[]` for callers that
    /// want to log / metric without re-decoding the JWT).
    pub granted_subset: Vec<AccessEntry>,
}

/// Failure model — the handler maps each variant to its HTTP shape.
#[derive(Debug, Error)]
pub enum OciTokenExchangeError {
    /// The inbound `?service=<value>` query
    /// parameter does not match the configured registry audience
    /// (`OciTokenExchangeConfig.jwt_audience`). Enforced as an
    /// unbypassable Step-0 inside [`OciTokenExchangeUseCase::exchange`]
    /// (before scope parse and before PAT validation): a `service`
    /// mismatch means the client is talking to the wrong registry, so
    /// the (expensive) Argon2 PAT verify is never reached. Maps to
    /// **HTTP 400** with the Distribution-Spec `UNSUPPORTED` envelope
    /// and the constant message `"service mismatch"` — the `requested`
    /// / `expected` hosts go to the structured audit log only, never
    /// the wire body — no reflected value in the response.
    #[error("service mismatch")]
    ServiceMismatch { requested: String, expected: String },
    /// More than [`MAX_SCOPES`] `scope=` parameters were supplied in a
    /// single request. Each repository scope drives one indexed DB
    /// lookup in Step 4; an unbounded count is a (PAT-gated) DoS
    /// amplification surface. Rejected as a cheap, deterministic
    /// request-shape 400 BEFORE the Argon2 PAT verify — same tier as the
    /// `service=` and malformed-scope gates. Maps to **HTTP 400** with
    /// the Distribution-Spec `UNSUPPORTED` envelope and the constant
    /// message `"too many scopes"`; the offending count goes to the
    /// structured audit log only, never the wire body.
    #[error("too many scopes")]
    TooManyScopes,
    /// PAT validation rejected the supplied Basic credential. Maps to
    /// 401 with the Distribution-Spec error envelope + the Bearer
    /// challenge re-emitted (Distribution-Spec convention).
    #[error("invalid credential")]
    InvalidCredential,
    /// One of the `scope=…` query parameters did not parse against the
    /// `<resource_type>:<resource_name>:<action>[,…]` grammar, used
    /// an unknown `resource_type`, an unknown action, or a wildcard
    /// `resource_name`. Maps to 400 with the
    /// `{"errors":[{"code":"UNSUPPORTED",…}]}` envelope.
    #[error("invalid scope: {raw}")]
    InvalidScope { raw: String },
    /// Adapter / repository lookup blew up. Maps to 500.
    #[error("infrastructure error: {0}")]
    Infrastructure(#[from] DomainError),
    /// JWT minting failed (signing key broken). Maps to 500. Should
    /// never trigger in production.
    #[error("token mint failed: {0}")]
    Mint(#[from] SigningError),
}

/// Per-instance configuration. Threaded in by the composition root so
/// the use case has no `env::var` access.
#[derive(Debug, Clone)]
pub struct OciTokenExchangeConfig {
    /// `iss` claim value — convention: `https://<hort-host>/v2/auth`.
    pub jwt_issuer: String,
    /// `aud` claim value — registry hostname.
    pub jwt_audience: String,
    /// JWT lifetime; default [`DEFAULT_MINT_TTL`] = 5 min per spec.
    pub mint_ttl: StdDuration,
}

impl OciTokenExchangeConfig {
    /// Build with the design-doc default 5-minute TTL.
    pub fn new(jwt_issuer: String, jwt_audience: String) -> Self {
        Self {
            jwt_issuer,
            jwt_audience,
            mint_ttl: DEFAULT_MINT_TTL,
        }
    }
}

/// The use case itself.
///
/// Holds `Arc<dyn …>` for every collaborator. Composition wires this
/// once at boot; tests inject mocks via the `Arc<dyn …>` shape.
pub struct OciTokenExchangeUseCase {
    pat_validation: Arc<PatValidationUseCase>,
    users: Arc<dyn UserRepository>,
    rbac: Arc<arc_swap::ArcSwap<RbacEvaluator>>,
    repo_access: Arc<RepositoryAccessUseCase>,
    /// The repository formats the OCI routes serve. Both grant paths
    /// resolve a scope's repository through it, so a scope names only a
    /// repository the routes that would consume the token answer for: a
    /// grant on any other could never be exercised.
    served: ServedFormats,
    signing_key: Arc<OciTokenSigningKey>,
    config: OciTokenExchangeConfig,
}

impl OciTokenExchangeUseCase {
    pub fn new(
        pat_validation: Arc<PatValidationUseCase>,
        users: Arc<dyn UserRepository>,
        rbac: Arc<arc_swap::ArcSwap<RbacEvaluator>>,
        repo_access: Arc<RepositoryAccessUseCase>,
        served: ServedFormats,
        signing_key: Arc<OciTokenSigningKey>,
        config: OciTokenExchangeConfig,
    ) -> Self {
        Self {
            pat_validation,
            users,
            rbac,
            repo_access,
            served,
            signing_key,
            config,
        }
    }

    /// Steps 0, 0.5, 1 — the credential-independent request-shape gate,
    /// shared by [`exchange`](Self::exchange) (PAT) and
    /// [`exchange_anonymous`](Self::exchange_anonymous) (no credential)
    /// so the two mint paths run the IDENTICAL validation and cannot
    /// drift on:
    /// - **Step 0** — `service=`-vs-configured-`aud` match (the
    ///   unbypassable, credential-independent registry-audience gate);
    /// - **Step 0.5** — the `MAX_SCOPES` DoS bound;
    /// - **Step 1** — scope-grammar parse.
    ///
    /// Runs BEFORE any credential work (a request-shape rejection is
    /// independent of whether a credential was presented) and emits the
    /// same denial metrics on rejection.
    fn validate_service_and_parse_scopes(
        &self,
        service: &str,
        scopes: &[String],
    ) -> Result<Vec<ParsedScope>, OciTokenExchangeError> {
        // Step 0: the inbound `?service=` MUST match the configured
        // registry audience. Case-insensitive (RFC 3986 §3.2.2 — DNS
        // hostnames are case-insensitive) and whitespace-trimmed; an
        // empty requested service after trim cannot equal a non-empty
        // configured host and therefore mismatches → 400. A client that
        // sends a scheme or port (`https://host`, `host:5000`) mismatches
        // and 400s — that is itself a misconfiguration worth surfacing.
        let requested = normalize_service(service);
        let expected = normalize_service(&self.config.jwt_audience);
        if requested != expected {
            emit_verify_metric(VerifyResultLabel::ServiceMismatch);
            // Audit fact (client/config error, NOT an `error!`): both
            // values are hostnames (server config + client-echoed) — no
            // credential, no PII. The wire body stays constant; the
            // operator-debuggable detail lives here.
            tracing::info!(
                event = "oci_v2_auth_denied",
                reason = "service_mismatch",
                requested = %requested,
                expected = %expected,
                "/v2/auth rejected: service= does not match configured audience"
            );
            return Err(OciTokenExchangeError::ServiceMismatch {
                requested,
                expected,
            });
        }

        // Step 0.5: bound the scope count BEFORE parsing. Each repository
        // scope drives one indexed DB lookup in the authorization loop;
        // an unbounded `scope=` count is a DoS amplification surface.
        // Reject the largest input earliest. Reuses the `invalid_scope`
        // result label; the distinct `reason="too_many_scopes"` rides the
        // audit log.
        if scopes.len() > MAX_SCOPES {
            emit_result_metric(ResultLabel::InvalidScope);
            emit_verify_metric(VerifyResultLabel::Denied);
            tracing::info!(
                event = "oci_v2_auth_denied",
                reason = "too_many_scopes",
                count = scopes.len(),
                max = MAX_SCOPES,
                "/v2/auth rejected: scope count exceeds MAX_SCOPES"
            );
            return Err(OciTokenExchangeError::TooManyScopes);
        }

        // Step 1: parse every scope. A malformed scope is a deterministic
        // 400 regardless of credential validity.
        scopes
            .iter()
            .map(|raw| parse_scope(raw))
            .collect::<Result<_, _>>()
            .map_err(|raw| {
                emit_result_metric(ResultLabel::InvalidScope);
                emit_verify_metric(VerifyResultLabel::Denied);
                OciTokenExchangeError::InvalidScope { raw }
            })
    }

    /// Mint an ANONYMOUS pull token (#48) — the `/v2/auth` path with NO
    /// `Authorization: Basic` header. Rather than an unconditional 401,
    /// the Distribution-Spec token flow issues a token so a
    /// challenge-driven `docker pull` against a PUBLIC pull-through repo
    /// succeeds without credentials.
    ///
    /// For each requested `repository:<name>:…` scope, `pull` is granted
    /// **iff the repo is PUBLIC** — precisely when an anonymous (`None`)
    /// actor's `resolve(Read)` succeeds. That mint-side predicate is
    /// BYTE-IDENTICAL to the consume-side read gate
    /// ([`RepositoryAccessUseCase::resolve`] with `actor = None`), so
    /// mint ≡ consume: a repo the anonymous caller could not read is
    /// never echoed as grantable. Private repos, non-`pull` actions
    /// (`push`/`delete`), and the `registry:catalog` scope are NEVER
    /// anonymously granted — they are silently omitted from `access[]`.
    ///
    /// The minted JWT carries `sub = Uuid::nil()`, the anonymous
    /// sentinel: it owns no `GrantSubject::User` `PermissionGrant`s, so
    /// on consume its effective authority is `is_public`-read only (ADR
    /// 0036 — the token `access[]` is an UPPER BOUND intersected with the
    /// subject's grants, not a direct grant; an empty grants leg yields
    /// no ambient authority). An all-private / all-`push` request still
    /// mints a valid token with an EMPTY `access[]` (the Distribution-Spec
    /// "anonymous ping" token) — a 200, never a 401 — letting the client
    /// finish its handshake and then read any public repo anonymously.
    pub async fn exchange_anonymous(
        &self,
        request: OciAnonymousTokenRequest,
    ) -> Result<OciTokenExchangeResponse, OciTokenExchangeError> {
        // Steps 0, 0.5, 1 — same request-shape gate as the credentialed
        // path (service/aud match, MAX_SCOPES, scope parse).
        let parsed = self.validate_service_and_parse_scopes(&request.service, &request.scopes)?;

        // Per-scope authorization for an ANONYMOUS actor. Grant `pull`
        // iff the repo is public; nothing else is anonymously grantable.
        let mut granted: Vec<GrantedScope> = Vec::with_capacity(parsed.len());
        for scope in &parsed {
            match scope.resource_type {
                ResourceType::Repository => {
                    // Only `pull` is anonymously grantable; push/delete
                    // are never anonymous.
                    if !scope.actions.contains(&ScopeAction::Pull) {
                        continue;
                    }
                    // is_public gate — the IDENTICAL predicate the consume
                    // side applies: an anonymous (`None`) Read `resolve`
                    // over the OCI served set succeeds iff the repo EXISTS,
                    // is served by the OCI routes and is PUBLIC. A private,
                    // unserved or missing repo resolves to `Err`
                    // (anti-enumeration `NotFound`) → no grant, no leak. Resolve by the
                    // owning first-segment key (mirrors `evaluate_scope`
                    // and the `/v2/*` consume route param). The resolved
                    // row carries the repository id the grant binds to —
                    // the anonymous path gets the same per-resource
                    // binding as the credentialed one, for no extra read.
                    let repo_key = scope_name_to_repo_key(&scope.resource_name);
                    if let Ok(repo) = self
                        .repo_access
                        .resolve(&self.served, repo_key, None, AccessLevel::Read)
                        .await
                    {
                        emit_action_metric(ScopeAction::Pull.wire_str());
                        granted.push(GrantedScope {
                            entry: AccessEntry {
                                // Echo the FULL `resource_name` per the
                                // Distribution Spec (only the authz lookup
                                // uses the first segment).
                                resource_type: scope.resource_type.wire_str().to_string(),
                                name: scope.resource_name.clone(),
                                actions: vec![ScopeAction::Pull.wire_str().to_string()],
                            },
                            repo_id: repo.id,
                        });
                    }
                }
                ResourceType::Registry => {
                    // registry:catalog is never anonymously granted (no
                    // ambient authority on the anonymous surface).
                }
            }
        }

        // Metrics: an anonymous mint has no credential to reject, so the
        // verify axis is always `ok`. Grant breadth: empty → no_grant,
        // else full_grant (every granted scope received its single
        // requested `pull`).
        emit_result_metric(if granted.is_empty() {
            ResultLabel::NoGrant
        } else {
            ResultLabel::FullGrant
        });

        // Mint the JWT with the anonymous sentinel subject.
        let (access, hort_repo_scope) = project_granted_scopes(granted);
        let now = Utc::now();
        let exp = now
            + chrono::Duration::from_std(self.config.mint_ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(300));
        let claims = OciAccessClaims {
            iss: self.config.jwt_issuer.clone(),
            sub: Uuid::nil(),
            aud: self.config.jwt_audience.clone(),
            exp,
            access: access.clone(),
            hort_repo_scope: Some(hort_repo_scope),
        };
        let jwt = match self.signing_key.mint(&claims) {
            Ok(jwt) => jwt,
            Err(err) => {
                emit_verify_metric(VerifyResultLabel::Denied);
                return Err(err.into());
            }
        };
        emit_verify_metric(VerifyResultLabel::Ok);

        Ok(OciTokenExchangeResponse {
            jwt,
            expires_in_secs: self.config.mint_ttl.as_secs(),
            issued_at: now,
            granted_subset: access,
        })
    }

    /// Drive the full /v2/auth flow.
    pub async fn exchange(
        &self,
        request: OciTokenExchangeRequest,
    ) -> Result<OciTokenExchangeResponse, OciTokenExchangeError> {
        // Steps 0, 0.5, 1 — the credential-independent request-shape
        // gate (`service=`/`aud` match, `MAX_SCOPES` bound, scope-grammar
        // parse). Extracted so the anonymous path (`exchange_anonymous`)
        // runs the IDENTICAL gate — the two mint paths cannot drift on
        // request validation, in particular the unbypassable Step-0
        // service/audience check.
        let parsed = self.validate_service_and_parse_scopes(&request.service, &request.scopes)?;

        // Step 2: validate the PAT.
        let validation = self
            .pat_validation
            .validate_pat(&request.plaintext_pat, request.client_ip)
            .await
            .map_err(|err| {
                emit_result_metric(ResultLabel::InvalidCredential);
                emit_verify_metric(VerifyResultLabel::Denied);
                map_pat_error(err)
            })?;

        // Step 3: build a synthetic principal carrying the validated
        // user_id + token_cap. Authority on the OCI surface is the set
        // of the user's `GrantSubject::User` `PermissionGrant`s of `sub`
        // intersected with the token cap — and nothing else (the
        // capability-token model, ADR 0036). The principal's claims stay
        // EMPTY, so the admin short-circuit never fires on this surface:
        // the OCI `/v2/auth` token carries NO ambient admin. Authority
        // therefore resolves purely through `user_grants_authorize`
        // (User-subject grants of the user) ∩ the token cap — the
        // identical basis the consume side (`synthesize_principal_from_jwt`,
        // also `claims:[]`) re-evaluates, so mint ≡ consume by construction.
        // Admin operations authenticate via the API surface (CliSession /
        // OIDC bearer), never the OCI token.
        //
        // The validator already short-circuited on `is_active = false`
        // upstream, so a successful `validation` implies the user row
        // exists and is active. A `NotFound` here means the user was
        // deleted between PAT issuance and exchange; we surface that
        // as `Infrastructure(DomainError::NotFound)` (5xx) — same
        // shape as any other repository miss on a hot path.
        let user = self.users.find_by_id(validation.user_id).await?;
        // CAPABILITY-TOKEN MODEL (ADR 0036): the OCI /v2/auth token carries NO
        // ambient admin. The mint principal's claims stay EMPTY so the admin
        // short-circuit never fires here — authority = User-subject grants ∩ cap,
        // the identical basis the consume side (`synthesize_principal_from_jwt`,
        // also claims:[]) re-evaluates. Admin operations use the API surface, not OCI.
        let claims: Vec<String> = Vec::new();
        let principal = CallerPrincipal {
            user_id: user.id,
            external_id: user
                .external_id
                .clone()
                .unwrap_or_else(|| user.id.to_string()),
            username: user.username.clone(),
            email: user.email.clone(),
            claims,
            // Unambiguous from local context: this is the native-token
            // (PAT / service-account / cli-session) exchange path; the
            // validated token's kind is threaded straight through.
            token_kind: Some(validation.kind),
            issued_at: Utc::now(),
            token_cap: Some(validation.token_cap.clone()),
        };

        // Step 4: per-scope authorization. Build the granted subset.
        let mut granted: Vec<GrantedScope> = Vec::with_capacity(parsed.len());
        let mut requested_action_count: usize = 0;
        let mut granted_action_count: usize = 0;
        for scope in &parsed {
            let grants = self.evaluate_scope(scope, &principal).await?;
            requested_action_count += scope.actions.len();
            granted_action_count += grants.actions().len();
            for action in grants.actions() {
                emit_action_metric(action);
            }
            // Empty per-scope grant = no `access[]` entry for that
            // scope. Per Distribution-Spec convention a client that
            // requested `repository:foo:pull,push` and got back an
            // entry with `actions: ["pull"]` knows pull was granted
            // and push was not. An entirely-omitted entry signals
            // "nothing was granted on that resource".
            if let GrantedActions::OnRepo { repo_id, actions } = grants {
                granted.push(GrantedScope {
                    entry: AccessEntry {
                        resource_type: scope.resource_type.wire_str().to_string(),
                        name: scope.resource_name.clone(),
                        actions,
                    },
                    repo_id,
                });
            }
        }

        // Step 5: classify grant outcome for metrics. Empty `granted`
        // == no_grant. `granted_action_count == requested_action_count`
        // == full_grant. Anything in-between == partial_grant.
        let result_label = if requested_action_count == 0 {
            // No scopes requested at all — degenerate case (a client
            // could legitimately call /v2/auth with `service=` only,
            // for a "ping me" anonymous token). Treat as no_grant.
            ResultLabel::NoGrant
        } else if granted_action_count == 0 {
            ResultLabel::NoGrant
        } else if granted_action_count == requested_action_count {
            ResultLabel::FullGrant
        } else {
            ResultLabel::PartialGrant
        };
        emit_result_metric(result_label);

        // Step 6: mint the JWT.
        let (access, hort_repo_scope) = project_granted_scopes(granted);
        let now = Utc::now();
        let exp = now
            + chrono::Duration::from_std(self.config.mint_ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(300));
        let claims = OciAccessClaims {
            iss: self.config.jwt_issuer.clone(),
            sub: validation.user_id,
            aud: self.config.jwt_audience.clone(),
            exp,
            access: access.clone(),
            hort_repo_scope: Some(hort_repo_scope),
        };
        let jwt = match self.signing_key.mint(&claims) {
            Ok(jwt) => jwt,
            Err(err) => {
                // Mint failure — signing key broken: the mint-path
                // failure maps to `denied`. The existing
                // `error!` at the inbound site (v2_auth.rs) stays; this
                // is the verify-axis counter only.
                emit_verify_metric(VerifyResultLabel::Denied);
                return Err(err.into());
            }
        };

        // Mint path succeeded: PAT validated + JWT minted (`ok`).
        // Orthogonal to `hort_oci_v2_auth_total` (grant breadth) —
        // this is the verify-outcome axis.
        emit_verify_metric(VerifyResultLabel::Ok);

        Ok(OciTokenExchangeResponse {
            jwt,
            expires_in_secs: self.config.mint_ttl.as_secs(),
            issued_at: now,
            granted_subset: access,
        })
    }

    /// Resolve one parsed scope into the granted-actions subset.
    async fn evaluate_scope(
        &self,
        scope: &ParsedScope,
        principal: &CallerPrincipal,
    ) -> Result<GrantedActions, OciTokenExchangeError> {
        let rbac = self.rbac.load();
        match scope.resource_type {
            ResourceType::Repository => {
                // Resolve the OWNING repo. OCI routes are
                // `/v2/:repo_key/*tail`, so the hort repo is keyed by the
                // FIRST path segment while the Distribution-Spec scope
                // `resource_name` is the FULL `<repo_key>/<image>` name a
                // real client sends (e.g. `dockerhub-proxy/library/alpine`).
                // Resolve by the first segment so the mint-side grant
                // matches the consume-side gate, which resolves the same
                // way (`WriteRepoAccess` / `ReadRepoAccess` use the
                // `:repo_key` route param). Looking up the full name as a
                // key would always miss for one-repo-many-images mounts —
                // empty `access[]` — and silently deny gated pull-through
                // and hosted push.
                //
                // A miss — no repository, or one the OCI routes do not
                // serve — still means the user requested a scope on a repo
                // they cannot use; per anti-enumeration discipline we
                // surface "no grant" for that scope (NOT a 404), so the
                // OCI client falls through to the storage layer's existing
                // NAME_UNKNOWN handling. The echoed `AccessEntry.name`
                // (built in `exchange`) stays the FULL `resource_name` per
                // the Distribution Spec — only the authz lookup uses the
                // first segment.
                let repo_key = scope_name_to_repo_key(&scope.resource_name);
                let repo_id = match self
                    .repo_access
                    .find_repo_id_by_key_unchecked(&self.served, repo_key)
                    .await
                {
                    Ok(Some(id)) => id,
                    Ok(None) => return Ok(GrantedActions::empty()),
                    Err(crate::error::AppError::Domain(d)) => return Err(d.into()),
                    Err(other) => {
                        return Err(OciTokenExchangeError::Infrastructure(
                            DomainError::Invariant(format!("repo lookup error: {other}")),
                        ));
                    }
                };
                let mut granted_actions = Vec::with_capacity(scope.actions.len());
                for action in &scope.actions {
                    if rbac.authorize(principal, action.required_permission(), Some(repo_id)) {
                        granted_actions.push(action.wire_str().to_string());
                    }
                }
                if granted_actions.is_empty() {
                    return Ok(GrantedActions::Nothing);
                }
                Ok(GrantedActions::OnRepo {
                    repo_id,
                    actions: granted_actions,
                })
            }
            ResourceType::Registry => {
                // Registry/catalog scope is VESTIGIAL under the capability model: the
                // consume `_catalog` handler is capability-scoped (lists per-repo
                // Read-visible repos; it never reads a registry:catalog scope from the
                // token). With no ambient admin, the mint must not echo an unenforced
                // registry:catalog grant. Return empty.
                Ok(GrantedActions::empty())
            }
        }
    }

    /// The single consume-side verify entrypoint for an
    /// inbound `/v2/*` `Authorization: Bearer <jwt>`.
    ///
    /// This is the Entry-7 "bespoke validation" closure: the
    /// `match key.verify(...)` arm logic and the principal synthesis
    /// that used to live inlined in `hort-http-oci`'s `oci_bearer_auth`
    /// middleware move here, behind a typed [`OciVerifyOutcome`] the
    /// middleware maps without ever inspecting [`VerificationError`].
    ///
    /// The Ed25519 sign/verify primitive ([`OciTokenSigningKey`]) is
    /// **unchanged** — it is the OCI Distribution-Spec issuer
    /// mechanism, not bespoke-by-choice. The expected
    /// audience is `self.config.jwt_audience` — the **same** value the
    /// mint side embeds in the JWT `aud` claim. Centralising both
    /// derivations on this one config field eliminates the latent
    /// mint/consume aud-derivation drift (the consume side previously
    /// re-derived `host_of(oci_public_base_url)` independently).
    #[tracing::instrument(skip_all)]
    pub fn verify_inbound(&self, jwt: &str) -> OciVerifyOutcome {
        match self.signing_key.verify(jwt, &self.config.jwt_audience) {
            Ok(claims) => match synthesize_principal_from_jwt(&claims) {
                Some(principal) => {
                    emit_verify_metric(VerifyResultLabel::Ok);
                    OciVerifyOutcome::Verified(Box::new(principal))
                }
                // Signature and `aud` are ours, but the token carries no
                // per-repository scope claim — it cannot be minted that
                // way today. HARD reject, NOT `NotOurToken`: the token
                // verified against our key, so falling through to the
                // IdP validator would be wrong on a token we issued.
                None => {
                    emit_verify_metric(VerifyResultLabel::Denied);
                    tracing::info!(
                        event = "oci_bearer_rejected",
                        reason = "missing_resource_scope",
                        "oci_bearer_auth: native OCI JWT rejected"
                    );
                    OciVerifyOutcome::Rejected(OciVerifyRejection::MissingResourceScope)
                }
            },
            // Not an hort-server-OCI-minted JWT (bad signature /
            // structurally not ours). Fall through to the IdP-JWT
            // validator. NOT counted `denied` — a fall-through is not
            // a denial (counting it would double-count against the IdP
            // path's own telemetry).
            Err(VerificationError::InvalidSignature) | Err(VerificationError::Malformed { .. }) => {
                OciVerifyOutcome::NotOurToken
            }
            // Structurally-ours token that is invalid (expired / wrong
            // audience). HARD reject — the middleware must NOT fall
            // through.
            Err(VerificationError::Expired) => {
                emit_verify_metric(VerifyResultLabel::Denied);
                tracing::info!(
                    event = "oci_bearer_rejected",
                    reason = "expired",
                    "oci_bearer_auth: native OCI JWT rejected"
                );
                OciVerifyOutcome::Rejected(OciVerifyRejection::Expired)
            }
            Err(VerificationError::InvalidAudience) => {
                emit_verify_metric(VerifyResultLabel::Denied);
                tracing::info!(
                    event = "oci_bearer_rejected",
                    reason = "invalid_audience",
                    "oci_bearer_auth: native OCI JWT rejected"
                );
                OciVerifyOutcome::Rejected(OciVerifyRejection::InvalidAudience)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Consume-side verify outcome
// ---------------------------------------------------------------------------

/// Outcome of verifying an inbound `/v2/*` bearer against the OCI
/// signing key. Typed so the inbound middleware maps arms without
/// inspecting [`VerificationError`] (the Entry-7 "bespoke validation"
/// the auth-catalog flags moves behind this).
#[derive(Debug)]
pub enum OciVerifyOutcome {
    /// JWT verified against the active OR previous OCI signing key.
    /// Carries the synthesized principal (built in `hort-app`, not the
    /// inbound crate).
    Verified(Box<CallerPrincipal>),
    /// Not an hort-server-OCI-minted JWT (bad signature / structurally
    /// not ours). The middleware falls through to the IdP-JWT
    /// validator.
    NotOurToken,
    /// A structurally-ours token that is invalid (expired / wrong
    /// audience). The middleware rejects with the OCI 401 challenge —
    /// it must NOT fall through.
    Rejected(OciVerifyRejection),
}

/// Why a structurally-ours OCI JWT was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciVerifyRejection {
    /// Token's `exp` is in the past.
    Expired,
    /// `aud` claim did not match the configured audience.
    InvalidAudience,
    /// Correctly signed for the right audience, but the private
    /// `hort_repo_scope` claim is absent — so the token states no
    /// binding between the actions it grants and the repositories it
    /// grants them on.
    ///
    /// Only a token minted before that claim existed can be in this
    /// state. The answer is **fail-closed**: a 401 with the `/v2/auth`
    /// challenge, which is the Distribution-Spec flow working as
    /// designed — the client re-mints and retries, and a mint TTL is
    /// minutes. Honouring the token instead would mean reviving the
    /// flat union of `access[]` for the token's remaining life, i.e.
    /// keeping the path where an action granted on one repository
    /// authorises it on every other repository the token names.
    MissingResourceScope,
}

/// Build a synthetic [`CallerPrincipal`] from the OCI JWT claims.
///
/// Pure (claims → principal, no I/O) and validation logic, so it lives
/// with the verifier in `hort-app` rather than in the inbound format
/// crate, which keeps no bespoke validation.
///
/// The JWT's grant becomes a [`TokenCap`] so downstream
/// `RbacEvaluator::authorize` applies the cap leg. The cap is
/// **per-resource**: it is built from the private `hort_repo_scope`
/// claim, which binds each action to the repository id the mint
/// authorised it against, so an action granted on one repository does
/// not authorise it on another. `permissions` carries the union — the
/// flat upper bound every other cap consumer reads — and
/// `per_repository_permissions` carries the binding that decides.
///
/// `repository_ids` stays `None`. The per-repository map already states
/// the repository bound of this cap, and a second field restating it
/// would be a second place to keep correct: the two could disagree, and
/// only one of them would be consulted at any given call site. Its
/// meaning is unchanged for every other token kind.
///
/// Returns `None` when `hort_repo_scope` is absent, which is a token
/// minted before the claim existed. The caller turns that into a hard
/// rejection — see [`OciVerifyRejection::MissingResourceScope`]. The
/// previous behaviour, a flat union of every action across every
/// `access[]` entry, is what that rejection exists to avoid: it let a
/// token minted for `repository:A:push` + `repository:B:pull` write to
/// B, because the union discarded the per-entry binding the
/// Distribution Spec's `access` array exists to express.
///
/// Authority remains bounded by the user's *current* grants either way
/// — `RbacEvaluator::authorize` re-resolves them on every call — but
/// that bound is about the subject, not about the token: a narrow
/// credential handed to a CI job must do what it was issued for and
/// nothing else its subject happens to be able to do.
fn synthesize_principal_from_jwt(claims: &OciAccessClaims) -> Option<CallerPrincipal> {
    let repo_scope = claims.hort_repo_scope.as_ref()?;
    let mut permissions: Vec<Permission> = Vec::new();
    let mut per_repository: BTreeMap<Uuid, Vec<Permission>> = BTreeMap::new();
    for entry in repo_scope {
        let bound = per_repository.entry(entry.repo).or_default();
        for action in &entry.actions {
            // Unknown action strings are skipped rather than rejected:
            // the mint only ever writes the three the parser accepts, so
            // an unknown one is a token from a future vocabulary and
            // dropping it is the narrowing answer.
            let Some(perm) = ScopeAction::from_wire(action).map(ScopeAction::required_permission)
            else {
                continue;
            };
            if !bound.contains(&perm) {
                bound.push(perm);
            }
            if !permissions.contains(&perm) {
                permissions.push(perm);
            }
        }
    }
    Some(CallerPrincipal {
        user_id: claims.sub,
        external_id: format!("oci-jwt:{}", claims.sub),
        username: format!("oci-jwt:{}", claims.sub),
        email: String::new(),
        // The bespoke OCI `/v2/auth` JWT path is not a
        // native-token (`authenticate_pat`) path and does not resolve
        // `claim_mappings`; it carries no claims. Authority
        // is the JWT-derived `token_cap` only. `token_kind = None` per
        // the non-native principal-build convention (OIDC / local set
        // `None`; only `authenticate_pat` sets `Some(validation.kind)`).
        claims: Vec::new(),
        token_kind: None,
        issued_at: claims.exp,
        token_cap: Some(TokenCap {
            permissions,
            repository_ids: None,
            per_repository_permissions: Some(per_repository),
        }),
    })
}

/// Normalize a `service=` / `aud` host for
/// the Step-0 mismatch predicate: ASCII-lowercase + trim. Host
/// comparison is case-insensitive per RFC 3986 §3.2.2 (DNS hostnames
/// are case-insensitive). Bare host only — no scheme/port
/// stripping: a `service=` carrying a scheme or
/// port is itself a misconfiguration and mismatches → 400.
fn normalize_service(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Map a Distribution-Spec repository scope `resource_name` to the hort
/// repo key that owns it.
///
/// OCI routes are `/v2/:repo_key/*tail` — the hort repo is keyed by the
/// FIRST path segment and the image lives in the tail. The scope's
/// `resource_name` carries the FULL `<repo_key>/<image>` name (e.g.
/// `dockerhub-proxy/library/alpine`), so the owning repo key is
/// everything before the first `/`. A name with no `/` (a bare repo
/// scope such as `hort-oci`) is its own key. This mirrors
/// `hort_http_oci::v2_auth::path_to_scope`'s `split_once('/')` and the
/// first-segment resolution the `/v2/*` consume path uses, so the
/// mint-side grant and the consume-side gate agree on the same repo.
fn scope_name_to_repo_key(resource_name: &str) -> &str {
    resource_name
        .split_once('/')
        .map(|(key, _image)| key)
        .unwrap_or(resource_name)
}

// ---------------------------------------------------------------------------
// Scope grammar
// ---------------------------------------------------------------------------

/// Parsed shape of one `scope=…` query-string entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScope {
    pub resource_type: ResourceType,
    pub resource_name: String,
    pub actions: Vec<ScopeAction>,
}

/// Distribution-Spec resource-type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceType {
    Repository,
    Registry,
}

impl ResourceType {
    fn wire_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Registry => "registry",
        }
    }
}

/// Distribution-Spec action discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeAction {
    Pull,
    Push,
    Delete,
}

impl ScopeAction {
    /// Inverse of [`Self::wire_str`] — parse a Distribution-Spec action
    /// string. `None` for anything outside `{pull, push, delete}`.
    ///
    /// The consume side reads actions back off the minted token, so the
    /// string-to-action rule lives here rather than being re-typed
    /// there: one spelling of the mapping, used in both directions.
    fn from_wire(s: &str) -> Option<Self> {
        match s {
            "pull" => Some(Self::Pull),
            "push" => Some(Self::Push),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }

    fn wire_str(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Push => "push",
            Self::Delete => "delete",
        }
    }

    /// Map to the internal `Permission` enum: `pull → Read`,
    /// `push → Write` (push implies pull — the
    /// caller checks both Read AND Write when push is requested),
    /// `delete → Delete`.
    fn required_permission(self) -> Permission {
        match self {
            Self::Pull => Permission::Read,
            Self::Push => Permission::Write,
            Self::Delete => Permission::Delete,
        }
    }
}

/// Per-scope authorization outcome. Kept distinct from [`AccessEntry`]
/// because an empty grant produces no `access[]` entry at all.
///
/// Two variants rather than a `Vec<String>` beside an `Option<Uuid>`:
/// the minted token binds every granted action to the repository it was
/// authorised against, and carrying the id out of the authorization step
/// (where it is already in hand) is what makes that binding free on both
/// sides. As separate variants there is no "actions without a
/// repository" state to check for and fail on at mint time — the
/// property holds by construction.
enum GrantedActions {
    /// Nothing was granted: a repository that missed, a resource type
    /// that grants nothing, or every requested action denied. There is
    /// no repository to bind to because there is no grant.
    Nothing,
    /// Actions granted on a resolved repository.
    OnRepo { repo_id: Uuid, actions: Vec<String> },
}

impl GrantedActions {
    fn empty() -> Self {
        Self::Nothing
    }

    /// The granted actions, for the metric + grant-breadth accounting
    /// that does not care which repository they landed on.
    fn actions(&self) -> &[String] {
        match self {
            Self::Nothing => &[],
            Self::OnRepo { actions, .. } => actions,
        }
    }
}

/// One granted scope as the mint resolved it: the Distribution-Spec
/// `access[]` view and the repository id its actions were authorised
/// against, held together so the two cannot be assembled separately.
struct GrantedScope {
    entry: AccessEntry,
    repo_id: Uuid,
}

/// Project the resolved grants into the two claim views the minted JWT
/// carries — the spec-shaped `access[]` and the private
/// `hort_repo_scope`.
///
/// Both views come out of this one function from one input, so a change
/// cannot extend one and leave the other behind. Two independently
/// assembled views of the same grant is how mint and consume diverged
/// before (ADR 0036).
///
/// `hort_repo_scope` is the per-repository **union** of the actions.
/// Two `access[]` entries whose `resource_name`s share a first path
/// segment resolve to the same repository — `proxy/library/alpine` and
/// `proxy/library/nginx` are both repo `proxy` — and every
/// consume-side gate decides against a repository, so the repository
/// is the finest unit there is to bind to. The entries stay separate in
/// `access[]`, which is what the client reads.
///
/// Claim order is by repository id (`BTreeMap`), so the same grant set
/// mints the same claim regardless of the order the scopes arrived in.
fn project_granted_scopes(granted: Vec<GrantedScope>) -> (Vec<AccessEntry>, Vec<RepoScopeEntry>) {
    let mut access: Vec<AccessEntry> = Vec::with_capacity(granted.len());
    let mut per_repo: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
    for scope in granted {
        let slot = per_repo.entry(scope.repo_id).or_default();
        for action in &scope.entry.actions {
            if !slot.iter().any(|seen| seen == action) {
                slot.push(action.clone());
            }
        }
        access.push(scope.entry);
    }
    let repo_scope = per_repo
        .into_iter()
        .map(|(repo, actions)| RepoScopeEntry { repo, actions })
        .collect();
    (access, repo_scope)
}

/// Parse one raw `scope=…` value. Returns the raw string on failure
/// so the caller can emit it in the `UNSUPPORTED` envelope.
///
/// Grammar: `<resource_type>:<resource_name>:<action>[,<action>...]`.
/// - `resource_type` ∈ {`repository`, `registry`}.
/// - `resource_name` cannot contain `*` (wildcard rejection).
/// - `action` ∈ {`pull`, `push`, `delete`}.
/// - **`push` implies `pull`** per spec — the parser auto-promotes
///   `push` to `pull,push` (with deduplication) so downstream evaluation
///   checks both legs.
pub fn parse_scope(raw: &str) -> Result<ParsedScope, String> {
    // Distribution-Spec uses ':' as the separator. resource_name MAY
    // contain '/' (canonical for `<group>/<image>`); split on the
    // FIRST and LAST ':' so the middle (the name) is preserved.
    let first = raw.find(':').ok_or_else(|| raw.to_string())?;
    let after_first = &raw[first + 1..];
    let last_in_after = after_first.rfind(':').ok_or_else(|| raw.to_string())?;
    let last_abs = first + 1 + last_in_after;

    let resource_type = &raw[..first];
    let resource_name = &raw[first + 1..last_abs];
    let actions_str = &raw[last_abs + 1..];

    if resource_name.is_empty() || actions_str.is_empty() {
        return Err(raw.to_string());
    }
    if resource_name.contains('*') {
        return Err(raw.to_string());
    }

    let resource_type = match resource_type {
        "repository" => ResourceType::Repository,
        "registry" => ResourceType::Registry,
        _ => return Err(raw.to_string()),
    };

    if matches!(resource_type, ResourceType::Registry) && resource_name != "catalog" {
        // The spec only defines `registry:catalog:*`; reject any other
        // shape so future spec extensions surface as deliberate
        // additions rather than silent acceptances.
        return Err(raw.to_string());
    }

    let mut actions: Vec<ScopeAction> = Vec::new();
    for raw_action in actions_str.split(',') {
        let action = match raw_action.trim() {
            "pull" => ScopeAction::Pull,
            "push" => {
                // push implies pull — pre-seed pull if not already present.
                if !actions.contains(&ScopeAction::Pull) {
                    actions.push(ScopeAction::Pull);
                }
                ScopeAction::Push
            }
            "delete" => ScopeAction::Delete,
            "*" => {
                // The spec uses `*` as a wildcard *for the catalog
                // grant only*. We accept `registry:catalog:*` as
                // shorthand for `pull` (the only meaningful catalog
                // action today); everything else stays a hard reject.
                if matches!(resource_type, ResourceType::Registry) {
                    ScopeAction::Pull
                } else {
                    return Err(raw.to_string());
                }
            }
            _ => return Err(raw.to_string()),
        };
        if !actions.contains(&action) {
            actions.push(action);
        }
    }

    Ok(ParsedScope {
        resource_type,
        resource_name: resource_name.to_string(),
        actions,
    })
}

// ---------------------------------------------------------------------------
// Metrics — `hort_oci_v2_auth_total{result}` + `…_scope_actions_granted_total`
//           + `hort_oci_auth_verify_total{result}`
// ---------------------------------------------------------------------------

const RESULT_METRIC: &str = "hort_oci_v2_auth_total";
const SCOPE_ACTIONS_METRIC: &str = "hort_oci_v2_auth_scope_actions_granted_total";
/// Verify-outcome axis across BOTH the mint
/// (`/v2/auth`) and consume (`/v2/*` bearer) paths. Orthogonal to
/// `hort_oci_v2_auth_total` (grant breadth) — emitted at the `hort-app`
/// layer that owns the verify decision (one metric, one layer, no
/// double-count). Catalog row: `docs/metrics-catalog.md`.
const VERIFY_METRIC: &str = "hort_oci_auth_verify_total";

#[derive(Debug, Clone, Copy)]
enum ResultLabel {
    FullGrant,
    PartialGrant,
    NoGrant,
    InvalidScope,
    InvalidCredential,
}

impl ResultLabel {
    fn wire(self) -> &'static str {
        match self {
            Self::FullGrant => "full_grant",
            Self::PartialGrant => "partial_grant",
            Self::NoGrant => "no_grant",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidCredential => "invalid_credential",
        }
    }
}

/// `hort_oci_auth_verify_total{result}` axis.
/// `result ∈ { ok, service_mismatch, denied }`. 3 series
/// per deployment; no per-user/repo/service labels (architect
/// high-cardinality anti-pattern — those are tracing/audit concerns).
#[derive(Debug, Clone, Copy)]
enum VerifyResultLabel {
    /// Mint path PAT validated + JWT minted, OR consume path
    /// `OciVerifyOutcome::Verified`.
    Ok,
    /// Step-0 gate fired (mint path only): `service=` ≠ configured
    /// audience. 400 returned; no PAT validated, no JWT minted.
    ServiceMismatch,
    /// Mint path: PAT invalid / scope invalid / mint failure. Consume
    /// path: `OciVerifyOutcome::Rejected` (expired / wrong aud).
    /// `NotOurToken` is **not** counted here (fall-through, not a
    /// denial).
    Denied,
}

impl VerifyResultLabel {
    fn wire(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ServiceMismatch => "service_mismatch",
            Self::Denied => "denied",
        }
    }
}

fn emit_result_metric(label: ResultLabel) {
    metrics::counter!(RESULT_METRIC, labels::RESULT => label.wire()).increment(1);
}

fn emit_verify_metric(label: VerifyResultLabel) {
    metrics::counter!(VERIFY_METRIC, labels::RESULT => label.wire()).increment(1);
}

fn emit_action_metric(action: &str) {
    // Action label is bounded by the parser to {pull, push, delete}.
    metrics::counter!(SCOPE_ACTIONS_METRIC, labels::ACTION => action.to_string()).increment(1);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn map_pat_error(err: PatValidationError) -> OciTokenExchangeError {
    match err {
        PatValidationError::Infrastructure(d) => OciTokenExchangeError::Infrastructure(d),
        // Every other variant collapses to InvalidCredential —
        // the OCI client only sees a 401 + Bearer challenge
        // regardless of the underlying reason.
        _ => OciTokenExchangeError::InvalidCredential,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- parse_scope ----------

    #[test]
    fn parse_scope_repository_with_pull_actions() {
        let p = parse_scope("repository:library/nginx:pull").expect("parse");
        assert_eq!(p.resource_type, ResourceType::Repository);
        assert_eq!(p.resource_name, "library/nginx");
        assert_eq!(p.actions, vec![ScopeAction::Pull]);
    }

    #[test]
    fn parse_scope_repository_with_push_implies_pull() {
        let p = parse_scope("repository:foo/bar:push").expect("parse");
        // push implies pull — both must appear, pull first.
        assert_eq!(p.actions, vec![ScopeAction::Pull, ScopeAction::Push]);
    }

    #[test]
    fn parse_scope_repository_with_pull_push_explicit_dedupes() {
        let p = parse_scope("repository:foo/bar:pull,push").expect("parse");
        assert_eq!(p.actions, vec![ScopeAction::Pull, ScopeAction::Push]);
    }

    #[test]
    fn parse_scope_registry_catalog_with_wildcard_action() {
        let p = parse_scope("registry:catalog:*").expect("parse");
        assert_eq!(p.resource_type, ResourceType::Registry);
        assert_eq!(p.resource_name, "catalog");
        assert_eq!(p.actions, vec![ScopeAction::Pull]);
    }

    #[test]
    fn parse_scope_unknown_resource_type_returns_invalid_scope() {
        let raw = "blob:foo:pull";
        let err = parse_scope(raw).unwrap_err();
        assert_eq!(err, raw);
    }

    #[test]
    fn parse_scope_wildcard_resource_name_rejected() {
        let raw = "repository:*:pull";
        let err = parse_scope(raw).unwrap_err();
        assert_eq!(err, raw);
        let raw = "repository:team-*:pull";
        let err = parse_scope(raw).unwrap_err();
        assert_eq!(err, raw);
    }

    #[test]
    fn parse_scope_unknown_action_rejected() {
        let raw = "repository:foo:fly";
        let err = parse_scope(raw).unwrap_err();
        assert_eq!(err, raw);
    }

    #[test]
    fn parse_scope_malformed_missing_colons_rejected() {
        // Total miss.
        assert!(parse_scope("nope").is_err());
        // One colon only.
        assert!(parse_scope("repository:foo").is_err());
        // Empty resource_name.
        assert!(parse_scope("repository::pull").is_err());
        // Empty actions.
        assert!(parse_scope("repository:foo:").is_err());
    }

    #[test]
    fn parse_scope_registry_with_non_catalog_name_rejected() {
        // Distribution Spec only defines `registry:catalog:*` —
        // everything else stays a deliberate addition.
        let raw = "registry:something_else:pull";
        let err = parse_scope(raw).unwrap_err();
        assert_eq!(err, raw);
    }

    #[test]
    fn parse_scope_repository_with_delete_action() {
        let p = parse_scope("repository:foo:delete").expect("parse");
        assert_eq!(p.actions, vec![ScopeAction::Delete]);
    }

    #[test]
    fn parse_scope_repository_with_pull_push_delete() {
        let p = parse_scope("repository:foo:pull,push,delete").expect("parse");
        assert_eq!(
            p.actions,
            vec![ScopeAction::Pull, ScopeAction::Push, ScopeAction::Delete]
        );
    }

    #[test]
    fn scope_action_required_permission_mapping() {
        assert_eq!(ScopeAction::Pull.required_permission(), Permission::Read);
        assert_eq!(ScopeAction::Push.required_permission(), Permission::Write);
        assert_eq!(
            ScopeAction::Delete.required_permission(),
            Permission::Delete
        );
    }

    // =================================================================
    // DebuggingRecorder happy- and failure-path tests for the OCI
    // token-exchange metrics:
    //   - `hort_oci_v2_auth_total{result}`
    //   - `hort_oci_v2_auth_scope_actions_granted_total{action}`
    //
    // Mirrors the test structure used for `hort_api_token_*` in the
    // sister modules (`api_token_use_case.rs`, `pat_validation_use_case.rs`).
    // Each test sets up a `DebuggingRecorder`, drives `exchange()` end-
    // to-end, and asserts the metric fires with the expected
    // `result` / `action` label. Cardinality-discipline tests pin the
    // exact label set for both metrics.
    // =================================================================

    use std::collections::{BTreeSet, HashMap};
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::time::Duration;

    use bytes::Bytes;
    use chrono::{DateTime, Duration as ChronoDuration};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use metrics_util::{CompositeKey, MetricKind};
    use uuid::Uuid;

    use hort_domain::entities::api_token::{
        cap_allows_optional_repo, ApiToken, IssuedVia, TokenKind,
    };
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::rbac::{GrantSubject, PermissionGrant};
    use hort_domain::entities::repository::{
        IndexMode, PrefetchPolicy, Repository, RepositoryFormat, RepositoryType,
    };
    use hort_domain::entities::user::{AuthProvider, User};
    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::ports::api_token_repository::ApiTokenRepository;
    use hort_domain::ports::ephemeral_store::EphemeralStore;
    use hort_domain::ports::repository_repository::RepositoryRepository;
    use hort_domain::ports::user_repository::UserRepository;
    use hort_domain::ports::BoxFuture;
    use hort_domain::types::{Page, PageRequest};

    use crate::argon2_hash::{hash_token, Argon2Verifier};
    use crate::use_cases::pat_cache::{Clock, PatCache};
    use crate::use_cases::pat_validation_use_case::PatLockoutConfig;
    use crate::use_cases::repository_access::RbacAccess;

    use ed25519_dalek::SigningKey;

    /// Deterministic user id shared by [`seed_pat_row`] (the PAT's backing
    /// user) and [`make_use_case`] (the `GrantSubject::User` grants). Under
    /// the capability-token model (ADR 0036) the OCI mint principal carries
    /// `claims:[]`, so authority flows ONLY through `GrantSubject::User`
    /// grants keyed on this id — a `Claims`-subject grant (or the old admin
    /// short-circuit) would never match.
    const PAT_USER_ID: Uuid = Uuid::from_u128(0x0C17_1234_5678_9ABC_DEF0_1234_5678_9ABC_u128);

    // -- Fixed clock so the histogram side-effect is deterministic.
    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    // -- Spy verifier returning a planted result. We use it to drive
    //    the deterministic happy-path; the real Argon2 verify costs
    //    >50 ms which would slow the test suite.
    struct SpyVerifier(bool);
    impl Argon2Verifier for SpyVerifier {
        fn verify(&self, _plaintext: &[u8], _hash: &str) -> bool {
            self.0
        }
    }

    // -- Tiny in-memory ApiTokenRepository scoped to OCI tests. The
    //    public `MockApiTokenRepository` in `test_support` always
    //    returns `None` from `find_by_prefix`, which would short-
    //    circuit the validator before reaching the verify call.
    struct OciInMemoryTokenRepo {
        by_prefix: Mutex<HashMap<String, ApiToken>>,
    }
    impl OciInMemoryTokenRepo {
        fn new() -> Self {
            Self {
                by_prefix: Mutex::new(HashMap::new()),
            }
        }
        fn insert(&self, prefix: &str, token: ApiToken) {
            self.by_prefix
                .lock()
                .unwrap()
                .insert(prefix.to_string(), token);
        }
    }
    impl ApiTokenRepository for OciInMemoryTokenRepo {
        fn insert(&self, _token: &ApiToken) -> BoxFuture<'_, DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn find_by_prefix(&self, prefix: &str) -> BoxFuture<'_, DomainResult<Option<ApiToken>>> {
            let result = self.by_prefix.lock().unwrap().get(prefix).cloned();
            Box::pin(async move { Ok(result) })
        }
        fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<ApiToken>> {
            let result = self
                .by_prefix
                .lock()
                .unwrap()
                .values()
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

    // -- Tiny in-memory UserRepository — only `find_by_id` is
    //    reached by the validator, but the trait demands every method
    //    so the unreachable!s document scope.
    struct OciInMemoryUserRepo {
        users: Mutex<HashMap<Uuid, User>>,
    }
    impl OciInMemoryUserRepo {
        fn new() -> Self {
            Self {
                users: Mutex::new(HashMap::new()),
            }
        }
        fn insert(&self, user: User) {
            self.users.lock().unwrap().insert(user.id, user);
        }
    }
    impl UserRepository for OciInMemoryUserRepo {
        fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<User>> {
            let result =
                self.users
                    .lock()
                    .unwrap()
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| DomainError::NotFound {
                        entity: "User",
                        id: id.to_string(),
                    });
            Box::pin(async move { result })
        }
        fn find_by_username(&self, _u: &str) -> BoxFuture<'_, DomainResult<Option<User>>> {
            unreachable!("OCI test does not call find_by_username")
        }
        fn find_by_email(&self, _e: &str) -> BoxFuture<'_, DomainResult<Option<User>>> {
            unreachable!("OCI test does not call find_by_email")
        }
        fn list(&self, _p: PageRequest) -> BoxFuture<'_, DomainResult<Page<User>>> {
            unreachable!("OCI test does not call list")
        }
        fn save(&self, _u: &User) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call save")
        }
        fn delete(&self, _id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call delete")
        }
        fn find_by_external_id(
            &self,
            _ap: AuthProvider,
            _ext: &str,
        ) -> BoxFuture<'_, DomainResult<Option<User>>> {
            unreachable!("OCI test does not call find_by_external_id")
        }
        fn upsert_on_login(&self, _u: &User) -> BoxFuture<'_, DomainResult<User>> {
            unreachable!("OCI test does not call upsert_on_login")
        }
    }

    // -- Tiny in-memory RepositoryRepository with `find_by_key`.
    //    OCI scope evaluation calls `find_repo_id_by_key_unchecked`
    //    which goes through `find_by_key`.
    struct OciInMemoryRepoRepo {
        by_key: Mutex<HashMap<String, Repository>>,
    }
    impl OciInMemoryRepoRepo {
        fn new() -> Self {
            Self {
                by_key: Mutex::new(HashMap::new()),
            }
        }
        fn insert(&self, repo: Repository) {
            self.by_key.lock().unwrap().insert(repo.key.clone(), repo);
        }
    }
    impl RepositoryRepository for OciInMemoryRepoRepo {
        fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Repository>> {
            let result = self
                .by_key
                .lock()
                .unwrap()
                .values()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "Repository",
                    id: id.to_string(),
                });
            Box::pin(async move { result })
        }
        fn find_by_key(&self, key: &str) -> BoxFuture<'_, DomainResult<Repository>> {
            let result = self
                .by_key
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "Repository",
                    id: key.to_string(),
                });
            Box::pin(async move { result })
        }
        fn list(
            &self,
            _p: PageRequest,
            _s: Option<&str>,
        ) -> BoxFuture<'_, DomainResult<Page<Repository>>> {
            unreachable!("OCI test does not call list")
        }
        fn save(&self, _r: &Repository) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call save")
        }
        fn delete(&self, _id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call delete")
        }
        fn get_virtual_members(&self, _id: Uuid) -> BoxFuture<'_, DomainResult<Vec<Repository>>> {
            unreachable!("OCI test does not call get_virtual_members")
        }
        fn add_virtual_member(&self, _v: Uuid, _m: Uuid) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call add_virtual_member")
        }
        fn remove_virtual_member(&self, _v: Uuid, _m: Uuid) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call remove_virtual_member")
        }
        fn replace_virtual_members(
            &self,
            _v: Uuid,
            _ordered: &[Uuid],
        ) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call replace_virtual_members")
        }
        fn get_storage_usage(&self, _id: Uuid) -> BoxFuture<'_, DomainResult<u64>> {
            unreachable!("OCI test does not call get_storage_usage")
        }
        fn save_managed(&self, _r: &Repository, _d: &[u8; 32]) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call save_managed")
        }
        fn delete_managed(&self, _id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not call delete_managed")
        }
    }

    // -- Tiny in-memory EphemeralStore. The validator's lockout-gate
    //    queries the `client_ip_bucket` key; the test harness keeps
    //    every entry live indefinitely so the gate stays open.
    struct OciInMemoryEphemeralStore {
        entries: Mutex<HashMap<String, Bytes>>,
    }
    impl OciInMemoryEphemeralStore {
        fn new() -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
            }
        }
    }
    impl EphemeralStore for OciInMemoryEphemeralStore {
        fn get(&self, key: &str) -> BoxFuture<'_, DomainResult<Option<Bytes>>> {
            let result = self.entries.lock().unwrap().get(key).cloned();
            Box::pin(async move { Ok(result) })
        }
        fn put(&self, key: &str, value: Bytes, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
            self.entries.lock().unwrap().insert(key.to_string(), value);
            Box::pin(async { Ok(()) })
        }
        fn put_if_absent(
            &self,
            key: &str,
            value: Bytes,
            _ttl: Duration,
        ) -> BoxFuture<'_, DomainResult<bool>> {
            let mut e = self.entries.lock().unwrap();
            let created = !e.contains_key(key);
            if created {
                e.insert(key.to_string(), value);
            }
            Box::pin(async move { Ok(created) })
        }
        fn compare_and_swap(
            &self,
            _k: &str,
            _v: u64,
            _nv: Bytes,
            _ttl: Duration,
        ) -> BoxFuture<'_, DomainResult<Option<u64>>> {
            unreachable!("OCI test does not CAS")
        }
        fn delete(&self, key: &str) -> BoxFuture<'_, DomainResult<()>> {
            self.entries.lock().unwrap().remove(key);
            Box::pin(async { Ok(()) })
        }
        fn extend_ttl(&self, _key: &str, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
            unreachable!("OCI test does not extend_ttl")
        }
    }

    // -----------------------------------------------------------------
    // Bag of handles returned by `make_use_case`. Tests reach into
    // them to seed users / tokens / repos as needed.
    // -----------------------------------------------------------------
    type Fixtures = (
        OciTokenExchangeUseCase,
        Arc<OciInMemoryTokenRepo>,
        Arc<OciInMemoryUserRepo>,
        Arc<OciInMemoryRepoRepo>,
    );

    /// Build a use case wired to in-memory mocks and an evaluator
    /// pre-loaded with the supplied grants as `GrantSubject::User`
    /// grants keyed on [`PAT_USER_ID`] (the PAT's backing user — see
    /// [`seed_pat_row`]). Under the capability-token model (ADR 0036)
    /// the OCI mint principal carries `claims:[]`, so this is the ONLY
    /// authority leg that can match: a `Claims`-subject grant or the old
    /// admin short-circuit would yield an empty `access[]`.
    ///
    /// `verifier_result` controls the `Argon2Verifier` planted in the
    /// validator: `true` simulates a matching hash (happy path), `false`
    /// simulates a mismatch (the validator returns `HashMismatch` →
    /// `InvalidCredential`).
    fn make_use_case(grants: Vec<(Permission, Option<Uuid>)>, verifier_result: bool) -> Fixtures {
        // -- Token + user repositories.
        let tokens = Arc::new(OciInMemoryTokenRepo::new());
        let users = Arc::new(OciInMemoryUserRepo::new());
        let repos = Arc::new(OciInMemoryRepoRepo::new());
        let ephemeral = Arc::new(OciInMemoryEphemeralStore::new());

        // -- PAT cache + clock + validator.
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("epoch");
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(now));
        let cache = Arc::new(PatCache::new(16, Duration::from_secs(300)));
        let pat_validation = Arc::new(PatValidationUseCase::new_with_verifier(
            tokens.clone() as Arc<dyn ApiTokenRepository>,
            users.clone() as Arc<dyn UserRepository>,
            ephemeral.clone() as Arc<dyn EphemeralStore>,
            cache,
            Arc::new(SpyVerifier(verifier_result)) as Arc<dyn Argon2Verifier>,
            clock,
            PatLockoutConfig::DEFAULT,
        ));

        // -- RbacEvaluator where the supplied grants are `GrantSubject::User`
        //    grants keyed on `PAT_USER_ID` (the PAT's backing user). This is
        //    the only authority leg the capability-token model (ADR 0036)
        //    honours on the OCI mint surface — the principal carries
        //    `claims:[]`, so a `Claims`-subject grant could never match.
        let rows: Vec<PermissionGrant> = grants
            .into_iter()
            .map(|(perm, repo)| PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::User(PAT_USER_ID),
                repository_id: repo,
                permission: perm,
                created_at: now,
                managed_by: ManagedBy::Local,
                managed_by_digest: None,
            })
            .collect();
        let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(rows)));

        // -- RepositoryAccessUseCase with the in-memory repo + RBAC.
        let repo_access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone() as Arc<dyn RepositoryRepository>,
            RbacAccess::Enabled(rbac.clone()),
            true,
        ));

        // -- Signing key — fresh per-test so tests stay independent.
        let signing_key = Arc::new(OciTokenSigningKey::new(
            SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
            None,
        ));
        let cfg =
            OciTokenExchangeConfig::new("https://hort.test/v2/auth".into(), "hort.test".into());
        let uc = OciTokenExchangeUseCase::new(
            pat_validation,
            users.clone() as Arc<dyn UserRepository>,
            rbac,
            repo_access,
            oci_served(),
            signing_key,
            cfg,
        );
        (uc, tokens, users, repos)
    }

    /// Plant a valid PAT row in the supplied repos. Returns the
    /// plaintext the test should hand to `exchange()`. The fixture
    /// prefix is the constant `aaaaaaaa` so the validator hits the
    /// planted row deterministically.
    ///
    /// `is_admin` controls the `User.is_admin` bit of the seeded user
    /// row. Under the capability-token model (ADR 0036) the OCI mint
    /// principal carries `claims:[]`, so `is_admin` no longer confers
    /// ambient authority on this surface — authority flows ONLY through
    /// `GrantSubject::User(PAT_USER_ID)` grants (see [`make_use_case`]).
    /// The bit is retained so the F1 regression test can prove an admin
    /// user with NO User-subject grant still mints an empty `access[]`.
    ///
    /// The backing user's id is the deterministic [`PAT_USER_ID`] so the
    /// `User`-subject grants `make_use_case` seeds match by identity.
    ///
    /// `declared_permissions` controls the `ApiToken.declared_permissions`
    /// (the token cap). Default is `[Read, Write, Delete]` (full cap);
    /// the partial-grant test passes `[Read]` so the cap leg denies
    /// `Write` (push) while the user-leg grant allows it.
    fn seed_pat_row(
        tokens: &OciInMemoryTokenRepo,
        users: &OciInMemoryUserRepo,
        is_admin: bool,
        declared_permissions: Vec<Permission>,
    ) -> (String, Uuid) {
        // Format per `parse_pat_token_format`: `hort_pat_<32-char-base32>`.
        let plaintext = "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let user_id = PAT_USER_ID;
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("epoch");
        users.insert(User {
            id: user_id,
            username: "alice".into(),
            email: "alice@test".into(),
            auth_provider: AuthProvider::Local,
            external_id: None,
            display_name: None,
            is_active: true,
            is_admin,
            is_service_account: false,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        });
        // The hash is opaque to the spy verifier; we still produce a
        // real Argon2id PHC string for fidelity.
        let token_hash = hash_token(&plaintext).expect("hash");
        let token = ApiToken {
            id: Uuid::new_v4(),
            user_id,
            name: "alice-pat".into(),
            description: None,
            kind: TokenKind::Pat,
            token_hash,
            token_prefix: "aaaaaaaa".into(),
            declared_permissions,
            repository_ids: None,
            expires_at: Some(now + ChronoDuration::days(30)),
            revoked_at: None,
            created_by_user_id: user_id,
            created_at: now,
            issued_via: IssuedVia::HttpMint,
        };
        tokens.insert("aaaaaaaa", token);
        (plaintext, user_id)
    }

    /// The served set the exchange under test is built with: the OCI
    /// routes', admitting this module's `Oci` repositories.
    fn oci_served() -> ServedFormats {
        crate::use_cases::test_support::serving(RepositoryFormat::Oci)
    }

    /// Build a plain in-memory repository with the supplied key.
    fn build_repo(key: &str) -> Repository {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("epoch");
        Repository {
            id: Uuid::new_v4(),
            key: key.into(),
            name: "OCI Repo".into(),
            description: None,
            format: RepositoryFormat::Oci,
            repo_type: RepositoryType::Hosted,
            storage_backend: "filesystem".into(),
            storage_path: format!("/data/repos/{key}"),
            upstream_url: None,
            index_upstream_url: None,
            is_public: false,
            download_audit_enabled: false,
            replication_priority: hort_domain::entities::repository::ReplicationPriority::OnDemand,
            promotion: None,
            curation_rule_names: Vec::new(),
            index_mode: IndexMode::ReleasedOnly,
            prefetch_policy: PrefetchPolicy::default(),
            created_at: now,
            updated_at: now,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    /// Capture metric emissions while running an async closure in a
    /// dedicated tokio runtime under a `DebuggingRecorder`. Returns
    /// the snapshot vec directly — assertions filter by name + label.
    fn capture_async<F, Fut>(
        f: F,
    ) -> Vec<(
        CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    )>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Runtime::new().unwrap().block_on(f());
        });
        snapshotter.snapshot().into_vec()
    }

    /// Walk a snapshot and return the counter value for the given
    /// `(metric_name, exact label set)`. Returns 0 when the metric +
    /// label combo is absent. Mirrors `b9_counter_value` in the sister
    /// modules but inlined here so the OCI tests are self-contained.
    fn counter_value(
        snap: &[(
            CompositeKey,
            Option<metrics::Unit>,
            Option<metrics::SharedString>,
            DebugValue,
        )],
        metric_name: &str,
        label_kvs: &[(&str, &str)],
    ) -> u64 {
        for (key, _u, _d, value) in snap {
            if key.kind() != MetricKind::Counter {
                continue;
            }
            if key.key().name() != metric_name {
                continue;
            }
            let got: HashMap<String, String> = key
                .key()
                .labels()
                .map(|l| (l.key().to_string(), l.value().to_string()))
                .collect();
            let labels_match = label_kvs
                .iter()
                .all(|(k, v)| got.get(*k).is_some_and(|g| g == v))
                && got.len() == label_kvs.len();
            if labels_match {
                if let DebugValue::Counter(v) = value {
                    return *v;
                }
            }
        }
        0
    }

    /// Collect every label-key seen on `metric_name` across the
    /// snapshot. Used by the cardinality-discipline tests to prove no
    /// forbidden keys (`token_id`, `user_id`, `repo_id`,
    /// `repository_name`, `scope_string`) appear on the OCI metrics.
    fn collect_label_keys(
        snap: &[(
            CompositeKey,
            Option<metrics::Unit>,
            Option<metrics::SharedString>,
            DebugValue,
        )],
        metric_name: &str,
    ) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for (key, _, _, _) in snap {
            if key.key().name() == metric_name {
                for label in key.key().labels() {
                    keys.insert(label.key().to_string());
                }
            }
        }
        keys
    }

    fn ip() -> IpAddr {
        "203.0.113.42".parse().unwrap()
    }

    // -- #48 anonymous mint (`exchange_anonymous`) ---------------------

    /// A PUBLIC repo with the given key — [`build_repo`] defaults to
    /// `is_public: false`, so the anonymous grant tests flip the bit.
    fn build_public_repo(key: &str) -> Repository {
        let mut r = build_repo(key);
        r.is_public = true;
        r
    }

    /// Core #48: public repo + `pull`, NO credential → 200 with exactly
    /// one `pull` `access[]` entry echoing the FULL scope name.
    #[test]
    fn anonymous_public_repo_grants_pull() {
        let snap = capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("dockerhub-proxy"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:dockerhub-proxy/library/alpine:pull".into()],
                })
                .await
                .expect("anonymous mint succeeds");
            assert_eq!(res.granted_subset.len(), 1, "one granted scope");
            let e = &res.granted_subset[0];
            assert_eq!(e.resource_type, "repository");
            assert_eq!(e.name, "dockerhub-proxy/library/alpine");
            assert_eq!(e.actions, vec!["pull".to_string()]);
            assert!(!res.jwt.is_empty(), "a JWT is minted");
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_v2_auth_total", &[("result", "full_grant")]),
            1,
            "a granted anonymous mint classifies as full_grant"
        );
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            1,
            "an anonymous mint has no credential to reject → verify ok"
        );
    }

    /// Private repo + `pull`, anonymous → 200 with EMPTY `access[]` (the
    /// Distribution-Spec "anonymous ping" token). Never a leak, never a
    /// 401: the read gate is enforced later at the resource endpoint.
    #[test]
    fn anonymous_private_repo_grants_nothing() {
        let snap = capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            // build_repo → is_public: false (private).
            repos.insert(build_repo("private-oci"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:private-oci:pull".into()],
                })
                .await
                .expect("anonymous mint still succeeds (200, empty access)");
            assert!(
                res.granted_subset.is_empty(),
                "a private repo is never anonymously grantable"
            );
            assert!(
                !res.jwt.is_empty(),
                "an empty-access ping token is still minted"
            );
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_v2_auth_total", &[("result", "no_grant")]),
            1,
            "an empty anonymous mint classifies as no_grant"
        );
    }

    /// A repo that does not exist → no grant, no error, no enumeration
    /// leak (the `resolve` `NotFound` collapses to "omit the scope").
    #[test]
    fn anonymous_missing_repo_grants_nothing() {
        capture_async(|| async {
            let (uc, _t, _u, _repos) = make_use_case(vec![], true);
            // No repo inserted.
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:ghost:pull".into()],
                })
                .await
                .expect("missing repo is not an error on the anonymous path");
            assert!(res.granted_subset.is_empty());
        });
    }

    /// `push` on a public repo — the parser promotes `push` to
    /// `pull,push` — yields ONLY `pull`; `push` is NEVER anonymous.
    #[test]
    fn anonymous_public_repo_push_scope_grants_pull_only() {
        capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("pub-hosted"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:pub-hosted:push".into()],
                })
                .await
                .expect("mint succeeds");
            assert_eq!(res.granted_subset.len(), 1);
            assert_eq!(
                res.granted_subset[0].actions,
                vec!["pull".to_string()],
                "push is never anonymously granted — only the implied pull, and only because the repo is public"
            );
        });
    }

    /// `delete`-only scope (no `pull`) on a public repo → nothing
    /// granted (the `!contains(Pull)` guard skips it).
    #[test]
    fn anonymous_delete_only_scope_grants_nothing() {
        capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("pub-del"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:pub-del:delete".into()],
                })
                .await
                .expect("mint succeeds");
            assert!(
                res.granted_subset.is_empty(),
                "a delete-only scope carries no pull → nothing anonymously grantable"
            );
        });
    }

    /// `registry:catalog` is never anonymously granted (no ambient
    /// authority on the anonymous surface).
    #[test]
    fn anonymous_registry_catalog_grants_nothing() {
        capture_async(|| async {
            let (uc, _t, _u, _repos) = make_use_case(vec![], true);
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["registry:catalog:*".into()],
                })
                .await
                .expect("mint succeeds");
            assert!(res.granted_subset.is_empty());
        });
    }

    /// Mixed public + private scopes → ONLY the public repo is granted
    /// pull; the private one is silently omitted.
    #[test]
    fn anonymous_mixed_scopes_grants_only_public() {
        capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("pub"));
            repos.insert(build_repo("priv")); // private
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:pub:pull".into(), "repository:priv:pull".into()],
                })
                .await
                .expect("mint succeeds");
            assert_eq!(res.granted_subset.len(), 1);
            assert_eq!(res.granted_subset[0].name, "pub");
            assert_eq!(res.granted_subset[0].actions, vec!["pull".to_string()]);
        });
    }

    /// The shared Step-0 gate applies to the anonymous path too: a
    /// `service=` that does not match the configured `aud` → 400
    /// `ServiceMismatch` (proves the anonymous path cannot bypass it).
    #[test]
    fn anonymous_service_mismatch_is_rejected() {
        capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("pub"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "evil.example.com".into(),
                    scopes: vec!["repository:pub:pull".into()],
                })
                .await;
            assert!(
                matches!(res, Err(OciTokenExchangeError::ServiceMismatch { .. })),
                "anonymous path is still gated on service=/aud"
            );
        });
    }

    /// Shared Step-0.5 gate: more than `MAX_SCOPES` requested → 400
    /// `TooManyScopes`, before any per-scope work.
    #[test]
    fn anonymous_too_many_scopes_is_rejected() {
        capture_async(|| async {
            let (uc, _t, _u, _repos) = make_use_case(vec![], true);
            let scopes: Vec<String> = (0..=MAX_SCOPES)
                .map(|i| format!("repository:pub{i}:pull"))
                .collect();
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes,
                })
                .await;
            assert!(matches!(res, Err(OciTokenExchangeError::TooManyScopes)));
        });
    }

    /// Shared Step-1 gate: a malformed scope → 400 `InvalidScope`.
    #[test]
    fn anonymous_invalid_scope_is_rejected() {
        capture_async(|| async {
            let (uc, _t, _u, _repos) = make_use_case(vec![], true);
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["not-a-valid-scope".into()],
                })
                .await;
            assert!(matches!(
                res,
                Err(OciTokenExchangeError::InvalidScope { .. })
            ));
        });
    }

    /// SECURITY round-trip: an anonymous token minted for a public repo,
    /// re-consumed via [`verify_inbound`](OciTokenExchangeUseCase::verify_inbound),
    /// synthesizes a principal whose subject is the anonymous sentinel
    /// `Uuid::nil()` and whose cap is `pull`→`Read` ONLY (never `Write`
    /// / `Delete`). Since the synthesized subject owns NO
    /// `GrantSubject::User` grants, its effective authority on consume is
    /// `is_public`-read only (ADR 0036) — the token confers no ambient
    /// authority.
    #[test]
    fn anonymous_token_verifies_as_nil_subject_pull_only() {
        capture_async(|| async {
            let (uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(build_public_repo("pub"));
            let res = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:pub:pull".into()],
                })
                .await
                .expect("mint succeeds");
            match uc.verify_inbound(&res.jwt) {
                OciVerifyOutcome::Verified(p) => {
                    assert_eq!(
                        p.user_id,
                        Uuid::nil(),
                        "anonymous token carries the nil sentinel subject"
                    );
                    let cap = p.token_cap.expect("cap present");
                    assert!(cap.permissions.contains(&Permission::Read), "pull → Read");
                    assert!(
                        !cap.permissions.contains(&Permission::Write),
                        "no Write in an anonymous token"
                    );
                    assert!(
                        !cap.permissions.contains(&Permission::Delete),
                        "no Delete in an anonymous token"
                    );
                    assert!(p.claims.is_empty(), "no ambient claims");
                }
                other => panic!("expected Verified, got {other:?}"),
            }
        });
    }

    // -- hort_oci_v2_auth_total — failure paths ------------------------

    /// Failure-path: PAT validation fails (verifier returns false →
    /// `HashMismatch` → `map_pat_error` collapses to
    /// `InvalidCredential`). `result="invalid_credential"` MUST fire.
    #[test]
    fn oci_v2_auth_total_emits_invalid_credential_on_pat_validation_failure() {
        let snap = capture_async(|| async {
            let (uc, tokens, users, repos) = make_use_case(
                vec![(Permission::Read, None)],
                false, // verifier returns false → HashMismatch
            );
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("library/nginx"));

            let res = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:library/nginx:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
            assert!(
                matches!(res, Err(OciTokenExchangeError::InvalidCredential)),
                "expected InvalidCredential error"
            );
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_v2_auth_total",
                &[("result", "invalid_credential")],
            ),
            1,
            "PAT validation failure must emit result=invalid_credential"
        );
    }

    /// Failure-path: scope grammar violation produces `InvalidScope`
    /// BEFORE PAT validation runs. `result="invalid_scope"` MUST fire.
    #[test]
    fn oci_v2_auth_total_emits_invalid_scope_on_unparseable_scope() {
        let snap = capture_async(|| async {
            let (uc, _tokens, _users, _repos) = make_use_case(
                vec![(Permission::Read, None)],
                true, // irrelevant — invalid_scope short-circuits BEFORE PAT validation
            );
            let res = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    service: "hort.test".into(),
                    scopes: vec!["blob:foo:pull".into()], // unknown resource_type
                    client_ip: Some(ip()),
                })
                .await;
            assert!(
                matches!(res, Err(OciTokenExchangeError::InvalidScope { .. })),
                "expected InvalidScope error"
            );
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_v2_auth_total",
                &[("result", "invalid_scope")],
            ),
            1,
            "Malformed scope must emit result=invalid_scope"
        );
    }

    /// LOW-1 cap: more than [`MAX_SCOPES`] `scope=` params rejects with
    /// `TooManyScopes`, and the gate fires BEFORE PAT validation — a
    /// request with an INVALID credential (verifier=false) still gets
    /// `TooManyScopes`, NOT `InvalidCredential`. This pins the "no
    /// Argon2 verify, no per-scope DB lookups on the amplification path"
    /// property. Reuses the `result=invalid_scope` metric label (no new
    /// label value → no metrics-catalog churn).
    #[test]
    fn exchange_rejects_more_than_max_scopes_before_pat_validation() {
        let snap = capture_async(|| async {
            // verifier=false → had PAT validation run first, the result
            // would be InvalidCredential. The count gate must pre-empt.
            let (uc, _tokens, _users, _repos) = make_use_case(vec![], false);
            let scopes: Vec<String> = (0..=MAX_SCOPES) // MAX_SCOPES + 1 entries
                .map(|i| format!("repository:repo{i}:pull"))
                .collect();
            assert_eq!(scopes.len(), MAX_SCOPES + 1);
            let res = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    service: "hort.test".into(),
                    scopes,
                    client_ip: Some(ip()),
                })
                .await;
            assert!(
                matches!(res, Err(OciTokenExchangeError::TooManyScopes)),
                "MAX_SCOPES+1 scopes must reject with TooManyScopes before PAT validation, got {:?}",
                res.err()
            );
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_v2_auth_total",
                &[("result", "invalid_scope")],
            ),
            1,
            "too-many-scopes must reuse the invalid_scope result label"
        );
    }

    /// Boundary: exactly [`MAX_SCOPES`] scopes is ACCEPTED — the cap is
    /// strictly `> MAX_SCOPES`. The repos do not exist, so every scope
    /// resolves to an empty grant → `Ok` with an empty `access[]`; the
    /// point is that the count gate does NOT fire at the boundary.
    #[test]
    fn exchange_allows_exactly_max_scopes() {
        capture_async(|| async {
            let (uc, tokens, users, _repos) = make_use_case(vec![], true);
            let (plaintext, _user_id) =
                seed_pat_row(&tokens, &users, false, vec![Permission::Read]);
            let scopes: Vec<String> = (0..MAX_SCOPES)
                .map(|i| format!("repository:repo{i}:pull"))
                .collect();
            assert_eq!(scopes.len(), MAX_SCOPES);
            let res = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes,
                    client_ip: Some(ip()),
                })
                .await;
            assert!(
                res.is_ok(),
                "exactly MAX_SCOPES must be accepted (cap is strictly greater-than): {:?}",
                res.err()
            );
        });
    }

    // -- scope_name_to_repo_key (first-segment resolution) -------------

    #[test]
    fn scope_name_to_repo_key_extracts_first_segment() {
        // Full <repo_key>/<image> names resolve to the first segment.
        assert_eq!(
            scope_name_to_repo_key("dockerhub-proxy/library/alpine"),
            "dockerhub-proxy"
        );
        assert_eq!(scope_name_to_repo_key("myrepo/library/nginx"), "myrepo");
        assert_eq!(scope_name_to_repo_key("a/b/c/d"), "a");
        // A bare name (no image) is its own key.
        assert_eq!(scope_name_to_repo_key("hort-oci"), "hort-oci");
        // Degenerate leading slash → empty first segment (harmless: an
        // empty key misses find_by_key → no grant).
        assert_eq!(scope_name_to_repo_key("/x"), "");
    }

    /// Scope→repo-key resolution: a realistic FULL Distribution-Spec
    /// name `<repo_key>/<image>` resolves to the hort repo keyed by the
    /// FIRST segment (`/v2/:repo_key/*tail`), grants the action, and
    /// ECHOES the full name in the `AccessEntry` (spec conformance).
    /// Regression for the empty-`access[]` bug where the full name was
    /// looked up whole and always missed.
    #[test]
    fn exchange_resolves_repo_by_first_segment_of_full_scope_name() {
        capture_async(|| async {
            // Global User Read grant → user-leg allows pull; full cap →
            // cap-leg allows. (ADR 0036: authority is User-subject grants,
            // not the old admin short-circuit.)
            let (uc, tokens, users, repos) = make_use_case(vec![(Permission::Read, None)], true);
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            // hort repo keyed by the FIRST segment only.
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    // Full <repo_key>/<image> name, as crane/docker send.
                    scopes: vec!["repository:myrepo/library/nginx:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("full-name scope must mint");

            assert_eq!(
                resp.granted_subset.len(),
                1,
                "the full-name scope must resolve and grant: {:?}",
                resp.granted_subset
            );
            let entry = &resp.granted_subset[0];
            assert_eq!(
                entry.name, "myrepo/library/nginx",
                "AccessEntry must echo the FULL requested name (spec), not the repo key"
            );
            assert_eq!(entry.resource_type, "repository");
            assert_eq!(entry.actions, vec!["pull".to_string()]);
        });
    }

    // -- hort_oci_v2_auth_total — happy + grant-classification paths ---

    /// Happy path: every requested action is authorised → full_grant.
    /// Drives `exchange()` end-to-end with a global User Read grant (so
    /// the user-grants leg allows pull) and a full cap (so the cap leg
    /// admits it). Single `pull` scope → 1 requested, 1 granted →
    /// `ResultLabel::FullGrant`. (ADR 0036: authority is User-subject
    /// grants, not the old `is_admin` short-circuit.)
    #[test]
    fn oci_v2_auth_total_emits_full_grant_on_authorised_request() {
        let snap = capture_async(|| async {
            let (uc, tokens, users, repos) = make_use_case(vec![(Permission::Read, None)], true);
            // Global User Read grant → user-leg allows pull.
            // Full cap → cap leg allows it.
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("authorised user with full cap must mint a JWT");
            // The single requested action `pull` lands in the granted
            // subset → exchange() classifies as full_grant.
            assert_eq!(resp.granted_subset.len(), 1);
            assert_eq!(resp.granted_subset[0].actions, vec!["pull".to_string()]);
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_v2_auth_total", &[("result", "full_grant")],),
            1,
            "Full authorisation must emit result=full_grant"
        );
    }

    /// Partial path: some actions authorised, some not → partial_grant.
    /// Drives `exchange()` end-to-end. The shape that produces this
    /// classification through the live evaluator: global User Read+Write
    /// grants (so the user-leg allows both pull and push) combined with a
    /// narrowed token cap (`Permission::Read` only) so the cap leg
    /// denies `Write`. Requesting `pull,push` then yields `pull`
    /// granted but `push` denied → 2 requested, 1 granted →
    /// `ResultLabel::PartialGrant`. (ADR 0036: the user-leg is grants,
    /// not the old admin short-circuit; the cap leg is what clips push.)
    #[test]
    fn oci_v2_auth_total_emits_partial_grant_when_some_actions_unauthorised() {
        let snap = capture_async(|| async {
            // User-leg grants BOTH Read and Write so the partial outcome is
            // produced by the cap leg (Read-only) clipping push, not by a
            // missing user-leg grant.
            let (uc, tokens, users, repos) = make_use_case(
                vec![(Permission::Read, None), (Permission::Write, None)],
                true,
            );
            // Cap is narrowed to `Read` only so the cap leg denies `Write`
            // (push).
            let (plaintext, _user_id) =
                seed_pat_row(&tokens, &users, false, vec![Permission::Read]);
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    // `push` parses to `[Pull, Push]` (push implies
                    // pull), so the request totals 2 actions. With cap
                    // = [Read], pull is granted, push is denied.
                    scopes: vec!["repository:myrepo:push".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("authorised user must always mint a JWT");
            // Pull granted, push denied → partial.
            assert_eq!(resp.granted_subset.len(), 1);
            assert_eq!(resp.granted_subset[0].actions, vec!["pull".to_string()]);
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_v2_auth_total",
                &[("result", "partial_grant")],
            ),
            1,
            "Subset authorisation must emit result=partial_grant"
        );
    }

    /// No-grant path: zero actions authorised → no_grant.
    #[test]
    fn oci_v2_auth_total_emits_no_grant_when_zero_actions_authorised() {
        let snap = capture_async(|| async {
            // No User-subject grants at all (and a non-admin user), so every
            // requested action falls to no_grant.
            let (uc, tokens, users, repos) = make_use_case(vec![], true);
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("no-grant exchange still returns 200");
            assert!(resp.granted_subset.is_empty());
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_v2_auth_total", &[("result", "no_grant")],),
            1,
            "Zero authorised actions must emit result=no_grant"
        );
    }

    /// F1 regression (ADR 0036): the OCI `/v2/auth` mint confers NO ambient
    /// admin. An `is_admin = true` PAT user with NO `GrantSubject::User`
    /// grant mints an EMPTY `access[]` (`result=no_grant`) — proving the
    /// admin short-circuit no longer fires on the mint surface, so mint ≡
    /// consume by construction (the consume side also evaluates with
    /// `claims:[]`). Closes F1 at the mint.
    #[test]
    fn oci_mint_admin_user_without_user_grant_yields_empty_access() {
        let snap = capture_async(|| async {
            // No User-subject grants — but the user IS admin. Pre-ADR-0036
            // the mint principal carried `claims:["admin"]` and the admin
            // short-circuit granted every scope; now claims:[] → no grant.
            let (uc, tokens, users, repos) = make_use_case(vec![], true);
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                true, // is_admin = true — must NOT confer ambient authority.
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("admin-user mint still returns 200 with empty access[]");
            assert!(
                resp.granted_subset.is_empty(),
                "admin user with NO User-subject grant must mint an EMPTY access[]; \
                 got {:?}",
                resp.granted_subset
            );
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_v2_auth_total", &[("result", "no_grant")],),
            1,
            "admin user with no grant must emit result=no_grant (no ambient admin)"
        );
    }

    // -- hort_oci_v2_auth_scope_actions_granted_total ------------------

    /// Watchpoint #2: the `action` label MUST cover all three values
    /// (`pull`, `push`, `delete`). Drives `exchange()` end-to-end with
    /// global User Read+Write+Delete grants + full cap requesting
    /// `pull,push,delete`; with the user-leg granting every permission
    /// and the cap admitting it, each of the three actions lands in the
    /// granted subset and emits one increment on
    /// `hort_oci_v2_auth_scope_actions_granted_total`. (ADR 0036: the
    /// user-leg is grants, not the old admin short-circuit.)
    #[test]
    fn oci_v2_auth_scope_actions_granted_total_emits_pull_push_delete() {
        let snap = capture_async(|| async {
            let (uc, tokens, users, repos) = make_use_case(
                vec![
                    (Permission::Read, None),
                    (Permission::Write, None),
                    (Permission::Delete, None),
                ],
                true,
            );
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull,push,delete".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("authorised user must mint a JWT");
            // All three actions granted (user-leg grants + full cap).
            assert_eq!(resp.granted_subset.len(), 1);
            assert_eq!(
                resp.granted_subset[0].actions,
                vec!["pull".to_string(), "push".to_string(), "delete".to_string()]
            );
        });
        for action in ["pull", "push", "delete"] {
            assert_eq!(
                counter_value(
                    &snap,
                    "hort_oci_v2_auth_scope_actions_granted_total",
                    &[("action", action)],
                ),
                1,
                "hort_oci_v2_auth_scope_actions_granted_total{{action=\"{action}\"}} \
                 must fire exactly once for the multi-action scope"
            );
        }
    }

    // -- Cardinality-discipline tests --------------------------------

    /// `hort_oci_v2_auth_total` MUST carry EXACTLY the `result` label.
    /// No `token_id`, `user_id`, `repo_id`, `repository_name`,
    /// `scope_string` slip-ins.
    #[test]
    fn oci_v2_auth_total_label_set_is_exactly_result() {
        let snap = capture_async(|| async {
            let repo = build_repo("myrepo");
            let repo_id = repo.id;
            let (uc, tokens, users, repos) =
                make_use_case(vec![(Permission::Read, Some(repo_id))], true);
            // Repo-scoped User Read grant → user-leg allows pull, exercising
            // the same exchange() path the cardinality test pins.
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(repo);

            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
        });
        let keys = collect_label_keys(&snap, "hort_oci_v2_auth_total");
        let expected: BTreeSet<String> = ["result".to_string()].into_iter().collect();
        assert_eq!(
            keys, expected,
            "hort_oci_v2_auth_total label set MUST be exactly {{result}}; got {keys:?}"
        );
        for forbidden in [
            "token_id",
            "user_id",
            "repo_id",
            "repository_name",
            "scope_string",
        ] {
            assert!(
                !keys.contains(forbidden),
                "forbidden label `{forbidden}` MUST NOT appear on hort_oci_v2_auth_total"
            );
        }
    }

    /// `hort_oci_v2_auth_scope_actions_granted_total` MUST carry
    /// EXACTLY the `action` label. Drives `exchange()` end-to-end
    /// with a global User Read grant so the action metric actually fires
    /// through the live evaluator path. (ADR 0036: authority is grants,
    /// not the old admin short-circuit.)
    #[test]
    fn oci_v2_auth_scope_actions_granted_label_set_is_exactly_action() {
        let snap = capture_async(|| async {
            let (uc, tokens, users, repos) = make_use_case(vec![(Permission::Read, None)], true);
            let (plaintext, _user_id) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));
            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
        });
        let keys = collect_label_keys(&snap, "hort_oci_v2_auth_scope_actions_granted_total");
        let expected: BTreeSet<String> = ["action".to_string()].into_iter().collect();
        assert_eq!(
            keys, expected,
            "hort_oci_v2_auth_scope_actions_granted_total label set MUST be exactly \
             {{action}}; got {keys:?}"
        );
        for forbidden in [
            "token_id",
            "user_id",
            "repo_id",
            "repository_name",
            "scope_string",
            "result",
        ] {
            assert!(
                !keys.contains(forbidden),
                "forbidden label `{forbidden}` MUST NOT appear on \
                 hort_oci_v2_auth_scope_actions_granted_total"
            );
        }
    }

    // =================================================================
    // Step-0 `service=` mismatch gate +
    // `verify_inbound` (`OciVerifyOutcome`) + `hort_oci_auth_verify_total`.
    //
    // `make_use_case` builds the config with `jwt_audience = "Hort.test"`
    // (see `OciTokenExchangeConfig::new(...)`), so the gate's expected
    // host is `Hort.test`. The required arms:
    // equal / case-difference-equal / whitespace-equal / empty-requested
    // / scheme-or-port mismatch, the `ServiceMismatch` variant, every
    // `OciVerifyOutcome` arm, and the per-arm metric.
    // =================================================================

    /// Helper: build a use case whose OCI signing key is one the test
    /// holds, so it can mint tokens to drive `verify_inbound`. Reuses
    /// `make_use_case` then swaps the key in via a fresh construction —
    /// `make_use_case`'s collaborators are all the verify path needs
    /// to ignore (verify only touches `signing_key` + `config`).
    fn make_verify_uc(signing: Arc<OciTokenSigningKey>, audience: &str) -> OciTokenExchangeUseCase {
        let (base, _t, _u, _r) = make_use_case(vec![], true);
        OciTokenExchangeUseCase {
            pat_validation: base.pat_validation,
            users: base.users,
            rbac: base.rbac,
            repo_access: base.repo_access,
            served: base.served,
            signing_key: signing,
            config: OciTokenExchangeConfig::new(
                "https://hort.test/v2/auth".into(),
                audience.to_string(),
            ),
        }
    }

    /// Repository id the [`mint_token`] fixture binds its grant to.
    const MINT_TOKEN_REPO: Uuid = Uuid::from_u128(0xF00D_BA12);

    fn mint_token(signing: &OciTokenSigningKey, aud: &str, exp_offset_secs: i64) -> String {
        mint_token_with_scope(
            signing,
            aud,
            exp_offset_secs,
            Some(vec![RepoScopeEntry {
                repo: MINT_TOKEN_REPO,
                actions: vec!["pull".into(), "push".into()],
            }]),
        )
    }

    /// As [`mint_token`], with explicit control over the private
    /// `hort_repo_scope` claim — `None` reproduces a token minted
    /// before that claim existed.
    fn mint_token_with_scope(
        signing: &OciTokenSigningKey,
        aud: &str,
        exp_offset_secs: i64,
        hort_repo_scope: Option<Vec<RepoScopeEntry>>,
    ) -> String {
        let claims = OciAccessClaims {
            iss: "https://hort.test/v2/auth".into(),
            sub: Uuid::from_u128(0xABCDEF),
            aud: aud.to_string(),
            exp: Utc::now() + ChronoDuration::seconds(exp_offset_secs),
            access: vec![AccessEntry {
                resource_type: "repository".into(),
                name: "foo/bar".into(),
                actions: vec!["pull".into(), "push".into()],
            }],
            hort_repo_scope,
        };
        signing.mint(&claims).expect("mint")
    }

    // -- Step-0 service predicate ------------------------------------

    /// Exact host match → gate passes (mint proceeds). Control proving
    /// the gate is a precise equality, not a blanket reject.
    #[test]
    fn f28_exact_service_match_passes_gate() {
        let snap = capture_async(|| async {
            let (uc, tokens, users, repos) = make_use_case(vec![], true);
            let (plaintext, _u) = seed_pat_row(
                &tokens,
                &users,
                true,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));
            let res = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
            assert!(res.is_ok(), "exact host match must pass the service gate");
        });
        // ok on the verify axis, never service_mismatch.
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            1
        );
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_auth_verify_total",
                &[("result", "service_mismatch")]
            ),
            0
        );
    }

    /// Case-insensitive host (RFC 3986 §3.2.2): a client echoing the
    /// challenge host with different casing must NOT 400.
    #[test]
    fn f28_case_insensitive_service_match_passes_gate() {
        let res = run_exchange_with_service("HORT.Test");
        assert!(
            res.is_ok(),
            "mixed-case echo of the configured host must NOT 400"
        );
    }

    /// Surrounding ASCII whitespace is trimmed before compare.
    #[test]
    fn f28_whitespace_trimmed_service_match_passes_gate() {
        let res = run_exchange_with_service("  hort.test  ");
        assert!(res.is_ok(), "whitespace-only difference must NOT 400");
    }

    /// Different host → `ServiceMismatch { requested, expected }`,
    /// normalized values, BEFORE PAT validation.
    #[test]
    fn f28_different_host_returns_service_mismatch() {
        let res = run_exchange_with_service("evil.example.com");
        match res {
            Err(OciTokenExchangeError::ServiceMismatch {
                requested,
                expected,
            }) => {
                assert_eq!(requested, "evil.example.com");
                assert_eq!(expected, "hort.test");
            }
            Err(other) => panic!("expected ServiceMismatch, got {other:?}"),
            Ok(_) => panic!("expected ServiceMismatch, got Ok(<minted>)"),
        }
    }

    /// Empty requested service after trim cannot equal a non-empty
    /// configured host → mismatch → 400.
    #[test]
    fn f28_empty_requested_service_is_mismatch() {
        let res = run_exchange_with_service("   ");
        assert!(matches!(
            res,
            Err(OciTokenExchangeError::ServiceMismatch { .. })
        ));
    }

    /// A `service=` carrying a scheme or port is bare-host-unequal →
    /// mismatch → 400 (NOT stripped).
    #[test]
    fn f28_scheme_or_port_in_service_is_mismatch() {
        for s in ["https://hort.test", "hort.test:5000", "http://hort.test/v2"] {
            let res = run_exchange_with_service(s);
            assert!(
                matches!(res, Err(OciTokenExchangeError::ServiceMismatch { .. })),
                "`{s}` must mismatch the bare configured host"
            );
        }
    }

    /// A service mismatch emits `hort_oci_auth_verify_total{result=service_mismatch}`
    /// exactly once and NOT `ok`/`denied`.
    #[test]
    fn f28_mismatch_emits_service_mismatch_metric_only() {
        let snap = capture_async(|| async {
            let (uc, _t, _u, _r) = make_use_case(vec![], true);
            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    service: "wrong.example.com".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
        });
        assert_eq!(
            counter_value(
                &snap,
                "hort_oci_auth_verify_total",
                &[("result", "service_mismatch")]
            ),
            1
        );
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            0
        );
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            0
        );
    }

    /// The `hort_oci_auth_verify_total` label set MUST be exactly
    /// `{result}` — no high-cardinality leakage (architect rule).
    #[test]
    fn oci_auth_verify_total_label_set_is_exactly_result() {
        let snap = capture_async(|| async {
            let (uc, _t, _u, _r) = make_use_case(vec![], true);
            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    service: "wrong.example.com".into(),
                    scopes: vec![],
                    client_ip: Some(ip()),
                })
                .await;
        });
        let keys = collect_label_keys(&snap, "hort_oci_auth_verify_total");
        let expected: BTreeSet<String> = ["result".to_string()].into_iter().collect();
        assert_eq!(
            keys, expected,
            "hort_oci_auth_verify_total label set MUST be exactly {{result}}; got {keys:?}"
        );
        for forbidden in ["service", "user_id", "repository", "requested", "expected"] {
            assert!(
                !keys.contains(forbidden),
                "forbidden label `{forbidden}` MUST NOT appear on hort_oci_auth_verify_total"
            );
        }
    }

    /// Mint-path failure (scope grammar violation, pre-PAT) emits
    /// `hort_oci_auth_verify_total{result=denied}`.
    #[test]
    fn invalid_scope_emits_denied_on_verify_axis() {
        let snap = capture_async(|| async {
            let (uc, _t, _u, _r) = make_use_case(vec![], true);
            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: "hort_pat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    service: "hort.test".into(),
                    scopes: vec!["blob:foo:pull".into()], // unknown resource_type
                    client_ip: Some(ip()),
                })
                .await;
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            1
        );
    }

    /// Mint-path PAT failure emits `denied` on the verify axis.
    #[test]
    fn invalid_credential_emits_denied_on_verify_axis() {
        let snap = capture_async(|| async {
            // verifier=false → HashMismatch → InvalidCredential.
            let (uc, tokens, users, repos) = make_use_case(vec![], false);
            let (plaintext, _u) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo("myrepo"));
            let _ = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await;
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            1
        );
    }

    // -- verify_inbound — every OciVerifyOutcome arm -----------------

    /// Valid ours-token → `Verified` with the byte-identical
    /// synthetic `oci-jwt:<sub>` principal + `ok` metric.
    #[test]
    fn verify_inbound_valid_token_is_verified() {
        let snap = capture_async(|| async {
            let signing = Arc::new(OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            ));
            let jwt = mint_token(&signing, "hort.test", 300);
            let uc = make_verify_uc(signing, "hort.test");
            match uc.verify_inbound(&jwt) {
                OciVerifyOutcome::Verified(p) => {
                    assert_eq!(p.user_id, Uuid::from_u128(0xABCDEF));
                    assert_eq!(p.username, format!("oci-jwt:{}", Uuid::from_u128(0xABCDEF)));
                    let cap = p.token_cap.expect("cap present");
                    assert!(cap.permissions.contains(&Permission::Read));
                    assert!(cap.permissions.contains(&Permission::Write));
                    assert!(cap.repository_ids.is_none());
                    assert!(p.claims.is_empty());
                    assert!(p.token_kind.is_none());
                }
                other => panic!("expected Verified, got {other:?}"),
            }
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            1
        );
    }

    /// Garbage / not-our-signature → `NotOurToken`, NO metric (it is a
    /// fall-through, not a denial).
    #[test]
    fn verify_inbound_foreign_token_is_not_our_token() {
        let snap = capture_async(|| async {
            let active = Arc::new(OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            ));
            let attacker = OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            );
            let foreign = mint_token(&attacker, "hort.test", 300);
            let uc = make_verify_uc(active, "hort.test");
            assert!(matches!(
                uc.verify_inbound(&foreign),
                OciVerifyOutcome::NotOurToken
            ));
            // Structurally-bad string also → NotOurToken.
            assert!(matches!(
                uc.verify_inbound("not.a.jwt"),
                OciVerifyOutcome::NotOurToken
            ));
        });
        // Fall-through is NOT counted on the verify axis.
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            0
        );
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            0
        );
    }

    /// Expired ours-token → `Rejected(Expired)` + `denied` metric.
    #[test]
    fn verify_inbound_expired_token_is_rejected_expired() {
        let snap = capture_async(|| async {
            let signing = Arc::new(OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            ));
            let jwt = mint_token(&signing, "hort.test", -10); // already expired
            let uc = make_verify_uc(signing, "hort.test");
            assert!(matches!(
                uc.verify_inbound(&jwt),
                OciVerifyOutcome::Rejected(OciVerifyRejection::Expired)
            ));
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            1
        );
    }

    /// Ours-token minted for a different `aud` is rejected as
    /// `InvalidAudience` and emits the `denied` metric. Also proves
    /// divergence D3 — the consume side verifies against
    /// `config.jwt_audience`, never an independently re-derived host.
    #[test]
    fn verify_inbound_wrong_audience_is_rejected_invalid_audience() {
        let snap = capture_async(|| async {
            let signing = Arc::new(OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            ));
            // Token minted for a DIFFERENT aud than the use case config.
            let jwt = mint_token(&signing, "other.example.com", 300);
            let uc = make_verify_uc(signing, "hort.test");
            assert!(matches!(
                uc.verify_inbound(&jwt),
                OciVerifyOutcome::Rejected(OciVerifyRejection::InvalidAudience)
            ));
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            1
        );
    }

    /// `normalize_service` unit-level: trim + ascii-lowercase, bare.
    #[test]
    fn normalize_service_trims_and_lowercases() {
        assert_eq!(normalize_service("  HORT.Test "), "hort.test");
        assert_eq!(normalize_service("hort.test"), "hort.test");
        assert_eq!(normalize_service("   "), "");
        assert_eq!(normalize_service("HTTPS://HORT.TEST"), "https://hort.test");
    }

    /// Drive `exchange` with the given `service=` against the standard
    /// admin+full-cap fixture (so a passing gate yields `Ok`). Used by
    /// the service match/mismatch predicate tests above.
    fn run_exchange_with_service(
        service: &str,
    ) -> Result<OciTokenExchangeResponse, OciTokenExchangeError> {
        let service = service.to_string();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let (uc, tokens, users, repos) = make_use_case(vec![], true);
                let (plaintext, _u) = seed_pat_row(
                    &tokens,
                    &users,
                    true,
                    vec![Permission::Read, Permission::Write, Permission::Delete],
                );
                repos.insert(build_repo("myrepo"));
                uc.exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service,
                    scopes: vec!["repository:myrepo:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
            })
    }

    // =================================================================
    // Per-resource bearer scope — the minted token's resource boundary
    // must hold on consume.
    //
    // The whole block drives mint (`exchange` / `exchange_anonymous`)
    // and consume (`verify_inbound` + `RbacEvaluator::authorize`) in
    // one test, because the defect only exists in the hand-off: each
    // half is self-consistent on its own.
    // =================================================================

    /// Build a repository with a caller-chosen id and visibility, so a
    /// test can assert against the exact id the mint binds to.
    fn build_repo_with(key: &str, id: Uuid, is_public: bool) -> Repository {
        let mut repo = build_repo(key);
        repo.id = id;
        repo.is_public = is_public;
        repo
    }

    const REPO_A: Uuid = Uuid::from_u128(0x0A);
    const REPO_B: Uuid = Uuid::from_u128(0x0B);

    /// Decode a token the use case just minted, through the use case's
    /// own signing key and audience.
    fn decode_minted(uc: &OciTokenExchangeUseCase, jwt: &str) -> OciAccessClaims {
        uc.signing_key
            .verify(jwt, &uc.config.jwt_audience)
            .expect("minted token verifies against its own key")
    }

    /// THE ACCEPTANCE CASE. A bearer minted for `repository:A:push` +
    /// `repository:B:pull` must not authorise a write on B, and must
    /// still authorise the write on A and the read on B.
    ///
    /// Driven end to end: real `exchange` mint, real `verify_inbound`
    /// consume, real `RbacEvaluator::authorize` over the reconstituted
    /// principal — the same evaluator every `/v2/*` gate calls.
    #[test]
    fn a_bearer_scoped_push_on_a_and_pull_on_b_cannot_write_b() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            // The user holds Read+Write GLOBALLY, so the user-grants leg
            // allows a write on B: only the cap can deny it. That is the
            // point — the token, not the subject, is the boundary.
            let (uc, tokens, users, repos) = make_use_case(
                vec![(Permission::Read, None), (Permission::Write, None)],
                true,
            );
            let (plaintext, _u) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo_with("alpha", REPO_A, false));
            repos.insert(build_repo_with("beta", REPO_B, false));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec![
                        "repository:alpha:push".into(),
                        "repository:beta:pull".into(),
                    ],
                    client_ip: Some(ip()),
                })
                .await
                .expect("mint");

            // Mint side: push on alpha (push implies pull), pull on beta.
            assert_eq!(resp.granted_subset.len(), 2);
            assert_eq!(resp.granted_subset[0].actions, vec!["pull", "push"]);
            assert_eq!(resp.granted_subset[1].actions, vec!["pull"]);

            // Consume side.
            let principal = match uc.verify_inbound(&resp.jwt) {
                OciVerifyOutcome::Verified(p) => *p,
                other => panic!("expected Verified, got {other:?}"),
            };
            let rbac = uc.rbac.load();
            assert!(
                rbac.authorize(&principal, Permission::Write, Some(REPO_A)),
                "push was granted on alpha — the write there must still be authorized"
            );
            assert!(
                rbac.authorize(&principal, Permission::Read, Some(REPO_B)),
                "pull was granted on beta — the read there must still be authorized"
            );
            assert!(
                !rbac.authorize(&principal, Permission::Write, Some(REPO_B)),
                "push was granted on alpha, NOT on beta: the bearer must not write beta"
            );
        });
    }

    /// Two `access[]` entries whose `resource_name`s share a first path
    /// segment are ONE repository, and their actions bind to that
    /// repository as a union. `access[]` keeps both entries — it is what
    /// the client reads — while `hort_repo_scope` carries one.
    #[test]
    fn two_access_entries_on_one_repo_key_union_per_repo() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, tokens, users, repos) = make_use_case(
                vec![(Permission::Read, None), (Permission::Write, None)],
                true,
            );
            let (plaintext, _u) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo_with("proxy", REPO_A, false));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec![
                        "repository:proxy/library/alpine:pull".into(),
                        "repository:proxy/library/nginx:push".into(),
                    ],
                    client_ip: Some(ip()),
                })
                .await
                .expect("mint");

            // Spec-shaped view: two entries, full names preserved.
            assert_eq!(resp.granted_subset.len(), 2);
            assert_eq!(resp.granted_subset[0].name, "proxy/library/alpine");
            assert_eq!(resp.granted_subset[1].name, "proxy/library/nginx");

            // Binding view: one repository, unioned actions.
            let claims = decode_minted(&uc, &resp.jwt);
            let scope = claims.hort_repo_scope.expect("scope claim present");
            assert_eq!(scope.len(), 1, "both names resolve to repo `proxy`");
            assert_eq!(scope[0].repo, REPO_A);
            assert_eq!(scope[0].actions, vec!["pull", "push"]);

            // And the consumed cap carries that union on that repo only.
            let principal = match uc.verify_inbound(&resp.jwt) {
                OciVerifyOutcome::Verified(p) => *p,
                other => panic!("expected Verified, got {other:?}"),
            };
            let cap = principal.token_cap.as_ref().expect("cap");
            let bound = cap
                .per_repository_permissions
                .as_ref()
                .expect("per-resource cap")
                .get(&REPO_A)
                .expect("repo bound");
            assert_eq!(bound, &vec![Permission::Read, Permission::Write]);
        });
    }

    /// `access[]` and `hort_repo_scope` are two views of one grant and
    /// must not drift: every `access[]` entry's actions appear under the
    /// repository the scope claim names, and the scope claim carries no
    /// repository `access[]` does not reach.
    #[test]
    fn access_and_scope_claim_are_two_views_of_one_grant() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, tokens, users, repos) = make_use_case(
                vec![
                    (Permission::Read, None),
                    (Permission::Write, None),
                    (Permission::Delete, None),
                ],
                true,
            );
            let (plaintext, _u) = seed_pat_row(
                &tokens,
                &users,
                false,
                vec![Permission::Read, Permission::Write, Permission::Delete],
            );
            repos.insert(build_repo_with("alpha", REPO_A, false));
            repos.insert(build_repo_with("beta", REPO_B, false));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec![
                        "repository:alpha/one:push".into(),
                        "repository:alpha/two:delete".into(),
                        "repository:beta:pull".into(),
                    ],
                    client_ip: Some(ip()),
                })
                .await
                .expect("mint");

            let claims = decode_minted(&uc, &resp.jwt);
            let scope = claims.hort_repo_scope.expect("scope claim present");
            // Rebuild the expected union from `access[]` alone and
            // require the claim to equal it.
            let mut expected: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
            for entry in &claims.access {
                let key = scope_name_to_repo_key(&entry.name);
                let repo = match key {
                    "alpha" => REPO_A,
                    "beta" => REPO_B,
                    other => panic!("unexpected repo key {other}"),
                };
                let slot = expected.entry(repo).or_default();
                for a in &entry.actions {
                    if !slot.contains(a) {
                        slot.push(a.clone());
                    }
                }
            }
            let got: BTreeMap<Uuid, Vec<String>> =
                scope.iter().map(|e| (e.repo, e.actions.clone())).collect();
            assert_eq!(
                got, expected,
                "hort_repo_scope must be exactly the per-repo union of access[]"
            );
        });
    }

    /// A token with NO `hort_repo_scope` claim — the only way to hold
    /// one is to have minted it before the claim existed — is a hard
    /// rejection, not a fall-through. `NotOurToken` would send a token
    /// we signed to the IdP validator; honouring it would revive the
    /// flat union for the token's remaining life.
    #[test]
    fn verify_inbound_token_without_scope_claim_is_rejected_not_fallen_through() {
        let snap = capture_async(|| async {
            let signing = Arc::new(OciTokenSigningKey::new(
                SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
                None,
            ));
            let jwt = mint_token_with_scope(&signing, "hort.test", 300, None);
            let uc = make_verify_uc(signing, "hort.test");
            match uc.verify_inbound(&jwt) {
                OciVerifyOutcome::Rejected(OciVerifyRejection::MissingResourceScope) => {}
                OciVerifyOutcome::NotOurToken => {
                    panic!("a token that verified against OUR key must not fall through")
                }
                other => panic!("expected Rejected(MissingResourceScope), got {other:?}"),
            }
        });
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "denied")]),
            1,
            "a rejection is counted on the verify axis"
        );
        assert_eq!(
            counter_value(&snap, "hort_oci_auth_verify_total", &[("result", "ok")]),
            0
        );
    }

    /// An EMPTY scope claim is not an absent one: `Some(vec![])` is a
    /// token that was granted nothing, which verifies and confers
    /// nothing. This is the boundary the absent-claim rejection must
    /// not swallow — the Distribution-Spec "anonymous ping" token.
    #[test]
    fn verify_inbound_token_with_empty_scope_claim_verifies_and_confers_nothing() {
        let signing = Arc::new(OciTokenSigningKey::new(
            SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
            None,
        ));
        let jwt = mint_token_with_scope(&signing, "hort.test", 300, Some(vec![]));
        let uc = make_verify_uc(signing, "hort.test");
        let principal = match uc.verify_inbound(&jwt) {
            OciVerifyOutcome::Verified(p) => *p,
            other => panic!("expected Verified, got {other:?}"),
        };
        let cap = principal.token_cap.as_ref().expect("cap");
        assert!(cap.permissions.is_empty());
        assert!(cap
            .per_repository_permissions
            .as_ref()
            .expect("per-resource cap")
            .is_empty());
        assert!(!cap_allows_optional_repo(
            Some(cap),
            Permission::Read,
            Some(REPO_A)
        ));
    }

    /// A repository deleted and recreated under the same key takes a new
    /// id, so an in-flight token's binding stops matching: the request
    /// is denied (the fail-closed direction) rather than erroring, and
    /// the client re-mints.
    #[test]
    fn a_recreated_repo_under_the_same_key_denies_an_in_flight_token() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, tokens, users, repos) = make_use_case(vec![(Permission::Read, None)], true);
            let (plaintext, _u) = seed_pat_row(&tokens, &users, false, vec![Permission::Read]);
            repos.insert(build_repo_with("alpha", REPO_A, false));

            let resp = uc
                .exchange(OciTokenExchangeRequest {
                    plaintext_pat: plaintext,
                    service: "hort.test".into(),
                    scopes: vec!["repository:alpha:pull".into()],
                    client_ip: Some(ip()),
                })
                .await
                .expect("mint");
            let principal = match uc.verify_inbound(&resp.jwt) {
                OciVerifyOutcome::Verified(p) => *p,
                other => panic!("expected Verified, got {other:?}"),
            };
            let rbac = uc.rbac.load();
            assert!(rbac.authorize(&principal, Permission::Read, Some(REPO_A)));

            // Recreated under the same key, new id.
            let recreated = Uuid::from_u128(0x0A_FE);
            repos.insert(build_repo_with("alpha", recreated, false));
            assert!(
                !rbac.authorize(&principal, Permission::Read, Some(recreated)),
                "the token was bound to the OLD repository id; the new one is outside it"
            );
        });
    }

    /// `exchange_anonymous` on an all-private request still mints a
    /// valid 200 with an empty `access[]`, and the resulting token
    /// confers nothing through its cap — including on the private repo
    /// it asked for.
    #[test]
    fn exchange_anonymous_all_private_mints_empty_access_conferring_nothing() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _tokens, _users, repos) = make_use_case(vec![], true);
            repos.insert(build_repo_with("alpha", REPO_A, false));

            let resp = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec!["repository:alpha:pull".into()],
                })
                .await
                .expect("anonymous mint is a 200, never a 401");
            assert!(
                resp.granted_subset.is_empty(),
                "private repo grants nothing"
            );

            let claims = decode_minted(&uc, &resp.jwt);
            assert_eq!(claims.sub, Uuid::nil());
            assert_eq!(
                claims.hort_repo_scope.as_deref(),
                Some(&[][..]),
                "the claim is written and empty, not absent"
            );

            let principal = match uc.verify_inbound(&resp.jwt) {
                OciVerifyOutcome::Verified(p) => *p,
                other => panic!("expected Verified, got {other:?}"),
            };
            let cap = principal.token_cap.as_ref().expect("cap");
            assert!(!cap_allows_optional_repo(
                Some(cap),
                Permission::Read,
                Some(REPO_A)
            ));
        });
    }

    /// The anonymous path carries the same per-resource binding as the
    /// credentialed one — it is not the one path left with a flat cap.
    #[test]
    fn exchange_anonymous_binds_its_grant_to_the_public_repo_id() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _tokens, _users, repos) = make_use_case(vec![], true);
            repos.insert(build_repo_with("pub", REPO_A, true));
            repos.insert(build_repo_with("priv", REPO_B, false));

            let resp = uc
                .exchange_anonymous(OciAnonymousTokenRequest {
                    service: "hort.test".into(),
                    scopes: vec![
                        "repository:pub/library/alpine:pull".into(),
                        "repository:priv:pull".into(),
                    ],
                })
                .await
                .expect("mint");
            assert_eq!(resp.granted_subset.len(), 1);

            let claims = decode_minted(&uc, &resp.jwt);
            let scope = claims.hort_repo_scope.expect("scope claim present");
            assert_eq!(scope.len(), 1);
            assert_eq!(scope[0].repo, REPO_A, "bound to the PUBLIC repo's id");
            assert_eq!(scope[0].actions, vec!["pull"]);

            let principal = match uc.verify_inbound(&resp.jwt) {
                OciVerifyOutcome::Verified(p) => *p,
                other => panic!("expected Verified, got {other:?}"),
            };
            let cap = principal.token_cap.as_ref().expect("cap");
            assert!(cap_allows_optional_repo(
                Some(cap),
                Permission::Read,
                Some(REPO_A)
            ));
            assert!(
                !cap_allows_optional_repo(Some(cap), Permission::Read, Some(REPO_B)),
                "the private repo was never granted, so the cap must not reach it"
            );
        });
    }

    /// Reading the scope claim back is narrowing on every input it does
    /// not recognise: an action string outside `{pull, push, delete}` is
    /// dropped rather than admitted or treated as a reason to reject the
    /// whole token, and a repeated action adds nothing twice.
    #[test]
    fn consumed_scope_claim_drops_unknown_actions_and_dedupes() {
        let signing = Arc::new(OciTokenSigningKey::new(
            SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
            None,
        ));
        let jwt = mint_token_with_scope(
            &signing,
            "hort.test",
            300,
            Some(vec![
                RepoScopeEntry {
                    repo: REPO_A,
                    // `teleport` is not an action this system mints;
                    // `pull` twice is the dedup path.
                    actions: vec![
                        "pull".into(),
                        "teleport".into(),
                        "pull".into(),
                        "push".into(),
                    ],
                },
                RepoScopeEntry {
                    repo: REPO_B,
                    // `pull` again, this time already in the flat union.
                    actions: vec!["pull".into()],
                },
            ]),
        );
        let uc = make_verify_uc(signing, "hort.test");
        let principal = match uc.verify_inbound(&jwt) {
            OciVerifyOutcome::Verified(p) => *p,
            other => panic!("expected Verified, got {other:?}"),
        };
        let cap = principal.token_cap.as_ref().expect("cap");
        assert_eq!(cap.permissions, vec![Permission::Read, Permission::Write]);
        let per_repo = cap
            .per_repository_permissions
            .as_ref()
            .expect("per-resource cap");
        assert_eq!(
            per_repo.get(&REPO_A),
            Some(&vec![Permission::Read, Permission::Write])
        );
        assert_eq!(per_repo.get(&REPO_B), Some(&vec![Permission::Read]));
        // The unknown action conferred nothing anywhere.
        assert!(!cap_allows_optional_repo(
            Some(cap),
            Permission::Delete,
            Some(REPO_A)
        ));
    }

    /// `project_granted_scopes` is the single projection both views come
    /// from: claim order is by repository id, so the same grant set
    /// mints the same claim whatever order the scopes arrived in.
    #[test]
    fn project_granted_scopes_is_order_independent_in_the_claim() {
        let entry = |name: &str, actions: Vec<&str>| AccessEntry {
            resource_type: "repository".into(),
            name: name.into(),
            actions: actions.into_iter().map(str::to_string).collect(),
        };
        let forward = vec![
            GrantedScope {
                entry: entry("alpha", vec!["pull"]),
                repo_id: REPO_A,
            },
            GrantedScope {
                entry: entry("beta", vec!["pull", "push"]),
                repo_id: REPO_B,
            },
        ];
        let reverse = vec![
            GrantedScope {
                entry: entry("beta", vec!["pull", "push"]),
                repo_id: REPO_B,
            },
            GrantedScope {
                entry: entry("alpha", vec!["pull"]),
                repo_id: REPO_A,
            },
        ];
        let (access_f, scope_f) = project_granted_scopes(forward);
        let (access_r, scope_r) = project_granted_scopes(reverse);
        // `access[]` keeps the client's order; the binding claim does not.
        assert_eq!(access_f.len(), 2);
        assert_eq!(access_r.len(), 2);
        assert_ne!(access_f[0].name, access_r[0].name);
        assert_eq!(scope_f, scope_r);
        assert_eq!(scope_f[0].repo, REPO_A);
        assert_eq!(scope_f[1].repo, REPO_B);
    }

    // =================================================================
    // A repository the OCI routes do not serve takes no scope on either
    // grant path, and the mint says nothing a missing key would not.
    // =================================================================

    /// What a mint confers, without its per-mint fields (`jti`, the
    /// timestamps) and its subject: the granted subset, the token's
    /// `access` and its per-repository scope claim.
    fn conferred(uc: &OciTokenExchangeUseCase, jwt: &str, granted: &[AccessEntry]) -> String {
        let claims = decode_minted(uc, jwt);
        format!(
            "{granted:?} {:?} {:?}",
            claims.access, claims.hort_repo_scope
        )
    }

    /// A public repository of another protocol under the requested key.
    fn npm_repo_named(key: &str) -> Repository {
        let mut repo = build_public_repo(key);
        repo.format = RepositoryFormat::Npm;
        repo
    }

    /// The anonymous path: a public repository of another protocol grants
    /// no pull, and the mint is the one a missing key gets.
    #[test]
    fn anonymous_repo_of_another_protocol_grants_what_a_missing_key_grants() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let request = || OciAnonymousTokenRequest {
                service: "hort.test".into(),
                scopes: vec!["repository:frontend:pull".into()],
            };
            let (wrong_uc, _t, _u, repos) = make_use_case(vec![], true);
            repos.insert(npm_repo_named("frontend"));
            let wrong = wrong_uc.exchange_anonymous(request()).await.expect("mint");
            let (missing_uc, _t, _u, _repos) = make_use_case(vec![], true);
            let missing = missing_uc
                .exchange_anonymous(request())
                .await
                .expect("mint");

            assert!(
                wrong.granted_subset.is_empty(),
                "{:?}",
                wrong.granted_subset
            );
            assert_eq!(
                conferred(&wrong_uc, &wrong.jwt, &wrong.granted_subset),
                conferred(&missing_uc, &missing.jwt, &missing.granted_subset),
            );
        });
    }

    /// The credentialed path: a caller granted every permission on a
    /// repository of another protocol is minted no scope on it, and the
    /// mint is the one a missing key gets. The control mints the same
    /// request against an OCI repository and is granted the scope.
    #[test]
    fn credentialed_repo_of_another_protocol_grants_what_a_missing_key_grants() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            async fn mint(
                repo: Option<Repository>,
            ) -> (OciTokenExchangeUseCase, OciTokenExchangeResponse) {
                let every = [Permission::Read, Permission::Write, Permission::Delete];
                let (uc, tokens, users, repos) =
                    make_use_case(every.iter().map(|p| (*p, None)).collect(), true);
                let (plaintext, _u) = seed_pat_row(&tokens, &users, false, every.to_vec());
                if let Some(repo) = repo {
                    repos.insert(repo);
                }
                let response = uc
                    .exchange(OciTokenExchangeRequest {
                        plaintext_pat: plaintext,
                        service: "hort.test".into(),
                        scopes: vec!["repository:frontend:pull,push,delete".into()],
                        client_ip: Some(ip()),
                    })
                    .await
                    .expect("mint");
                (uc, response)
            }
            let (_, served) = mint(Some(build_public_repo("frontend"))).await;
            assert_eq!(
                served.granted_subset.len(),
                1,
                "{:?}",
                served.granted_subset
            );
            let (wrong_uc, wrong) = mint(Some(npm_repo_named("frontend"))).await;
            let (missing_uc, missing) = mint(None).await;

            assert!(
                wrong.granted_subset.is_empty(),
                "{:?}",
                wrong.granted_subset
            );
            assert_eq!(
                conferred(&wrong_uc, &wrong.jwt, &wrong.granted_subset),
                conferred(&missing_uc, &missing.jwt, &missing.granted_subset),
            );
        });
    }
}
